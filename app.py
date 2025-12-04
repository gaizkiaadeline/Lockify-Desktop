import io
import os
import math
import secrets
from datetime import datetime, timezone
from collections import Counter
from typing import Optional

from flask import (
    Flask, render_template, request, send_file, jsonify,
    redirect, session, url_for, flash
)
from werkzeug.security import generate_password_hash, check_password_hash

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

# SQLAlchemy (PostgreSQL ORM)
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func
# from flask.json import tojson


# ==============================
# 🔧 ENCRYPTION CONFIGURATION
# ==============================
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32
# default iterations (you can override via CONFIG or env)
ITERATIONS = int(os.environ.get("PBKDF2_ITERATIONS", 200_000))

# Flask app + DB config
# app = Flask(__name__)
import os
from flask import Flask

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static")
)



app.secret_key = os.environ.get("FLASK_SECRET", "change-me-in-prod")

# DATABASE_URL = os.environ.get(
#     "DATABASE_URL",
#     "mssql+pyodbc://Adeline:Admin123!@lockify-server.database.windows.net:1433/lockify"
#     "?driver=ODBC+Driver+18+for+SQL+Server&encrypt=yes&trustservercertificate=no"
# )

app.config["SQLALCHEMY_DATABASE_URI"] = (
    "mssql+pyodbc://Adeline:Admin123!@lockify-server.database.windows.net:1433/lockify"
    "?driver=ODBC+Driver+18+for+SQL+Server&encrypt=yes&trustservercertificate=no"
)

# app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URL
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


# -------------------------
# Models (ORM)
# -------------------------
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False, index=True)
    email = db.Column(db.String(320), unique=True, nullable=True)
    password_hash = db.Column(db.String(512), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), server_default=func.now())


class File(db.Model):
    __tablename__ = "files"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    file_name = db.Column(db.String(1024), nullable=False)
    file_size = db.Column(db.BigInteger, nullable=False)
    password = db.Column(db.String(256), nullable=True)  # plaintext
    expired_at = db.Column(db.String(64), nullable=True)  # keep original ISO if provided
    created_at = db.Column(db.DateTime(timezone=True), server_default=func.now())
    encrypted_data_path = db.Column(db.String(2048), nullable=True)
    est_bruteforce = db.Column(db.String(128), nullable=True)


class SharedFile(db.Model):
    __tablename__ = "shared_files"
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id"), nullable=False, index=True)
    shared_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    shared_with_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    shared_at = db.Column(db.DateTime(timezone=True), server_default=func.now())


# -------------------------
# Utilities for metadata encoding
# -------------------------
def _u16be(x: int) -> bytes:
    return x.to_bytes(2, 'big')

def _read_u16be(b: bytes, offset: int):
    return int.from_bytes(b[offset:offset+2], 'big'), offset+2


# -------------------------
# Crypto manager (PBKDF2 + AES-256-GCM)
# -------------------------
class CryptoManager:
    """
    KDF: PBKDF2-HMAC-SHA256
    AES-256-GCM
    Output blob format:
    [salt (16B)] + [nonce (12B)] + [expired_timestamp(8B)] + [ciphertext+tag]
    (expired_timestamp = big-endian unsigned 8 bytes; 0 meaning no expiry)
    Metadata (filename,mimetype) length-prefixed is included in plaintext so it's authenticated.
    """

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=salt,
            iterations=ITERATIONS,
        )
        return kdf.derive(password.encode())

    def encrypt_bytes(self, data: bytes, password: str, expired_utc_iso: Optional[str],
                      filename: Optional[str]=None, mimetype: Optional[str]=None) -> bytes:
        salt = secrets.token_bytes(SALT_LEN)
        nonce = secrets.token_bytes(NONCE_LEN)
        key = self._derive_key(password, salt)
        aesgcm = AESGCM(key)

        if expired_utc_iso:
            iso = expired_utc_iso.replace("Z", "+00:00")
            dt = datetime.fromisoformat(iso)
            exp_epoch = int(dt.astimezone(timezone.utc).timestamp())
        else:
            exp_epoch = 0
        exp_bytes = exp_epoch.to_bytes(8, 'big')

        # metadata (length-prefixed)
        filename_b = (filename or "").encode('utf-8')
        mimetype_b = (mimetype or "").encode('utf-8')
        header_meta = _u16be(len(filename_b)) + filename_b + _u16be(len(mimetype_b)) + mimetype_b

        # encrypt header_meta + data as plaintext (metadata protected)
        ct = aesgcm.encrypt(nonce, header_meta + data, exp_bytes)
        # store: salt + nonce + exp_bytes + ciphertext
        return salt + nonce + exp_bytes + ct

    def decrypt_bytes(self, blob: bytes, password: str):
        # minimal sizes check: salt + nonce + exp (8) + tag (16) at least
        if len(blob) < SALT_LEN + NONCE_LEN + 8 + 16:
            raise ValueError("Data is too short or corrupted.")

        offset = 0
        salt = blob[offset:offset+SALT_LEN]; offset += SALT_LEN
        nonce = blob[offset:offset+NONCE_LEN]; offset += NONCE_LEN
        exp_bytes = blob[offset:offset+8]; offset += 8
        ct = blob[offset:] # remaining = ciphertext+tag

        # expiry check requires deriving epoch from exp_bytes AFTER decryption or before:
        exp_epoch = int.from_bytes(exp_bytes, 'big')
        if exp_epoch != 0:
            now = int(datetime.now(timezone.utc).timestamp())
            if now > exp_epoch:
                raise ValueError("This file has passed its expiration date and can no longer be decrypted.")

        key = self._derive_key(password, salt)
        aesgcm = AESGCM(key)

        # decrypt: returns header_meta + plaintext
        plaintext_with_meta = aesgcm.decrypt(nonce, ct, exp_bytes)

        # parse metadata from start of plaintext_with_meta
        off = 0
        fname_len, off = _read_u16be(plaintext_with_meta, off)
        filename = plaintext_with_meta[off:off+fname_len].decode('utf-8') if fname_len > 0 else ""
        off += fname_len

        mime_len, off = _read_u16be(plaintext_with_meta, off)
        mimetype = plaintext_with_meta[off:off+mime_len].decode('utf-8') if mime_len > 0 else ""
        off += mime_len

        plaintext = plaintext_with_meta[off:]
        return plaintext, filename, mimetype

crypto = CryptoManager()

# -------------------------
# Routes (auth + pages)
# -------------------------
@app.route("/")
def dashboard():
    print('Request for index page received')
    return render_template("dashboard.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password_hash, password):
            session["username"] = username
            session["user_id"] = user.id
            session["password_hash"] = user.password_hash 
            print('Request for hello page received with name=%s' % user)
            return redirect("/encryptor")
        else:
            print('Request for hello page received with no name or blank name -- redirecting')
            return render_template("login.html", error="Username or password is wrong")

    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip() if request.form.get("email") else None
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if password != confirm_password:
            return render_template("register.html", error="Password and Confirm Password do not match")

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            return render_template("register.html", error="Username is already taken")

        user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)
        )
        db.session.add(user)
        db.session.commit()

        return redirect("/login")

    return render_template("register.html")

@app.route("/verify_password", methods=["POST"])
def verify_password():
    try:
        data = request.get_json()
        pwd = data.get("password", "").strip()

        # validasi input kosong
        if not pwd:
            return jsonify({"success": False, "message": "Password cannot be empty"}), 400

        # ambil hashed password dari session
        stored_hash = session.get("password_hash")

        if not stored_hash:
            return jsonify({"success": False, "message": "Not logged in"}), 401

        # cek hash
        if not check_password_hash(stored_hash, pwd):
            return jsonify({"success": False, "message": "Incorrect password"}), 401

        return jsonify({"success": True})

    except Exception as e:
        print("verify_password error:", e)
        return jsonify({"success": False, "message": "Internal server error"}), 500



@app.route("/logout")
def logout():
    session.pop("username", None)
    session.pop("user_id", None)
    return redirect("/")


@app.route("/encryptor")
def encryptor():
    if "username" not in session:
        return redirect("/login")
    return render_template("encryptor.html")


# -------------------------
# Encrypt endpoint
# -------------------------
def estimate_bruteforce_time(password: str) -> str:
    length = len(password)

    lower = any(c.islower() for c in password)
    upper = any(c.isupper() for c in password)
    digits = any(c.isdigit() for c in password)
    symbols = any(not c.isalnum() for c in password)

    charset = 0
    if lower: charset += 26
    if upper: charset += 26
    if digits: charset += 10
    if symbols: charset += 32  # common ASCII symbols

    if charset == 0:
        return "Unknown"

    import math

    entropy = length * math.log2(charset)
    guesses = 2 ** entropy  # brute force space

    guesses_per_second = 250_250_250_250
    seconds = guesses / guesses_per_second

    # convert to readable form
    if seconds < 60:
        return f"{seconds:.2f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.2f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.2f} hours"
    days = hours / 24
    if days < 365:
        return f"{days:.2f} days"
    years = days / 365
    return f"{years:.2f} years"


# NOTE: endpoints below are designed to work with JS fetch (return blob on success,
# and JSON error responses on failure). Frontend handles timing / cancel / UI.

@app.route("/encrypt", methods=["POST"])
def encrypt_route():
    # Pastikan user login
    if "username" not in session:
        return jsonify({"error": "Please log in first."}), 401

    user_id = session.get("user_id")
    username = session.get("username")

    # Ambil file dan password dari request
    uploaded_file = request.files.get("file")
    password = request.form.get("password", "").strip()
    expired = request.form.get("expired_date", "").strip()

    # Validasi input
    if not uploaded_file or not uploaded_file.filename:
        return jsonify({"error": "Select a file to encrypt."}), 400
    if not password:
        return jsonify({"error": "Enter a password for encryption"}), 400

    try:
        # Baca data file
        data = uploaded_file.read()
        file_size = len(data)

        # Enkripsi file menggunakan modul crypto
        encrypted_blob = crypto.encrypt_bytes(
            data,
            password,
            expired if expired else None,
            filename=uploaded_file.filename,
            mimetype=uploaded_file.mimetype
        )

        est = estimate_bruteforce_time(password)

        # Simpan metadata file ke DB
        file_record = File(
            owner_id=user_id,
            file_name=uploaded_file.filename,
            file_size=file_size,
            password=password,  # simpan plaintext
            est_bruteforce=est,
            expired_at=expired if expired else None,
            encrypted_data_path=None  # nanti bisa di-update jika menyimpan di disk
            
        )
        db.session.add(file_record)
        db.session.commit()

        # Kirim file terenkripsi ke user
        buf = io.BytesIO(encrypted_blob)
        buf.seek(0)
        return send_file(
            buf,
            as_attachment=True,
            download_name=uploaded_file.filename + ".enc",
            mimetype="application/octet-stream"
        )

    except Exception as e:
        # Tangani semua error enkripsi
        return jsonify({"error": f"Enkripsi gagal: {str(e)}"}), 500


# # -------------------------
# # History & Shared
# # -------------------------
@app.route("/history")
def history():
    if "username" not in session:
        return redirect("/login")

    user_id = session.get("user_id")

    files_raw = File.query.filter_by(owner_id=user_id).order_by(File.created_at.desc()).all()

    # build shared list per file
    shared_rows = SharedFile.query.order_by(SharedFile.shared_at.desc()).all()
    # map file_id -> list of shared entries
    shared_dict = {}
    for s in shared_rows:
        shared_dict.setdefault(s.file_id, []).append({
            "shared_with": User.query.get(s.shared_with_id).username if User.query.get(s.shared_with_id) else None,
            "shared_at": s.shared_at.strftime("%Y-%m-%d %H:%M:%S")
        })

    files = []
    for f in files_raw:
        f_dict = {
            "id": f.id,
            "file_name": f.file_name,
            "file_size": f.file_size,
            "password": f.password,
            "est_bruteforce": f.est_bruteforce,
            "expired_at": f.expired_at,
            "created_at": f.created_at.strftime("%Y-%m-%d %H:%M:%S") if f.created_at else None,
            "encrypted_data_path": f.encrypted_data_path,
            "shared_list": shared_dict.get(f.id, [])
        }
        files.append(f_dict)

    return render_template("history.html", files=files)

# ================= Share =================
@app.route("/share", methods=["POST"])
def share_file():
    if "username" not in session:
        return jsonify({"success": False, "message": "Please log in first."}), 401

    owner_id = session.get("user_id")
    file_id = request.json.get("file_id")
    share_to = request.json.get("share_to", "").strip()

    if not file_id or not share_to:
        return jsonify({"success": False, "message": "File ID and username are required."}), 400

    file_check = File.query.filter_by(id=file_id, owner_id=owner_id).first()
    if not file_check:
        return jsonify({"success": False, "message": "File not found or does not belong to you."}), 404

    user_to = User.query.filter_by(username=share_to).first()
    if not user_to:
        return jsonify({"success": False, "message": "Username not found."}), 404

    if user_to.id == owner_id:
        return jsonify({"success": False, "message": "You cannot share the file with yourself."}), 400

    already_shared = SharedFile.query.filter_by(file_id=file_id, shared_with_id=user_to.id).first()
    if already_shared:
        return jsonify({"success": False, "message": "This file has already been shared with that user."}), 400

    shared = SharedFile(
        file_id=file_id,
        shared_by_id=owner_id,
        shared_with_id=user_to.id,
        shared_at=datetime.utcnow()
    )
    db.session.add(shared)
    db.session.commit()

    return jsonify({"success": True, "shared_at": shared.shared_at.strftime("%Y-%m-%d %H:%M:%S GMT")})

# ================= Unshare =================
@app.route("/unshare", methods=["POST"])
def unshare_file():
    if "username" not in session:
        return jsonify({"success": False, "message": "Please log in first."}), 401

    owner_id = session.get("user_id")
    data = request.get_json()
    file_id = data.get("file_id")
    username = data.get("username", "").strip()

    if not file_id or not username:
        return jsonify({"success": False, "message": "File ID and username are required."}), 400

    # cek file milik user
    file_check = File.query.filter_by(id=file_id, owner_id=owner_id).first()
    if not file_check:
        return jsonify({"success": False, "message": "File not found or does not belong to you."}), 404

    user_to = User.query.filter_by(username=username).first()
    if not user_to:
        return jsonify({"success": False, "message": "Username not found."}), 404

    shared_entry = SharedFile.query.filter_by(file_id=file_id, shared_with_id=user_to.id).first()
    if not shared_entry:
        return jsonify({"success": False, "message": "File belum dibagikan ke user ini"}), 400

    db.session.delete(shared_entry)
    db.session.commit()

    return jsonify({
        "success": True,
        "message": f"Unshared successfully for user {username}"
    })


@app.route("/shared")
def shared_files_page():
    if "username" not in session:
        return redirect("/login")

    user_id = session.get("user_id")

    results = db.session.query(
        File, SharedFile, User
    ).join(SharedFile, SharedFile.file_id == File.id).join(User, SharedFile.shared_by_id == User.id).filter(SharedFile.shared_with_id == user_id).order_by(SharedFile.shared_at.desc()).all()

    files = []
    for file_rec, shared_rec, shared_by in results:
        files.append({
            "file_name": file_rec.file_name,
            "file_size": file_rec.file_size,
            "password": file_rec.password,
            "expired_at": file_rec.expired_at,
            "created_at": file_rec.created_at.strftime("%Y-%m-%d %H:%M:%S") if file_rec.created_at else None,
            "encrypted_data_path": file_rec.encrypted_data_path,
            "shared_by": shared_by.username,
            "shared_at": shared_rec.shared_at.strftime("%Y-%m-%d %H:%M:%S")
        })

    return render_template("shared.html", files=files)


# -------------------------
# History & Shared
# -------------------------
# @app.route("/history")
# def history():
#     if "username" not in session:
#         return redirect("/login")

#     user_id = session.get("user_id")

#     files_raw = File.query.filter_by(owner_id=user_id).order_by(File.created_at.desc()).all()

#     # Ambil file_ids milik user untuk filter shared_rows (efisiensi dan akurasi)
#     file_ids = [f.id for f in files_raw]
#     if file_ids:  # Hanya query jika ada file
#         shared_rows = SharedFile.query.filter(SharedFile.file_id.in_(file_ids)).order_by(SharedFile.shared_at.desc()).all()
#     else:
#         shared_rows = []

#     # Map file_id -> list of shared entries
#     shared_dict = {}
#     for s in shared_rows:
#         user_shared_with = User.query.get(s.shared_with_id)
#         shared_with_username = user_shared_with.username if user_shared_with else "(unknown)"  # Fallback jika user tidak ditemukan
#         shared_dict.setdefault(s.file_id, []).append({
#             "shared_with": shared_with_username,
#             "shared_at": s.shared_at.strftime("%Y-%m-%d %H:%M:%S")
#         })

#     files = []
#     for f in files_raw:
#         f_dict = {
#             "id": f.id,
#             "file_name": f.file_name,
#             "file_size": f.file_size,
#             "password": f.password,
#             "est_bruteforce": f.est_bruteforce,
#             "expired_at": f.expired_at,
#             "created_at": f.created_at.strftime("%Y-%m-%d %H:%M:%S") if f.created_at else None,
#             "encrypted_data_path": f.encrypted_data_path,
#             "shared_list": shared_dict.get(f.id, [])
#         }
#         files.append(f_dict)

#     return render_template("history.html", files=files)

# # ================= Share =================
# @app.route("/share", methods=["POST"])
# def share_file():
#     if "username" not in session:
#         return jsonify({"success": False, "message": "Silakan login terlebih dahulu."}), 401

#     owner_id = session.get("user_id")
#     file_id = request.json.get("file_id")
#     share_to = request.json.get("share_to", "").strip()

#     if not file_id or not share_to:
#         return jsonify({"success": False, "message": "File ID dan username wajib diisi"}), 400

#     file_check = File.query.filter_by(id=file_id, owner_id=owner_id).first()
#     if not file_check:
#         return jsonify({"success": False, "message": "File tidak ditemukan atau bukan milik Anda"}), 404

#     user_to = User.query.filter_by(username=share_to).first()
#     if not user_to:
#         return jsonify({"success": False, "message": "Username tujuan tidak ditemukan"}), 404

#     if user_to.id == owner_id:
#         return jsonify({"success": False, "message": "Anda tidak dapat membagikan file ke diri sendiri"}), 400

#     already_shared = SharedFile.query.filter_by(file_id=file_id, shared_with_id=user_to.id).first()
#     if already_shared:
#         return jsonify({"success": False, "message": "File ini sudah pernah dibagikan ke user tersebut"}), 400

#     shared = SharedFile(
#         file_id=file_id,
#         shared_by_id=owner_id,
#         shared_with_id=user_to.id,
#         shared_at=datetime.utcnow()
#     )
#     db.session.add(shared)
#     db.session.commit()

#     return jsonify({"success": True, "shared_at": shared.shared_at.strftime("%Y-%m-%d %H:%M:%S GMT")})

# # ================= Unshare =================
# @app.route("/unshare", methods=["POST"])
# def unshare_file():
#     if "username" not in session:
#         return jsonify({"success": False, "message": "Silakan login terlebih dahulu."}), 401

#     owner_id = session.get("user_id")
#     data = request.get_json()
#     file_id = data.get("file_id")
#     username = data.get("username", "").strip()

#     if not file_id or not username:
#         return jsonify({"success": False, "message": "File ID dan username wajib diisi"}), 400

#     # Cek file milik user
#     file_check = File.query.filter_by(id=file_id, owner_id=owner_id).first()
#     if not file_check:
#         return jsonify({"success": False, "message": "File tidak ditemukan atau bukan milik Anda"}), 404

#     user_to = User.query.filter_by(username=username).first()
#     if not user_to:
#         return jsonify({"success": False, "message": "Username tujuan tidak ditemukan"}), 404

#     shared_entry = SharedFile.query.filter_by(file_id=file_id, shared_with_id=user_to.id).first()
#     if not shared_entry:
#         return jsonify({"success": False, "message": "File belum dibagikan ke user ini"}), 400

#     db.session.delete(shared_entry)
#     db.session.commit()

#     return jsonify({
#         "success": True,
#         "message": f"File berhasil di-unshare untuk user {username}"
#     })

# @app.route("/shared")
# def shared_files_page():
#     if "username" not in session:
#         return redirect("/login")

#     user_id = session.get("user_id")

#     results = db.session.query(
#         File, SharedFile, User
#     ).join(SharedFile, SharedFile.file_id == File.id).join(User, SharedFile.shared_by_id == User.id).filter(SharedFile.shared_with_id == user_id).order_by(SharedFile.shared_at.desc()).all()

#     files = []
#     for file_rec, shared_rec, shared_by in results:
#         files.append({
#             "file_name": file_rec.file_name,
#             "file_size": file_rec.file_size,
#             "password": file_rec.password,
#             "expired_at": file_rec.expired_at,
#             "created_at": file_rec.created_at.strftime("%Y-%m-%d %H:%M:%S") if file_rec.created_at else None,
#             "encrypted_data_path": file_rec.encrypted_data_path,
#             "shared_by": shared_by.username,
#             "shared_at": shared_rec.shared_at.strftime("%Y-%m-%d %H:%M:%S")
#         })

#     return render_template("shared.html", files=files)



# -------------------------
# Decrypt endpoint
# -------------------------
@app.route("/decrypt", methods=["POST"])
def decrypt_route():
    f = request.files.get("file")
    password = request.form.get("password", "")
    if not f or not f.filename:
        return jsonify({"error": "Select an encrypted file (.enc) to decrypt."}), 400
    if not password:
        return jsonify({"error": "Enter a password for decryption"}), 400

    blob = f.read()
    try:
        plaintext, orig_filename, orig_mimetype = crypto.decrypt_bytes(blob, password)
    except InvalidTag:
        return jsonify({"error": "Decryption failed: authentication tag is invalid (incorrect password or file modified)."}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    buf = io.BytesIO(plaintext)
    buf.seek(0)
    # prefer original filename/mimetype if present
    outname = orig_filename or (f.filename[:-4] if f.filename.endswith(".enc") else "decrypted_" + f.filename)
    outmime = orig_mimetype or "application/octet-stream"
    return send_file(buf, as_attachment=True, download_name=outname, mimetype=outmime)

@app.route("/security")
def security_page():
    return render_template("strength.html")


# -------------------------
# Security endpoints
# -------------------------
@app.route("/security/bruteforce", methods=["POST"])
def brute_force_test():
    data = request.get_json()
    password = data.get("password", "")
    if not password:
        return jsonify({"error": "Enter a password to test."}), 400

    charset_size = 62 # a-z, A-Z, 0-9
    attempts_per_sec = 1e9 # estimasi kecepatan brute force (1 milyar/s)
    total = charset_size ** len(password)
    seconds = total / attempts_per_sec

    def format_time(sec):
        units = [("years", 31557600), ("days", 86400),
                 ("hours", 3600), ("minutes", 60), ("seconds", 1)]
        for name, value in units:
            if sec >= value:
                return f"{sec/value:.2f} {name}"
        return f"{sec:.2f} seconds"

    return jsonify({
        "password_length": len(password),
        "total_combinations": f"{total:,}",
        "estimated_time": format_time(seconds)
    })


@app.route("/security/password_strength", methods=["POST"])
def password_strength():
    data = request.get_json()
    password = data.get("password", "")
    algo = data.get("algorithm", "SHA-256").upper()

    if not password:
        return jsonify({"error": "Password cannot be empty."}), 400

    charset_size = 0
    if any(c.islower() for c in password): charset_size += 26
    if any(c.isupper() for c in password): charset_size += 26
    if any(c.isdigit() for c in password): charset_size += 10
    if any(not c.isalnum() for c in password): charset_size += 32
    charset_size = max(charset_size, 1)

    entropy = len(password) * math.log2(charset_size)

    rates = {
        "SHA-256": 1e9,
        "PBKDF2": 1e3,
    }
    rate = rates.get(algo, 1e9)

    total_guesses = 2 ** entropy
    seconds = total_guesses / rate

    def fmt_time(sec):
        if sec < 1:
            return f"{sec:.2f} seconds"
        units = [("years", 31557600), ("days", 86400),
                 ("hours", 3600), ("minutes", 60), ("seconds", 1)]
        for name, s in units:
            if sec >= s:
                return f"{sec/s:.2f} {name}"
        return f"{sec:.2f} seconds"

    return jsonify({
        "entropy_bits": round(entropy, 2),
        "charset_size": charset_size,
        "algorithm": algo,
        "estimated_time": fmt_time(seconds)
    })


@app.route("/security/analyze", methods=["POST"])
def analyze_ciphertext():
    file = request.files.get("file")
    if not file:
        return jsonify({"error": "Pilih file terenkripsi untuk dianalisis."}), 400

    ciphertext = file.read()
    if len(ciphertext) < 32:
        return jsonify({"error": "File terlalu kecil untuk dianalisis."}), 400

    counter = Counter(ciphertext)
    freq = {str(byte): count for byte, count in counter.items()}

    entropy = -sum(
        (count / len(ciphertext)) * math.log2(count / len(ciphertext))
        for count in counter.values()
    )

    return jsonify({
        "entropy": round(entropy, 4),
        "cipher_length": len(ciphertext),
        "byte_distribution": freq
    })


# -------------------------
# Jinja filter
# -------------------------
@app.template_filter('datetimeformat')
def datetimeformat(value):
    if not value:
        return "-"
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.strftime("%a, %d %b %Y %H:%M:%S")
    except:
        return value


def setup_database():
    with app.app_context():
        db.create_all()
        print("Database checked/created")

# panggil sebelum server start
setup_database()

# -------------------------
# Start app
# -------------------------
if __name__ == "__main__":

    # Use a bindable host in dev; in prod use a proper WSGI server
    # app.run(host="127.0.1.1", port=int(os.environ.get("PORT", 8000)), debug=True)
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=True)

    # http://127.0.1.2:8000
