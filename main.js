// const { app, BrowserWindow } = require("electron");
// const path = require("node:path");
// const { spawn } = require("child_process");

// let flaskProcess = null;

// function createFlask() {
//   //   const pythonExecutable = process.platform === "win32" ? "python" : "python3";
//   const pythonExecutable =
//     process.platform === "win32"
//       ? path.join(process.resourcesPath, "python", "python.exe")
//       : "python3";

//   flaskProcess = spawn(pythonExecutable, ["app.py"], {
//     cwd: __dirname,
//     // shell: true,
//   });

//   flaskProcess.stdout.on("data", (data) => {
//     console.log(`Flask: ${data}`);
//   });

//   flaskProcess.stderr.on("data", (data) => {
//     console.error(`Flask Error: ${data}`);
//   });

//   flaskProcess.on("close", (code) => {
//     console.log(`Flask exited with code ${code}`);
//   });
// }

// function createWindow() {
//   const win = new BrowserWindow({
//     width: 1000,
//     height: 700,
//     webPreferences: {
//       nodeIntegration: false,
//       contextIsolation: true,
//     },
//   });

//   win.loadURL("http://127.0.0.1:5000");

//   win.on("closed", () => {
//     if (flaskProcess) flaskProcess.kill("SIGTERM");
//   });
// }

// app.whenReady().then(() => {
//   createFlask();
//   setTimeout(createWindow, 1500); // tunggu Flask siap
// });

// app.on("window-all-closed", () => {
//   if (process.platform !== "darwin") {
//     if (flaskProcess) flaskProcess.kill("SIGTERM");
//     app.quit();
//   }
// });
const { app, BrowserWindow } = require("electron");

function createWindow() {
  const win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
    },
  });

  // GANTI SESUAI URL Azure kamu
  win.loadURL(
    "https://lockify-gwhxa4h6dkdudmau.indonesiacentral-01.azurewebsites.net"
  );
}

app.whenReady().then(createWindow);

// Untuk macOS behavior
app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

app.on("activate", () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
