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
  // win.loadURL(
  //   "https://lockify-gwhxa4h6dkdudmau.indonesiacentral-01.azurewebsites.net"
  // );
  win.loadURL("http://127.0.0.9:8000");
}

app.whenReady().then(createWindow);

// Untuk macOS behavior
app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

app.on("activate", () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
