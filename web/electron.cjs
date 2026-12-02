const { app, BrowserWindow, dialog, nativeImage } = require("electron");
const path = require("path");
const http = require("http");
const { spawn } = require("child_process");
const { existsSync } = require("fs");

let mainWindow;
let serverProcess;
const port = Number(process.env.FRITKOT_UI_PORT || "8082");

function waitForServer(attempts = 50) {
  return new Promise((resolve, reject) => {
    const check = () => {
      const request = http.get(`http://127.0.0.1:${port}/healthz`, (response) => {
        response.resume();
        if (response.statusCode === 200) return resolve();
        retry();
      });
      request.on("error", retry);
    };
    const retry = () => {
      attempts -= 1;
      if (attempts <= 0) return reject(new Error("FRITKOT UI server did not start"));
      setTimeout(check, 120);
    };
    check();
  });
}

async function chooseAnalysisDirectory() {
  const fromArgument = process.argv[2] || process.env.FRITKOT_ANALYSIS_DIR;
  if (fromArgument) return path.resolve(fromArgument);
  const result = await dialog.showOpenDialog({
    title: "Select a FRITKOT MulVAL output directory",
    properties: ["openDirectory"],
  });
  return result.canceled ? "" : result.filePaths[0];
}

async function start() {
  const analysisDir = await chooseAnalysisDirectory();
  if (!analysisDir) return app.quit();
  const uiBinary = path.join(__dirname, "..", ".cache", "fritkot-ui");
  const binary = process.env.FRITKOT_BIN || (existsSync(uiBinary) ? uiBinary : path.join(__dirname, "..", "fritkot"));
  const webDir = path.join(__dirname, "build", "client");
  serverProcess = spawn(binary, ["ui", "--analysis-dir", analysisDir, "--web-dir", webDir, "--port", String(port)], {
    cwd: path.join(__dirname, ".."),
    stdio: "inherit",
  });
  serverProcess.on("error", (error) => dialog.showErrorBox("Unable to start FRITKOT", error.message));
  await waitForServer();

  mainWindow = new BrowserWindow({
    width: 1500,
    height: 940,
    minWidth: 1080,
    minHeight: 680,
    title: "FRITKOT Attack Path Explorer",
    icon: path.join(__dirname, "public", "assets", "logo.png"),
    titleBarStyle: "hidden",
    webPreferences: { nodeIntegration: false, contextIsolation: true },
  });
  await mainWindow.loadURL(`http://127.0.0.1:${port}`);
}

app.whenReady().then(async () => {
  if (process.platform === "darwin") {
    app.dock.setIcon(nativeImage.createFromPath(path.join(__dirname, "public", "assets", "logo.png")));
  }
  try { await start(); } catch (error) {
    dialog.showErrorBox("FRITKOT explorer failed", error instanceof Error ? error.message : String(error));
    app.quit();
  }
});

app.on("window-all-closed", () => {
  if (serverProcess) serverProcess.kill();
  if (process.platform !== "darwin") app.quit();
});
