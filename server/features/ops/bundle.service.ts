import fs from "fs";
import path from "path";
import { buildZipArchive, ZipInputFile } from "../../core/utils/zipBuilder.js";

export function buildLocalAppZip(): Buffer {
  const root = process.cwd();
  const files: ZipInputFile[] = [];

  const rootFiles = [
    "package.json",
    "server.ts",
    "index.html",
    "tsconfig.json",
    "tsconfig.server.json",
    "vite.config.ts",
    ".env.example",
    ".gitignore",
    "README.md",
    "metadata.json",
  ];

  for (const rel of rootFiles) {
    const full = path.join(root, rel);
    if (fs.existsSync(full)) {
      files.push({ name: `NetVOLT/${rel}`, data: fs.readFileSync(full) });
    }
  }

  const collectDir = (dirRel: string) => {
    const fullDir = path.join(root, dirRel);
    if (!fs.existsSync(fullDir)) return;
    for (const entry of fs.readdirSync(fullDir, { withFileTypes: true })) {
      const relPath = path.posix.join(dirRel.replace(/\\/g, "/"), entry.name);
      if (entry.isDirectory()) {
        collectDir(relPath);
      } else if (entry.isFile()) {
        files.push({
          name: `NetVOLT/${relPath}`,
          data: fs.readFileSync(path.join(root, relPath)),
        });
      }
    }
  };

  collectDir("src");
  collectDir("server");
  collectDir("shared");
  if (fs.existsSync(path.join(root, "dist"))) {
    collectDir("dist");
  }

  files.push({
    name: "NetVOLT/start-windows.bat",
    data: Buffer.from(
      `@echo off
setlocal
echo ===================================================
echo  NetVOLT Local Network Discovery ^& Topology
echo ===================================================
where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js is not installed. Please install Node.js 20 LTS or 22 LTS.
  pause
  exit /b 1
)
for /f "tokens=1 delims=v." %%a in ('node -v') do set NODE_MAJOR=%%a
echo Detected Node.js version:
node -v
if not exist node_modules (
  echo Installing Node dependencies ^(first run only^)...
  call npm install
)
set NETVOLT_LOCAL=1
if "%NETVOLT_DATA_DIR%"=="" set NETVOLT_DATA_DIR=%LOCALAPPDATA%\\NetVOLT\\data
if not exist "%NETVOLT_DATA_DIR%" mkdir "%NETVOLT_DATA_DIR%"
echo Data folder: %NETVOLT_DATA_DIR%
echo Binding loopback by default ^(http://127.0.0.1:3000^)
echo Press Ctrl+C to stop NetVOLT.
call npm run dev
pause
`,
      "utf8"
    ),
  });

  files.push({
    name: "NetVOLT/start.sh",
    data: Buffer.from(
      `#!/usr/bin/env bash
set -e
if ! command -v node >/dev/null 2>&1; then
  echo "[ERROR] Node.js is not installed. Install Node.js 20 LTS or 22 LTS first."
  exit 1
fi
echo "Detected Node.js: $(node -v)"
if [ ! -d node_modules ]; then
  echo "Installing dependencies (first run only)..."
  npm install
fi
export NETVOLT_LOCAL=1
export NETVOLT_DATA_DIR="\${NETVOLT_DATA_DIR:-\$HOME/.netvolt/data}"
mkdir -p "$NETVOLT_DATA_DIR"
echo "User data directory: $NETVOLT_DATA_DIR"
echo "Starting NetVOLT on http://127.0.0.1:3000 ..."
npm run dev
`,
      "utf8"
    ),
  });

  return buildZipArchive(files);
}
