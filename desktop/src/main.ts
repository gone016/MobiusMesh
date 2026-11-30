import { app, BrowserWindow, ipcMain, Menu, nativeImage, Tray } from 'electron';
import { ChildProcess, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';

interface BootstrapInfo {
  control_url: string;
  token: string;
  gateway_url: string;
  mesh_addr: string;
  peer_id: string;
  panicked: boolean;
}

let mainWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let sidecar: ChildProcess | null = null;
let bootstrap: BootstrapInfo | null = null;
let isQuitting = false;

function resolveUiDistPath(): string {
  const candidates = [
    path.join(process.resourcesPath || '', 'ui', 'index.html'),
    path.resolve(__dirname, '..', '..', 'ui', 'dist', 'index.html'),
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) {
      return c;
    }
  }
  return candidates[candidates.length - 1];
}

function resolveSidecarPath(): string {
  const binName = process.platform === 'win32' ? 'mobiusd.exe' : 'mobiusd';
  const candidates = [
    path.join(process.resourcesPath || '', 'bin', binName),
    path.resolve(__dirname, '..', '..', 'dist', binName),
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) {
      return c;
    }
  }
  return candidates[candidates.length - 1];
}

function startSidecar(): Promise<BootstrapInfo> {
  return new Promise((resolve, reject) => {
    const bin = resolveSidecarPath();
    if (!fs.existsSync(bin)) {
      reject(new Error(`mobiusd binary not found at ${bin}`));
      return;
    }
    const args = ['serve'];
    if (process.env.MOBIUS_DATA_DIR) {
      args.push('--data-dir', process.env.MOBIUS_DATA_DIR);
    }
    const child = spawn(bin, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    sidecar = child;

    // Drain stderr continuously so the 64KB OS pipe buffer never deadlocks the Go daemon.
    child.stderr?.on('data', () => {});

    let resolved = false;
    const rl = readline.createInterface({ input: child.stdout! });
    rl.on('line', (line) => {
      if (!resolved && line.trim().startsWith('{')) {
        try {
          const info = JSON.parse(line.trim()) as BootstrapInfo;
          bootstrap = info;
          resolved = true;
          resolve(info);
        } catch (err) {
          if (!resolved) {
            resolved = true;
            reject(err);
          }
        }
      }
    });

    child.on('exit', () => {
      sidecar = null;
      if (!resolved) {
        resolved = true;
        reject(new Error('mobiusd exited before bootstrap handshake'));
        return;
      }
      if (!isQuitting && !bootstrap?.panicked) {
        setTimeout(() => {
          void startSidecar().catch(() => {});
        }, 1500);
      }
    });
  });
}

const ALLOWED_API_ROUTES = new Set([
  '/api/v1/status',
  '/api/v1/peers',
  '/api/v1/peers/role',
  '/api/v1/peers/revoke',
  '/api/v1/peers/pin',
  '/api/v1/pair/start',
  '/api/v1/pair/regenerate',
  '/api/v1/pair/join',
  '/api/v1/runtime/status',
  '/api/v1/runtime/install',
  '/api/v1/models',
  '/api/v1/models/scan',
  '/api/v1/models/download',
  '/api/v1/models/plan',
  '/api/v1/models/load',
  '/api/v1/models/unload',
  '/api/v1/models/sync',
  '/api/v1/guard',
  '/api/v1/guard/simulate',
  '/api/v1/security/mode',
  '/api/v1/security/panic',
  '/api/v1/security/unpanic',
  '/api/v1/security/audit',
  '/api/v1/config/split-policy',
  '/api/v1/config/relays',
  '/api/v1/plugins',
  '/api/v1/plugins/probe',
]);

async function callDaemon(method: string, reqPath: string, body?: unknown): Promise<unknown> {
  if (!bootstrap) {
    throw new Error('daemon not ready');
  }
  if (method !== 'GET' && method !== 'POST') {
    throw new Error('unsupported IPC HTTP method');
  }
  if (!ALLOWED_API_ROUTES.has(reqPath)) {
    throw new Error('forbidden IPC route');
  }
  const url = `${bootstrap.control_url}${reqPath}`;
  const res = await fetch(url, {
    method,
    headers: {
      Authorization: `Bearer ${bootstrap.token}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(120000),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(text || `HTTP ${res.status}`);
  }
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

function createTray() {
  // 16x16 cyan PNG icon embedded as data URL (zero external asset fragility)
  const iconData =
    'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAWUlEQVQ4T2NkYGD4z0ABYBw1gGE0DBhGF4BqBxsbGwMDA8P/f/8Z/v9n+M/AwMDAgC5AZANINgDdAFINwGYARQNgNoBiA0g2AN0AUg0g2QCSDUDXADKDAAAt0A8R2i8i8AAAAABJRU5ErkJggg==';
  const img = nativeImage.createFromDataURL(iconData);
  tray = new Tray(img);
  tray.setToolTip('莫比乌斯 · MobiusMesh');
  const menu = Menu.buildFromTemplate([
    { label: '打开 MobiusMesh 控制台', click: () => mainWindow?.show() },
    { type: 'separator' },
    { label: '守护：满血常驻 (Full)', click: () => void callDaemon('POST', '/api/v1/guard', { mode: 'full' }) },
    { label: '守护：均衡防打扰 (Balanced)', click: () => void callDaemon('POST', '/api/v1/guard', { mode: 'balanced' }) },
    { label: '守护：仅闲时 (IdleOnly)', click: () => void callDaemon('POST', '/api/v1/guard', { mode: 'idle_only' }) },
    { type: 'separator' },
    { label: '开启隐身模式 (Stealth)', click: () => void callDaemon('POST', '/api/v1/security/mode', { mode: 'stealth' }) },
    { label: '紧急熔断隔离 (PANIC)', click: () => void callDaemon('POST', '/api/v1/security/panic') },
    { type: 'separator' },
    {
      label: '退出 MobiusMesh',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
  tray.on('double-click', () => mainWindow?.show());
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 780,
    minWidth: 960,
    minHeight: 640,
    backgroundColor: '#020617',
    title: '莫比乌斯 · MobiusMesh',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: false,
      devTools: !app.isPackaged,
    },
  });

  const uiDist = resolveUiDistPath();
  const allowedEntryUrl = pathToFileURL(uiDist).href;

  // Strict navigation & redirect hardening
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  const checkNav = (e: Electron.Event, targetUrl: string) => {
    try {
      const parsed = new URL(targetUrl);
      if (parsed.href !== allowedEntryUrl) {
        e.preventDefault();
      }
    } catch {
      e.preventDefault();
    }
  };
  mainWindow.webContents.on('will-navigate', checkNav);
  mainWindow.webContents.on('will-redirect', checkNav);
  mainWindow.webContents.session.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));

  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault();
      mainWindow?.hide();
    }
  });

  void mainWindow.loadFile(uiDist);
}

app.whenReady().then(async () => {
  const uiDist = resolveUiDistPath();
  const allowedEntryUrl = pathToFileURL(uiDist).href;

  ipcMain.handle('api:request', async (evt, req: { method: string; path: string; body?: unknown }) => {
    const senderUrl = evt.senderFrame?.url || '';
    if (senderUrl !== allowedEntryUrl) {
      throw new Error('unauthorized IPC sender frame');
    }
    return callDaemon(req.method, req.path, req.body);
  });

  try {
    await startSidecar();
  } catch (err) {
    console.error('Failed to start sidecar:', err);
  }
  createTray();
  createWindow();
});

app.on('before-quit', () => {
  isQuitting = true;
  if (bootstrap) {
    void callDaemon('POST', '/api/v1/models/unload').catch(() => {});
  }
  if (sidecar && !sidecar.killed) {
    sidecar.kill();
  }
});
