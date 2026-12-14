import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';

import {
  CA_PATH,
  CA_BUNDLE_PATH,
  runtimeState,
  log,
  sleep,
} from './config.js';
import {
  isWindowsUserCaInstalled,
  installWindowsUserCa,
} from './ca.js';

export function mergeNoProxy(existingRaw) {
  const base = ['127.0.0.1', 'localhost', '::1', '[::1]'];
  const extra = String(existingRaw || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return [...new Set([...base, ...extra])].join(',');
}

export function findCachedDesktopCodexCli(localAppData = process.env.LOCALAPPDATA || '') {
  const binRoot = path.join(localAppData, 'OpenAI', 'Codex', 'bin');
  if (!binRoot || !fs.existsSync(binRoot)) return '';
  try {
    const found = [];
    for (const entry of fs.readdirSync(binRoot)) {
      const candidate = path.join(binRoot, entry, 'codex.exe');
      if (fs.existsSync(candidate)) {
        let mtimeMs = 0;
        try { mtimeMs = fs.statSync(candidate).mtimeMs; } catch {}
        found.push({ candidate, mtimeMs });
      }
    }
    found.sort((a, b) => b.mtimeMs - a.mtimeMs);
    return found[0]?.candidate || '';
  } catch {}
  return '';
}

export function parseMsixPackageFullName(packageFullName) {
  const raw = String(packageFullName || '').trim();
  const match = /^([^_]+)_([^_]+)_([^_]+)_[^_]*_([^_]+)$/i.exec(raw);
  if (!match) {
    return { name: '', version: '', arch: '', publisherId: '', packageFamilyName: '' };
  }
  const [, name, version, arch, publisherId] = match;
  return {
    name,
    version,
    arch,
    publisherId,
    packageFamilyName: `${name}_${publisherId}`,
  };
}

function queryMsixCodexPackageFromRegistry() {
  if (process.platform !== 'win32') return null;
  try {
    const baseKey = 'HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages';
    const out = execFileSync('reg', ['query', baseKey, '/k', '/f', 'OpenAI.Codex_'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      windowsHide: true,
      timeout: 3000,
    });
    const keys = out
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => /^HKEY_.*\\OpenAI\.Codex_/i.test(l))
      .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));

    for (const fullKey of keys) {
      const pkgFullName = fullKey.slice(fullKey.lastIndexOf('\\') + 1);
      if (!/^OpenAI\.Codex_\d/i.test(pkgFullName)) continue;
      let installLocation = '';
      try {
        const valOut = execFileSync('reg', ['query', fullKey, '/v', 'PackageRootFolder'], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
          windowsHide: true,
          timeout: 2000,
        });
        const m = /PackageRootFolder\s+REG_(?:SZ|EXPAND_SZ)\s+(.+)$/im.exec(valOut);
        if (m) installLocation = m[1].trim();
      } catch {}
      const parsed = parseMsixPackageFullName(pkgFullName);
      if (installLocation || parsed.packageFamilyName) {
        return {
          packageFullName: pkgFullName,
          packageFamilyName: parsed.packageFamilyName,
          version: parsed.version,
          installLocation,
        };
      }
    }
  } catch {}
  return null;
}

export function pathExistsIncludingReparse(filePath) {
  if (!filePath) return false;
  try {
    fs.lstatSync(filePath);
    return true;
  } catch {
    return false;
  }
}

function findMsixAppExecutionAlias(packageFamilyName = '', localAppData = process.env.LOCALAPPDATA || '') {
  const winAppsDir = path.join(localAppData, 'Microsoft', 'WindowsApps');
  if (!winAppsDir || !fs.existsSync(winAppsDir)) return '';

  const candidates = [];
  if (packageFamilyName) {
    candidates.push(path.join(winAppsDir, packageFamilyName, 'chatgpt-desktop.exe'));
    candidates.push(path.join(winAppsDir, packageFamilyName, 'codex.exe'));
  }
  try {
    for (const entry of fs.readdirSync(winAppsDir)) {
      if (!/^OpenAI\.Codex_/i.test(entry)) continue;
      candidates.push(path.join(winAppsDir, entry, 'chatgpt-desktop.exe'));
      candidates.push(path.join(winAppsDir, entry, 'codex.exe'));
    }
  } catch {}
  if (packageFamilyName) {
    candidates.push(path.join(winAppsDir, 'chatgpt-desktop.exe'));
  }

  for (const candidate of candidates) {
    if (pathExistsIncludingReparse(candidate)) return candidate;
  }
  return '';
}

export function detectCodexDesktop(options = {}) {
  const env = options.env || process.env;
  const localAppData = env.LOCALAPPDATA || '';
  const appData = env.APPDATA || '';
  const programFiles = env.ProgramFiles || '';
  const userDataDir = appData ? path.join(appData, 'Codex', 'web', 'Codex') : '';
  const cachedCodexCli = findCachedDesktopCodexCli(localAppData);

  const customExe = String(options.customExe || env.CODEX_DESKTOP_EXE || '').trim();
  if (customExe) {
    const resolved = path.resolve(customExe);
    if (pathExistsIncludingReparse(resolved)) {
      const exeDir = path.dirname(resolved);
      const bundled = path.join(exeDir, 'resources', 'codex.exe');
      return {
        kind: 'custom',
        launchExe: resolved,
        directExe: resolved,
        bundledCodexExe: fs.existsSync(bundled) ? bundled : cachedCodexCli,
        installLocation: exeDir,
        packageFullName: '',
        packageFamilyName: '',
        version: '',
        userDataDir,
      };
    }
    return null;
  }

  // 1. MSIX OpenAI.Codex package (official Windows Store / AppInstaller Codex Desktop distribution).
  const msix = options.msixInfo !== undefined ? options.msixInfo : queryMsixCodexPackageFromRegistry();
  if (msix) {
    const installLocation = msix.installLocation || '';
    const appDir = installLocation ? path.join(installLocation, 'app') : '';
    const directCandidates = [
      appDir ? path.join(appDir, 'ChatGPT.exe') : '',
      appDir ? path.join(appDir, 'Codex.exe') : '',
    ];
    const directExe = directCandidates.find((p) => p && fs.existsSync(p)) || directCandidates[0] || '';
    const aliasExe = findMsixAppExecutionAlias(msix.packageFamilyName, localAppData);
    const bundled = appDir ? path.join(appDir, 'resources', 'codex.exe') : '';
    const bundledCodexExe = cachedCodexCli || (bundled && fs.existsSync(bundled) ? bundled : '');
    const launchExe = aliasExe || directExe;
    if (launchExe) {
      return {
        kind: 'msix',
        launchExe,
        directExe: directExe || launchExe,
        bundledCodexExe,
        installLocation,
        packageFullName: msix.packageFullName || '',
        packageFamilyName: msix.packageFamilyName || '',
        version: msix.version || '',
        userDataDir,
      };
    }
  }

  // 2. MSIX AppExecutionAlias fallback even if Registry query was unavailable.
  const fallbackAlias = findMsixAppExecutionAlias('', localAppData);
  if (fallbackAlias) {
    const familyDir = path.basename(path.dirname(fallbackAlias));
    return {
      kind: 'msix',
      launchExe: fallbackAlias,
      directExe: fallbackAlias,
      bundledCodexExe: cachedCodexCli,
      installLocation: '',
      packageFullName: '',
      packageFamilyName: /^OpenAI\.Codex_/i.test(familyDir) ? familyDir : '',
      version: '',
      userDataDir,
    };
  }

  // 3. Standalone / non-MSIX Electron installs.
  const standaloneCandidates = [
    path.join(localAppData, 'Programs', 'OpenAI', 'Codex', 'ChatGPT.exe'),
    path.join(localAppData, 'Programs', 'OpenAI', 'Codex', 'Codex.exe'),
    path.join(localAppData, 'Programs', 'Codex', 'Codex.exe'),
    path.join(localAppData, 'Programs', 'Codex', 'ChatGPT.exe'),
    path.join(localAppData, 'OpenAI', 'Codex', 'Codex.exe'),
    path.join(localAppData, 'OpenAI', 'Codex', 'ChatGPT.exe'),
    path.join(programFiles, 'OpenAI', 'Codex', 'Codex.exe'),
    path.join(programFiles, 'OpenAI', 'Codex', 'ChatGPT.exe'),
  ];
  for (const candidate of standaloneCandidates) {
    if (candidate && fs.existsSync(candidate)) {
      const dir = path.dirname(candidate);
      const bundled = path.join(dir, 'resources', 'codex.exe');
      return {
        kind: 'standalone',
        launchExe: candidate,
        directExe: candidate,
        bundledCodexExe: fs.existsSync(bundled) ? bundled : cachedCodexCli,
        installLocation: dir,
        packageFullName: '',
        packageFamilyName: '',
        version: '',
        userDataDir,
      };
    }
  }

  return null;
}

export function isCodexDesktopExecutablePath(exePath, desktopInfo = null) {
  const norm = String(exePath || '').replace(/\//g, '\\').toLowerCase();
  if (!norm) return false;
  if (desktopInfo) {
    for (const ref of [desktopInfo.directExe, desktopInfo.launchExe]) {
      if (ref && norm === String(ref).replace(/\//g, '\\').toLowerCase()) return true;
    }
    if (desktopInfo.installLocation) {
      const rootNorm = String(desktopInfo.installLocation).replace(/\//g, '\\').toLowerCase().replace(/\\+$/, '');
      if (rootNorm && norm.startsWith(rootNorm + '\\')) return true;
    }
  }
  if (/\\windowsapps\\openai\.codex_[^\\]+\\app\\(?:chatgpt|codex)\.exe$/i.test(norm)) return true;
  if (/\\programs\\(?:openai\\)?codex\\(?:chatgpt|codex)\.exe$/i.test(norm)) return true;
  if (/\\local\\openai\\codex\\(?:chatgpt|codex)\.exe$/i.test(norm)) return true;
  return false;
}

export function isCodexDesktopBackendPath(exePath, commandLine = '', desktopInfo = null) {
  const norm = String(exePath || '').replace(/\//g, '\\').toLowerCase();
  if (!norm.endsWith('\\codex.exe')) return false;
  if (desktopInfo?.installLocation) {
    const rootNorm = String(desktopInfo.installLocation).replace(/\//g, '\\').toLowerCase().replace(/\\+$/, '');
    if (rootNorm && norm.startsWith(rootNorm + '\\')) return true;
  }
  if (/\\appdata\\local\\openai\\codex\\bin\\[^\\]+\\codex\.exe$/i.test(norm)) return true;
  if (/\\windowsapps\\openai\.codex_[^\\]+\\app\\resources\\codex\.exe$/i.test(norm)) return true;
  if (/\b(?:app-server|exec-server)\b/i.test(String(commandLine || '')) && /\\openai\\codex\\/i.test(norm)) return true;
  return false;
}

export function findRunningCodexDesktopProcesses(desktopInfo = null) {
  if (process.platform !== 'win32') {
    return { ui: [], backend: [], rootUiPids: [] };
  }
  const psScript = [
    '$ErrorActionPreference = "SilentlyContinue"',
    '$procs = Get-CimInstance Win32_Process -Filter "Name=\'ChatGPT.exe\' OR Name=\'Codex.exe\' OR Name=\'codex.exe\'" | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine',
    'if ($null -eq $procs) { "[]" } else { @($procs) | ConvertTo-Json -Compress -Depth 2 }',
  ].join('; ');
  try {
    const out = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', psScript],
      {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        windowsHide: true,
        timeout: 6000,
      }
    ).trim();
    if (!out) return { ui: [], backend: [], rootUiPids: [] };
    const parsed = JSON.parse(out);
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    const ui = [];
    const backend = [];
    for (const row of rows) {
      if (!row || !row.ProcessId) continue;
      const item = {
        pid: Number(row.ProcessId),
        parentPid: Number(row.ParentProcessId) || 0,
        name: String(row.Name || ''),
        executablePath: String(row.ExecutablePath || ''),
        commandLine: String(row.CommandLine || ''),
      };
      if (isCodexDesktopExecutablePath(item.executablePath, desktopInfo)) {
        ui.push(item);
      } else if (isCodexDesktopBackendPath(item.executablePath, item.commandLine, desktopInfo)) {
        backend.push(item);
      }
    }
    const uiPidSet = new Set(ui.map((p) => p.pid));
    const rootUiPids = ui
      .filter((p) => !uiPidSet.has(p.parentPid))
      .map((p) => p.pid);
    return {
      ui,
      backend,
      rootUiPids: rootUiPids.length > 0 ? rootUiPids : ui.map((p) => p.pid),
    };
  } catch (error) {
    log('DESKTOP-PROC-SCAN-WARN', String(error));
    return { ui: [], backend: [], rootUiPids: [] };
  }
}

export async function closeCodexDesktopProcesses(desktopInfo = null, options = {}) {
  if (process.platform !== 'win32') return false;
  const timeoutMs = Number(options.timeoutMs) || 5000;
  const found = findRunningCodexDesktopProcesses(desktopInfo);
  if (found.ui.length === 0 && found.backend.length === 0) return false;

  const targetPids = [...new Set([
    ...found.rootUiPids,
    ...found.backend.map((p) => p.pid),
  ])];
  log('DESKTOP-CLOSE', `ui=${found.ui.length}`, `backend=${found.backend.length}`, `pids=${targetPids.join(',')}`);

  for (const pid of targetPids) {
    try {
      execFileSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
        timeout: 4000,
      });
    } catch {}
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    await sleep(300);
    const remaining = findRunningCodexDesktopProcesses(desktopInfo);
    if (remaining.ui.length === 0 && remaining.backend.length === 0) {
      return true;
    }
    for (const p of [...remaining.ui, ...remaining.backend]) {
      try {
        execFileSync('taskkill', ['/PID', String(p.pid), '/T', '/F'], {
          stdio: 'ignore',
          windowsHide: true,
          timeout: 3000,
        });
      } catch {}
    }
  }
  return true;
}

export function buildCodexDesktopEnv(proxyPort, ca = null, codexHome = '', baseEnv = process.env) {
  const proxyUrl = `http://127.0.0.1:${proxyPort}`;
  const caBundle = (ca?.caBundlePath && fs.existsSync(ca.caBundlePath))
    ? ca.caBundlePath
    : (fs.existsSync(CA_BUNDLE_PATH) ? CA_BUNDLE_PATH : CA_PATH);
  const mergedNoProxy = mergeNoProxy(baseEnv.NO_PROXY || baseEnv.no_proxy);
  const env = {
    ...baseEnv,
    HTTPS_PROXY: proxyUrl,
    HTTP_PROXY: proxyUrl,
    ALL_PROXY: proxyUrl,
    https_proxy: proxyUrl,
    http_proxy: proxyUrl,
    all_proxy: proxyUrl,
    CODEX_CA_CERTIFICATE: caBundle,
    SSL_CERT_FILE: caBundle,
    REQUESTS_CA_BUNDLE: caBundle,
    CURL_CA_BUNDLE: caBundle,
    NODE_EXTRA_CA_CERTS: CA_PATH,
    NO_PROXY: mergedNoProxy,
    no_proxy: mergedNoProxy,
  };
  if (codexHome) {
    env.CODEX_HOME = codexHome;
  }
  return env;
}

export function buildCodexDesktopLaunchArgs(proxyPort, ca = null, options = {}) {
  const caTrustedInOs = options.caTrustedInOs === true;
  const spkiPins = caTrustedInOs
    ? ''
    : [ca?.caSpkiFingerprint, ca?.leafSpkiFingerprint].filter(Boolean).join(',');
  const extraArgs = Array.isArray(options.extraArgs) ? options.extraArgs : [];
  return [
    `--proxy-server=http://127.0.0.1:${proxyPort}`,
    '--proxy-bypass-list=localhost;127.0.0.1;[::1];<local>',
    '--disable-quic',
    ...(spkiPins ? [`--ignore-certificate-errors-spki-list=${spkiPins}`] : []),
    ...extraArgs,
  ];
}

export async function launchCodexDesktop(desktopInfo, proxyPort, ca, options = {}) {
  if (!desktopInfo || !desktopInfo.launchExe) {
    throw new Error(
      'Codex Desktop не найден. Установи OpenAI Codex Desktop или укажи путь через --desktop-exe=PATH / CODEX_DESKTOP_EXE.'
    );
  }

  let caTrustedInOs = isWindowsUserCaInstalled(ca?.caSha1Thumbprint);
  if (!caTrustedInOs && options.skipCaInstall !== true) {
    console.log('Установка локального CA Codex Unlock в Windows CurrentUser\\Root — подтвердите окно безопасности Windows ("Да")...');
    caTrustedInOs = installWindowsUserCa(CA_PATH, ca?.caSha1Thumbprint, log);
    if (!caTrustedInOs) {
      console.log('ВНИМАНИЕ: CA не установлен в CurrentUser\\Root; Chromium запустится с SPKI-фолбэком, а app-server — с CODEX_CA_CERTIFICATE.');
    }
  }
  runtimeState.caInstalled = caTrustedInOs;

  const runningBefore = options.skipRunningCheck === true
    ? { ui: [], backend: [], rootUiPids: [] }
    : findRunningCodexDesktopProcesses(desktopInfo);

  let restartedExisting = false;
  let existingRunningUnrestarted = false;
  if (runningBefore.ui.length > 0 || runningBefore.backend.length > 0) {
    if (options.restartExisting !== false) {
      console.log(`Обнаружен запущенный Codex Desktop (процессов: ${runningBefore.ui.length + runningBefore.backend.length}). Перезапускаю через MITM-прокси...`);
      await closeCodexDesktopProcesses(desktopInfo);
      restartedExisting = true;
    } else {
      existingRunningUnrestarted = true;
      log('DESKTOP-ALREADY-RUNNING', `ui=${runningBefore.ui.length}`, 'skipping restart (--no-restart-desktop)');
    }
  }

  const launchArgs = buildCodexDesktopLaunchArgs(proxyPort, ca, {
    caTrustedInOs,
    extraArgs: options.extraArgs,
  });
  const env = buildCodexDesktopEnv(proxyPort, ca, options.codexHome || runtimeState.codexHome || '');

  runtimeState.desktopExe = desktopInfo.launchExe;
  runtimeState.desktopVersion = desktopInfo.version || '';

  log(
    'LAUNCH-DESKTOP',
    `kind=${desktopInfo.kind}`,
    desktopInfo.launchExe,
    `version=${desktopInfo.version || 'unknown'}`,
    `caTrusted=${caTrustedInOs}`,
    JSON.stringify(launchArgs)
  );

  const startedAt = Date.now();
  const child = spawn(desktopInfo.launchExe, launchArgs, {
    env,
    detached: false,
    stdio: 'ignore',
    windowsHide: false,
  });
  runtimeState.desktopPid = child.pid || 0;

  return {
    desktop: desktopInfo,
    child,
    args: launchArgs,
    env,
    caTrustedInOs,
    restartedExisting,
    existingRunningUnrestarted,
    startedAt,
  };
}

function isPidAliveFast(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === 'EPERM');
  }
}

export async function waitForCodexDesktopSession(launched, options = {}) {
  const signal = options.signal || null;
  const pollIntervalMs = Number(options.pollIntervalMs) || 1500;
  const customDetect = typeof options.findRunningFn === 'function';
  const detectFn = customDetect ? options.findRunningFn : findRunningCodexDesktopProcesses;

  const directExit = await new Promise((resolve) => {
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    launched.child.on('error', (error) => {
      log('DESKTOP-SPAWN-ERROR', String(error));
      done({ code: 1, error: String(error), elapsedMs: Date.now() - launched.startedAt });
    });
    launched.child.on('exit', (code) => {
      done({ code: typeof code === 'number' ? code : 0, error: '', elapsedMs: Date.now() - launched.startedAt });
    });
  });

  if (directExit.error) {
    runtimeState.desktopPid = 0;
    return { code: directExit.code, handedOff: false, trackedViaScan: false };
  }

  // Direct non-MSIX process that stayed alive for the whole session.
  if (directExit.elapsedMs >= 4000) {
    runtimeState.desktopPid = 0;
    return { code: directExit.code, handedOff: false, trackedViaScan: false };
  }

  // MSIX AppExecutionAlias (chatgpt-desktop.exe) often exits immediately after activating app\ChatGPT.exe.
  if (launched.existingRunningUnrestarted) {
    return { code: 0, handedOff: true, trackedViaScan: false };
  }

  let sawUiProcess = false;
  let trackedPids = [];
  const discoverDeadline = Date.now() + (Number(options.discoverTimeoutMs) || 10000);
  while (Date.now() < discoverDeadline) {
    if (signal?.aborted) {
      return { code: 0, handedOff: false, trackedViaScan: sawUiProcess };
    }
    const procs = detectFn(launched.desktop);
    if (procs.ui.length > 0) {
      sawUiProcess = true;
      trackedPids = procs.rootUiPids.length > 0 ? [...procs.rootUiPids] : procs.ui.map((p) => p.pid);
      runtimeState.desktopPid = trackedPids[0] || 0;
      log('DESKTOP-ATTACHED', `pid=${runtimeState.desktopPid}`, `ui=${procs.ui.length}`, `backend=${procs.backend.length}`);
      break;
    }
    await sleep(400);
  }

  if (!sawUiProcess) {
    runtimeState.desktopPid = 0;
    return { code: directExit.code, handedOff: false, trackedViaScan: false };
  }

  while (!signal?.aborted) {
    await sleep(pollIntervalMs);
    if (signal?.aborted) break;
    // Fast zero-subprocess check when tracking real PIDs; only re-scan via PowerShell once tracked PIDs exit.
    if (!customDetect && trackedPids.some(isPidAliveFast)) {
      continue;
    }
    const procs = detectFn(launched.desktop);
    if (procs.ui.length === 0) {
      runtimeState.desktopPid = 0;
      return { code: 0, handedOff: false, trackedViaScan: true };
    }
    trackedPids = procs.rootUiPids.length > 0 ? [...procs.rootUiPids] : procs.ui.map((p) => p.pid);
    runtimeState.desktopPid = trackedPids[0] || runtimeState.desktopPid;
  }

  return { code: 0, handedOff: false, trackedViaScan: true };
}
