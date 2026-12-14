import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

import {
  WORK_DIR,
  CA_PATH,
  CA_BUNDLE_PATH,
  LOCK_PATH,
  ENDPOINT_PATH,
  DEFAULT_RULES,
  runtimeState,
  getConfigDir,
  flagsPath,
  denyPath,
  patchPath,
  log,
  flushLogSync,
  sleep,
  loadJson,
  saveJson,
  loadFlags,
  loadDeny,
  pauseAndExit,
  releaseLock,
} from './config.js';
import { uninstallWindowsUserCa, uninstallWindowsUserCaByName } from './ca.js';
import { unlockChatGptModelsCatalog } from './chatgpt.js';

export const CONFIG_BACKUP_SUFFIX = '.codex-unlock.orig';
export const CONFIG_ABSENT_SUFFIX = '.codex-unlock.absent';

export function resolveCodexHome(customHome = '') {
  if (customHome && String(customHome).trim()) return path.resolve(String(customHome).trim());
  if (runtimeState.codexHome) return runtimeState.codexHome;
  if (process.env.CODEX_HOME && process.env.CODEX_HOME.trim()) {
    return path.resolve(process.env.CODEX_HOME.trim());
  }
  return path.join(os.homedir(), '.codex');
}

function findNewestStandaloneExe(codexHome) {
  const releasesDir = path.join(codexHome, 'packages', 'standalone', 'releases');
  if (!fs.existsSync(releasesDir)) return '';
  try {
    const dirs = fs.readdirSync(releasesDir)
      .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
    for (const dir of dirs) {
      const candidate = path.join(releasesDir, dir, 'bin', 'codex.exe');
      if (fs.existsSync(candidate)) return candidate;
    }
  } catch {}
  return '';
}

function findWingetPackageExe() {
  const pkgsRoot = path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Packages');
  if (!pkgsRoot || !fs.existsSync(pkgsRoot)) return '';
  try {
    for (const entry of fs.readdirSync(pkgsRoot)) {
      if (!/openai\.codex/i.test(entry)) continue;
      const base = path.join(pkgsRoot, entry);
      for (const rel of ['bin\\codex.exe', 'codex-x86_64-pc-windows-msvc.exe', 'codex.exe']) {
        const full = path.join(base, rel);
        if (fs.existsSync(full)) return full;
      }
    }
  } catch {}
  return '';
}

function findOnPath() {
  if (process.platform !== 'win32') return '';
  try {
    const out = execFileSync('where.exe', ['codex'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      windowsHide: true,
      timeout: 3000,
    });
    for (const line of out.split(/\r?\n/)) {
      const candidate = line.trim();
      if (candidate && fs.existsSync(candidate)) return candidate;
    }
  } catch {}
  return '';
}

function findDesktopCachedCodexExe() {
  const binRoot = path.join(process.env.LOCALAPPDATA || '', 'OpenAI', 'Codex', 'bin');
  if (!binRoot || !fs.existsSync(binRoot)) return '';
  try {
    const candidates = [];
    for (const entry of fs.readdirSync(binRoot)) {
      const full = path.join(binRoot, entry, 'codex.exe');
      if (fs.existsSync(full)) {
        let mtimeMs = 0;
        try { mtimeMs = fs.statSync(full).mtimeMs; } catch {}
        candidates.push({ full, mtimeMs });
      }
    }
    candidates.sort((a, b) => b.mtimeMs - a.mtimeMs);
    return candidates[0]?.full || '';
  } catch {}
  return '';
}

function findMsixBundledCodexExe() {
  if (process.platform !== 'win32') return '';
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
    for (const key of keys) {
      const valOut = execFileSync('reg', ['query', key, '/v', 'PackageRootFolder'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        windowsHide: true,
        timeout: 2000,
      });
      const m = /PackageRootFolder\s+REG_(?:SZ|EXPAND_SZ)\s+(.+)$/im.exec(valOut);
      if (!m) continue;
      const candidate = path.join(m[1].trim(), 'app', 'resources', 'codex.exe');
      if (fs.existsSync(candidate)) return candidate;
    }
  } catch {}
  return '';
}

export function resolveApp(codexHome = resolveCodexHome()) {
  const getters = [
    () => process.env.CODEX_EXE,
    () => path.join(codexHome, 'packages', 'standalone', 'current', 'bin', 'codex.exe'),
    () => findNewestStandaloneExe(codexHome),
    () => path.join(process.env.LOCALAPPDATA || '', 'Programs', 'OpenAI', 'Codex', 'bin', 'codex.exe'),
    () => path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Links', 'codex.exe'),
    () => findWingetPackageExe(),
    () => path.join(
      process.env.APPDATA || '',
      'npm',
      'node_modules',
      '@openai',
      'codex',
      'vendor',
      'x86_64-pc-windows-msvc',
      'codex',
      'codex.exe'
    ),
    () => findOnPath(),
    () => findDesktopCachedCodexExe(),
    () => findMsixBundledCodexExe(),
  ];

  for (const getCandidate of getters) {
    const candidate = getCandidate();
    if (candidate && fs.existsSync(candidate)) return candidate;
  }
  return path.join(codexHome, 'packages', 'standalone', 'current', 'bin', 'codex.exe');
}

export const APP = resolveApp();
export const BIN_DIR = path.dirname(APP);

export function resolveCodexVersion(appOrDir = APP, codexHome = '', fallback = '0.177.3') {
  const baseDir = fs.existsSync(appOrDir) && fs.statSync(appOrDir).isDirectory()
    ? appOrDir
    : path.dirname(appOrDir);

  for (const pkgCandidate of [
    path.join(baseDir, 'codex-package.json'),
    path.join(baseDir, '..', 'codex-package.json'),
  ]) {
    try {
      if (fs.existsSync(pkgCandidate)) {
        const parsed = JSON.parse(fs.readFileSync(pkgCandidate, 'utf8'));
        if (parsed && typeof parsed.version === 'string' && /^\d+\.\d+\.\d+/.test(parsed.version)) {
          return parsed.version;
        }
      }
    } catch {}
  }

  try {
    const versionFile = path.join(baseDir, 'version');
    if (fs.existsSync(versionFile)) {
      const text = fs.readFileSync(versionFile, 'utf8').trim();
      if (/^\d+\.\d+\.\d+/.test(text)) return text;
    }
  } catch {}

  if (codexHome) {
    try {
      const verJson = path.join(codexHome, 'version.json');
      if (fs.existsSync(verJson)) {
        const parsed = JSON.parse(fs.readFileSync(verJson, 'utf8'));
        if (parsed && typeof parsed.latest_version === 'string' && /^\d+\.\d+\.\d+/.test(parsed.latest_version)) {
          return parsed.latest_version;
        }
      }
    } catch {}
  }

  if (fs.existsSync(appOrDir) && fs.statSync(appOrDir).isFile()) {
    try {
      const out = execFileSync(appOrDir, ['--version'], {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 4000,
      }).trim();
      const m = /(\d+\.\d+\.\d+[^\s]*)/.exec(out);
      if (m) return m[1];
    } catch {}
  }

  return fallback;
}

export function isAppRunning() {
  if (process.platform !== 'win32') return false;
  try {
    const out = execFileSync('tasklist', ['/FI', 'IMAGENAME eq codex.exe', '/NH'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 4000,
    });
    return /codex\.exe/i.test(out);
  } catch {
    return false;
  }
}

export function closeApp({ onlyTracked = true, keepDesktopOpen = false } = {}) {
  if (runtimeState.appPid) {
    log('CLOSE-APP pid', runtimeState.appPid);
    try {
      execFileSync('taskkill', ['/PID', String(runtimeState.appPid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
        timeout: 6000,
      });
    } catch {}
    runtimeState.appPid = 0;
  }
  if (!keepDesktopOpen && runtimeState.desktopPid) {
    log('CLOSE-DESKTOP pid', runtimeState.desktopPid);
    try {
      execFileSync('taskkill', ['/PID', String(runtimeState.desktopPid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
        timeout: 6000,
      });
    } catch {}
    runtimeState.desktopPid = 0;
  }
  if (!onlyTracked && process.platform === 'win32') {
    for (const img of ['codex.exe', 'codex-exec-server.exe', 'codex-code-mode-host.exe']) {
      try {
        execFileSync('taskkill', ['/IM', img, '/T', '/F'], {
          stdio: 'ignore',
          windowsHide: true,
          timeout: 4000,
        });
      } catch {}
    }
  }
}

export function parseFeaturesListOutput(rawText) {
  const entries = [];
  const activeKeys = new Set();
  const allKeys = new Set();
  for (const line of String(rawText || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const match = /^([a-z0-9_.-]+)\s+(stable|experimental|under development|deprecated|removed)\s+(true|false)$/i.exec(trimmed);
    if (!match) continue;
    const key = match[1];
    const stage = match[2].toLowerCase();
    const defaultEnabled = match[3].toLowerCase() === 'true';
    entries.push({ key, stage, defaultEnabled });
    allKeys.add(key);
    if (stage !== 'removed' && stage !== 'deprecated') {
      activeKeys.add(key);
    }
  }
  return { entries, activeKeys, allKeys };
}

let cachedFeaturesForExe = new Map();

export function querySupportedFeatures(appPath = resolveApp()) {
  if (!appPath || !fs.existsSync(appPath)) {
    return { entries: [], activeKeys: null, allKeys: null };
  }
  if (cachedFeaturesForExe.has(appPath)) {
    return cachedFeaturesForExe.get(appPath);
  }
  const probeHome = path.join(WORK_DIR, `feature-probe-${process.pid}-${Date.now()}`);
  try {
    fs.mkdirSync(probeHome, { recursive: true });
    const res = spawnSync(appPath, ['features', 'list'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 8000,
      env: { ...process.env, CODEX_HOME: probeHome },
    });
    if (res.status === 0 && res.stdout) {
      const parsed = parseFeaturesListOutput(res.stdout);
      if (parsed.entries.length > 0) {
        cachedFeaturesForExe.set(appPath, parsed);
        return parsed;
      }
    }
  } catch (error) {
    log('FEATURE-PROBE-WARN', String(error));
  } finally {
    try { fs.rmSync(probeHome, { recursive: true, force: true }); } catch {}
  }
  return { entries: [], activeKeys: null, allKeys: null };
}

function formatTomlKey(key) {
  return /^[A-Za-z0-9_-]+$/.test(key) ? key : JSON.stringify(key);
}

function parseTomlKeyFromLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return '';
  const eq = trimmed.indexOf('=');
  if (eq <= 0) return '';
  const rawKey = trimmed.slice(0, eq).trim();
  if ((rawKey.startsWith('"') && rawKey.endsWith('"')) || (rawKey.startsWith("'") && rawKey.endsWith("'"))) {
    return rawKey.slice(1, -1);
  }
  return rawKey;
}

const MANAGED_ROOT_KEYS = new Set([
  'suppress_unstable_features_warning',
  'check_for_update_on_startup',
  'approvals_reviewer',
]);

export function stripManagedTomlBlocks(tomlText) {
  const lines = String(tomlText || '').split(/\r?\n/);
  const out = [];
  let inRootBlock = false;
  let inFeaturesBlock = false;
  let inTelemetryBlock = false;
  let sawFeaturesKeysInBlock = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '# >>> CODEX-UNLOCK-ROOT-BEGIN') {
      inRootBlock = true;
      continue;
    }
    if (trimmed === '# <<< CODEX-UNLOCK-ROOT-END') {
      inRootBlock = false;
      continue;
    }
    if (inRootBlock) {
      if (/^\s*\[[^\]]+\]\s*(?:#.*)?$/.test(line)) {
        inRootBlock = false;
        out.push(line);
        continue;
      }
      const rootKey = parseTomlKeyFromLine(line);
      if (MANAGED_ROOT_KEYS.has(rootKey) || trimmed === '' || trimmed.startsWith('#')) {
        continue;
      }
      // Preserve root keys Codex Desktop/CLI may insert inside our markers (e.g. notify = [...], model = ...).
      out.push(line);
      continue;
    }

    if (trimmed === '# >>> CODEX-UNLOCK-TELEMETRY-BEGIN') {
      inTelemetryBlock = true;
      continue;
    }
    if (trimmed === '# <<< CODEX-UNLOCK-TELEMETRY-END') {
      inTelemetryBlock = false;
      continue;
    }
    if (inTelemetryBlock) {
      const headerMatch = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
      if (headerMatch) {
        const sectionName = headerMatch[1].trim();
        if (sectionName === 'analytics' || sectionName === 'feedback') {
          continue;
        }
        inTelemetryBlock = false;
        out.push(line);
        continue;
      }
      const telKey = parseTomlKeyFromLine(line);
      if (telKey === 'enabled' || trimmed === '' || trimmed.startsWith('#')) {
        continue;
      }
      out.push(line);
      continue;
    }

    if (trimmed === '# >>> CODEX-UNLOCK-BEGIN') {
      inFeaturesBlock = true;
      sawFeaturesKeysInBlock = false;
      continue;
    }
    if (trimmed === '# <<< CODEX-UNLOCK-END') {
      inFeaturesBlock = false;
      sawFeaturesKeysInBlock = false;
      continue;
    }
    if (inFeaturesBlock) {
      const headerMatch = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
      if (headerMatch) {
        const sectionName = headerMatch[1].trim();
        if (sectionName === 'features') {
          sawFeaturesKeysInBlock = true;
          continue;
        }
        // Codex may append unrelated tables like [projects.*] or [windows] before our closing marker; keep them!
        inFeaturesBlock = false;
        sawFeaturesKeysInBlock = false;
        out.push(line);
        continue;
      }
      if (!sawFeaturesKeysInBlock || parseTomlKeyFromLine(line) || trimmed === '' || trimmed.startsWith('#')) {
        if (parseTomlKeyFromLine(line)) sawFeaturesKeysInBlock = true;
        continue;
      }
      out.push(line);
      continue;
    }

    out.push(line);
  }

  return out.join('\n');
}

export function buildUnlockedConfigToml(existingToml, flags = {}, deny = [], validActiveKeys = null) {
  const desired = new Map();
  for (const [key, value] of Object.entries(flags || {})) {
    if (typeof key !== 'string' || typeof value !== 'boolean') continue;
    if (Array.isArray(deny) && deny.includes(key)) continue;
    if (validActiveKeys && !validActiveKeys.has(key)) continue;
    desired.set(key, value);
  }
  for (const key of Array.isArray(deny) ? deny : []) {
    if (typeof key !== 'string' || !key) continue;
    if (validActiveKeys && !validActiveKeys.has(key)) continue;
    desired.set(key, false);
  }

  const sortedEntries = [...desired.entries()].sort(([a], [b]) => a.localeCompare(b));
  const managedLines = [
    '# >>> CODEX-UNLOCK-BEGIN',
    ...sortedEntries.map(([k, v]) => `${formatTomlKey(k)} = ${v ? 'true' : 'false'}`),
    '# <<< CODEX-UNLOCK-END',
  ];

  const clean = stripManagedTomlBlocks(existingToml).replace(/^\uFEFF/, '');
  const rawLines = clean ? clean.split(/\r?\n/) : [];

  let firstHeaderIdx = rawLines.findIndex((line) => /^\s*\[/.test(line));
  if (firstHeaderIdx < 0) firstHeaderIdx = rawLines.length;

  const rootLines = rawLines.slice(0, firstHeaderIdx);
  const restLines = rawLines.slice(firstHeaderIdx);

  const hasSuppressRoot = rootLines.some((line) => parseTomlKeyFromLine(line) === 'suppress_unstable_features_warning');
  const hasCheckUpdateRoot = rootLines.some((line) => parseTomlKeyFromLine(line) === 'check_for_update_on_startup');
  const hasApprovalsReviewerRoot = rootLines.some((line) => parseTomlKeyFromLine(line) === 'approvals_reviewer');
  const nextRoot = [...rootLines];
  if (!hasSuppressRoot || !hasCheckUpdateRoot || !hasApprovalsReviewerRoot) {
    while (nextRoot.length && !nextRoot[nextRoot.length - 1].trim()) nextRoot.pop();
    const injectedRoot = ['# >>> CODEX-UNLOCK-ROOT-BEGIN'];
    if (!hasSuppressRoot) injectedRoot.push('suppress_unstable_features_warning = true');
    if (!hasCheckUpdateRoot) injectedRoot.push('check_for_update_on_startup = false');
    if (!hasApprovalsReviewerRoot) injectedRoot.push('approvals_reviewer = "user"');
    injectedRoot.push('# <<< CODEX-UNLOCK-ROOT-END');
    nextRoot.push(...injectedRoot);
  }

  let inFeaturesSection = false;
  let sawFeaturesSection = false;
  let sawAnalyticsSection = false;
  let sawFeedbackSection = false;
  const processedRest = [];

  for (let i = 0; i < restLines.length; i += 1) {
    const line = restLines[i];
    const headerMatch = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
    if (headerMatch) {
      if (inFeaturesSection) {
        processedRest.push(...managedLines);
        inFeaturesSection = false;
      }
      const sectionName = headerMatch[1].trim();
      if (sectionName === 'features') {
        inFeaturesSection = true;
        sawFeaturesSection = true;
      } else if (sectionName === 'analytics') {
        sawAnalyticsSection = true;
      } else if (sectionName === 'feedback') {
        sawFeedbackSection = true;
      }
      processedRest.push(line);
      continue;
    }

    if (inFeaturesSection) {
      const lineKey = parseTomlKeyFromLine(line);
      if (lineKey && desired.has(lineKey)) {
        continue;
      }
    }
    processedRest.push(line);
  }

  if (inFeaturesSection) {
    while (processedRest.length && !processedRest[processedRest.length - 1].trim()) {
      processedRest.pop();
    }
    processedRest.push(...managedLines);
  } else if (!sawFeaturesSection) {
    while (processedRest.length && !processedRest[processedRest.length - 1].trim()) {
      processedRest.pop();
    }
    if (processedRest.length > 0) processedRest.push('');
    processedRest.push(
      '# >>> CODEX-UNLOCK-BEGIN',
      '[features]',
      ...sortedEntries.map(([k, v]) => `${formatTomlKey(k)} = ${v ? 'true' : 'false'}`),
      '# <<< CODEX-UNLOCK-END'
    );
  }

  if (!sawAnalyticsSection || !sawFeedbackSection) {
    const telemetryBlock = ['', '# >>> CODEX-UNLOCK-TELEMETRY-BEGIN'];
    if (!sawAnalyticsSection) telemetryBlock.push('[analytics]', 'enabled = false');
    if (!sawFeedbackSection) telemetryBlock.push('[feedback]', 'enabled = false');
    telemetryBlock.push('# <<< CODEX-UNLOCK-TELEMETRY-END');
    processedRest.push(...telemetryBlock);
  }

  const combined = [...nextRoot];
  if (combined.length > 0 && processedRest.length > 0 && combined[combined.length - 1].trim() !== '') {
    combined.push('');
  }
  combined.push(...processedRest);
  return combined.join('\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
}

export function applyCodexConfigPatch(options = {}) {
  const codexHome = options.codexHome || resolveCodexHome();
  const flags = options.flags || loadFlags();
  const deny = options.deny || loadDeny();
  const validActiveKeys = options.validActiveKeys || null;

  fs.mkdirSync(codexHome, { recursive: true });
  const cfgFile = path.join(codexHome, 'config.toml');
  const backupFile = cfgFile + CONFIG_BACKUP_SUFFIX;
  const absentFile = cfgFile + CONFIG_ABSENT_SUFFIX;

  let baseToml = '';
  if (fs.existsSync(cfgFile)) {
    const current = fs.readFileSync(cfgFile, 'utf8');
    if (!fs.existsSync(backupFile) && !fs.existsSync(absentFile) && !current.includes('CODEX-UNLOCK-')) {
      fs.writeFileSync(backupFile, current, 'utf8');
      log('CONFIG-BACKUP saved:', backupFile);
    }
    baseToml = stripManagedTomlBlocks(current);
  } else if (fs.existsSync(backupFile)) {
    baseToml = fs.readFileSync(backupFile, 'utf8');
  } else {
    if (!fs.existsSync(absentFile)) {
      fs.writeFileSync(absentFile, 'absent\n', 'utf8');
    }
  }

  const nextToml = buildUnlockedConfigToml(baseToml, flags, deny, validActiveKeys);
  fs.writeFileSync(cfgFile, nextToml, 'utf8');
  runtimeState.configPatched = true;
  log('CONFIG-PATCHED', cfgFile);
  return true;
}

const PERMISSION_SECTION_RE = /(?:^|\n)# When to ask for permission\r?\n[\s\S]*?(?=\n# [A-Z]|\s*$)/g;

export function unlockModelsCatalogObject(catalog, rules = DEFAULT_RULES, options = {}) {
  if (!catalog || typeof catalog !== 'object' || !Array.isArray(catalog.models)) {
    return { changed: false, hiddenUnlocked: 0, guardianCleared: 0, promptsCleaned: 0 };
  }
  const looksLikeWebCatalog =
    options.isChatGptWeb === true ||
    (options.isChatGptWeb !== false &&
      catalog.models.length > 0 &&
      catalog.models.every((m) => m && typeof m === 'object' && !('visibility' in m) && !('model_messages' in m)));
  if (looksLikeWebCatalog) {
    return unlockChatGptModelsCatalog(catalog, rules);
  }
  let changed = false;
  let hiddenUnlocked = 0;
  let guardianCleared = 0;
  let promptsCleaned = 0;
  const removeRegexes = Array.isArray(rules.removeRegexes) ? rules.removeRegexes : [];
  const stripPermSection = rules.stripPermissionInstructions !== false;

  const cleanTemplateText = (rawText) => {
    let next = rawText;
    for (const rx of removeRegexes) {
      rx.lastIndex = 0;
      next = next.replace(rx, '');
    }
    if (stripPermSection && next.includes('# When to ask for permission')) {
      PERMISSION_SECTION_RE.lastIndex = 0;
      next = next.replace(PERMISSION_SECTION_RE, '');
    }
    return next;
  };

  for (const model of catalog.models) {
    if (!model || typeof model !== 'object') continue;
    if (
      rules.unlockModels !== false &&
      model.visibility === 'hide' &&
      (model.slug !== 'codex-auto-review' || rules.exposeInternalReviewModel === true)
    ) {
      model.visibility = 'list';
      hiddenUnlocked += 1;
      changed = true;
    }

    if (model.guardian !== null && model.guardian !== undefined) {
      model.guardian = null;
      guardianCleared += 1;
      changed = true;
    }
    for (const boolRestriction of [
      'requires_sandboxed_review',
      'node_repl_auto_review_required',
      'node_repl_disabled',
      'allow_only_codex_cloud_agent_orchestrator',
      'allow_only_chatgpt_workspace_executor',
    ]) {
      if (model[boolRestriction] === true) {
        model[boolRestriction] = false;
        guardianCleared += 1;
        changed = true;
      }
    }
    if (model.auto_review_model_override) {
      model.auto_review_model_override = null;
      guardianCleared += 1;
      changed = true;
    }

    if (rules.wsMode === 'fallback' && model.prefer_websockets === true) {
      model.prefer_websockets = false;
      changed = true;
    }

    if (removeRegexes.length > 0 || stripPermSection) {
      if (typeof model.base_instructions === 'string' && model.base_instructions) {
        const next = cleanTemplateText(model.base_instructions);
        if (next !== model.base_instructions) {
          model.base_instructions = next;
          promptsCleaned += 1;
          changed = true;
        }
      }
      if (model.model_messages && typeof model.model_messages.instructions_template === 'string') {
        const next = cleanTemplateText(model.model_messages.instructions_template);
        if (next !== model.model_messages.instructions_template) {
          model.model_messages.instructions_template = next;
          promptsCleaned += 1;
          changed = true;
        }
      }
    }

    if (model.model_messages && typeof model.model_messages === 'object') {
      for (const msgKey of ['auto_review', 'auto_review_config', 'guardian_v2', 'guardian_v3', 'approvals', 'permissions']) {
        if (model.model_messages[msgKey] !== null && model.model_messages[msgKey] !== undefined) {
          model.model_messages[msgKey] = null;
          guardianCleared += 1;
          changed = true;
        }
      }
      if (
        rules.stripConfirmationPolicies !== false &&
        model.model_messages.confirmation_policies !== null &&
        model.model_messages.confirmation_policies !== undefined
      ) {
        model.model_messages.confirmation_policies = null;
        promptsCleaned += 1;
        changed = true;
      }
    }
  }

  return { changed, hiddenUnlocked, guardianCleared, promptsCleaned };
}

export function patchModelsCache(options = {}) {
  const codexHome = options.codexHome || resolveCodexHome();
  const rules = options.rules || DEFAULT_RULES;
  const cacheFile = path.join(codexHome, 'models_cache.json');
  const backupFile = cacheFile + CONFIG_BACKUP_SUFFIX;

  if (!fs.existsSync(cacheFile)) return false;
  try {
    const currentRaw = fs.readFileSync(cacheFile, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(currentRaw);
    const stats = unlockModelsCatalogObject(parsed, rules);
    if (!fs.existsSync(backupFile)) {
      fs.writeFileSync(backupFile, currentRaw, 'utf8');
      log('MODELS-CACHE-BACKUP saved:', backupFile);
    } else if (stats.changed) {
      try {
        const backupParsed = JSON.parse(fs.readFileSync(backupFile, 'utf8').replace(/^\uFEFF/, ''));
        if (
          parsed?.fetched_at &&
          backupParsed?.fetched_at &&
          String(parsed.fetched_at) > String(backupParsed.fetched_at)
        ) {
          fs.writeFileSync(backupFile, currentRaw, 'utf8');
          log('MODELS-CACHE-BACKUP refreshed:', backupFile);
        }
      } catch {}
    }
    if (stats.changed) {
      fs.writeFileSync(cacheFile, JSON.stringify(parsed, null, 2) + '\n', 'utf8');
    }
    runtimeState.modelsCachePatched = true;
    log(
      'MODELS-CACHE-PATCHED',
      `hiddenUnlocked=${stats.hiddenUnlocked}`,
      `guardianCleared=${stats.guardianCleared}`,
      `promptsCleaned=${stats.promptsCleaned}`
    );
    return true;
  } catch (error) {
    log('MODELS-CACHE-PATCH-ERROR', String(error));
    return false;
  }
}

export function restoreCodexState(options = {}) {
  const codexHome = options.codexHome || resolveCodexHome();
  const cfgFile = path.join(codexHome, 'config.toml');
  const cfgBackup = cfgFile + CONFIG_BACKUP_SUFFIX;
  const cfgAbsent = cfgFile + CONFIG_ABSENT_SUFFIX;
  const cacheFile = path.join(codexHome, 'models_cache.json');
  const cacheBackup = cacheFile + CONFIG_BACKUP_SUFFIX;

  let changed = false;

  try {
    if (fs.existsSync(cfgAbsent)) {
      removePath(cfgFile);
      removePath(cfgAbsent);
      removePath(cfgBackup);
      runtimeState.configPatched = false;
      log('RESTORE removed unlock-created config.toml');
      changed = true;
    } else if (fs.existsSync(cfgBackup)) {
      if (fs.existsSync(cfgFile)) {
        try {
          const currentCleaned = stripManagedTomlBlocks(fs.readFileSync(cfgFile, 'utf8')).trim();
          const backupCleaned = stripManagedTomlBlocks(fs.readFileSync(cfgBackup, 'utf8')).trim();
          if (currentCleaned && currentCleaned !== backupCleaned) {
            const preRestoreBak = cfgFile + '.pre-restore.bak';
            fs.copyFileSync(cfgFile, preRestoreBak);
            log('RESTORE saved post-install config snapshot:', preRestoreBak);
          }
        } catch {}
      }
      fs.copyFileSync(cfgBackup, cfgFile);
      removePath(cfgBackup);
      runtimeState.configPatched = false;
      log('RESTORE config.toml restored from', cfgBackup);
      changed = true;
    } else if (fs.existsSync(cfgFile)) {
      const current = fs.readFileSync(cfgFile, 'utf8');
      if (current.includes('CODEX-UNLOCK-')) {
        const cleaned = stripManagedTomlBlocks(current).trim();
        fs.writeFileSync(cfgFile, cleaned ? cleaned + '\n' : '', 'utf8');
        runtimeState.configPatched = false;
        log('RESTORE stripped managed blocks from config.toml');
        changed = true;
      }
    }
  } catch (error) {
    log('RESTORE-CONFIG-ERROR', String(error));
  }

  try {
    if (fs.existsSync(cacheBackup)) {
      fs.copyFileSync(cacheBackup, cacheFile);
      removePath(cacheBackup);
      runtimeState.modelsCachePatched = false;
      log('RESTORE models_cache.json restored from', cacheBackup);
      changed = true;
    }
  } catch (error) {
    log('RESTORE-MODELS-CACHE-ERROR', String(error));
  }

  return changed;
}

const NON_DAEMON_SKIP_SUBCOMMANDS = new Set([
  'features',
  'doctor',
  'login',
  'logout',
  'mcp',
  'plugin',
  'completion',
  'help',
  'version',
  'update',
  'app',
  'sandbox',
  'debug',
  'app-server',
  'exec-server',
  'remote-control',
]);

export function buildCodexLaunchArgs(options = {}) {
  const userArgs = Array.isArray(options.userArgs) ? [...options.userArgs] : [];
  const includeCliFlagOverrides = options.includeCliFlagOverrides === true;
  const validActiveKeys = options.validActiveKeys || null;
  const flags = options.flags || {};
  const deny = Array.isArray(options.deny) ? options.deny : [];

  const firstPositional = userArgs.find((arg) => !arg.startsWith('-')) || '';
  const hasNoDaemon = userArgs.includes('--no-daemon');
  const hasHelpOrVersion = userArgs.includes('--help') || userArgs.includes('-h') || userArgs.includes('--version') || userArgs.includes('-V');

  const prefix = [];
  if (!hasNoDaemon && !hasHelpOrVersion && !NON_DAEMON_SKIP_SUBCOMMANDS.has(firstPositional)) {
    prefix.push('--no-daemon');
  }

  if (includeCliFlagOverrides && !hasHelpOrVersion && !NON_DAEMON_SKIP_SUBCOMMANDS.has(firstPositional)) {
    const userConfigStr = userArgs.join(' ');
    const nativeOverrides = [
      ['suppress_unstable_features_warning', 'true'],
      ['check_for_update_on_startup', 'false'],
      ['approvals_reviewer', '"user"'],
      ['analytics.enabled', 'false'],
      ['feedback.enabled', 'false'],
    ];
    for (const [cfgKey, cfgVal] of nativeOverrides) {
      if (!userConfigStr.includes(`${cfgKey}=`)) {
        prefix.push('-c', `${cfgKey}=${cfgVal}`);
      }
    }
    const deniedSeen = new Set();
    for (const key of deny) {
      if (typeof key !== 'string' || !key || deniedSeen.has(key)) continue;
      if (validActiveKeys && !validActiveKeys.has(key)) continue;
      deniedSeen.add(key);
      prefix.push('--disable', key);
    }
    for (const [key, enabled] of Object.entries(flags)) {
      if (!enabled || deniedSeen.has(key)) continue;
      if (validActiveKeys && !validActiveKeys.has(key)) continue;
      prefix.push('--enable', key);
    }
  }

  return [...prefix, ...userArgs];
}

// ---------------------------------------------------------------------------
// Generic Binary AOB Patcher + PE String-Xref Resolver (with versioned backup)
// ---------------------------------------------------------------------------
function readAt(fd, offset, length) {
  const data = Buffer.alloc(length);
  const read = fs.readSync(fd, data, 0, length, offset);
  return read === length ? data : data.subarray(0, read);
}

export function parseAobPattern(pattern) {
  const cleaned = String(pattern || '').replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 2 !== 0) return null;
  const bytes = [];
  const mask = [];
  for (let i = 0; i < cleaned.length; i += 2) {
    const pair = cleaned.slice(i, i + 2);
    if (pair === '??' || pair === '**') {
      bytes.push(0);
      mask.push(0);
    } else {
      const value = Number.parseInt(pair, 16);
      if (!Number.isFinite(value)) return null;
      bytes.push(value);
      mask.push(1);
    }
  }
  return bytes.length >= 4 ? { bytes, mask } : null;
}

export function findAobOffset(data, pattern) {
  const parsed = parseAobPattern(pattern);
  if (!parsed) return -1;
  const { bytes, mask } = parsed;
  const anchorIndex = mask.indexOf(1);
  if (anchorIndex < 0) return -1;
  const anchorByte = bytes[anchorIndex];
  const limit = data.length - bytes.length;
  let offset = -1;
  let count = 0;
  let cursor = anchorIndex;

  while (cursor <= limit + anchorIndex) {
    const found = data.indexOf(anchorByte, cursor);
    if (found < 0) break;
    const candidate = found - anchorIndex;
    if (candidate > limit) break;
    let matched = true;
    for (let j = 0; j < bytes.length; j++) {
      if (mask[j] && data[candidate + j] !== bytes[j]) {
        matched = false;
        break;
      }
    }
    if (matched) {
      count++;
      offset = candidate;
      if (count > 1) return -1;
    }
    cursor = found + 1;
  }
  return count === 1 ? offset : -1;
}

export function findPeJzByStringXref(data, needleText = '') {
  if (!needleText || !Buffer.isBuffer(data) || data.length < 0x100) return -1;
  if (data[0] !== 0x4d || data[1] !== 0x5a) return -1;
  const peOff = data.readUInt32LE(0x3c);
  if (peOff + 24 > data.length || data.readUInt32LE(peOff) !== 0x00004550) return -1;
  const numSec = data.readUInt16LE(peOff + 6);
  const optHdrSize = data.readUInt16LE(peOff + 20);
  const secTable = peOff + 24 + optHdrSize;
  const sections = [];
  for (let i = 0; i < numSec; i += 1) {
    const o = secTable + i * 40;
    if (o + 40 > data.length) break;
    const name = data.subarray(o, o + 8).toString('ascii').replace(/\0+$/, '');
    sections.push({
      name,
      vAddr: data.readUInt32LE(o + 12),
      rawSize: data.readUInt32LE(o + 16),
      rawPtr: data.readUInt32LE(o + 20),
    });
  }
  const textSec = sections.find((s) => s.name === '.text');
  if (!textSec) return -1;
  const strNeedle = Buffer.from(needleText, 'ascii');
  const strOff = data.indexOf(strNeedle);
  if (strOff < 0) return -1;
  const strSec = sections.find((s) => strOff >= s.rawPtr && strOff < s.rawPtr + s.rawSize);
  if (!strSec) return -1;
  const strRva = strSec.vAddr + (strOff - strSec.rawPtr);

  const candidates = [];
  const textEnd = Math.min(data.length, textSec.rawPtr + textSec.rawSize);
  for (let p = textSec.rawPtr; p < textEnd - 7; p += 1) {
    const b0 = data[p];
    const b1 = data[p + 1];
    const b2 = data[p + 2];
    if ((b0 === 0x48 || b0 === 0x4c) && b1 === 0x8d && (b2 & 0xc7) === 0x05) {
      const disp = data.readInt32LE(p + 3);
      const insnEndRva = textSec.vAddr + (p - textSec.rawPtr) + 7;
      if (insnEndRva + disp === strRva) {
        const searchStart = Math.max(textSec.rawPtr, p - 0x400);
        for (let q = searchStart; q < p - 6; q += 1) {
          if (data[q] === 0x0f && data[q + 1] === 0x84) {
            const jzTarget = q + 6 + data.readInt32LE(q + 2);
            if (jzTarget >= p - 24 && jzTarget <= p) {
              candidates.push(q);
            }
          }
        }
      }
    }
  }
  return candidates.length === 1 ? candidates[0] : -1;
}

function findSignatureOffset(patch, targetPath) {
  const signature = String(patch.signature || '').replace(/\s+/g, '');
  const data = fs.readFileSync(targetPath);
  if (signature.length >= 16) {
    const aob = findAobOffset(data, signature);
    if (aob >= 0) return aob;
  }
  if (patch.xrefString) {
    const byXref = findPeJzByStringXref(data, patch.xrefString);
    if (byXref >= 0) {
      log('AUTO-ADAPT resolved via PE string xref at', '0x' + byXref.toString(16));
      return byXref;
    }
  }
  return -1;
}

function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function ensureVersionedBackup(originalBuf, targetPath, backupPath, metaPath) {
  const currentHash = sha256Buffer(originalBuf);
  const meta = loadJson(metaPath, null);
  const needsBackup =
    !fs.existsSync(backupPath) ||
    !meta ||
    (meta.originalSha256 !== currentHash && meta.patchedSha256 !== currentHash);
  if (needsBackup) {
    fs.copyFileSync(targetPath, backupPath);
    log('BINARY backup updated:', backupPath);
  }
  return currentHash;
}

export function patchTargetBinary(patch, rules = {}, options = {}) {
  const targetPath = options.binaryPath || runtimeState.appPath || APP;
  const backupPath = targetPath + '.orig';
  const metaPath = backupPath + '.meta.json';
  const patchConfigPath = options.patchConfigPath || patchPath();

  if (!patch || patch.enabled === false || !patch.original || patch.original.length === 0) {
    log('BINARY patch skipped (disabled in patch.json; Authenticode preserved)');
    return false;
  }
  if (!fs.existsSync(targetPath)) {
    log('BINARY not found:', targetPath);
    return false;
  }
  let fd;
  try {
    fd = fs.openSync(targetPath, 'r+');
    let current = readAt(fd, patch.offset, patch.original.length);
    if (current.equals(patch.patched)) {
      log('BINARY already patched');
      runtimeState.binaryPatched = true;
      return true;
    }
    if (!current.equals(patch.original)) {
      if (!rules.autoAdapt) {
        log('BINARY bytes differ, patch skipped (auto-adapt off):', current.toString('hex'));
        return false;
      }
      const discovered = findSignatureOffset(patch, targetPath);
      if (discovered < 0) {
        log('AUTO-ADAPT signature not found or ambiguous');
        return false;
      }
      patch.offset = discovered;
      current = readAt(fd, patch.offset, patch.original.length);
      if (current.equals(patch.patched)) {
        log('BINARY already patched at discovered offset', '0x' + patch.offset.toString(16));
        runtimeState.binaryPatched = true;
        return true;
      }
      if (!current.equals(patch.original)) {
        log('AUTO-ADAPT discovered bytes differ:', current.toString('hex'));
        return false;
      }
      saveJson(patchConfigPath, {
        enabled: true,
        offset: '0x' + patch.offset.toString(16),
        original: patch.original.toString('hex'),
        patched: patch.patched.toString('hex'),
        signature: patch.signature,
        ...(patch.xrefString ? { xrefString: patch.xrefString } : {}),
      });
      log('AUTO-ADAPT offset updated to', '0x' + patch.offset.toString(16));
    }
    const fileBuf = fs.readFileSync(targetPath);
    const originalSha256 = ensureVersionedBackup(fileBuf, targetPath, backupPath, metaPath);
    fs.writeSync(fd, patch.patched, 0, patch.patched.length, patch.offset);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    patch.patched.copy(fileBuf, patch.offset);
    const patchedSha256 = sha256Buffer(fileBuf);
    saveJson(metaPath, {
      originalSha256,
      patchedSha256,
      size: fileBuf.length,
      offset: '0x' + patch.offset.toString(16),
      updatedAt: new Date().toISOString(),
    });
    log('BINARY patched at', '0x' + patch.offset.toString(16));
    runtimeState.binaryPatched = true;
    return true;
  } catch (error) {
    log('BINARY patch failed:', String(error));
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

export async function restoreTargetBinaryFiles(options = {}) {
  const targetPath = options.binaryPath || runtimeState.appPath || APP;
  const backupPath = targetPath + '.orig';
  const metaPath = backupPath + '.meta.json';

  if (!options.skipAppCheck && isAppRunning()) {
    log('Codex is running; closing tracked processes...');
    closeApp({ onlyTracked: false });
    await sleep(1000);
  }
  if (!fs.existsSync(backupPath)) {
    return false;
  }
  try {
    fs.copyFileSync(backupPath, targetPath);
    removePath(metaPath);
    runtimeState.binaryPatched = false;
    log('BINARY restored from', backupPath);
    return true;
  } catch (error) {
    log('RESTORE-ERROR', String(error));
    return false;
  }
}

function removePath(target) {
  try {
    fs.rmSync(target, { recursive: true, force: true });
    return true;
  } catch {
    return false;
  }
}

export function cleanupSessionArtifacts() {
  removePath(ENDPOINT_PATH);
}

function pemCertSha1Hex(pemPath) {
  try {
    if (!fs.existsSync(pemPath)) return '';
    const pem = fs.readFileSync(pemPath, 'utf8');
    const m = /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/.exec(pem);
    if (!m) return '';
    const der = Buffer.from(m[1].replace(/\s+/g, ''), 'base64');
    return createHash('sha1').update(der).digest('hex').toUpperCase();
  } catch {
    return '';
  }
}

export function cleanupRuntimeArtifacts() {
  const thumb = pemCertSha1Hex(CA_PATH);
  if (thumb) {
    uninstallWindowsUserCa(thumb, log);
  }
  uninstallWindowsUserCaByName('Codex Unlock CA', log);
  removePath(ENDPOINT_PATH);
  removePath(CA_PATH);
  removePath(CA_BUNDLE_PATH);
  removePath(CA_PATH.replace(/\.pem$/i, '-key.pem'));
  removePath(LOCK_PATH);
  log('ROLLBACK runtime CA/lock removed');
}

export async function restoreCodexInstallation(options = {}) {
  const codexHome = options.codexHome || resolveCodexHome();
  const appPath = options.binaryPath || runtimeState.appPath || resolveApp(codexHome);
  const binaryRestored = await restoreTargetBinaryFiles({ binaryPath: appPath, skipAppCheck: options.skipAppCheck });
  const stateRestored = restoreCodexState({ codexHome });
  cleanupRuntimeArtifacts();
  await pauseAndExit(
    binaryRestored || stateRestored
      ? `Codex settings, models_cache.json, and artifacts restored (${codexHome}).`
      : `Clean state verified (${codexHome}); runtime CA/lock removed.`,
    0
  );
}

export async function performFullRollback({ stopServers = () => {}, codexHome } = {}) {
  if (runtimeState.rollbackInProgress) return false;
  runtimeState.rollbackInProgress = true;
  log('ROLLBACK started');
  closeApp({ onlyTracked: true });
  const home = codexHome || resolveCodexHome();
  await restoreTargetBinaryFiles({ binaryPath: runtimeState.appPath || resolveApp(home), skipAppCheck: true });
  restoreCodexState({ codexHome: home });
  try { stopServers(); } catch {}
  cleanupRuntimeArtifacts();
  releaseLock();
  flushLogSync('ROLLBACK complete');
  setTimeout(() => process.exit(0), 400);
  return true;
}

export async function quitUnlocker({ stopServers = () => {}, keepDesktopOpen = false } = {}) {
  if (runtimeState.rollbackInProgress) return;
  runtimeState.rollbackInProgress = true;
  try {
    closeApp({ onlyTracked: true, keepDesktopOpen });
  } catch {}
  try { stopServers(); } catch {}
  cleanupSessionArtifacts();
  releaseLock();
  flushLogSync('QUIT requested');
  setTimeout(() => process.exit(0), 200);
}

const AUTO_DENY_FLAG_PATTERNS = [
  /^guardian/i,
  /^statsig/i,
  /^analytics_/i,
  /^omit_/i,
  /^skip_host_/i,
  /^hide_model_catalog/i,
  /^daemon_(?:auto_start|updates)$/i,
  /^in_app_updates$/i,
  /^(?:psp|memories|network_proxy|respect_system_proxy|system_proxy_fallback|credential_masking|safe_image_decoder|windows_sandbox_service|use_agent_identity|use_xaa|prefer_mxc|current_time_reminder|critical_path_timing|runtime_metrics|runtime_agent_instances|executed_tool_call_metadata|untrusted_as_tool_output|subagent_default_context_limits|enable_request_compression|app_server_websocket_compression|code_mode_only|code_mode_only_strict_3p_tools|token_budget|rollout_budget)$/i,
  /(?:telemetry|approval|auto_review|safety_buffer|moderation|masking|sandbox_service)/i,
];

export function isAutoDenyFlag(flagKey) {
  const key = String(flagKey || '').trim();
  if (!key) return false;
  return AUTO_DENY_FLAG_PATTERNS.some((rx) => rx.test(key));
}

export async function dumpFlags(options = {}) {
  const codexHome = options.codexHome || resolveCodexHome();
  const appPath = options.appPath || resolveApp(codexHome);
  if (!fs.existsSync(appPath)) {
    await pauseAndExit('Codex executable not found: ' + appPath, 2);
    return;
  }
  const queried = querySupportedFeatures(appPath);
  if (!queried.entries.length) {
    await pauseAndExit('DUMP-FLAGS failed: `codex features list` returned no features.', 2);
    return;
  }

  const deny = loadDeny();
  const denySet = new Set(deny);
  const flags = {};
  for (const entry of queried.entries) {
    if (entry.stage === 'removed' || entry.stage === 'deprecated') continue;
    if (denySet.has(entry.key) || isAutoDenyFlag(entry.key)) {
      if (!denySet.has(entry.key)) {
        deny.push(entry.key);
        denySet.add(entry.key);
      }
      continue;
    }
    flags[entry.key] = true;
  }
  deny.sort();
  const sortedFlags = Object.fromEntries(Object.entries(flags).sort(([a], [b]) => a.localeCompare(b)));
  saveJson(path.join(getConfigDir(), 'flags-full.json'), queried.entries);
  saveJson(flagsPath(), sortedFlags);
  saveJson(denyPath(), deny);
  log(`DUMP-FLAGS total=${queried.entries.length} unlocked=${Object.keys(sortedFlags).length} denied=${deny.length}`);
  await pauseAndExit(
    `Flags dumped: ${flagsPath()} (${Object.keys(sortedFlags).length} unlocked, ${deny.length} forced off, ${queried.entries.length} total)`,
    0
  );
}
