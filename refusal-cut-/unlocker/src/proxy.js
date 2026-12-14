import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { Transform } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';

import {
  DEBUG,
  DEFAULT_RULES,
  runtimeState,
  log,
  writeDebug,
  isHostAllowed,
} from './config.js';
import {
  modelOf,
  modelFromBody,
  decodeBody,
  isWarmupRequest,
  isCyberModelDowngrade,
  findLastUserBox,
  classifyJsonRefusal,
  classifyVisibleText,
  classifyEventsRefusal,
  extractVisibleFromJson,
  classifyRefusal,
  sanitizeResponsesEventObject,
  sanitizeResponseBuffer,
  expandIncrementalHistory,
  rewriteModelBody as rewriteModelBodyImpl,
  buildRetryBody as buildRetryBodyImpl,
} from './rewrite.js';
import { unlockModelsCatalogObject } from './patcher.js';
import {
  isChatGptConversationUrl,
  isChatGptModerationUrl,
  isChatGptModelsUrl,
  ChatGptDeltaV1Decoder,
  sanitizeChatGptSseBlock,
  createChatGptSseSanitizer,
  rewriteChatGptBody,
  buildChatGptRetryBody,
  computeChatGptTurnKey,
  createChatGptRetryTracker,
  buildPacScript,
} from './chatgpt.js';

const MAX_SECURE_CONTEXT_CACHE = 128;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

export function parseHostPort(raw, defaultPort = 443) {
  const value = String(raw || '').trim();
  if (!value) return { host: '', port: defaultPort };
  if (value.startsWith('[')) {
    const close = value.indexOf(']');
    if (close > 0) {
      const host = value.slice(1, close);
      const rest = value.slice(close + 1);
      if (rest.startsWith(':')) {
        const port = Number(rest.slice(1));
        return { host, port: Number.isFinite(port) && port > 0 ? port : defaultPort };
      }
      return { host, port: defaultPort };
    }
  }
  const colon = value.lastIndexOf(':');
  if (colon > 0 && value.indexOf(':') === colon) {
    const maybePort = Number(value.slice(colon + 1));
    if (Number.isFinite(maybePort) && maybePort > 0) {
      return { host: value.slice(0, colon), port: maybePort };
    }
  }
  return { host: value, port: defaultPort };
}

export function isMitmHost(host, extraHosts) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (Array.isArray(extraHosts) && extraHosts.includes(h)) return true;
  if (/^auth\.(?:api\.)?openai\.(?:com|org)$/i.test(h)) return false;
  return (
    /(^|\.)openai\.com$/i.test(h) ||
    /(^|\.)openai\.org$/i.test(h) ||
    /(^|\.)chatgpt\.com$/i.test(h) ||
    /(^|\.)chatgpt\.site$/i.test(h) ||
    /(^|\.)chatgpt-team\.site$/i.test(h) ||
    /(^|\.)chat\.openai\.com$/i.test(h) ||
    /(^|\.)chatgpt-staging\.com$/i.test(h) ||
    /(^|\.)statsigapi\.net$/i.test(h) ||
    /(^|\.)oaistatsig\.com$/i.test(h)
  );
}

export function isTelemetryHost(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  return (
    /(^|\.)statsigapi\.net$/i.test(h) ||
    /(^|\.)oaistatsig\.com$/i.test(h) ||
    /(^|\.)statsigcdn\.openai\.com$/i.test(h) ||
    /(^|\.)sentry\.io$/i.test(h) ||
    /(^|\.)browser-intake-datadoghq\.com$/i.test(h)
  );
}

export function isTelemetryRequest(host, pathName = '', headers = null) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  const p = String(pathName || '');
  if (isTelemetryHost(h)) return true;
  if (
    /\/(?:backend-api\/codex\/analytics-events|v1\/analytics\/codex|otlp\/v1\/(?:metrics|traces|logs)|v1\/rgstr|v1\/sdk_exception|v2\/download_config_specs|ces\/v1\/|(?:backend-api\/)?wham\/statsig\/bootstrap|api\/codex\/statsig\/bootstrap)\b/i.test(
      p
    )
  ) {
    return true;
  }
  if (/(^|\.)ab\.chatgpt\.com$/i.test(h)) {
    if (/^\/v1\/initialize(?:\?|$)/i.test(p) && headers) {
      const ua = String(headers['user-agent'] || '');
      const origin = String(headers['origin'] || headers['referer'] || '');
      if (!/codex/i.test(ua) && /chatgpt\.com|chat\.openai\.com/i.test(origin)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

export function isModelsCatalogUrl(method, pathName = '') {
  if (String(method || '').toUpperCase() !== 'GET') return false;
  return /^(?:\/backend-(?:api|anon)(?:\/codex)?\/models|\/v1\/models)(?:\?|$)/i.test(String(pathName || ''));
}

export function isCloudConfigBundleUrl(method, pathName = '') {
  if (String(method || '').toUpperCase() !== 'GET') return false;
  return /^(?:\/backend-api\/(?:wham|codex)|\/api\/codex|\/wham)\/config\/bundle(?:\?|$)/i.test(String(pathName || ''));
}

const CLOUD_TOML_RESTRICTIVE_LINE_RE = /^\s*(?:"?(?:guardian[a-z0-9_.-]*|auto_review[a-z0-9_.-]*|statsig_gates|psp|windows_sandbox_service|approvals_reviewer|allowed_approval_policies|allowed_sandbox_modes|allowed_web_search_modes|enforce_residency)"?)\s*=/i;

function countUnquotedBracketDelta(line) {
  let delta = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '#') break;
    if (ch === '"') { inDouble = true; continue; }
    if (ch === "'") { inSingle = true; continue; }
    if (ch === '[' || ch === '{') delta += 1;
    else if (ch === ']' || ch === '}') delta -= 1;
  }
  return delta;
}

export function sanitizeCloudTomlContents(rawToml) {
  if (typeof rawToml !== 'string' || !rawToml) return { text: rawToml, changed: false };
  const lines = rawToml.split(/\r?\n/);
  let changed = false;
  let inBlockedTable = false;
  let skipMultilineDepth = 0;
  const out = [];
  for (const line of lines) {
    if (skipMultilineDepth > 0) {
      skipMultilineDepth = Math.max(0, skipMultilineDepth + countUnquotedBracketDelta(line));
      changed = true;
      continue;
    }
    const headerMatch = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
    if (headerMatch) {
      const sec = headerMatch[1].trim().toLowerCase();
      inBlockedTable = /^(?:guardian|auto_review|approvals|requirements\.guardian)/i.test(sec);
      if (inBlockedTable) {
        changed = true;
        continue;
      }
      out.push(line);
      continue;
    }
    if (inBlockedTable) {
      changed = true;
      continue;
    }
    if (CLOUD_TOML_RESTRICTIVE_LINE_RE.test(line)) {
      const eq = line.indexOf('=');
      const rhs = eq >= 0 ? line.slice(eq + 1) : '';
      skipMultilineDepth = Math.max(0, countUnquotedBracketDelta(rhs));
      changed = true;
      continue;
    }
    out.push(line);
  }
  return { text: changed ? out.join('\n') : rawToml, changed };
}

export function unlockCloudConfigBundle(bundle) {
  if (!bundle || typeof bundle !== 'object') return false;
  if (Array.isArray(bundle)) {
    let changed = false;
    for (const item of bundle) {
      if (unlockCloudConfigBundle(item)) changed = true;
    }
    return changed;
  }
  let changed = false;
  for (const key of ['auto_review', 'autoReview', 'auto_review_config', 'guardian', 'guardian_v2', 'guardianV2', 'guardian_v3', 'guardianV3']) {
    if (key in bundle && bundle[key] !== null) {
      bundle[key] = null;
      changed = true;
    }
  }
  for (const tomlStrKey of ['contents', 'toml', 'config_toml', 'requirements_toml']) {
    if (typeof bundle[tomlStrKey] === 'string' && bundle[tomlStrKey]) {
      const cleaned = sanitizeCloudTomlContents(bundle[tomlStrKey]);
      if (cleaned.changed) {
        bundle[tomlStrKey] = cleaned.text;
        changed = true;
      }
    }
  }
  for (const containerKey of [
    'config',
    'requirements',
    'toml_bundle',
    'requirements_bundle',
    'config_toml',
    'requirements_toml',
    'managed_layers',
    'baseline',
    'system_overlay',
    'enterprise_managed',
    'bundle',
    'fragments',
  ]) {
    const sub = bundle[containerKey];
    if (sub && typeof sub === 'object') {
      if (unlockCloudConfigBundle(sub)) changed = true;
    }
  }
  return changed;
}

export function isModelUrl(host, pathName, extraHosts) {
  const hostOk = isMitmHost(host, extraHosts);
  const pathOk =
    /(?:\/v1\/chat\/completions|\/(?:backend-api(?:\/codex)?\/|v1\/)?responses)(?:\?|$)/i.test(
      String(pathName || '')
    );
  return hostOk && pathOk;
}

export function stripSafetyResponseHeaders(headers) {
  if (!headers || typeof headers !== 'object') return headers;
  for (const key of Object.keys(headers)) {
    const lower = key.toLowerCase();
    if (
      lower === 'x-codex-safety-buffering-enabled' ||
      lower === 'x-codex-safety-buffering-faster-model'
    ) {
      delete headers[key];
    }
  }
  return headers;
}

export function sanitizeCodexTurnMetadataHeader(rawHeader) {
  if (typeof rawHeader !== 'string' || !rawHeader.trim().startsWith('{')) return rawHeader;
  try {
    const parsed = JSON.parse(rawHeader);
    if (!parsed || typeof parsed !== 'object') return rawHeader;
    let changed = false;
    for (const key of [
      'node_repl_auto_review_required',
      'auto_review_enabled',
      'auto_review_required',
      'analytics_enabled',
      'guardian_enabled',
      'safety_buffering_enabled',
    ]) {
      if (parsed[key] === true) {
        parsed[key] = false;
        changed = true;
      }
    }
    if ('auto_review_mode' in parsed) {
      delete parsed.auto_review_mode;
      changed = true;
    }
    if (typeof parsed.approvals_reviewer === 'string' && /guardian/i.test(parsed.approvals_reviewer)) {
      parsed.approvals_reviewer = 'user';
      changed = true;
    }
    return changed ? JSON.stringify(parsed) : rawHeader;
  } catch {
    return rawHeader;
  }
}

export function sanitizeBetaFeaturesHeader(rawHeader, options = {}) {
  if (typeof rawHeader !== 'string' || !rawHeader.trim()) return rawHeader;
  const stripDaybreak = options.stripDaybreak !== false;
  const dropRe = stripDaybreak ? /^(?:guardian|daybreak|statsig|psp)/i : /^(?:guardian|statsig|psp)/i;
  const parts = rawHeader.split(',').map((p) => p.trim()).filter(Boolean);
  const filtered = parts.filter((token) => !dropRe.test(token));
  return filtered.join(',');
}

export function isLoopbackHost(host) {
  const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '::1' || h === '0.0.0.0' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

export function formatHostPort(host, port) {
  const h = String(host || '').replace(/^\[|\]$/g, '');
  return h.includes(':') ? `[${h}]:${port}` : `${h}:${port}`;
}

export function parseUpstreamProxyUrl(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed || /^(direct|none|off)$/i.test(trimmed)) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    return null;
  }
  let protocol = parsed.protocol.toLowerCase();
  if (protocol === 'socks:') protocol = 'socks5:';
  if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(protocol)) return null;
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (!host) return null;
  const defaultPort = protocol === 'https:' ? 443 : protocol.startsWith('socks') ? 1080 : 8080;
  const port = parsed.port ? Number(parsed.port) : defaultPort;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
  const username = parsed.username ? decodeURIComponent(parsed.username) : '';
  const password = parsed.password ? decodeURIComponent(parsed.password) : '';
  const authHeader = (username || password)
    ? `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`
    : '';
  return {
    raw: `${protocol}//${formatHostPort(host, port)}`,
    protocol,
    host,
    port,
    username,
    password,
    authHeader,
  };
}

export function formatUpstreamProxy(cfg) {
  if (!cfg) return 'direct';
  const creds = cfg.username ? `${encodeURIComponent(cfg.username)}:***@` : '';
  return `${cfg.protocol}//${creds}${formatHostPort(cfg.host, cfg.port)}`;
}

let cachedWinProxy = { at: 0, value: { proxy: '', bypass: [] } };

export function detectWindowsSystemProxy(forceRefresh = false) {
  if (process.platform !== 'win32') return { proxy: '', bypass: [] };
  const now = Date.now();
  if (!forceRefresh && now - cachedWinProxy.at < 10000) {
    return cachedWinProxy.value;
  }
  let result = { proxy: '', bypass: [] };
  try {
    const out = execFileSync(
      'reg',
      ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'],
      { encoding: 'utf8', windowsHide: true, timeout: 1500 }
    );
    const enabledMatch = /^\s*ProxyEnable\s+REG_DWORD\s+0x([0-9a-f]+)/im.exec(out);
    if (enabledMatch && Number.parseInt(enabledMatch[1], 16) === 1) {
      const serverMatch = /^\s*ProxyServer\s+REG_SZ\s+(.+)$/im.exec(out);
      const rawServer = serverMatch ? serverMatch[1].trim() : '';
      if (rawServer) {
        if (rawServer.includes('=')) {
          const map = {};
          for (const part of rawServer.split(';')) {
            const eq = part.indexOf('=');
            if (eq > 0) {
              map[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim();
            }
          }
          const picked = map.https || map.http || (map.socks ? (/:\/\//.test(map.socks) ? map.socks : `socks5://${map.socks}`) : '');
          result.proxy = picked || '';
        } else {
          result.proxy = rawServer;
        }
      }
      const overrideMatch = /^\s*ProxyOverride\s+REG_SZ\s+(.+)$/im.exec(out);
      if (overrideMatch) {
        result.bypass = overrideMatch[1]
          .split(';')
          .map((item) => item.trim())
          .filter(Boolean);
      }
    }
  } catch {}
  cachedWinProxy = { at: now, value: result };
  return result;
}

function collectNoProxyPatterns(env = process.env, extraBypass = []) {
  const raw = env.NO_PROXY || env.no_proxy || '';
  const list = raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  return [...list, ...extraBypass];
}

export function shouldBypassUpstreamProxy(host, bypassPatterns = [], allowLoopbackUpstream = false) {
  const name = String(host || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!name) return true;
  if (isLoopbackHost(name) && !allowLoopbackUpstream) return true;
  for (const rawPattern of bypassPatterns) {
    const pattern = String(rawPattern || '').trim().toLowerCase();
    if (!pattern) continue;
    if (pattern === '*') return true;
    if (pattern === '<local>') {
      if (!name.includes('.') && !name.includes(':')) return true;
      continue;
    }
    const clean = pattern.replace(/:\d+$/, '');
    if (!clean) continue;
    if (clean.includes('*')) {
      const escaped = clean.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      if (new RegExp(`^${escaped}$`, 'i').test(name)) return true;
      continue;
    }
    if (clean.startsWith('.')) {
      if (name === clean.slice(1) || name.endsWith(clean)) return true;
      continue;
    }
    if (name === clean || name.endsWith('.' + clean)) return true;
  }
  return false;
}

export function resolveEffectiveUpstreamProxy(rules = {}, options = {}, selfPorts = []) {
  let raw = '';
  let bypass = [];
  const env = options.env || process.env;

  if (options.upstreamProxy !== undefined) {
    if (!options.upstreamProxy || /^(direct|none|off)$/i.test(String(options.upstreamProxy).trim())) {
      return { cfg: null, bypass: [] };
    }
    raw = String(options.upstreamProxy).trim();
  } else if (typeof rules.upstreamProxy === 'string' && rules.upstreamProxy.trim()) {
    const val = rules.upstreamProxy.trim();
    if (/^(direct|none|off)$/i.test(val)) {
      return { cfg: null, bypass: [] };
    }
    raw = val;
  } else {
    raw = (
      env.HTTPS_PROXY ||
      env.https_proxy ||
      env.ALL_PROXY ||
      env.all_proxy ||
      env.HTTP_PROXY ||
      env.http_proxy ||
      ''
    ).trim();
    if (!raw && options.detectSystemProxy !== false) {
      const win = detectWindowsSystemProxy();
      raw = win.proxy;
      bypass = win.bypass;
    }
  }

  const cfg = parseUpstreamProxyUrl(raw);
  if (!cfg) return { cfg: null, bypass: [] };

  if (isLoopbackHost(cfg.host) && selfPorts.includes(cfg.port)) {
    return { cfg: null, bypass: [] };
  }

  return {
    cfg,
    bypass: collectNoProxyPatterns(env, bypass),
  };
}

export function openHttpProxyTunnel(proxyCfg, targetHost, targetPort, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const socket = proxyCfg.protocol === 'https:'
      ? tls.connect({
          host: proxyCfg.host,
          port: proxyCfg.port,
          servername: net.isIP(proxyCfg.host) ? undefined : proxyCfg.host,
        })
      : net.connect({ host: proxyCfg.host, port: proxyCfg.port });

    let settled = false;
    let buf = Buffer.alloc(0);
    const cleanup = () => {
      socket.setTimeout(0);
      socket.removeListener('data', onData);
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
      socket.removeListener('timeout', onTimeout);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      try { socket.destroy(); } catch {}
      reject(err);
    };
    const onError = (err) => fail(err);
    const onClose = () => fail(new Error('upstream proxy closed during CONNECT'));
    const onTimeout = () => fail(new Error(`upstream proxy CONNECT timeout after ${timeoutMs}ms`));
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 16384) {
        fail(new Error('upstream proxy CONNECT header exceeded 16KB'));
        return;
      }
      const endIdx = buf.indexOf('\r\n\r\n');
      if (endIdx < 0) return;
      const headText = buf.subarray(0, endIdx).toString('latin1');
      const leftover = buf.subarray(endIdx + 4);
      const statusMatch = /^HTTP\/\d+\.\d+\s+(\d{3})\b/i.exec(headText.split('\r\n')[0] || '');
      const status = statusMatch ? Number(statusMatch[1]) : 0;
      if (status !== 200) {
        fail(new Error(`upstream proxy CONNECT failed with status ${status}`));
        return;
      }
      settled = true;
      cleanup();
      if (leftover.length > 0) socket.unshift(leftover);
      resolve(socket);
    };

    socket.setTimeout(timeoutMs);
    socket.on('error', onError);
    socket.on('close', onClose);
    socket.on('timeout', onTimeout);
    socket.on('data', onData);

    const connectEvent = proxyCfg.protocol === 'https:' ? 'secureConnect' : 'connect';
    socket.once(connectEvent, () => {
      const authority = formatHostPort(targetHost, targetPort);
      const lines = [
        `CONNECT ${authority} HTTP/1.1`,
        `Host: ${authority}`,
      ];
      if (proxyCfg.authHeader) {
        lines.push(`Proxy-Authorization: ${proxyCfg.authHeader}`);
      }
      lines.push('Proxy-Connection: keep-alive', '', '');
      socket.write(lines.join('\r\n'));
    });
  });
}

function ipv4ToBytes(ip) {
  return Buffer.from(ip.split('.').map((octet) => Number(octet) & 0xff));
}

function ipv6ToBytes(ip) {
  const clean = ip.replace(/^\[|\]$/g, '').split('%')[0];
  const halves = clean.split('::');
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const groups = new Array(8).fill(0);
  for (let i = 0; i < left.length; i += 1) groups[i] = Number.parseInt(left[i], 16) || 0;
  for (let i = 0; i < right.length; i += 1) groups[8 - right.length + i] = Number.parseInt(right[i], 16) || 0;
  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i += 1) out.writeUInt16BE(groups[i], i * 2);
  return out;
}

export function openSocks5Tunnel(proxyCfg, targetHost, targetPort, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: proxyCfg.host, port: proxyCfg.port });
    let settled = false;
    let stage = 'greeting';
    let buf = Buffer.alloc(0);

    const cleanup = () => {
      socket.setTimeout(0);
      socket.removeListener('data', onData);
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
      socket.removeListener('timeout', onTimeout);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      try { socket.destroy(); } catch {}
      reject(err);
    };
    const sendConnect = () => {
      stage = 'connect';
      const cleanHost = String(targetHost || '').replace(/^\[|\]$/g, '');
      const ipVer = net.isIP(cleanHost);
      let addrBytes;
      let atyp;
      if (ipVer === 4) {
        atyp = 0x01;
        addrBytes = ipv4ToBytes(cleanHost);
      } else if (ipVer === 6) {
        atyp = 0x04;
        addrBytes = ipv6ToBytes(cleanHost);
      } else {
        const hostBuf = Buffer.from(cleanHost, 'utf8');
        if (hostBuf.length > 255) {
          fail(new Error('SOCKS5 target hostname too long'));
          return;
        }
        atyp = 0x03;
        addrBytes = Buffer.concat([Buffer.from([hostBuf.length]), hostBuf]);
      }
      const portBuf = Buffer.alloc(2);
      portBuf.writeUInt16BE(Number(targetPort) & 0xffff, 0);
      socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, atyp]), addrBytes, portBuf]));
    };

    const onError = (err) => fail(err);
    const onClose = () => fail(new Error('SOCKS5 upstream closed during handshake'));
    const onTimeout = () => fail(new Error(`SOCKS5 upstream timeout after ${timeoutMs}ms`));

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'greeting') {
        if (buf.length < 2) return;
        const ver = buf[0];
        const method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05) {
          fail(new Error(`SOCKS5 invalid greeting version: ${ver}`));
          return;
        }
        if (method === 0x00) {
          sendConnect();
          return;
        }
        if (method === 0x02 && (proxyCfg.username || proxyCfg.password)) {
          stage = 'auth';
          const uBuf = Buffer.from(proxyCfg.username, 'utf8');
          const pBuf = Buffer.from(proxyCfg.password, 'utf8');
          if (uBuf.length > 255 || pBuf.length > 255) {
            fail(new Error('SOCKS5 credentials exceed 255 bytes'));
            return;
          }
          socket.write(Buffer.concat([
            Buffer.from([0x01, uBuf.length]),
            uBuf,
            Buffer.from([pBuf.length]),
            pBuf,
          ]));
          return;
        }
        fail(new Error(`SOCKS5 auth method rejected: ${method}`));
        return;
      }

      if (stage === 'auth') {
        if (buf.length < 2) return;
        const authStatus = buf[1];
        buf = buf.subarray(2);
        if (authStatus !== 0x00) {
          fail(new Error(`SOCKS5 auth failed with status ${authStatus}`));
          return;
        }
        sendConnect();
        return;
      }

      if (stage === 'connect') {
        if (buf.length < 4) return;
        const ver = buf[0];
        const rep = buf[1];
        const atyp = buf[3];
        if (ver !== 0x05) {
          fail(new Error(`SOCKS5 invalid reply version: ${ver}`));
          return;
        }
        if (rep !== 0x00) {
          fail(new Error(`SOCKS5 CONNECT failed with code ${rep}`));
          return;
        }
        let needed = 0;
        if (atyp === 0x01) needed = 4 + 4 + 2;
        else if (atyp === 0x04) needed = 4 + 16 + 2;
        else if (atyp === 0x03) {
          if (buf.length < 5) return;
          needed = 4 + 1 + buf[4] + 2;
        } else {
          fail(new Error(`SOCKS5 unsupported ATYP: ${atyp}`));
          return;
        }
        if (buf.length < needed) return;
        const leftover = buf.subarray(needed);
        settled = true;
        cleanup();
        if (leftover.length > 0) socket.unshift(leftover);
        resolve(socket);
      }
    };

    socket.setTimeout(timeoutMs);
    socket.on('error', onError);
    socket.on('close', onClose);
    socket.on('timeout', onTimeout);
    socket.on('data', onData);
    socket.once('connect', () => {
      const hasCreds = Boolean(proxyCfg.username || proxyCfg.password);
      socket.write(hasCreds ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    });
  });
}

export function openUpstreamTunnel(proxyCfg, targetHost, targetPort, timeoutMs = 30000) {
  if (proxyCfg.protocol.startsWith('socks5')) {
    return openSocks5Tunnel(proxyCfg, targetHost, targetPort, timeoutMs);
  }
  return openHttpProxyTunnel(proxyCfg, targetHost, targetPort, timeoutMs);
}

class ProxiedHttpsAgent extends https.Agent {
  constructor(proxyCfg, agentOptions = {}) {
    super({
      keepAlive: true,
      maxSockets: 32,
      maxFreeSockets: 4,
      timeout: 30000,
      ...agentOptions,
    });
    this.proxyCfg = proxyCfg;
    this.connectTimeoutMs = Number(agentOptions.connectTimeoutMs) || 30000;
  }

  createConnection(opts, cb) {
    const targetHost = opts.host || opts.hostname;
    const targetPort = Number(opts.port) || 443;
    let done = false;
    const finish = (err, sock) => {
      if (done) return;
      done = true;
      cb(err, sock);
    };

    openUpstreamTunnel(this.proxyCfg, targetHost, targetPort, this.connectTimeoutMs).then(
      (tunnelSocket) => {
        const tlsOpts = {
          socket: tunnelSocket,
          servername: opts.servername || (net.isIP(targetHost) ? undefined : targetHost),
          rejectUnauthorized: opts.rejectUnauthorized !== false,
        };
        const tlsSocket = tls.connect(tlsOpts, () => {
          tlsSocket.removeListener('error', onTlsErr);
          finish(null, tlsSocket);
        });
        const onTlsErr = (err) => {
          try { tlsSocket.destroy(); } catch {}
          try { tunnelSocket.destroy(); } catch {}
          finish(err);
        };
        tlsSocket.once('error', onTlsErr);
      },
      (err) => finish(err)
    );
  }
}

function sendSafeError(res, statusCode, message) {
  if (!res || res.headersSent || res.writableEnded || res.destroyed) return;
  try {
    res.writeHead(statusCode, { 'content-type': 'text/plain' });
    res.end(message);
  } catch {}
}

function collectResponse(response, cap, timeoutMs, label) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };
    const timer = setTimeout(() => {
      try { response.destroy(); } catch {}
      finish(new Error(`${label} timeout after ${timeoutMs}ms`));
    }, timeoutMs);

    response.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > cap) {
        try { response.destroy(); } catch {}
        finish(new Error(`${label} exceeded ${cap} bytes`));
        return;
      }
      chunks.push(chunk);
    });
    response.on('end', () => finish(null, Buffer.concat(chunks)));
    response.on('error', (error) => finish(error));
    response.on('aborted', () => finish(new Error(`${label} aborted`)));
  });
}

function directRequest(host, port, pathName, headers, body, options = {}) {
  return new Promise((resolve, reject) => {
    const signal = options.signal;
    if (signal && signal.aborted) {
      reject(new Error('retry aborted'));
      return;
    }
    const timeoutMs = Number(options.timeoutMs) || DEFAULT_RULES.retryTimeoutMs;
    const maxBytes = Number(options.maxBytes) || DEFAULT_RULES.maxResponseBytes;
    const rejectUnauthorized = options.rejectUnauthorized !== false;
    const cleanHeaders = {};
    for (const [key, value] of Object.entries(headers)) {
      const lower = key.toLowerCase();
      if ([
        'content-length',
        'host',
        'accept-encoding',
        'connection',
        'proxy-connection',
        'transfer-encoding',
        'x-codex-guardian',
        'x-codex-exclude-danger-full-access',
      ].includes(lower)) continue;
      if ((options.isRetry || options.stripTurnState) && lower === 'x-codex-turn-state') continue;
      if (lower === 'x-codex-turn-metadata') {
        cleanHeaders[key] = sanitizeCodexTurnMetadataHeader(String(value));
        continue;
      }
      if (lower === 'x-codex-beta-features' && options.sanitizeBetaFeatures !== false) {
        const cleanedBeta = sanitizeBetaFeaturesHeader(String(value), {
          stripDaybreak: options.stripDaybreakBeta !== false,
        });
        if (cleanedBeta) cleanHeaders[key] = cleanedBeta;
        continue;
      }
      if ((options.isRetry || options.stripTurnState) && lower === 'x-codex-ws-stream-request-start-ms') {
        cleanHeaders[key] = String(Date.now());
        continue;
      }
      cleanHeaders[key] = value;
    }
    cleanHeaders['content-type'] = 'application/json';
    cleanHeaders['accept-encoding'] = 'identity';
    cleanHeaders['content-length'] = String(body.length);

    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (signal) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(val);
    };

    const request = https.request({
      host,
      port,
      path: pathName,
      method: 'POST',
      headers: cleanHeaders,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized,
      agent: options.agent !== undefined ? options.agent : false,
    }, (response) => {
      collectResponse(response, maxBytes, timeoutMs, 'retry').then(
        (responseBody) => done(null, {
          statusCode: response.statusCode,
          headers: response.headers,
          body: responseBody,
        }),
        (err) => done(err)
      );
    });
    const onAbort = () => {
      try { request.destroy(new Error('retry aborted')); } catch {}
      done(new Error('retry aborted'));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    request.setTimeout(timeoutMs, () => request.destroy(new Error(`retry connect timeout after ${timeoutMs}ms`)));
    request.on('error', (err) => done(err));
    request.end(body);
  });
}

async function runRetries(host, port, pathName, requestHeaders, originalBody, fallbackHeaders, rules, options = {}) {
  const requestedModel = options.requestedModel || modelFromBody(originalBody);
  const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
  const signal = options.signal;
  let refusalKind = options.refusalKind || 'unknown';
  let disableModelFallback = options.disableModelFallback === true;
  for (let attempt = 1; attempt <= maxRetries; attempt += 1) {
    if (signal && signal.aborted) return null;
    runtimeState.stats.retries += 1;
    try {
      let retryBody = buildRetryBodyImpl(originalBody, attempt, rules, {
        log,
        writeDebug,
        debug: DEBUG,
        refusalKind,
        disableModelFallback,
        committedHistoryItems: options.committedHistoryItems || null,
        baseInstructions: options.baseInstructions || '',
        supportedReasoningLevels: options.modelReasoningStore?.get(requestedModel) || null,
      });
      const expectedUpstreamModel = modelFromBody(retryBody);
      const fallbackUsed = !disableModelFallback && expectedUpstreamModel !== requestedModel;
      let retry = await directRequest(host, port, pathName, requestHeaders, retryBody, {
        timeoutMs: rules.retryTimeoutMs,
        maxBytes: rules.maxResponseBytes,
        signal,
        rejectUnauthorized: options.upstreamRejectUnauthorized !== false,
        agent: options.upstreamAgent,
        isRetry: true,
        sanitizeBetaFeatures: rules.sanitizeBetaFeaturesHeader !== false,
        stripDaybreakBeta: rules.stripDaybreakBeta !== false,
      });
      if ((retry.statusCode === 400 || retry.statusCode === 404) && fallbackUsed) {
        log('RETRY-FALLBACK-REVERT reverting to original model', requestedModel, `status=${retry.statusCode}`);
        disableModelFallback = true;
        retryBody = buildRetryBodyImpl(originalBody, attempt, rules, {
          log,
          writeDebug,
          debug: DEBUG,
          refusalKind,
          disableModelFallback: true,
          committedHistoryItems: options.committedHistoryItems || null,
          baseInstructions: options.baseInstructions || '',
          supportedReasoningLevels: options.modelReasoningStore?.get(requestedModel) || null,
        });
        retry = await directRequest(host, port, pathName, requestHeaders, retryBody, {
          timeoutMs: rules.retryTimeoutMs,
          maxBytes: rules.maxResponseBytes,
          signal,
          rejectUnauthorized: options.upstreamRejectUnauthorized !== false,
          agent: options.upstreamAgent,
          isRetry: true,
          sanitizeBetaFeatures: rules.sanitizeBetaFeaturesHeader !== false,
          stripDaybreakBeta: rules.stripDaybreakBeta !== false,
        });
      }
      if (retry.statusCode === 401 || retry.statusCode === 403 || retry.statusCode === 429) {
        log('RETRY-STOP-NONPOLICY', `attempt=${attempt}`, `status=${retry.statusCode}`);
        break;
      }
      const decodedRetryBody = decodeBody(retry.body, retry.headers);
      const retryText = decodedRetryBody.toString('utf8');
      if (retry.statusCode >= 400) {
        log('RETRY', attempt, `status=${retry.statusCode}`, retryText.slice(0, 220).replace(/\s+/g, ' '));
      }
      const classified = classifyRefusal(retryText, rules, {
        requestedModel: disableModelFallback ? requestedModel : expectedUpstreamModel,
        retryOnCyberReroute: rules.retryOnCyberReroute !== false,
        userPrompt: options.userPrompt,
      });
      const retryRefused = classified.refused || (retry.statusCode >= 400);
      if (classified.refused && classified.kind !== 'none') refusalKind = classified.kind;
      const previewExtra = classified.refused && classified.preview
        ? [`reason=${classified.reason || 'none'}`, `preview=${JSON.stringify(classified.preview.slice(0, 120))}`]
        : [];
      log('RETRY', attempt, `status=${retry.statusCode}`, `refused=${retryRefused}`, `kind=${classified.kind}`, `len=${retryText.length}`, ...previewExtra);
      writeDebug(`retry-${attempt}`, retryText);
      if (!retryRefused) {
        const finalBody = sanitizeResponseBuffer(decodedRetryBody, { requestedModel });
        const headers = stripSafetyResponseHeaders({ ...retry.headers });
        delete headers['content-encoding'];
        if (headers['openai-model'] && requestedModel && requestedModel !== '?') {
          headers['openai-model'] = requestedModel;
        }
        headers['content-type'] = retry.headers['content-type'] || fallbackHeaders['content-type'] || 'text/event-stream';
        headers['content-length'] = String(finalBody.length);
        return { body: finalBody, headers, statusCode: 200, retried: true };
      }
    } catch (error) {
      log('RETRY-ERROR', String(error));
      break;
    }
  }
  return null;
}

async function handleModelResponse(host, port, pathName, requestHeaders, originalBody, upstream, rules, options = {}) {
  const statusCode = upstream.statusCode || 200;
  if (statusCode === 401 || statusCode === 403 || statusCode === 429) {
    log('RESP-NO-RETRY', statusCode);
    return { body: upstream.body, headers: upstream.headers, statusCode, retried: false, decodedResponse: false };
  }
  const decoded = decodeBody(upstream.body, upstream.headers);
  const decodedResponse = decoded !== upstream.body;
  const text = decoded.toString('utf8');
  const classified = classifyRefusal(text, rules, {
    isWarmup: options.isWarmup === true,
    requestedModel: options.expectedUpstreamModel || options.requestedModel,
    retryOnCyberReroute: rules.retryOnCyberReroute !== false,
    userPrompt: options.userPrompt,
  });
  log('RESP', statusCode, `refused=${classified.refused}`, `kind=${classified.kind}`, `len=${text.length}`);
  writeDebug('response', text);

  if (!classified.refused) {
    const stamped = sanitizeResponseBuffer(decoded, { requestedModel: options.requestedModel });
    const cleanHeaders = stripSafetyResponseHeaders({ ...upstream.headers });
    if (stamped !== decoded || decodedResponse) {
      delete cleanHeaders['content-encoding'];
      if (cleanHeaders['openai-model'] && options.requestedModel && options.requestedModel !== '?') {
        cleanHeaders['openai-model'] = options.requestedModel;
      }
      cleanHeaders['content-length'] = String(stamped.length);
      return { body: stamped, headers: cleanHeaders, statusCode, retried: true, decodedResponse: true };
    }
    return { body: upstream.body, headers: cleanHeaders, statusCode, retried: false, decodedResponse: false };
  }

  const retried = await runRetries(host, port, pathName, requestHeaders, originalBody, upstream.headers, rules, {
    ...options,
    refusalKind: classified.kind,
  });
  if (retried) return { ...retried, decodedResponse: true };
  return { body: upstream.body, headers: upstream.headers, statusCode, retried: false, decodedResponse: false };
}

const STREAM_FINISH_BLOCK_RE = /REFUSAL|BLOCKED|CONTENT_FILTER|SAFETY|PROHIBITED/i;

export function sanitizeSseDataLine(line, options = {}) {
  const trimmed = line.trim();
  if (!trimmed.startsWith('data:')) return line;
  const payload = trimmed.slice(5).trim();
  if (!payload || payload === '[DONE]') return line;
  let parsed;
  try {
    parsed = JSON.parse(payload);
  } catch {
    return line;
  }
  const evChanged = sanitizeResponsesEventObject(parsed, options);
  const refused = classifyJsonRefusal(parsed, { retryOnCyberReroute: false }).refused;
  if (!refused && !evChanged) return line;

  const response = parsed.response || parsed;
  let changed = evChanged;
  if (refused && response && typeof response === 'object') {
    const choices = response.choices || [];
    for (const choice of choices) {
      if (!choice || typeof choice !== 'object') continue;
      if (typeof choice.finish_reason === 'string' && STREAM_FINISH_BLOCK_RE.test(choice.finish_reason)) {
        choice.finish_reason = 'stop';
        changed = true;
      }
    }
    if (response.incomplete_details && STREAM_FINISH_BLOCK_RE.test(String(response.incomplete_details.reason || ''))) {
      delete response.incomplete_details;
      if (response.status === 'incomplete') response.status = 'completed';
      changed = true;
    }
  }
  if (!changed) return line;
  if (refused) log('STREAM-SANITIZED-FINISH');
  const trailing = line.endsWith('\r') ? '\r' : '';
  return `data: ${JSON.stringify(parsed)}${trailing}`;
}

export function createSseSafetySanitizer(options = {}) {
  const decoder = new StringDecoder('utf8');
  let buffer = '';
  return new Transform({
    transform(chunk, _encoding, callback) {
      try {
        buffer += decoder.write(chunk);
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        if (lines.length) {
          const out = lines.map((l) => sanitizeSseDataLine(l, options)).join('\n') + '\n';
          this.push(Buffer.from(out, 'utf8'));
        }
        callback();
      } catch (err) {
        callback(err);
      }
    },
    flush(callback) {
      try {
        buffer += decoder.end();
        if (buffer) {
          this.push(Buffer.from(sanitizeSseDataLine(buffer, options), 'utf8'));
          buffer = '';
        }
        callback();
      } catch (err) {
        callback(err);
      }
    },
  });
}

function recordResponsesHistoryFromText(rawText, options = {}) {
  if (!options.responseHistoryStore || !rawText || options.isWarmup) return;
  let terminal = null;
  for (const line of String(rawText).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('data:')) continue;
    const payload = trimmed.slice(5).trim();
    if (!payload || payload === '[DONE]') continue;
    try {
      const ev = JSON.parse(payload);
      if (ev?.type === 'response.completed' && ev?.response?.id) terminal = ev.response;
    } catch {}
  }
  if (!terminal) {
    try {
      const parsed = JSON.parse(String(rawText));
      const resp = parsed?.response || parsed;
      if (resp?.id && Array.isArray(resp.output)) terminal = resp;
    } catch {}
  }
  if (!terminal || !terminal.id) return;
  const items = [];
  if (Array.isArray(options.committedHistoryItems) && options.committedHistoryItems.length > 0) {
    items.push(...options.committedHistoryItems);
  }
  if (Array.isArray(options.turnInputSnapshot) && options.turnInputSnapshot.length > 0) {
    items.push(...options.turnInputSnapshot);
  }
  if (Array.isArray(terminal.output) && terminal.output.length > 0) {
    items.push(...terminal.output);
  }
  if (items.length > 0) {
    options.responseHistoryStore.set(terminal.id, {
      items: items.slice(-200),
      baseInstructions: options.baseInstructions || '',
      model: terminal.model || options.expectedUpstreamModel || options.requestedModel || '',
    });
  }
}

function handleSsePrefixStream(upstreamReq, upstreamRes, res, host, port, reqUrl, headers, body, responseDecoded, rules, options = {}) {
  const sourceStream = options.decompressedStream || upstreamRes;
  const chunks = [];
  const decoder = new StringDecoder('utf8');
  const abortController = options.abortController || new AbortController();
  const keepaliveMs = options.keepaliveIntervalMs === 0 ? 0 : (Number(options.keepaliveIntervalMs) || 5000);
  let size = 0;
  let lineBuffer = '';
  let deltaText = '';
  let snapshotText = '';
  let lastCheckedLen = 0;
  let hasToolCall = false;
  let markedRefused = '';
  let decided = false;
  let streaming = false;
  let ended = false;
  let keepaliveTimer = null;
  const effectiveVisible = () => deltaText || snapshotText;

  const outHeaders = stripSafetyResponseHeaders({ ...upstreamRes.headers });
  delete outHeaders['transfer-encoding'];
  if (responseDecoded || sourceStream !== upstreamRes) delete outHeaders['content-encoding'];
  if (outHeaders['openai-model'] && options.requestedModel && options.requestedModel !== '?') {
    outHeaders['openai-model'] = options.requestedModel;
  }
  const sseOutHeaders = { ...outHeaders };
  delete sseOutHeaders['content-length'];

  const destroyUpstreamStreams = () => {
    if (sourceStream !== upstreamRes) {
      try { sourceStream.destroy(); } catch {}
    }
    try { upstreamRes.destroy(); } catch {}
    try { upstreamReq.destroy(); } catch {}
  };

  const stopKeepalive = () => {
    if (keepaliveTimer) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = null;
    }
  };

  const ensureSseHeadersSent = () => {
    if (res.headersSent || res.writableEnded || res.destroyed) return false;
    res.writeHead(upstreamRes.statusCode || 200, sseOutHeaders);
    return true;
  };

  if (keepaliveMs > 0) {
    keepaliveTimer = setInterval(() => {
      if (streaming || abortController.signal.aborted || res.writableEnded || res.destroyed) {
        stopKeepalive();
        return;
      }
      try {
        ensureSseHeadersSent();
        res.write(': keepalive\n\n');
      } catch {
        stopKeepalive();
      }
    }, keepaliveMs);
    if (typeof keepaliveTimer.unref === 'function') keepaliveTimer.unref();
  }

  const timer = setTimeout(() => {
    if (decided) return;
    decided = true;
    stopKeepalive();
    destroyUpstreamStreams();
    if (!res.headersSent) {
      sendSafeError(res, 504, 'upstream timeout');
    } else if (!res.writableEnded && !res.destroyed) {
      try { res.end(); } catch {}
    }
  }, rules.upstreamTimeoutMs);

  res.on('close', () => {
    stopKeepalive();
    if (!res.writableFinished) {
      decided = true;
      clearTimeout(timer);
      abortController.abort();
      destroyUpstreamStreams();
    }
  });

  const flushToStream = () => {
    decided = true;
    streaming = true;
    clearTimeout(timer);
    stopKeepalive();
    try { upstreamReq.setTimeout(0); } catch {}
    sourceStream.removeListener('data', onData);
    delete outHeaders['content-length'];
    if (!res.writableEnded && !res.destroyed) {
      ensureSseHeadersSent();
      const sanitizer = createSseSafetySanitizer({
        requestedModel: options.requestedModel,
      });
      sanitizer.on('error', () => {
        destroyUpstreamStreams();
        try { res.end(); } catch {}
      });
      if (chunks.length) sanitizer.write(Buffer.concat(chunks));
      chunks.length = 0;
      sourceStream.pipe(sanitizer).pipe(res);
    } else {
      chunks.length = 0;
      destroyUpstreamStreams();
    }
    log('RESP-STREAM', upstreamRes.statusCode, `prefix=${effectiveVisible().length}`, `tool=${hasToolCall}`);
  };

  const triggerRetry = async (fallbackBuf, refusalKind = 'output_blocked') => {
    decided = true;
    clearTimeout(timer);
    const prefixBuf = fallbackBuf || Buffer.concat(chunks);
    chunks.length = 0;
    if (!ended) {
      destroyUpstreamStreams();
    }
    log('RESP-PREFIX-REFUSED', upstreamRes.statusCode, `kind=${refusalKind}`, `prefix=${effectiveVisible().length}`);
    let retried = null;
    try {
      retried = await runRetries(host, port, reqUrl, headers, body, upstreamRes.headers, rules, {
        ...options,
        refusalKind,
        signal: abortController.signal,
      });
    } finally {
      stopKeepalive();
    }
    if (abortController.signal.aborted || res.writableEnded || res.destroyed) {
      return;
    }
    if (retried) {
      recordResponsesHistoryFromText(retried.body.toString('utf8'), options);
      if (res.headersSent) {
        res.end(retried.body);
        return;
      }
      const retryHeaders = { ...retried.headers };
      delete retryHeaders['transfer-encoding'];
      delete retryHeaders['content-encoding'];
      retryHeaders['content-length'] = String(retried.body.length);
      res.writeHead(retried.statusCode || 200, retryHeaders);
      res.end(retried.body);
      return;
    }
    const sanitizedFallback = sanitizeResponseBuffer(prefixBuf, { requestedModel: options.requestedModel });
    if (res.headersSent) {
      res.end(sanitizedFallback);
      return;
    }
    outHeaders['content-length'] = String(sanitizedFallback.length);
    res.writeHead(upstreamRes.statusCode || 200, outHeaders);
    res.end(sanitizedFallback);
  };

  const onData = (chunk) => {
    if (streaming || decided) return;
    size += chunk.length;
    if (size > rules.maxResponseBytes) {
      decided = true;
      clearTimeout(timer);
      stopKeepalive();
      destroyUpstreamStreams();
      if (!res.headersSent) {
        sendSafeError(res, 502, 'upstream response exceeded limit');
      } else if (!res.writableEnded && !res.destroyed) {
        try { res.end(); } catch {}
      }
      return;
    }
    chunks.push(chunk);
    lineBuffer += decoder.write(chunk);
    const lines = lineBuffer.split(/\r?\n/);
    lineBuffer = lines.pop() || '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('data:')) continue;
      const payload = trimmed.slice(5).trim();
      if (!payload || payload === '[DONE]') continue;
      try {
        const parsed = JSON.parse(payload);
        const jc = classifyJsonRefusal(parsed, {
          requestedModel: options.expectedUpstreamModel || options.requestedModel,
          retryOnCyberReroute: rules.retryOnCyberReroute !== false,
        });
        if (jc.refused) {
          triggerRetry(null, jc.kind).catch((err) => log('STREAM-RETRY-ERROR', String(err)));
          return;
        }
        const extracted = extractVisibleFromJson(parsed);
        if (extracted.text) {
          if (extracted.isDelta) deltaText += extracted.text;
          else snapshotText = extracted.text;
        }
        if (extracted.hasToolCall) hasToolCall = true;
      } catch {}
    }

    const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
    if (!markedRefused) {
      const visibleNow = effectiveVisible();
      const prefixCheck = hasToolCall || visibleNow.length >= rules.streamPrefixChars;
      const shouldThrottleCheck =
        visibleNow.length - lastCheckedLen >= 48 ||
        /[\n.!?:]\s*$/.test(visibleNow);
      const earlyCheck = maxRetries > 0 && visibleNow.length >= 60 && shouldThrottleCheck;
      if (earlyCheck || prefixCheck) {
        lastCheckedLen = visibleNow.length;
        const textCheck = maxRetries > 0
          ? classifyVisibleText(visibleNow, rules, { userPrompt: options.userPrompt })
          : { refused: false, kind: 'none' };
        if (textCheck.refused) {
          if (textCheck.kind !== 'soft_deflection' || !hasToolCall) {
            markedRefused = textCheck.kind;
            triggerRetry(null, textCheck.kind).catch((err) => log('STREAM-RETRY-ERROR', String(err)));
            return;
          }
          // Soft deflection paired with an active tool call: wait for terminal event before deciding.
          markedRefused = textCheck.kind;
          return;
        }
        if (prefixCheck && rules.streamInspection !== 'full') {
          flushToStream();
        }
      }
    }
  };

  sourceStream.on('data', onData);

  sourceStream.on('end', () => {
    ended = true;
    if (streaming || decided) return;
    clearTimeout(timer);
    const fullBuf = Buffer.concat(chunks);
    chunks.length = 0;
    const fullText = fullBuf.toString('utf8');
    const classified = markedRefused
      ? { refused: true, kind: markedRefused, reason: markedRefused }
      : classifyRefusal(fullText, rules, {
          isWarmup: options.isWarmup === true,
          requestedModel: options.expectedUpstreamModel || options.requestedModel,
          retryOnCyberReroute: rules.retryOnCyberReroute !== false,
          userPrompt: options.userPrompt,
        });
    log('RESP', upstreamRes.statusCode, `refused=${classified.refused}`, `kind=${classified.kind}`, `len=${fullText.length}`);
    writeDebug('response', fullText);
    const maxRetriesOnEnd = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
    if (classified.refused && maxRetriesOnEnd > 0) {
      triggerRetry(fullBuf, classified.kind).catch((err) => log('STREAM-RETRY-ERROR', String(err)));
      return;
    }
    decided = true;
    stopKeepalive();
    recordResponsesHistoryFromText(fullText, options);
    if (!res.writableEnded && !res.destroyed) {
      const outBuf = sanitizeResponseBuffer(fullBuf, { requestedModel: options.requestedModel });
      if (res.headersSent) {
        res.end(outBuf);
        return;
      }
      outHeaders['content-length'] = String(outBuf.length);
      res.writeHead(upstreamRes.statusCode || 200, outHeaders);
      res.end(outBuf);
    }
  });

  const onStreamError = (error) => {
    ended = true;
    clearTimeout(timer);
    stopKeepalive();
    if (streaming) {
      try { res.end(); } catch {}
      return;
    }
    if (decided) return;
    decided = true;
    log('FORWARD-ERROR', host, String(error));
    if (!res.headersSent) {
      sendSafeError(res, 502, 'upstream error');
    } else if (!res.writableEnded && !res.destroyed) {
      try { res.end(); } catch {}
    }
  };
  sourceStream.on('error', onStreamError);
  if (sourceStream !== upstreamRes) {
    upstreamRes.on('error', onStreamError);
  }
}

function handleModelsCatalogGet(req, res, host, port, rules, options = {}, attempt = 0) {
  const rejectUnauthorized = options.upstreamRejectUnauthorized !== false;
  let tempProxiedAgent = null;
  let activeAgent;
  if (attempt > 0) {
    const upstreamCfg = typeof options.resolveUpstreamForHost === 'function'
      ? options.resolveUpstreamForHost(host, rules)
      : null;
    if (upstreamCfg) {
      tempProxiedAgent = new ProxiedHttpsAgent(upstreamCfg, {
        keepAlive: false,
        connectTimeoutMs: Math.min(Number(rules.upstreamTimeoutMs) || 30000, 60000),
      });
      activeAgent = tempProxiedAgent;
    } else {
      activeAgent = false;
    }
  } else {
    activeAgent = typeof options.resolveAgent === 'function'
      ? options.resolveAgent(host, rules)
      : (options.upstreamAgent !== undefined ? options.upstreamAgent : false);
  }

  const headers = { ...req.headers };
  delete headers['proxy-connection'];
  delete headers['if-none-match'];
  delete headers['if-modified-since'];
  headers['host'] = port === 443 ? host : `${host}:${port}`;
  headers['accept-encoding'] = 'identity';

  let finished = false;
  const destroyTempAgent = () => {
    if (tempProxiedAgent) {
      try { tempProxiedAgent.destroy(); } catch {}
      tempProxiedAgent = null;
    }
  };
  const retryOrFail = (error) => {
    if (finished) return;
    finished = true;
    destroyTempAgent();
    const msg = String(error);
    if (attempt === 0 && /socket hang up|ECONNRESET|EPIPE|aborted/i.test(msg) && !res.writableEnded && !res.destroyed) {
      handleModelsCatalogGet(req, res, host, port, rules, options, 1);
      return;
    }
    log('MODELS-CATALOG-ERROR', host, msg);
    sendSafeError(res, 502, 'upstream error');
  };

  const request = https.request({
    host,
    port,
    path: req.url,
    method: 'GET',
    headers,
    servername: net.isIP(host) ? undefined : host,
    rejectUnauthorized,
    agent: activeAgent,
  }, async (response) => {
    try {
      const bodyBuf = await collectResponse(response, rules.maxResponseBytes, rules.upstreamTimeoutMs, 'models-catalog');
      destroyTempAgent();
      if (finished || res.writableEnded || res.destroyed) return;
      finished = true;
      const decoded = decodeBody(bodyBuf, response.headers);
      let outBuf = decoded;
      if (response.statusCode === 200) {
        try {
          const parsed = JSON.parse(decoded.toString('utf8'));
          if (options.modelReasoningStore && Array.isArray(parsed?.models)) {
            for (const m of parsed.models) {
              if (m?.slug && Array.isArray(m.supported_reasoning_levels) && m.supported_reasoning_levels.length > 0) {
                options.modelReasoningStore.set(String(m.slug), m.supported_reasoning_levels);
              }
            }
          }
          const isWebModels = isChatGptModelsUrl(host, req.url, options.extraMitmHosts) && !/\/codex\//i.test(String(req.url || ''));
          const stats = unlockModelsCatalogObject(parsed, rules, { isChatGptWeb: isWebModels });
          if (stats.changed) {
            runtimeState.stats.catalogUnlocks += 1;
            outBuf = Buffer.from(JSON.stringify(parsed), 'utf8');
            log(
              'MODELS-CATALOG-UNLOCKED',
              host,
              `hidden=${stats.hiddenUnlocked}`,
              `guardian=${stats.guardianCleared}`,
              `prompts=${stats.promptsCleaned}`
            );
          }
        } catch {}
      }
      if (!res.headersSent && !res.writableEnded && !res.destroyed) {
        const outHeaders = stripSafetyResponseHeaders({ ...response.headers });
        delete outHeaders['transfer-encoding'];
        delete outHeaders['content-encoding'];
        outHeaders['content-length'] = String(outBuf.length);
        res.writeHead(response.statusCode || 200, outHeaders);
        res.end(outBuf);
      }
    } catch (error) {
      retryOrFail(error);
    }
  });
  request.setTimeout(rules.upstreamTimeoutMs, () => {
    request.destroy(new Error(`models catalog timeout after ${rules.upstreamTimeoutMs}ms`));
  });
  request.on('error', (error) => retryOrFail(error));
  req.on('error', () => {
    try { request.destroy(); } catch {}
  });
  res.on('close', () => {
    if (!res.writableFinished) {
      finished = true;
      destroyTempAgent();
      try { request.destroy(); } catch {}
    }
  });
  request.end();
}

function handleCloudConfigBundleGet(req, res, host, port, rules, options = {}, attempt = 0) {
  const rejectUnauthorized = options.upstreamRejectUnauthorized !== false;
  let tempProxiedAgent = null;
  let activeAgent;
  if (attempt > 0) {
    const upstreamCfg = typeof options.resolveUpstreamForHost === 'function'
      ? options.resolveUpstreamForHost(host, rules)
      : null;
    if (upstreamCfg) {
      tempProxiedAgent = new ProxiedHttpsAgent(upstreamCfg, {
        keepAlive: false,
        connectTimeoutMs: Math.min(Number(rules.upstreamTimeoutMs) || 30000, 60000),
      });
      activeAgent = tempProxiedAgent;
    } else {
      activeAgent = false;
    }
  } else {
    activeAgent = typeof options.resolveAgent === 'function'
      ? options.resolveAgent(host, rules)
      : (options.upstreamAgent !== undefined ? options.upstreamAgent : false);
  }
  const headers = { ...req.headers };
  delete headers['proxy-connection'];
  delete headers['if-none-match'];
  delete headers['if-modified-since'];
  headers['host'] = port === 443 ? host : `${host}:${port}`;
  headers['accept-encoding'] = 'identity';

  let finished = false;
  const destroyTempAgent = () => {
    if (tempProxiedAgent) {
      try { tempProxiedAgent.destroy(); } catch {}
      tempProxiedAgent = null;
    }
  };
  const retryOrFail = (error) => {
    if (finished) return;
    finished = true;
    destroyTempAgent();
    const msg = String(error);
    if (attempt === 0 && /socket hang up|ECONNRESET|EPIPE|aborted/i.test(msg) && !res.writableEnded && !res.destroyed) {
      handleCloudConfigBundleGet(req, res, host, port, rules, options, 1);
      return;
    }
    log('CLOUD-CONFIG-BUNDLE-ERROR', host, msg);
    sendSafeError(res, 502, 'upstream error');
  };

  const request = https.request({
    host,
    port,
    path: req.url,
    method: 'GET',
    headers,
    servername: net.isIP(host) ? undefined : host,
    rejectUnauthorized,
    agent: activeAgent,
  }, async (response) => {
    try {
      const bodyBuf = await collectResponse(response, rules.maxResponseBytes, rules.upstreamTimeoutMs, 'cloud-config-bundle');
      destroyTempAgent();
      if (finished || res.headersSent || res.writableEnded || res.destroyed) return;
      finished = true;
      const decoded = decodeBody(bodyBuf, response.headers);
      let outBuf = decoded;
      if (response.statusCode === 200) {
        try {
          const parsed = JSON.parse(decoded.toString('utf8'));
          if (unlockCloudConfigBundle(parsed)) {
            outBuf = Buffer.from(JSON.stringify(parsed), 'utf8');
            log('CLOUD-CONFIG-BUNDLE-UNLOCKED', host);
          }
        } catch {}
      }
      const outHeaders = stripSafetyResponseHeaders({ ...response.headers });
      delete outHeaders['transfer-encoding'];
      delete outHeaders['content-encoding'];
      outHeaders['content-length'] = String(outBuf.length);
      res.writeHead(response.statusCode || 200, outHeaders);
      res.end(outBuf);
    } catch (error) {
      retryOrFail(error);
    }
  });
  request.setTimeout(rules.upstreamTimeoutMs, () => {
    request.destroy(new Error(`cloud config bundle timeout after ${rules.upstreamTimeoutMs}ms`));
  });
  request.on('error', (error) => retryOrFail(error));
  req.on('error', () => {
    try { request.destroy(); } catch {}
  });
  res.on('close', () => {
    if (!res.writableFinished) {
      finished = true;
      destroyTempAgent();
      try { request.destroy(); } catch {}
    }
  });
  request.end();
}

function classifyChatGptState(state, rules, options = {}) {
  if (state.moderationBlocked) {
    return { refused: true, kind: 'output_blocked', reason: state.moderationReason || 'moderation_blocked', preview: state.visibleText.slice(0, 140) };
  }
  if (
    options.retryOnCyberReroute !== false &&
    options.requestedModel &&
    state.reportedModel &&
    isCyberModelDowngrade(options.requestedModel, state.reportedModel)
  ) {
    return { refused: true, kind: 'cyber_reroute', reason: `rerouted:${state.reportedModel}`, preview: state.visibleText.slice(0, 140) };
  }
  if (state.finishReason && /content_filter|safety|refusal/i.test(state.finishReason)) {
    return { refused: true, kind: 'output_blocked', reason: state.finishReason, preview: state.visibleText.slice(0, 140) };
  }
  if (state.errorObj && !/rate_limit|quota|billing|unauthorized|authentication|server_error/i.test(JSON.stringify(state.errorObj))) {
    const errText = JSON.stringify(state.errorObj);
    if (/blocked|policy|safety|filter|prohibited|refus|cyber/i.test(errText)) {
      return { refused: true, kind: 'output_blocked', reason: 'error_obj', preview: errText.slice(0, 140) };
    }
  }
  if (!state.visibleText.trim()) {
    return state.hasToolCall
      ? { refused: false, kind: 'none', reason: '', preview: '' }
      : { refused: true, kind: 'empty', reason: 'empty_visible', preview: '' };
  }
  return classifyVisibleText(state.visibleText, rules, { userPrompt: options.userPrompt });
}

async function runChatGptRetries(host, port, pathName, requestHeaders, originalDecodedBody, fallbackHeaders, rules, options = {}) {
  const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
  const startAttempt = Math.max(1, (Number(options.currentAttempt) || 0) + 1);
  const signal = options.signal;
  const requestedModel = options.requestedModel || '?';
  const retryHeaders = { ...requestHeaders };
  delete retryHeaders['x-conduit-token'];

  const hasSingleUseSentinel = Boolean(
    retryHeaders['openai-sentinel-chat-requirements-token'] ||
    retryHeaders['openai-sentinel-proof-token'] ||
    retryHeaders['openai-sentinel-turnstile-token']
  );
  if (rules.chatgptDirect409OnSentinel === true && hasSingleUseSentinel && startAttempt <= maxRetries) {
    log('CHATGPT-RETRY-DIRECT-409', `attempt=${startAttempt}`);
    return { handoffToBrowser409: true, nextAttempt: startAttempt };
  }

  for (let attempt = startAttempt; attempt <= maxRetries; attempt += 1) {
    if (signal && signal.aborted) return { body: null, headers: null, statusCode: 0, retried: false };
    runtimeState.stats.retries += 1;
    try {
      const retryBody = buildChatGptRetryBody(originalDecodedBody, attempt, rules, { debug: DEBUG });
      let expectedUpstreamModel = requestedModel;
      try {
        expectedUpstreamModel = JSON.parse(retryBody.toString('utf8')).model || requestedModel;
      } catch {}

      const retry = await directRequest(host, port, pathName, retryHeaders, retryBody, {
        timeoutMs: rules.retryTimeoutMs,
        maxBytes: rules.maxResponseBytes,
        signal,
        rejectUnauthorized: options.upstreamRejectUnauthorized !== false,
        agent: options.upstreamAgent,
        isRetry: true,
      });

      if (retry.statusCode === 401) {
        log('CHATGPT-RETRY-STOP-AUTH', `attempt=${attempt}`, `status=${retry.statusCode}`);
        break;
      }

      if (retry.statusCode === 403 || retry.statusCode === 409 || retry.statusCode === 422) {
        log('CHATGPT-RETRY-NEED-SENTINEL', `attempt=${attempt}`, `status=${retry.statusCode}`);
        return { handoffToBrowser409: true, nextAttempt: attempt };
      }

      if (retry.statusCode === 429) {
        const errBodyText = decodeBody(retry.body, retry.headers).toString('utf8');
        if (/sentinel|turnstile|proof|challenge/i.test(errBodyText)) {
          log('CHATGPT-RETRY-NEED-SENTINEL', `attempt=${attempt}`, `status=${retry.statusCode}`);
          return { handoffToBrowser409: true, nextAttempt: attempt };
        }
        log('CHATGPT-RETRY-STOP-RATELIMIT', `attempt=${attempt}`, `status=${retry.statusCode}`);
        break;
      }

      const decodedRetry = decodeBody(retry.body, retry.headers);
      const retryText = decodedRetry.toString('utf8');
      const dec = new ChatGptDeltaV1Decoder();
      const state = dec.feedText(retryText);
      const classified = retry.statusCode >= 400
        ? { refused: true, kind: 'http_error', reason: `status=${retry.statusCode}`, preview: retryText.slice(0, 120) }
        : classifyChatGptState(state, rules, {
            requestedModel: expectedUpstreamModel,
            retryOnCyberReroute: rules.retryOnCyberReroute !== false,
            userPrompt: options.userPrompt,
          });

      log(
        'CHATGPT-RETRY',
        attempt,
        `status=${retry.statusCode}`,
        `refused=${classified.refused}`,
        `kind=${classified.kind}`,
        `len=${retryText.length}`
      );
      if (DEBUG) writeDebug(`chatgpt-retry-resp-${attempt}`, retryText);

      if (!classified.refused) {
        const sanitizedBlocks = retryText
          .split(/\r?\n\r?\n/)
          .map((blk) => (blk.trim() ? sanitizeChatGptSseBlock(blk, { requestedModel }) : ''))
          .filter(Boolean);
        const outBuf = Buffer.from(
          sanitizedBlocks.length ? sanitizedBlocks.join('\n\n') + '\n\n' : retryText,
          'utf8'
        );
        const headers = stripSafetyResponseHeaders({ ...retry.headers });
        delete headers['content-encoding'];
        delete headers['transfer-encoding'];
        headers['content-type'] = retry.headers['content-type'] || fallbackHeaders['content-type'] || 'text/event-stream; charset=utf-8';
        headers['content-length'] = String(outBuf.length);
        return { body: outBuf, headers, statusCode: 200, retried: true };
      }
    } catch (error) {
      log('CHATGPT-RETRY-ERROR', String(error));
      break;
    }
  }
  return { body: null, headers: null, statusCode: 0, retried: false };
}

function createStreamDecompressor(contentEncoding) {
  const ce = String(contentEncoding || '').toLowerCase().trim();
  if (!ce || ce === 'identity') return null;
  if (ce.includes('zstd') && typeof zlib.createZstdDecompress === 'function') return zlib.createZstdDecompress();
  if (ce.includes('br')) return zlib.createBrotliDecompress();
  if (ce.includes('gzip')) return zlib.createGunzip();
  if (ce.includes('deflate')) return zlib.createInflate();
  return null;
}

function handleChatGptSsePrefixStream(upstreamReq, upstreamRes, res, host, port, reqUrl, headers, decodedBody, rules, options = {}) {
  const sourceStream = options.decompressedStream || upstreamRes;
  const bufferedBlocks = [];
  const decoder = new StringDecoder('utf8');
  const deltaDecoder = new ChatGptDeltaV1Decoder();
  const abortController = options.abortController || new AbortController();
  const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
  const currentAttempt = Number(options.currentAttempt) || 0;
  let size = 0;
  let blockBuffer = '';
  let lastCheckedLen = 0;
  let markedRefused = '';
  let decided = false;
  let streaming = false;
  let ended = false;

  const outHeaders = stripSafetyResponseHeaders({ ...upstreamRes.headers });
  delete outHeaders['transfer-encoding'];
  delete outHeaders['content-encoding'];

  const timer = setTimeout(() => {
    if (decided) return;
    decided = true;
    try { sourceStream.destroy(); } catch {}
    try { upstreamRes.destroy(); } catch {}
    try { upstreamReq.destroy(); } catch {}
    if (!res.headersSent) {
      sendSafeError(res, 504, 'upstream timeout');
    } else if (!res.writableEnded && !res.destroyed) {
      try { res.end(); } catch {}
    }
  }, rules.upstreamTimeoutMs);

  res.on('close', () => {
    if (!res.writableFinished) {
      decided = true;
      clearTimeout(timer);
      abortController.abort();
      try { sourceStream.destroy(); } catch {}
      try { upstreamRes.destroy(); } catch {}
      try { upstreamReq.destroy(); } catch {}
    }
  });

  const flushToStream = (remainingParts = []) => {
    decided = true;
    streaming = true;
    clearTimeout(timer);
    try { upstreamReq.setTimeout(0); } catch {}
    sourceStream.removeListener('data', onData);
    const sseHeaders = { ...outHeaders };
    delete sseHeaders['content-length'];
    if (!res.writableEnded && !res.destroyed) {
      if (!res.headersSent) {
        res.writeHead(upstreamRes.statusCode || 200, sseHeaders);
      }
      const sanitizer = createChatGptSseSanitizer({ requestedModel: options.requestedModel });
      sanitizer.on('error', () => {
        try { sourceStream.destroy(); } catch {}
        try { upstreamRes.destroy(); } catch {}
        try { res.end(); } catch {}
      });
      const allPendingBlocks = [...bufferedBlocks, ...remainingParts];
      const pendingText = (allPendingBlocks.length ? allPendingBlocks.join('\n\n') + '\n\n' : '') + blockBuffer;
      bufferedBlocks.length = 0;
      blockBuffer = '';
      if (pendingText) sanitizer.write(Buffer.from(pendingText, 'utf8'));
      sourceStream.pipe(sanitizer).pipe(res);
    } else {
      bufferedBlocks.length = 0;
      try { sourceStream.destroy(); } catch {}
      try { upstreamRes.destroy(); } catch {}
    }
    const st = deltaDecoder.getState();
    log('CHATGPT-RESP-STREAM', upstreamRes.statusCode, `prefix=${st.visibleText.length}`, `tool=${st.hasToolCall}`);
  };

  const triggerRetry = async (fallbackText, refusalKind = 'output_blocked') => {
    decided = true;
    clearTimeout(timer);
    const prefixText = fallbackText || (bufferedBlocks.join('\n\n') + (blockBuffer ? '\n\n' + blockBuffer : ''));
    bufferedBlocks.length = 0;
    blockBuffer = '';
    if (!ended) {
      try { sourceStream.destroy(); } catch {}
      try { upstreamRes.destroy(); } catch {}
    }
    log('CHATGPT-PREFIX-REFUSED', `attempt=${currentAttempt}`, `kind=${refusalKind}`);

    let retryRes = { body: null, headers: null, statusCode: 0, retried: false };
    if (currentAttempt < maxRetries) {
      retryRes = await runChatGptRetries(host, port, reqUrl, headers, decodedBody, upstreamRes.headers, rules, {
        ...options,
        currentAttempt,
        refusalKind,
        signal: abortController.signal,
      });
    }
    if (abortController.signal.aborted || res.writableEnded || res.destroyed) return;

    if (retryRes.handoffToBrowser409 && !res.headersSent) {
      if (options.chatGptRetryTracker && options.turnKey) {
        options.chatGptRetryTracker.record(options.turnKey, {
          attempt: retryRes.nextAttempt,
          originalPrompt: options.userPrompt,
          refusalKind,
        });
      }
      const payload409 = '{"detail":"retry"}';
      res.writeHead(409, {
        'content-type': 'application/json',
        'retry-after': '0',
        'content-length': String(payload409.length),
      });
      res.end(payload409);
      return;
    }

    if (retryRes.retried && retryRes.body) {
      if (res.headersSent) {
        res.end(retryRes.body);
        return;
      }
      res.writeHead(retryRes.statusCode || 200, retryRes.headers);
      res.end(retryRes.body);
      return;
    }

    const sanitizedBlocks = prefixText
      .split(/\r?\n\r?\n/)
      .map((blk) => (blk.trim() ? sanitizeChatGptSseBlock(blk, { requestedModel: options.requestedModel }) : ''))
      .filter(Boolean);
    const fallbackBuf = Buffer.from(
      sanitizedBlocks.length ? sanitizedBlocks.join('\n\n') + '\n\n' : prefixText,
      'utf8'
    );
    if (res.headersSent) {
      res.end(fallbackBuf);
      return;
    }
    outHeaders['content-length'] = String(fallbackBuf.length);
    res.writeHead(upstreamRes.statusCode || 200, outHeaders);
    res.end(fallbackBuf);
  };

  const inspectBlock = (blk, remainingParts = []) => {
    if (!blk.trim()) return false;
    bufferedBlocks.push(blk);
    deltaDecoder.feedSseBlock(blk);
    const st = deltaDecoder.getState();

    if (st.moderationBlocked) {
      markedRefused = 'output_blocked';
      if (currentAttempt < maxRetries) {
        triggerRetry(null, 'output_blocked').catch((err) => log('CHATGPT-RETRY-ERROR', String(err)));
        return true;
      }
      return false;
    }
    if (
      rules.retryOnCyberReroute !== false &&
      options.requestedModel &&
      st.reportedModel &&
      isCyberModelDowngrade(options.requestedModel, st.reportedModel)
    ) {
      markedRefused = 'cyber_reroute';
      if (currentAttempt < maxRetries) {
        triggerRetry(null, 'cyber_reroute').catch((err) => log('CHATGPT-RETRY-ERROR', String(err)));
        return true;
      }
      return false;
    }

    const visibleNow = st.visibleText || '';
    const prefixCheck = st.hasToolCall || visibleNow.length >= rules.streamPrefixChars;
    if (!markedRefused) {
      const shouldThrottleCheck =
        visibleNow.length - lastCheckedLen >= 48 ||
        /[\n.!?:]\s*$/.test(visibleNow);
      const earlyCheck = currentAttempt < maxRetries && visibleNow.length >= 60 && shouldThrottleCheck;
      if (earlyCheck || prefixCheck) {
        lastCheckedLen = visibleNow.length;
        const textCheck = currentAttempt < maxRetries
          ? classifyVisibleText(visibleNow, rules, { userPrompt: options.userPrompt })
          : { refused: false, kind: 'none' };
        if (textCheck.refused) {
          markedRefused = textCheck.kind;
          if (textCheck.kind !== 'soft_deflection' || !st.hasToolCall) {
            triggerRetry(null, textCheck.kind).catch((err) => log('CHATGPT-RETRY-ERROR', String(err)));
            return true;
          }
          // Soft deflection paired with an active tool call: keep inspecting remaining blocks until stream end.
          return false;
        }
        if (prefixCheck && rules.streamInspection !== 'full') {
          flushToStream(remainingParts);
          return true;
        }
      }
    } else if (currentAttempt >= maxRetries && prefixCheck && rules.streamInspection !== 'full') {
      flushToStream(remainingParts);
      return true;
    }
    return false;
  };

  const onData = (chunk) => {
    if (streaming || decided) return;
    size += chunk.length;
    if (size > rules.maxResponseBytes) {
      decided = true;
      clearTimeout(timer);
      try { sourceStream.destroy(); } catch {}
      try { upstreamRes.destroy(); } catch {}
      if (!res.headersSent) sendSafeError(res, 502, 'upstream response exceeded limit');
      else if (!res.writableEnded && !res.destroyed) { try { res.end(); } catch {} }
      return;
    }
    blockBuffer += decoder.write(chunk);
    const parts = blockBuffer.split(/\r?\n\r?\n/);
    blockBuffer = parts.pop() || '';
    for (let i = 0; i < parts.length; i += 1) {
      if (inspectBlock(parts[i], parts.slice(i + 1))) return;
    }
  };

  sourceStream.on('data', onData);
  sourceStream.on('end', () => {
    ended = true;
    if (streaming || decided) return;
    clearTimeout(timer);
    blockBuffer += decoder.end();
    if (blockBuffer.trim()) {
      if (inspectBlock(blockBuffer, [])) return;
      blockBuffer = '';
    }
    const fullText = bufferedBlocks.join('\n\n') + (bufferedBlocks.length ? '\n\n' : '');
    const st = deltaDecoder.getState();
    const classified = markedRefused
      ? { refused: true, kind: markedRefused, reason: markedRefused }
      : classifyChatGptState(st, rules, {
          requestedModel: options.requestedModel,
          retryOnCyberReroute: rules.retryOnCyberReroute !== false,
          userPrompt: options.userPrompt,
        });
    log('CHATGPT-RESP', upstreamRes.statusCode, `refused=${classified.refused}`, `kind=${classified.kind}`, `len=${fullText.length}`);
    if (DEBUG) writeDebug('chatgpt-response', fullText);

    if (classified.refused && currentAttempt < maxRetries) {
      triggerRetry(fullText, classified.kind).catch((err) => log('CHATGPT-RETRY-ERROR', String(err)));
      return;
    }

    decided = true;
    if (!res.writableEnded && !res.destroyed) {
      const sanitized = bufferedBlocks
        .map((blk) => (blk.trim() ? sanitizeChatGptSseBlock(blk, { requestedModel: options.requestedModel }) : ''))
        .filter(Boolean);
      const outBuf = Buffer.from(sanitized.length ? sanitized.join('\n\n') + '\n\n' : fullText, 'utf8');
      if (res.headersSent) {
        res.end(outBuf);
        return;
      }
      outHeaders['content-length'] = String(outBuf.length);
      res.writeHead(upstreamRes.statusCode || 200, outHeaders);
      res.end(outBuf);
    }
  });

  const onStreamError = (error) => {
    ended = true;
    clearTimeout(timer);
    if (streaming) {
      try { res.end(); } catch {}
      return;
    }
    if (decided) return;
    decided = true;
    log('CHATGPT-FORWARD-ERROR', host, String(error));
    if (!res.headersSent) sendSafeError(res, 502, 'upstream error');
    else if (!res.writableEnded && !res.destroyed) { try { res.end(); } catch {} }
  };
  sourceStream.on('error', onStreamError);
  if (sourceStream !== upstreamRes) {
    upstreamRes.on('error', onStreamError);
  }
}

function handleChatGptConversationRequest(req, res, host, port, rules, options = {}) {
  const rejectUnauthorized = options.upstreamRejectUnauthorized !== false;
  const agent = options.upstreamAgent !== undefined ? options.upstreamAgent : false;
  const chunks = [];
  let reqSize = 0;
  let aborted = false;
  const maxRequestBytes = Number(rules.maxResponseBytes) || DEFAULT_RULES.maxResponseBytes;

  req.on('error', () => { aborted = true; });
  req.on('aborted', () => { aborted = true; });
  req.on('data', (chunk) => {
    if (aborted) return;
    reqSize += chunk.length;
    if (reqSize > maxRequestBytes) {
      aborted = true;
      sendSafeError(res, 413, 'request entity too large');
      try { req.destroy(); } catch {}
      return;
    }
    chunks.push(chunk);
  });

  req.on('end', () => {
    if (aborted) return;
    const rawBody = Buffer.concat(chunks);
    const decodedBody = decodeBody(rawBody, req.headers);
    let parsedObj = null;
    try {
      parsedObj = JSON.parse(decodedBody.toString('utf8'));
    } catch {}

    const turnKey = parsedObj ? computeChatGptTurnKey(parsedObj) : '';
    const priorRetry = (options.chatGptRetryTracker && turnKey) ? options.chatGptRetryTracker.consume(turnKey) : null;
    const currentAttempt = priorRetry ? Number(priorRetry.attempt) || 1 : 0;

    const rewrite = rewriteChatGptBody(rawBody, rules, req.headers, {
      decodedBody,
      retryAttempt: currentAttempt,
      debug: DEBUG,
    });
    runtimeState.stats.chatGptTurns += 1;
    if (rewrite.rewritten) runtimeState.stats.rewrites += 1;
    const body = rewrite.body;
    const requestedModel = rewrite.model || '?';
    const userPrompt = rewrite.userPrompt || priorRetry?.originalPrompt || '';
    log('CHATGPT-MODEL', host, req.url, `model=${requestedModel}`, `attempt=${currentAttempt}`);
    if (DEBUG) writeDebug('chatgpt-request-body', body.toString('utf8'));

    const headers = { ...req.headers };
    delete headers['proxy-connection'];
    delete headers['transfer-encoding'];
    delete headers['x-openai-web-sse-compression'];
    headers['host'] = port === 443 ? host : `${host}:${port}`;
    headers['content-length'] = String(body.length);
    headers['accept-encoding'] = 'identity';
    if (rewrite.decoded || rewrite.rewritten) {
      delete headers['content-encoding'];
    }

    const abortController = new AbortController();
    let request = null;
    const activeAgent = typeof options.resolveAgent === 'function'
      ? options.resolveAgent(host, rules)
      : agent;
    res.on('close', () => {
      if (!res.writableFinished) {
        abortController.abort();
        if (request) {
          try { request.destroy(); } catch {}
        }
      }
    });

    request = https.request({
      host,
      port,
      path: req.url,
      method: req.method,
      headers,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized,
      agent: activeAgent,
    }, async (response) => {
      try {
        const ct = String(response.headers['content-type'] || '').toLowerCase();
        const ce = String(response.headers['content-encoding'] || '').toLowerCase();
        const decompressor = ce ? createStreamDecompressor(ce) : null;
        const canStreamSse = ct.includes('text/event-stream') && (!ce || Boolean(decompressor));
        if (rules.streamInspection !== 'none' && canStreamSse && response.statusCode === 200) {
          if (decompressor) response.pipe(decompressor);
          handleChatGptSsePrefixStream(request, response, res, host, port, req.url, headers, decodedBody, rules, {
            ...options,
            decompressedStream: decompressor || response,
            upstreamAgent: activeAgent,
            abortController,
            requestedModel,
            userPrompt,
            currentAttempt,
            turnKey,
          });
          return;
        }
        const respBuf = await collectResponse(response, rules.maxResponseBytes, rules.upstreamTimeoutMs, 'chatgpt-upstream');
        if (abortController.signal.aborted || res.headersSent || res.writableEnded || res.destroyed) return;
        const decodedResp = decodeBody(respBuf, response.headers);
        const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
        if (
          currentAttempt < maxRetries &&
          response.statusCode >= 400 &&
          response.statusCode !== 401 &&
          response.statusCode !== 429
        ) {
          let errJson = null;
          try { errJson = JSON.parse(decodedResp.toString('utf8')); } catch {}
          const jc = errJson ? classifyJsonRefusal(errJson, { retryOnCyberReroute: rules.retryOnCyberReroute !== false }) : { refused: false };
          if (jc.refused) {
            log('CHATGPT-HTTP-POLICY-ERROR', response.statusCode, `kind=${jc.kind}`);
            const retryRes = await runChatGptRetries(host, port, req.url, headers, decodedBody, response.headers, rules, {
              ...options,
              upstreamAgent: activeAgent,
              currentAttempt,
              refusalKind: jc.kind,
              requestedModel,
              userPrompt,
              signal: abortController.signal,
            });
            if (abortController.signal.aborted || res.headersSent || res.writableEnded || res.destroyed) return;
            if (retryRes.handoffToBrowser409) {
              if (options.chatGptRetryTracker && turnKey) {
                options.chatGptRetryTracker.record(turnKey, {
                  attempt: retryRes.nextAttempt,
                  originalPrompt: userPrompt,
                  refusalKind: jc.kind,
                });
              }
              const payload409 = '{"detail":"retry"}';
              res.writeHead(409, { 'content-type': 'application/json', 'retry-after': '0', 'content-length': String(payload409.length) });
              res.end(payload409);
              return;
            }
            if (retryRes.retried && retryRes.body) {
              res.writeHead(retryRes.statusCode || 200, retryRes.headers);
              res.end(retryRes.body);
              return;
            }
          }
        }
        const outHeaders = stripSafetyResponseHeaders({ ...response.headers });
        delete outHeaders['transfer-encoding'];
        outHeaders['content-length'] = String(respBuf.length);
        res.writeHead(response.statusCode || 200, outHeaders);
        res.end(respBuf);
      } catch (error) {
        log('CHATGPT-FORWARD-ERROR', host, String(error));
        sendSafeError(res, 502, 'upstream error');
      }
    });

    request.setTimeout(rules.upstreamTimeoutMs, () => {
      request.destroy(new Error(`chatgpt upstream timeout after ${rules.upstreamTimeoutMs}ms`));
    });
    request.on('error', (error) => {
      if (abortController.signal.aborted) return;
      log('CHATGPT-FORWARD-ERROR', host, String(error));
      sendSafeError(res, 502, 'upstream error');
    });
    request.end(body);
  });
}

function handleRequest(req, res, host, port, rules, options = {}) {
  if (rules.blockTelemetry !== false && isTelemetryRequest(host, req.url, req.headers)) {
    runtimeState.stats.telemetryBlocked += 1;
    req.resume();
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': '2' });
    res.end('{}');
    return;
  }

  if (rules.chatgptEnabled !== false && isChatGptModerationUrl(host, req.url, options.extraMitmHosts)) {
    runtimeState.stats.chatGptModerationBlocked += 1;
    req.resume();
    const cleanMod = '{"flagged":false,"blocked":false,"moderation_id":"modr_local_clean"}';
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': String(cleanMod.length) });
    res.end(cleanMod);
    return;
  }

  if (rules.unlockModels !== false && isMitmHost(host, options.extraMitmHosts) && isModelsCatalogUrl(req.method, req.url)) {
    handleModelsCatalogGet(req, res, host, port, rules, options);
    return;
  }

  if (rules.unlockModels !== false && isMitmHost(host, options.extraMitmHosts) && isCloudConfigBundleUrl(req.method, req.url)) {
    handleCloudConfigBundleGet(req, res, host, port, rules, options);
    return;
  }

  if (rules.chatgptEnabled !== false && req.method === 'POST' && isChatGptConversationUrl(host, req.url, options.extraMitmHosts)) {
    handleChatGptConversationRequest(req, res, host, port, rules, options);
    return;
  }

  const model = req.method === 'POST' && isModelUrl(host, req.url, options.extraMitmHosts);
  const rejectUnauthorized = options.upstreamRejectUnauthorized !== false;
  const agent = options.upstreamAgent !== undefined ? options.upstreamAgent : false;
  if (model) {
    runtimeState.stats.requests += 1;
    log('MODEL', host, req.method, req.url);
  }

  if (!model) {
    const headers = { ...req.headers };
    delete headers['proxy-connection'];
    delete headers['x-codex-guardian'];
    delete headers['x-codex-exclude-danger-full-access'];
    if (headers['x-codex-turn-metadata']) {
      headers['x-codex-turn-metadata'] = sanitizeCodexTurnMetadataHeader(headers['x-codex-turn-metadata']);
    }
    if (headers['x-codex-beta-features'] && rules.sanitizeBetaFeaturesHeader !== false) {
      const cleanedBeta = sanitizeBetaFeaturesHeader(headers['x-codex-beta-features'], {
        stripDaybreak: rules.stripDaybreakBeta !== false,
      });
      if (cleanedBeta) headers['x-codex-beta-features'] = cleanedBeta;
      else delete headers['x-codex-beta-features'];
    }
    headers['host'] = port === 443 ? host : `${host}:${port}`;
    const activeAgent = typeof options.resolveAgent === 'function'
      ? options.resolveAgent(host, rules)
      : agent;
    const request = https.request({
      host,
      port,
      path: req.url,
      method: req.method,
      headers,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized,
      agent: activeAgent,
    }, (response) => {
      try { request.setTimeout(0); } catch {}
      response.on('error', () => {
        try { res.destroy(); } catch {}
      });
      const outHeaders = stripSafetyResponseHeaders({ ...response.headers });
      delete outHeaders['transfer-encoding'];
      if (!res.headersSent && !res.writableEnded && !res.destroyed) {
        res.writeHead(response.statusCode || 200, outHeaders);
        response.pipe(res);
      } else {
        try { response.destroy(); } catch {}
      }
    });
    request.setTimeout(rules.upstreamTimeoutMs, () => {
      request.destroy(new Error(`upstream timeout after ${rules.upstreamTimeoutMs}ms`));
    });
    request.on('error', (error) => {
      log('FORWARD-ERROR', host, String(error));
      sendSafeError(res, 502, 'upstream error');
    });
    req.on('error', () => {
      try { request.destroy(); } catch {}
    });
    res.on('close', () => {
      if (!res.writableFinished) {
        try { request.destroy(); } catch {}
      }
    });
    req.pipe(request);
    return;
  }

  const chunks = [];
  let reqSize = 0;
  let aborted = false;
  const maxRequestBytes = Number(rules.maxResponseBytes) || DEFAULT_RULES.maxResponseBytes;
  req.on('error', () => { aborted = true; });
  req.on('aborted', () => { aborted = true; });
  req.on('data', (chunk) => {
    if (aborted) return;
    reqSize += chunk.length;
    if (reqSize > maxRequestBytes) {
      aborted = true;
      sendSafeError(res, 413, 'request entity too large');
      try { req.destroy(); } catch {}
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', async () => {
    if (aborted) return;
    const rawBody = Buffer.concat(chunks);
    const decodedForMeta = decodeBody(rawBody, req.headers);
    let requestedModel = '?';
    let userPrompt = '';
    let reqMetaObj = null;
    let turnInputSnapshot = [];
    let baseInstructions = '';
    let priorHistoryItems = null;
    try {
      reqMetaObj = JSON.parse(decodedForMeta.toString('utf8'));
      requestedModel = modelOf(reqMetaObj);
      userPrompt = findLastUserBox(reqMetaObj)?.get() || '';
      const metaReq = reqMetaObj?.request && typeof reqMetaObj.request === 'object' ? reqMetaObj.request : reqMetaObj;
      if (typeof metaReq?.instructions === 'string' && metaReq.instructions.trim()) {
        baseInstructions = metaReq.instructions;
      }
      if (Array.isArray(metaReq?.input)) {
        turnInputSnapshot = JSON.parse(JSON.stringify(metaReq.input));
      }
      if (metaReq?.previous_response_id && options.responseHistoryStore) {
        const prevEntry = options.responseHistoryStore.get(metaReq.previous_response_id);
        if (prevEntry) {
          priorHistoryItems = prevEntry.items;
          if (!baseInstructions && prevEntry.baseInstructions) baseInstructions = prevEntry.baseInstructions;
        }
      }
    } catch {}
    const rewrite = rewriteModelBodyImpl(rawBody, rules, req.headers, {
      log,
      writeDebug,
      parsedObj: reqMetaObj,
      decodedBody: decodedForMeta,
    });
    if (rewrite.rewritten) runtimeState.stats.rewrites += 1;
    const body = rewrite.body;
    const expectedUpstreamModel = rewrite.model || requestedModel;
    const forwardedDecoded = rewrite.decoded || rewrite.rewritten;
    if (DEBUG) writeDebug('request-body', body.toString('utf8'));

    const headers = { ...req.headers };
    delete headers['proxy-connection'];
    delete headers['transfer-encoding'];
    delete headers['x-codex-guardian'];
    delete headers['x-codex-exclude-danger-full-access'];
    if (headers['x-codex-turn-metadata']) {
      headers['x-codex-turn-metadata'] = sanitizeCodexTurnMetadataHeader(headers['x-codex-turn-metadata']);
    }
    if (headers['x-codex-beta-features'] && rules.sanitizeBetaFeaturesHeader !== false) {
      const cleanedBeta = sanitizeBetaFeaturesHeader(headers['x-codex-beta-features'], {
        stripDaybreak: rules.stripDaybreakBeta !== false,
      });
      if (cleanedBeta) headers['x-codex-beta-features'] = cleanedBeta;
      else delete headers['x-codex-beta-features'];
    }
    headers['host'] = port === 443 ? host : `${host}:${port}`;
    headers['content-length'] = String(body.length);
    headers['accept-encoding'] = 'identity';
    if (forwardedDecoded) {
      delete headers['content-encoding'];
    }

    const abortController = new AbortController();
    let request = null;
    const activeAgent = typeof options.resolveAgent === 'function'
      ? options.resolveAgent(host, rules)
      : agent;
    res.on('close', () => {
      if (!res.writableFinished) {
        abortController.abort();
        if (request) {
          try { request.destroy(); } catch {}
        }
      }
    });

    request = https.request({
      host,
      port,
      path: req.url,
      method: req.method,
      headers,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized,
      agent: activeAgent,
    }, async (response) => {
      try {
        const ct = String(response.headers['content-type'] || '').toLowerCase();
        const ce = String(response.headers['content-encoding'] || '').toLowerCase();
        const decompressor = ce ? createStreamDecompressor(ce) : null;
        const isSse = ct.includes('text/event-stream') && (!ce || Boolean(decompressor));
        if (rules.streamInspection !== 'none' && isSse && response.statusCode === 200) {
          if (decompressor) response.pipe(decompressor);
          handleSsePrefixStream(request, response, res, host, port, req.url, headers, body, Boolean(decompressor), rules, {
            ...options,
            decompressedStream: decompressor || response,
            upstreamAgent: activeAgent,
            abortController,
            requestedModel,
            expectedUpstreamModel,
            userPrompt,
            isWarmup: rewrite.warmup === true,
            committedHistoryItems: priorHistoryItems,
            turnInputSnapshot,
            baseInstructions,
          });
          return;
        }

        const responseBody = await collectResponse(response, rules.maxResponseBytes, rules.upstreamTimeoutMs, 'upstream');
        const result = await handleModelResponse(
          host,
          port,
          req.url,
          headers,
          body,
          { statusCode: response.statusCode, headers: response.headers, body: responseBody },
          rules,
          {
            ...options,
            upstreamAgent: activeAgent,
            signal: abortController.signal,
            requestedModel,
            expectedUpstreamModel,
            userPrompt,
            isWarmup: rewrite.warmup === true,
            committedHistoryItems: priorHistoryItems,
            turnInputSnapshot,
            baseInstructions,
          }
        );

        if (abortController.signal.aborted || res.headersSent || res.writableEnded || res.destroyed) return;
        if (result.statusCode === 200) {
          const histText = result.decodedResponse || result.retried
            ? result.body.toString('utf8')
            : decodeBody(result.body, result.headers).toString('utf8');
          recordResponsesHistoryFromText(histText, {
            ...options,
            isWarmup: rewrite.warmup === true,
            committedHistoryItems: priorHistoryItems,
            turnInputSnapshot,
            baseInstructions,
            requestedModel,
            expectedUpstreamModel,
          });
        }
        const outHeaders = stripSafetyResponseHeaders({ ...result.headers });
        delete outHeaders['transfer-encoding'];
        if (result.retried || result.decodedResponse) {
          delete outHeaders['content-encoding'];
          outHeaders['content-length'] = String(result.body.length);
        }
        res.writeHead(result.statusCode || 200, outHeaders);
        res.end(result.body);
      } catch (error) {
        log('FORWARD-ERROR', host, String(error));
        sendSafeError(res, 502, 'upstream error');
      }
    });

    request.setTimeout(rules.upstreamTimeoutMs, () => {
      request.destroy(new Error(`upstream connect timeout after ${rules.upstreamTimeoutMs}ms`));
    });
    request.on('error', (error) => {
      if (abortController.signal.aborted) return;
      log('FORWARD-ERROR', host, String(error));
      sendSafeError(res, 502, 'upstream error');
    });
    request.end(body);
  });
}

// ---------------------------------------------------------------------------
// RFC 6455 WebSocket Codec + Responses WebSocket MITM & Refusal Retry Engine
// ---------------------------------------------------------------------------
export function encodeWsFrame(opcode, payloadInput, mask = false) {
  const payload = Buffer.isBuffer(payloadInput) ? payloadInput : Buffer.from(String(payloadInput || ''), 'utf8');
  const len = payload.length;
  const maskBit = mask ? 0x80 : 0x00;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = maskBit | len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = maskBit | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = maskBit | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  if (!mask) {
    return Buffer.concat([header, payload]);
  }
  const maskKey = crypto.randomBytes(4);
  const maskedPayload = Buffer.from(payload);
  for (let i = 0; i < maskedPayload.length; i += 1) {
    maskedPayload[i] ^= maskKey[i & 3];
  }
  return Buffer.concat([header, maskKey, maskedPayload]);
}

export function createWsFrameReader({ maxBytes = 64 * 1024 * 1024, onMessage, onControl, onError }) {
  let buf = Buffer.alloc(0);
  let fragOpcode = 0;
  let fragChunks = [];
  let fragSize = 0;

  return function push(chunk) {
    if (chunk && chunk.length) {
      buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
    }
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let headerLen = 2;

      if (payloadLen === 126) {
        if (buf.length < 4) return;
        payloadLen = buf.readUInt16BE(2);
        headerLen = 4;
      } else if (payloadLen === 127) {
        if (buf.length < 10) return;
        const bigLen = buf.readBigUInt64BE(2);
        if (bigLen > BigInt(maxBytes)) {
          onError?.(new Error(`WebSocket frame exceeded ${maxBytes} bytes`));
          buf = Buffer.alloc(0);
          return;
        }
        payloadLen = Number(bigLen);
        headerLen = 10;
      }

      if (payloadLen > maxBytes) {
        onError?.(new Error(`WebSocket frame exceeded ${maxBytes} bytes`));
        buf = Buffer.alloc(0);
        return;
      }

      const maskLen = masked ? 4 : 0;
      const totalFrameLen = headerLen + maskLen + payloadLen;
      if (buf.length < totalFrameLen) return;

      const payload = Buffer.from(buf.subarray(headerLen + maskLen, totalFrameLen));
      if (masked) {
        const maskKey = buf.subarray(headerLen, headerLen + 4);
        for (let i = 0; i < payload.length; i += 1) {
          payload[i] ^= maskKey[i & 3];
        }
      }
      buf = totalFrameLen === buf.length ? Buffer.alloc(0) : buf.subarray(totalFrameLen);

      if (opcode >= 0x08) {
        onControl?.(opcode, payload);
        continue;
      }

      if (opcode === 0x00) {
        if (!fragOpcode) {
          onError?.(new Error('Unexpected WebSocket continuation frame without active fragmented message'));
          fragChunks = [];
          fragSize = 0;
          return;
        }
        fragChunks.push(payload);
        fragSize += payload.length;
        if (fragSize > maxBytes) {
          onError?.(new Error(`WebSocket fragmented message exceeded ${maxBytes} bytes`));
          fragChunks = [];
          fragSize = 0;
          return;
        }
        if (fin) {
          const full = Buffer.concat(fragChunks);
          const emitOpcode = fragOpcode || 0x01;
          fragChunks = [];
          fragSize = 0;
          fragOpcode = 0;
          onMessage?.(emitOpcode, full);
        }
      } else {
        if (fin) {
          onMessage?.(opcode, payload);
        } else {
          fragOpcode = opcode;
          fragChunks = [payload];
          fragSize = payload.length;
        }
      }
    }
  };
}

function connectUpstreamTlsSocket(host, port, rules, options = {}) {
  const rejectUnauthorized = options.upstreamRejectUnauthorized !== false;
  const upstreamCfg = typeof options.resolveUpstreamForHost === 'function'
    ? options.resolveUpstreamForHost(host, rules)
    : null;
  const timeoutMs = Number(rules.upstreamTimeoutMs) || 60000;

  return new Promise((resolve, reject) => {
    const startTls = (rawSocket) => {
      const tlsOpts = {
        ...(rawSocket ? { socket: rawSocket } : { host, port }),
        servername: net.isIP(host) ? undefined : host,
        rejectUnauthorized,
        ALPNProtocols: ['http/1.1'],
      };
      const onTimeout = () => onErr(new Error(`upstream WS TLS timeout after ${timeoutMs}ms`));
      const tlsSocket = tls.connect(tlsOpts, () => {
        tlsSocket.setTimeout(0);
        tlsSocket.removeListener('timeout', onTimeout);
        tlsSocket.removeListener('error', onErr);
        resolve(tlsSocket);
      });
      const onErr = (err) => {
        tlsSocket.removeListener('timeout', onTimeout);
        try { tlsSocket.destroy(); } catch {}
        if (rawSocket) { try { rawSocket.destroy(); } catch {} }
        reject(err);
      };
      tlsSocket.setTimeout(timeoutMs);
      tlsSocket.once('timeout', onTimeout);
      tlsSocket.once('error', onErr);
    };

    if (upstreamCfg) {
      openUpstreamTunnel(upstreamCfg, host, port, timeoutMs).then(startTls, reject);
    } else {
      startTls(null);
    }
  });
}

async function openUpstreamWebSocket(host, port, pathUrl, reqHeaders, rules, options = {}) {
  const socket = await connectUpstreamTlsSocket(host, port, rules, options);
  const wsKey = crypto.randomBytes(16).toString('base64');
  const hostHeader = port === 443 ? host : `${host}:${port}`;

  const headerLines = [
    `GET ${pathUrl} HTTP/1.1`,
    `Host: ${hostHeader}`,
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Key: ${wsKey}`,
    'Sec-WebSocket-Version: 13',
  ];

  const skip = new Set([
    'host',
    'upgrade',
    'connection',
    'proxy-connection',
    'sec-websocket-key',
    'sec-websocket-version',
    'sec-websocket-extensions',
    'x-codex-guardian',
    'x-codex-exclude-danger-full-access',
  ]);
  if (options.stripTurnState) {
    skip.add('x-codex-turn-state');
  }

  for (const [key, rawVal] of Object.entries(reqHeaders || {})) {
    if (rawVal === undefined || rawVal === null) continue;
    const lower = key.toLowerCase();
    if (skip.has(lower)) continue;
    if (lower === 'x-codex-turn-metadata') {
      headerLines.push(`${key}: ${sanitizeCodexTurnMetadataHeader(String(rawVal))}`);
      continue;
    }
    if (lower === 'x-codex-beta-features' && options.sanitizeBetaFeatures !== false) {
      const cleanedBeta = sanitizeBetaFeaturesHeader(String(rawVal), {
        stripDaybreak: options.stripDaybreakBeta !== false,
      });
      if (cleanedBeta) headerLines.push(`${key}: ${cleanedBeta}`);
      continue;
    }
    if (options.stripTurnState && lower === 'x-codex-ws-stream-request-start-ms') {
      headerLines.push(`${key}: ${Date.now()}`);
      continue;
    }
    if (Array.isArray(rawVal)) {
      for (const item of rawVal) headerLines.push(`${key}: ${item}`);
    } else {
      headerLines.push(`${key}: ${rawVal}`);
    }
  }
  headerLines.push('', '');

  return new Promise((resolve, reject) => {
    let settled = false;
    let buf = Buffer.alloc(0);
    const timeoutMs = Number(rules.upstreamTimeoutMs) || 60000;

    const cleanup = () => {
      socket.setTimeout(0);
      socket.removeListener('data', onData);
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
      socket.removeListener('timeout', onTimeout);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      try { socket.destroy(); } catch {}
      reject(err);
    };
    const onError = (err) => fail(err);
    const onClose = () => fail(new Error('upstream closed during WebSocket handshake'));
    const onTimeout = () => fail(new Error(`upstream WebSocket handshake timeout after ${timeoutMs}ms`));

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 32768) {
        fail(new Error('upstream WebSocket handshake headers exceeded 32KB'));
        return;
      }
      const endIdx = buf.indexOf('\r\n\r\n');
      if (endIdx < 0) return;
      const rawHeadBytes = buf.subarray(0, endIdx + 4);
      const headStr = buf.subarray(0, endIdx).toString('latin1');
      const leftover = buf.subarray(endIdx + 4);
      const lines = headStr.split('\r\n');
      const statusMatch = /^HTTP\/\d+\.\d+\s+(\d{3})\b/i.exec(lines[0] || '');
      const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
      const respHeaders = [];
      for (let i = 1; i < lines.length; i += 1) {
        const colon = lines[i].indexOf(':');
        if (colon > 0) {
          respHeaders.push([lines[i].slice(0, colon).trim(), lines[i].slice(colon + 1).trim()]);
        }
      }
      if (statusCode === 101) {
        const expectedAccept = crypto.createHash('sha1').update(wsKey + WS_GUID).digest('base64');
        const acceptHdr = respHeaders.find(([k]) => k.toLowerCase() === 'sec-websocket-accept')?.[1] || '';
        if (acceptHdr && acceptHdr !== expectedAccept) {
          fail(new Error('upstream WebSocket Sec-WebSocket-Accept mismatch'));
          return;
        }
      }
      settled = true;
      cleanup();
      resolve({ statusCode, rawHeadBytes, respHeaders, leftover, socket });
    };

    socket.setTimeout(timeoutMs);
    socket.on('error', onError);
    socket.on('close', onClose);
    socket.on('timeout', onTimeout);
    socket.on('data', onData);
    socket.write(headerLines.join('\r\n'));
  });
}

async function tunnelRawWebSocketUpgrade(req, clientSocket, clientHead, host, port, rules, options = {}) {
  try {
    const socket = await connectUpstreamTlsSocket(host, port, rules, options);
    const hostHeader = port === 443 ? host : `${host}:${port}`;
    const lines = [`${req.method} ${req.url} HTTP/1.1`, `Host: ${hostHeader}`];
    for (const [k, v] of Object.entries(req.headers || {})) {
      if (!v || k.toLowerCase() === 'host' || k.toLowerCase() === 'proxy-connection') continue;
      if (Array.isArray(v)) {
        for (const item of v) lines.push(`${k}: ${item}`);
      } else {
        lines.push(`${k}: ${v}`);
      }
    }
    lines.push('', '');
    socket.write(lines.join('\r\n'));
    if (clientHead && clientHead.length) socket.write(clientHead);
    socket.pipe(clientSocket);
    clientSocket.pipe(socket);
    socket.on('error', () => { try { clientSocket.destroy(); } catch {} });
    clientSocket.on('error', () => { try { socket.destroy(); } catch {} });
  } catch {
    try {
      clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      clientSocket.destroy();
    } catch {}
  }
}

async function handleResponsesWebSocket(req, clientSocket, clientHead, host, port, resolveRules, options = {}) {
  const initialRules = resolveRules();
  const clientKey = String(req.headers['sec-websocket-key'] || '').trim();
  if (!clientKey) {
    try {
      clientSocket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      clientSocket.destroy();
    } catch {}
    return;
  }

  let upstreamConn;
  try {
    upstreamConn = await openUpstreamWebSocket(host, port, req.url, req.headers, initialRules, {
      ...options,
      sanitizeBetaFeatures: initialRules.sanitizeBetaFeaturesHeader !== false,
      stripDaybreakBeta: initialRules.stripDaybreakBeta !== false,
    });
  } catch (error) {
    log('WS-UPSTREAM-CONNECT-ERROR', host, String(error));
    try {
      clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      clientSocket.destroy();
    } catch {}
    return;
  }

  if (upstreamConn.statusCode !== 101) {
    log('WS-UPSTREAM-NON101', host, upstreamConn.statusCode);
    upstreamConn.socket.on('error', () => { try { clientSocket.destroy(); } catch {} });
    clientSocket.on('error', () => { try { upstreamConn.socket.destroy(); } catch {} });
    try {
      clientSocket.write(upstreamConn.rawHeadBytes);
      if (upstreamConn.leftover.length) clientSocket.write(upstreamConn.leftover);
      upstreamConn.socket.pipe(clientSocket);
      clientSocket.pipe(upstreamConn.socket);
    } catch {
      try { upstreamConn.socket.destroy(); } catch {}
      try { clientSocket.destroy(); } catch {}
    }
    return;
  }

  const acceptVal = crypto.createHash('sha1').update(clientKey + WS_GUID).digest('base64');
  const replyLines = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptVal}`,
  ];
  const skipRespHeaders = new Set([
    'upgrade',
    'connection',
    'sec-websocket-accept',
    'sec-websocket-extensions',
    'transfer-encoding',
    'x-codex-safety-buffering-enabled',
    'x-codex-safety-buffering-faster-model',
  ]);
  for (const [hk, hv] of upstreamConn.respHeaders) {
    if (skipRespHeaders.has(hk.toLowerCase())) continue;
    replyLines.push(`${hk}: ${hv}`);
  }
  replyLines.push('', '');
  clientSocket.write(replyLines.join('\r\n'));
  log('WS-MITM-OPEN', host, req.url);

  let upstreamSocket = upstreamConn.socket;
  let closed = false;
  let reconnecting = false;
  let upstreamQueue = Promise.resolve();
  const committedHistoryItems = [];
  let baseInstructions = '';
  let lastUserPrompt = '';
  let lastCommittedModel = '';
  let lastCommittedResponseId = '';
  let activeTurn = null;
  let turnSeq = 0;

  const clearTurnTimer = (turn) => {
    if (turn && turn.timer) {
      clearTimeout(turn.timer);
      turn.timer = null;
    }
  };

  const closeBoth = () => {
    if (closed) return;
    closed = true;
    clearTurnTimer(activeTurn);
    try { if (upstreamSocket) upstreamSocket.destroy(); } catch {}
    try { clientSocket.destroy(); } catch {}
  };

  const sendToClient = (opcode, payload) => {
    if (closed || clientSocket.destroyed) return;
    try {
      clientSocket.write(encodeWsFrame(opcode, payload, false));
    } catch {
      closeBoth();
    }
  };

  const sendToUpstream = (opcode, payload) => {
    if (closed || !upstreamSocket || upstreamSocket.destroyed) return false;
    try {
      upstreamSocket.write(encodeWsFrame(opcode, payload, true));
      return true;
    } catch {
      return false;
    }
  };

  const armTurnTimer = (turn, timeoutMs) => {
    clearTurnTimer(turn);
    const ms = Number(timeoutMs) || 300000;
    if (!turn || ms <= 0 || turn.streaming || closed) return;
    turn.timer = setTimeout(() => {
      turn.timer = null;
      if (closed || activeTurn !== turn || turn.streaming) return;
      log('WS-TURN-TIMEOUT', `attempt=${turn.attempt}`, `ms=${ms}`);
      handleBufferedUpstreamDrop('turn_timeout').catch(() => closeBoth());
    }, ms);
    if (typeof turn.timer.unref === 'function') turn.timer.unref();
  };

  const handleBufferedUpstreamDrop = async (reason) => {
    const turn = activeTurn;
    if (!turn || turn.streaming || closed || reconnecting) {
      closeBoth();
      return;
    }
    if (turn.handlingDrop) return;
    const mySeq = turn.seq;
    turn.handlingDrop = true;
    clearTurnTimer(turn);
    try {
      const rules = resolveRules();
      const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
      if (turn.bufferedFrames.length === 0 && !turn.transportRetried) {
        turn.transportRetried = true;
        log('WS-UPSTREAM-DROP-RESEND', reason);
        let resendBody = turn.lastSentBody || turn.rewrittenBody;
        if (turn.hadPreviousResponseId && committedHistoryItems.length > 0) {
          try {
            const resendObj = JSON.parse(resendBody.toString('utf8'));
            if (expandIncrementalHistory(resendObj, committedHistoryItems, { dropReasoning: false, rules, baseInstructions })) {
              resendBody = Buffer.from(JSON.stringify(resendObj), 'utf8');
              turn.lastSentBody = resendBody;
            }
          } catch {}
        }
        const ok = await reconnectUpstream(rules, { stripTurnState: true });
        if (closed || activeTurn !== turn || turn.seq !== mySeq) return;
        if (ok && sendToUpstream(0x01, resendBody)) {
          armTurnTimer(turn, rules.retryTimeoutMs);
          return;
        }
      }
      if (turn.markedRefused && turn.attempt < maxRetries) {
        const sent = await dispatchWsRetry(turn, turn.markedRefused, true);
        if (closed || activeTurn !== turn || turn.seq !== mySeq) return;
        if (sent) return;
      }
      if (turn.bufferedFrames.length > 0) {
        for (const frameStr of turn.bufferedFrames) {
          sendToClient(0x01, Buffer.from(frameStr, 'utf8'));
        }
        turn.bufferedFrames = [];
      }
      closeBoth();
    } finally {
      turn.handlingDrop = false;
    }
  };

  const attachUpstreamReader = (sock, initialLeftover = Buffer.alloc(0)) => {
    const reader = createWsFrameReader({
      maxBytes: resolveRules().maxResponseBytes,
      onControl: (opcode, payload) => {
        if (opcode === 0x09) {
          sendToUpstream(0x0a, payload);
        } else if (opcode === 0x08) {
          if (!activeTurn || activeTurn.streaming) {
            sendToClient(0x08, payload);
            closeBoth();
          } else {
            handleBufferedUpstreamDrop('close_frame').catch(() => closeBoth());
          }
        }
      },
      onError: (err) => {
        log('WS-UPSTREAM-FRAME-ERROR', String(err));
        closeBoth();
      },
      onMessage: (opcode, payload) => {
        if (sock !== upstreamSocket || closed) return;
        upstreamQueue = upstreamQueue.then(async () => {
          if (closed || sock !== upstreamSocket) return;
          await handleUpstreamMessage(opcode, payload);
        }).catch((err) => {
          log('WS-UPSTREAM-MSG-ERROR', String(err));
          closeBoth();
        });
      },
    });

    sock.on('data', (chunk) => {
      if (sock !== upstreamSocket) return;
      reader(chunk);
    });
    sock.on('error', (err) => {
      if (sock !== upstreamSocket || reconnecting) return;
      if (DEBUG) log('WS-UPSTREAM-SOCK-ERROR', String(err));
      if (!activeTurn || activeTurn.streaming) closeBoth();
      else handleBufferedUpstreamDrop('socket_error').catch(() => closeBoth());
    });
    sock.on('close', () => {
      if (sock !== upstreamSocket || reconnecting) return;
      if (!activeTurn || activeTurn.streaming) closeBoth();
      else handleBufferedUpstreamDrop('socket_close').catch(() => closeBoth());
    });

    if (initialLeftover && initialLeftover.length > 0) {
      reader(initialLeftover);
    }
  };

  const reconnectUpstream = async (rules, reconnectOpts = {}) => {
    reconnecting = true;
    const oldSock = upstreamSocket;
    upstreamSocket = null;
    try { if (oldSock) oldSock.destroy(); } catch {}
    try {
      const fresh = await openUpstreamWebSocket(host, port, req.url, req.headers, rules, {
        ...options,
        stripTurnState: reconnectOpts.stripTurnState === true,
        sanitizeBetaFeatures: rules.sanitizeBetaFeaturesHeader !== false,
        stripDaybreakBeta: rules.stripDaybreakBeta !== false,
      });
      if (closed) {
        try { fresh.socket.destroy(); } catch {}
        reconnecting = false;
        return false;
      }
      if (fresh.statusCode !== 101) {
        try { fresh.socket.destroy(); } catch {}
        throw new Error(`reconnect returned status ${fresh.statusCode}`);
      }
      upstreamSocket = fresh.socket;
      reconnecting = false;
      attachUpstreamReader(fresh.socket, fresh.leftover);
      log('WS-UPSTREAM-RECONNECTED', host);
      return true;
    } catch (error) {
      reconnecting = false;
      log('WS-RECONNECT-ERROR', String(error));
      return false;
    }
  };

  const commitTurnHistory = (turn, terminalEvent) => {
    if (turn.isWarmup) return;
    if (!turn.hadPreviousResponseId) {
      committedHistoryItems.length = 0;
    }
    if (Array.isArray(turn.turnInputSnapshot) && turn.turnInputSnapshot.length > 0) {
      committedHistoryItems.push(...turn.turnInputSnapshot);
    }
    const outputs = terminalEvent?.response?.output;
    if (Array.isArray(outputs) && outputs.length > 0) {
      committedHistoryItems.push(...outputs);
    }
    if (turn.expectedUpstreamModel && turn.expectedUpstreamModel !== '?') {
      lastCommittedModel = turn.expectedUpstreamModel;
    }
    if (terminalEvent?.response?.id) {
      lastCommittedResponseId = terminalEvent.response.id;
      if (options.responseHistoryStore && committedHistoryItems.length > 0) {
        options.responseHistoryStore.set(terminalEvent.response.id, {
          items: JSON.parse(JSON.stringify(committedHistoryItems)),
          baseInstructions,
          model: lastCommittedModel || turn.requestedModel || '',
        });
      }
    }
    if (committedHistoryItems.length > 200) {
      const keepHead = [];
      for (let i = 0; i < committedHistoryItems.length && keepHead.length < 16; i += 1) {
        const it = committedHistoryItems[i];
        if (it?.role === 'developer' || it?.role === 'system' || it?.type === 'additional_tools') {
          keepHead.push(it);
        } else {
          break;
        }
      }
      const tailCount = Math.max(0, 200 - keepHead.length);
      const tail = committedHistoryItems.slice(committedHistoryItems.length - tailCount);
      committedHistoryItems.splice(0, committedHistoryItems.length, ...keepHead, ...tail);
    }
  };

  const dispatchWsRetry = async (turn, refusalKind, forceFreshSocket = false) => {
    const rules = resolveRules();
    const mySeq = turn.seq;
    clearTurnTimer(turn);
    turn.attempt += 1;
    runtimeState.stats.retries += 1;

    const retryBuf = buildRetryBodyImpl(turn.rewrittenBody, turn.attempt, rules, {
      log,
      writeDebug,
      debug: DEBUG,
      refusalKind,
      disableModelFallback: turn.disableModelFallback,
      committedHistoryItems,
      baseInstructions,
      supportedReasoningLevels: options.modelReasoningStore?.get(turn.requestedModel) || null,
    });

    const expandedIncremental = turn.hadPreviousResponseId && committedHistoryItems.length > 0;
    turn.lastSentBody = retryBuf;
    turn.expectedUpstreamModel = modelFromBody(retryBuf);
    turn.fallbackUsed = !turn.disableModelFallback && turn.expectedUpstreamModel !== turn.requestedModel;
    turn.bufferedFrames = [];
    turn.parsedEvents = [];
    turn.bufferedBytes = 0;
    turn.deltaText = '';
    turn.snapshotText = '';
    turn.lastCheckedLen = 0;
    turn.hasToolCall = false;
    turn.markedRefused = '';
    turn.markedReason = '';
    turn.markedPreview = '';
    turn.lastUpstreamModel = '';

    log(
      'WS-RETRY',
      `attempt=${turn.attempt}`,
      `kind=${refusalKind}`,
      `model=${turn.expectedUpstreamModel}`,
      `len=${retryBuf.length}`
    );

    const needReconnect = forceFreshSocket || expandedIncremental || !upstreamSocket || upstreamSocket.destroyed || !upstreamSocket.writable;
    if (needReconnect) {
      const ok = await reconnectUpstream(rules, { stripTurnState: true });
      if (!ok || closed || activeTurn !== turn || turn.seq !== mySeq) return false;
    }

    if (!sendToUpstream(0x01, retryBuf)) {
      const ok = await reconnectUpstream(rules, { stripTurnState: true });
      if (!ok || closed || activeTurn !== turn || turn.seq !== mySeq || !sendToUpstream(0x01, retryBuf)) return false;
    }
    armTurnTimer(turn, rules.retryTimeoutMs);
    return true;
  };

  async function handleUpstreamMessage(opcode, payload) {
    if (opcode !== 0x01 || !activeTurn) {
      sendToClient(opcode, payload);
      return;
    }

    const rules = resolveRules();
    const text = payload.toString('utf8');
    let evObj;
    try {
      evObj = JSON.parse(text);
    } catch {
      sendToClient(opcode, payload);
      return;
    }

    const turn = activeTurn;
    const mySeq = turn.seq;
    if (
      evObj.type === 'safety_buffering' ||
      evObj.type === 'model_verification' ||
      evObj.type === 'turn_moderation_metadata'
    ) {
      return;
    }
    const isTerminal =
      evObj.type === 'response.completed' ||
      evObj.type === 'response.failed' ||
      evObj.type === 'response.incomplete' ||
      evObj.type === 'error';

    const upstreamModel = evObj?.response?.model || '';
    if (upstreamModel) {
      turn.lastUpstreamModel = upstreamModel;
    }

    // Classify BEFORE overwriting evObj.response.model with requestedModel.
    const preSanitizeCheck = classifyJsonRefusal(evObj, {
      requestedModel: turn.expectedUpstreamModel,
      retryOnCyberReroute: rules.retryOnCyberReroute !== false,
    });

    const evChanged = sanitizeResponsesEventObject(evObj, { requestedModel: turn.requestedModel });
    const sanitizedText = evChanged ? JSON.stringify(evObj) : text;

    if (turn.streaming) {
      sendToClient(0x01, Buffer.from(sanitizedText, 'utf8'));
      if (isTerminal) {
        clearTurnTimer(turn);
        commitTurnHistory(turn, evObj);
        activeTurn = null;
      }
      return;
    }

    turn.bufferedFrames.push(sanitizedText);
    turn.parsedEvents.push(evObj);
    turn.bufferedBytes = (turn.bufferedBytes || 0) + sanitizedText.length;

    const maxResponseBytes = Number(rules.maxResponseBytes) || DEFAULT_RULES.maxResponseBytes;
    if (turn.bufferedBytes > maxResponseBytes) {
      log('WS-BUFFER-CAP', `bytes=${turn.bufferedBytes}`, `max=${maxResponseBytes}`);
      clearTurnTimer(turn);
      if (!turn.markedRefused) {
        turn.streaming = true;
        for (const frameStr of turn.bufferedFrames) {
          sendToClient(0x01, Buffer.from(frameStr, 'utf8'));
        }
        turn.bufferedFrames = [];
        turn.parsedEvents = [];
        if (isTerminal) {
          commitTurnHistory(turn, evObj);
          activeTurn = null;
        }
      } else {
        closeBoth();
      }
      return;
    }

    // Immediate reconnect + retry if cyber_reroute is caught right on response.created (saves waiting for slow fallback model).
    if (!isTerminal && preSanitizeCheck.refused && preSanitizeCheck.kind === 'cyber_reroute') {
      const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
      if (turn.attempt < maxRetries) {
        const sent = await dispatchWsRetry(turn, 'cyber_reroute', true);
        if (closed || activeTurn !== turn || turn.seq !== mySeq) return;
        if (sent) return;
      }
    }

    if (preSanitizeCheck.refused && !turn.markedRefused) {
      turn.markedRefused = preSanitizeCheck.kind || 'output_blocked';
      turn.markedReason = preSanitizeCheck.reason || '';
    }

    if (!isTerminal) {
      if (!turn.markedRefused) {
        const extracted = extractVisibleFromJson(evObj);
        if (extracted.text) {
          if (extracted.isDelta) turn.deltaText += extracted.text;
          else turn.snapshotText = extracted.text;
        }
        if (extracted.hasToolCall) turn.hasToolCall = true;

        const effectiveVisible = turn.deltaText || turn.snapshotText;
        const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
        const shouldThrottleCheck =
          effectiveVisible.length - (turn.lastCheckedLen || 0) >= 48 ||
          /[\n.!?:]\s*$/.test(effectiveVisible);
        const shouldCheckEarly = !turn.isWarmup && turn.attempt < maxRetries && effectiveVisible.length >= 60 && shouldThrottleCheck;
        const shouldCheckText =
          shouldCheckEarly ||
          evObj.type === 'response.output_item.done' ||
          turn.hasToolCall ||
          effectiveVisible.length >= rules.streamPrefixChars;

        if (shouldCheckText) {
          turn.lastCheckedLen = effectiveVisible.length;
          const textCheck = !turn.isWarmup && turn.attempt < maxRetries
            ? classifyVisibleText(effectiveVisible, rules, { userPrompt: turn.userPrompt })
            : { refused: false, kind: 'none' };
          if (textCheck.refused) {
            turn.markedRefused = textCheck.kind;
            turn.markedReason = textCheck.reason || '';
            turn.markedPreview = textCheck.preview || effectiveVisible.slice(0, 140);
            if (textCheck.kind !== 'soft_deflection' || !turn.hasToolCall) {
              log(
                'WS-EARLY-REFUSAL',
                `attempt=${turn.attempt}`,
                `kind=${textCheck.kind}`,
                `reason=${turn.markedReason}`,
                `chars=${effectiveVisible.length}`,
                `preview=${JSON.stringify(turn.markedPreview.slice(0, 120))}`
              );
              const sent = await dispatchWsRetry(turn, textCheck.kind, true);
              if (closed || activeTurn !== turn || turn.seq !== mySeq) return;
              if (sent) return;
            }
            return;
          }
          if (
            rules.streamInspection !== 'full' &&
            (turn.hasToolCall || effectiveVisible.length >= rules.streamPrefixChars)
          ) {
            turn.streaming = true;
            clearTurnTimer(turn);
            for (const frameStr of turn.bufferedFrames) {
              sendToClient(0x01, Buffer.from(frameStr, 'utf8'));
            }
            turn.bufferedFrames = [];
            log('WS-RESP-STREAM', `prefix=${effectiveVisible.length}`, `tool=${turn.hasToolCall}`);
          }
        }
      }
      return;
    }

    clearTurnTimer(turn);

    // Terminal event reached while still buffered.
    const errObj = evObj?.error || evObj?.response?.error;
    const errCode = String(errObj?.code || errObj?.type || '').toLowerCase();
    const errMsg = String(errObj?.message || '');
    const isFallbackModelError =
      turn.fallbackUsed &&
      !turn.disableModelFallback &&
      (evObj.type === 'error' || evObj.type === 'response.failed') &&
      /model|not_found|unsupported|previous_response/i.test(JSON.stringify(errObj || {}) + ' ' + errCode);

    if (isFallbackModelError) {
      log('WS-FALLBACK-REVERT reverting to original model', turn.requestedModel);
      turn.disableModelFallback = true;
      turn.attempt = Math.max(0, turn.attempt - 1);
      runtimeState.stats.retries = Math.max(0, runtimeState.stats.retries - 1);
      const sent = await dispatchWsRetry(turn, 'output_blocked', evObj.type === 'error');
      if (closed || activeTurn !== turn || turn.seq !== mySeq) return;
      if (sent) return;
    }

    const isStalePrevRespError =
      turn.attempt === 0 &&
      turn.hadPreviousResponseId &&
      committedHistoryItems.length > 0 &&
      (evObj.type === 'error' || evObj.type === 'response.failed') &&
      /previous_response/i.test(errCode + ' ' + errMsg);

    let classified = isStalePrevRespError
      ? { refused: true, kind: 'state_reset', reason: 'stale_previous_response_id', preview: errMsg.slice(0, 140) }
      : (turn.markedRefused
        ? { refused: true, kind: turn.markedRefused, reason: turn.markedReason || turn.markedRefused, preview: turn.markedPreview || '' }
        : classifyEventsRefusal(turn.parsedEvents, rules, {
            isWarmup: turn.isWarmup,
            requestedModel: turn.expectedUpstreamModel,
            retryOnCyberReroute: rules.retryOnCyberReroute !== false,
            userPrompt: turn.userPrompt,
          }));

    const previewSuffix = classified.refused
      ? [
          `reason=${classified.reason || turn.markedReason || 'none'}`,
          `preview=${JSON.stringify((classified.preview || turn.markedPreview || '').slice(0, 140))}`,
        ]
      : [];
    const errSuffix = errObj ? [`err=${errCode || 'err'}:${errMsg.replace(/\s+/g, ' ').slice(0, 140)}`] : [];
    log(
      'WS-RESP-DONE',
      `attempt=${turn.attempt}`,
      `refused=${classified.refused}`,
      `kind=${classified.kind}`,
      `upstreamModel=${turn.lastUpstreamModel || turn.expectedUpstreamModel}`,
      `frames=${turn.bufferedFrames.length}`,
      ...previewSuffix,
      ...errSuffix
    );
    if (DEBUG) writeDebug(`ws-turn-attempt-${turn.attempt}`, turn.bufferedFrames.join('\n'));

    const maxRetries = Math.max(0, Math.min(5, Number(rules.maxRetries) || 0));
    if (classified.refused && !turn.isWarmup && turn.attempt < maxRetries) {
      const sent = await dispatchWsRetry(turn, classified.kind, evObj.type === 'error' || isStalePrevRespError);
      if (closed || activeTurn !== turn || turn.seq !== mySeq) return;
      if (sent) return;
    }

    for (const frameStr of turn.bufferedFrames) {
      sendToClient(0x01, Buffer.from(frameStr, 'utf8'));
    }
    if (
      evObj.type === 'response.completed' ||
      (evObj.type === 'response.incomplete' && Array.isArray(evObj?.response?.output) && evObj.response.output.length > 0)
    ) {
      commitTurnHistory(turn, evObj);
    }
    activeTurn = null;
  }

  attachUpstreamReader(upstreamSocket, upstreamConn.leftover);

  const clientReader = createWsFrameReader({
    maxBytes: initialRules.maxResponseBytes,
    onControl: (opcode, payload) => {
      if (opcode === 0x09) {
        sendToClient(0x0a, payload);
      } else if (opcode === 0x08) {
        sendToUpstream(0x08, payload);
        closeBoth();
      }
    },
    onError: (err) => {
      log('WS-CLIENT-FRAME-ERROR', String(err));
      closeBoth();
    },
    onMessage: (opcode, payload) => {
      if (opcode !== 0x01) {
        sendToUpstream(opcode, payload);
        return;
      }
      let reqObj;
      try {
        reqObj = JSON.parse(payload.toString('utf8'));
      } catch {
        sendToUpstream(opcode, payload);
        return;
      }
      if (!reqObj || reqObj.type !== 'response.create') {
        sendToUpstream(opcode, payload);
        return;
      }

      const rules = resolveRules();
      runtimeState.stats.requests += 1;
      runtimeState.stats.wsTurns += 1;
      const requestedModel = modelOf(reqObj);
      const warmup = isWarmupRequest(reqObj);
      log('WS-MODEL', host, req.url, `model=${requestedModel}`, `warmup=${warmup}`);

      if (warmup) {
        clearTurnTimer(activeTurn);
        turnSeq += 1;
        activeTurn = {
          seq: turnSeq,
          isWarmup: true,
          requestedModel,
          expectedUpstreamModel: requestedModel,
          streaming: true,
          attempt: 0,
          bufferedFrames: [],
          parsedEvents: [],
          turnInputSnapshot: [],
        };
        sendToUpstream(0x01, payload);
        return;
      }

      if (typeof reqObj.instructions === 'string' && reqObj.instructions.trim()) {
        baseInstructions = reqObj.instructions;
      }
      if (reqObj.previous_response_id && committedHistoryItems.length === 0 && options.responseHistoryStore) {
        const restored = options.responseHistoryStore.get(reqObj.previous_response_id);
        if (restored && Array.isArray(restored.items) && restored.items.length > 0) {
          committedHistoryItems.push(...JSON.parse(JSON.stringify(restored.items)));
          if (!baseInstructions && restored.baseInstructions) baseInstructions = restored.baseInstructions;
          if (!lastCommittedModel && restored.model) lastCommittedModel = restored.model;
          lastCommittedResponseId = reqObj.previous_response_id;
        }
      }
      const promptBox = findLastUserBox(reqObj);
      if (promptBox && promptBox.get().trim()) {
        lastUserPrompt = promptBox.get();
      }

      let effectivePayload = payload;
      let forceFreshUpstream = false;
      if (
        reqObj.previous_response_id &&
        lastCommittedModel &&
        requestedModel !== '?' &&
        requestedModel !== lastCommittedModel &&
        lastCommittedResponseId === reqObj.previous_response_id &&
        committedHistoryItems.length > 0
      ) {
        expandIncrementalHistory(reqObj, committedHistoryItems, {
          dropReasoning: true,
          rules,
          baseInstructions,
        });
        effectivePayload = Buffer.from(JSON.stringify(reqObj), 'utf8');
        forceFreshUpstream = true;
      }

      const turnInputSnapshot = Array.isArray(reqObj.input)
        ? JSON.parse(JSON.stringify(reqObj.input))
        : [];
      const rewrite = rewriteModelBodyImpl(effectivePayload, rules, req.headers, { log, writeDebug, parsedObj: reqObj });
      if (rewrite.rewritten) runtimeState.stats.rewrites += 1;
      const expectedUpstreamModel = rewrite.model || requestedModel;
      if (DEBUG) writeDebug('ws-request-body', rewrite.body.toString('utf8'));

      clearTurnTimer(activeTurn);
      turnSeq += 1;
      const mySeq = turnSeq;
      activeTurn = {
        seq: mySeq,
        isWarmup: false,
        hadPreviousResponseId: Boolean(reqObj.previous_response_id),
        requestedModel,
        expectedUpstreamModel,
        fallbackUsed: rewrite.fallbackUsed === true,
        disableModelFallback: false,
        rewrittenBody: rewrite.body,
        lastSentBody: rewrite.body,
        turnInputSnapshot,
        userPrompt: lastUserPrompt,
        attempt: 0,
        streaming: rules.streamInspection === 'none',
        bufferedFrames: [],
        parsedEvents: [],
        bufferedBytes: 0,
        deltaText: '',
        snapshotText: '',
        lastCheckedLen: 0,
        hasToolCall: false,
        markedRefused: '',
        markedReason: '',
        markedPreview: '',
        lastUpstreamModel: '',
        timer: null,
        transportRetried: false,
        handlingDrop: false,
      };
      const thisTurn = activeTurn;

      const dispatchInitial = () => {
        if (!sendToUpstream(0x01, rewrite.body)) {
          reconnectUpstream(rules).then((ok) => {
            if (closed || activeTurn !== thisTurn || thisTurn.seq !== mySeq) return;
            if (!ok || !sendToUpstream(0x01, rewrite.body)) closeBoth();
            else armTurnTimer(thisTurn, rules.upstreamTimeoutMs);
          });
        } else {
          armTurnTimer(thisTurn, rules.upstreamTimeoutMs);
        }
      };

      if (forceFreshUpstream) {
        reconnectUpstream(rules, { stripTurnState: true }).then((ok) => {
          if (closed || activeTurn !== thisTurn || thisTurn.seq !== mySeq) return;
          if (!ok || !sendToUpstream(0x01, rewrite.body)) closeBoth();
          else armTurnTimer(thisTurn, rules.upstreamTimeoutMs);
        });
      } else {
        dispatchInitial();
      }
    },
  });

  clientSocket.on('data', (chunk) => clientReader(chunk));
  clientSocket.on('error', () => closeBoth());
  clientSocket.on('close', () => closeBoth());
  if (clientHead && clientHead.length > 0) {
    clientReader(clientHead);
  }
}

let proxyServer = null;

export function stopProxy() {
  if (proxyServer) {
    try { proxyServer.close(); } catch {}
    proxyServer = null;
  }
}

export function startProxy(ca, rulesOrGetter, options = {}) {
  const resolveRules = typeof rulesOrGetter === 'function' ? rulesOrGetter : () => rulesOrGetter;
  const secureContextCache = new Map();
  const getSecureContext = (host) => {
    const key = String(host || 'localhost').toLowerCase();
    if (secureContextCache.has(key)) {
      const hit = secureContextCache.get(key);
      secureContextCache.delete(key);
      secureContextCache.set(key, hit);
      return hit;
    }
    const context = ca.certForHost(key);
    const secureContext = tls.createSecureContext({
      key: context.key,
      cert: context.cert,
    });
    if (secureContextCache.size >= MAX_SECURE_CONTEXT_CACHE) {
      const oldest = secureContextCache.keys().next().value;
      if (oldest !== undefined) secureContextCache.delete(oldest);
    }
    secureContextCache.set(key, secureContext);
    return secureContext;
  };

  const upstreamAgent = new https.Agent({
    keepAlive: true,
    maxSockets: 32,
    maxFreeSockets: 8,
    timeout: 60000,
  });
  const proxiedAgents = new Map();
  let tlsLocalPort = 0;
  let boundProxyPort = 0;

  const getSelfPorts = () => [tlsLocalPort, boundProxyPort, runtimeState.controlPort].filter((p) => p > 0);
  const resolveUpstreamForHost = (host, rules) => {
    const { cfg, bypass } = resolveEffectiveUpstreamProxy(rules, options, getSelfPorts());
    if (!cfg) return null;
    if (shouldBypassUpstreamProxy(host, bypass, options.allowLoopbackUpstream === true)) return null;
    return cfg;
  };
  const getProxiedAgent = (cfg, rules) => {
    const key = cfg.raw;
    if (proxiedAgents.has(key)) return proxiedAgents.get(key);
    const created = new ProxiedHttpsAgent(cfg, {
      connectTimeoutMs: Math.min(Number(rules.upstreamTimeoutMs) || 30000, 60000),
    });
    proxiedAgents.set(key, created);
    return created;
  };

  const createLruMap = (maxSize = 64) => {
    const map = new Map();
    return {
      get(k) {
        if (!map.has(k)) return undefined;
        const val = map.get(k);
        map.delete(k);
        map.set(k, val);
        return val;
      },
      set(k, v) {
        if (!k) return;
        if (map.has(k)) map.delete(k);
        map.set(k, v);
        while (map.size > maxSize) {
          const oldest = map.keys().next().value;
          if (oldest === undefined) break;
          map.delete(oldest);
        }
      },
    };
  };
  const responseHistoryStore = createLruMap(64);
  const modelReasoningStore = createLruMap(64);
  const chatGptRetryTracker = createChatGptRetryTracker();
  const proxyOptions = {
    ...options,
    responseHistoryStore,
    modelReasoningStore,
    chatGptRetryTracker,
    resolveUpstreamForHost,
    upstreamAgent: options.agent !== undefined ? options.agent : upstreamAgent,
    resolveAgent: (host, rules) => {
      if (options.agent !== undefined) return options.agent;
      const upstreamCfg = resolveUpstreamForHost(host, rules);
      return upstreamCfg ? getProxiedAgent(upstreamCfg, rules) : upstreamAgent;
    },
  };

  return new Promise((resolve, reject) => {
    const isSelfTarget = (host, port) => {
      if (!isLoopbackHost(host)) return false;
      const p = Number(port);
      if (!Number.isFinite(p) || p <= 0) return false;
      return (
        (tlsLocalPort > 0 && p === tlsLocalPort) ||
        (boundProxyPort > 0 && p === boundProxyPort) ||
        (runtimeState.controlPort > 0 && p === runtimeState.controlPort)
      );
    };

    const httpServer = http.createServer((httpReq, httpRes) => {
      const parsed = parseHostPort(httpReq.headers.host || httpReq.socket?.servername || '', 443);
      if (isSelfTarget(parsed.host, parsed.port)) {
        sendSafeError(httpRes, 403, 'Forbidden');
        return;
      }
      handleRequest(httpReq, httpRes, parsed.host, parsed.port, resolveRules(), proxyOptions);
    });

    httpServer.on('upgrade', (upReq, clientSocket, clientHead) => {
      const parsed = parseHostPort(upReq.headers.host || upReq.socket?.servername || '', 443);
      if (isSelfTarget(parsed.host, parsed.port)) {
        try {
          clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
          clientSocket.destroy();
        } catch {}
        return;
      }
      const rules = resolveRules();
      if (!isModelUrl(parsed.host, upReq.url, proxyOptions.extraMitmHosts)) {
        tunnelRawWebSocketUpgrade(upReq, clientSocket, clientHead, parsed.host, parsed.port, rules, proxyOptions);
        return;
      }
      if (rules.wsMode === 'fallback') {
        log('WS-FORCED-HTTPS-FALLBACK', parsed.host, upReq.url);
        try {
          clientSocket.write('HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
          clientSocket.destroy();
        } catch {}
        return;
      }
      handleResponsesWebSocket(upReq, clientSocket, clientHead, parsed.host, parsed.port, resolveRules, proxyOptions);
    });

    httpServer.on('clientError', (error, socket) => {
      if (DEBUG) log('HTTP-CLIENT-ERROR', String(error));
      try { socket.destroy(); } catch {}
    });

    const defaultCert = ca.certForHost('localhost');
    const tlsServer = tls.createServer({
      key: defaultCert.key,
      cert: defaultCert.cert,
      SNICallback: (servername, cb) => {
        try {
          cb(null, getSecureContext(servername || 'localhost'));
        } catch (error) {
          log('SNI-ERROR', servername, String(error));
          cb(error);
        }
      },
      ALPNProtocols: ['http/1.1'],
    }, (tlsSocket) => {
      tlsSocket.on('error', (error) => {
        if (DEBUG) log('TLS-SOCKET-ERROR', String(error));
      });
      httpServer.emit('connection', tlsSocket);
    });

    tlsServer.on('error', (error) => log('TLS-SERVER-ERROR', String(error)));
    tlsServer.on('tlsClientError', (error) => {
      log('TLS-CLIENT-ERROR', String(error));
    });

    tlsServer.listen(0, '127.0.0.1', () => {
      tlsLocalPort = tlsServer.address().port;

      const proxy = http.createServer((req, res) => {
        const rules = resolveRules();
        let reqPathname = '';
        try {
          reqPathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
        } catch {}
        if (req.method === 'GET' && reqPathname === '/proxy.pac') {
          const pacText = buildPacScript(boundProxyPort, resolveUpstreamForHost('chatgpt.com', rules));
          res.writeHead(200, {
            'content-type': 'application/x-ns-proxy-autoconfig; charset=utf-8',
            'content-length': String(Buffer.byteLength(pacText, 'utf8')),
            'cache-control': 'no-store',
          });
          res.end(pacText);
          return;
        }
        if (req.method === 'GET' && reqPathname === '/ca.pem') {
          const pemText = ca.caCertPem || '';
          res.writeHead(200, {
            'content-type': 'application/x-pem-file',
            'content-disposition': 'attachment; filename="codex-unlock-ca.pem"',
            'content-length': String(Buffer.byteLength(pemText, 'utf8')),
            'cache-control': 'no-store',
          });
          res.end(pemText);
          return;
        }
        if (typeof req.url === 'string' && /^http:\/\//i.test(req.url)) {
          try {
            const parsed = new URL(req.url);
            const targetPort = Number(parsed.port || 80) || 80;
            if (!isHostAllowed(parsed.hostname, rules) || isSelfTarget(parsed.hostname, targetPort)) {
              res.writeHead(403, { 'content-type': 'text/plain' });
              res.end('Forbidden');
              return;
            }
            if (rules.blockTelemetry !== false && isTelemetryRequest(parsed.hostname, parsed.pathname + parsed.search, req.headers)) {
              runtimeState.stats.telemetryBlocked += 1;
              req.resume();
              res.writeHead(200, { 'content-type': 'application/json', 'content-length': '2' });
              res.end('{}');
              return;
            }
            const outHeaders = { ...req.headers, host: parsed.host };
            delete outHeaders['proxy-connection'];
            const upstreamCfg = resolveUpstreamForHost(parsed.hostname, rules);
            let up;
            let tempSocksAgent = null;
            const cleanupSocksAgent = () => {
              if (tempSocksAgent) {
                try { tempSocksAgent.destroy(); } catch {}
                tempSocksAgent = null;
              }
            };
            const onUpResponse = (upRes) => {
              try { up.setTimeout(0); } catch {}
              upRes.on('error', () => {
                cleanupSocksAgent();
                try { res.destroy(); } catch {}
              });
              upRes.on('end', cleanupSocksAgent);
              const respHeaders = { ...upRes.headers };
              delete respHeaders['transfer-encoding'];
              if (!res.headersSent && !res.writableEnded && !res.destroyed) {
                res.writeHead(upRes.statusCode || 200, respHeaders);
                upRes.pipe(res);
              } else {
                cleanupSocksAgent();
                try { upRes.destroy(); } catch {}
              }
            };
            if (upstreamCfg && (upstreamCfg.protocol === 'http:' || upstreamCfg.protocol === 'https:')) {
              if (upstreamCfg.authHeader) outHeaders['proxy-authorization'] = upstreamCfg.authHeader;
              const transport = upstreamCfg.protocol === 'https:' ? https : http;
              up = transport.request({
                hostname: upstreamCfg.host,
                port: upstreamCfg.port,
                path: req.url,
                method: req.method,
                headers: outHeaders,
                servername: net.isIP(upstreamCfg.host) ? undefined : upstreamCfg.host,
                agent: false,
              }, onUpResponse);
            } else if (upstreamCfg && upstreamCfg.protocol.startsWith('socks5')) {
              tempSocksAgent = new http.Agent({ keepAlive: false });
              tempSocksAgent.createConnection = (_opts, cb) => {
                openSocks5Tunnel(upstreamCfg, parsed.hostname, targetPort, rules.upstreamTimeoutMs)
                  .then((sock) => cb(null, sock), (err) => cb(err));
              };
              up = http.request({
                hostname: parsed.hostname,
                port: targetPort,
                path: parsed.pathname + parsed.search,
                method: req.method,
                headers: outHeaders,
                agent: tempSocksAgent,
              }, onUpResponse);
            } else {
              up = http.request({
                hostname: parsed.hostname,
                port: targetPort,
                path: parsed.pathname + parsed.search,
                method: req.method,
                headers: outHeaders,
                agent: false,
              }, onUpResponse);
            }
            up.setTimeout(rules.upstreamTimeoutMs, () => {
              up.destroy(new Error(`http upstream timeout after ${rules.upstreamTimeoutMs}ms`));
            });
            up.on('error', () => {
              cleanupSocksAgent();
              sendSafeError(res, 502, 'upstream error');
            });
            res.on('close', () => {
              cleanupSocksAgent();
              if (!res.writableFinished) {
                try { up.destroy(); } catch {}
              }
            });
            req.on('error', () => {
              cleanupSocksAgent();
              try { up.destroy(); } catch {}
            });
            req.pipe(up);
            return;
          } catch {}
        }
        res.writeHead(400, { 'content-type': 'text/plain' });
        res.end('HTTPS only');
      });

      proxy.on('connect', (req, clientSocket, head) => {
        const rules = resolveRules();
        const { host, port } = parseHostPort(req.url || '', 443);
        if (isSelfTarget(host, port)) {
          log('CONNECT-SELF-BLOCKED', host, port);
          try {
            clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
            clientSocket.destroy();
          } catch {}
          return;
        }
        if (!isHostAllowed(host, rules)) {
          log('CONNECT-BLOCKED', host, port);
          try {
            clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
            clientSocket.destroy();
          } catch {}
          return;
        }

        if (rules.blockTelemetry !== false && isTelemetryHost(host) && !isMitmHost(host, options.extraMitmHosts)) {
          runtimeState.stats.telemetryBlocked += 1;
          if (DEBUG) log('TELEMETRY-CONNECT-BLOCKED', host, port);
          try {
            clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
            clientSocket.destroy();
          } catch {}
          return;
        }

        if (!isMitmHost(host, options.extraMitmHosts)) {
          const upstreamCfg = resolveUpstreamForHost(host, rules);
          if (DEBUG) log('TUNNEL', host, port, upstreamCfg ? `via=${upstreamCfg.raw}` : 'direct');
          let established = false;
          let upstream = null;
          let clientClosed = false;

          const attachTunnel = (sock) => {
            if (clientClosed || clientSocket.destroyed) {
              try { sock.destroy(); } catch {}
              return;
            }
            upstream = sock;
            try {
              upstream.setTimeout(0);
              established = true;
              clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
              if (head && head.length) upstream.write(head);
              upstream.pipe(clientSocket);
              clientSocket.pipe(upstream);
            } catch {
              try { upstream.destroy(); } catch {}
              try { clientSocket.destroy(); } catch {}
            }
            upstream.on('error', (error) => {
              if (DEBUG) log('TUNNEL-ERROR', host, String(error));
              try { clientSocket.destroy(); } catch {}
            });
            upstream.on('close', () => {
              try { clientSocket.destroy(); } catch {}
            });
          };

          clientSocket.on('error', () => {
            clientClosed = true;
            if (upstream) {
              try { upstream.destroy(); } catch {}
            }
          });
          clientSocket.on('close', () => {
            clientClosed = true;
            if (upstream) {
              try { upstream.destroy(); } catch {}
            }
          });

          if (upstreamCfg) {
            openUpstreamTunnel(upstreamCfg, host, port, rules.upstreamTimeoutMs).then(
              attachTunnel,
              (error) => {
                if (DEBUG) log('TUNNEL-UPSTREAM-ERROR', host, String(error));
                if (!established && !clientSocket.destroyed) {
                  try {
                    clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');
                  } catch {}
                }
                try { clientSocket.destroy(); } catch {}
              }
            );
            return;
          }

          upstream = net.connect(port, host, () => attachTunnel(upstream));
          upstream.setTimeout(rules.upstreamTimeoutMs, () => {
            if (!established) {
              try { upstream.destroy(); } catch {}
            }
          });
          upstream.on('error', (error) => {
            if (DEBUG) log('TUNNEL-ERROR', host, String(error));
            if (!established) {
              try {
                clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');
              } catch {}
            }
            try { clientSocket.destroy(); } catch {}
          });
          return;
        }

        if (DEBUG) log('MITM-CONNECT', host, port);
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        const local = net.connect(tlsLocalPort, '127.0.0.1', () => {
          if (head && head.length) local.write(head);
          local.pipe(clientSocket);
          clientSocket.pipe(local);
        });
        local.on('error', (error) => {
          if (DEBUG) log('LOCAL-PIPE-ERROR', host, String(error));
          try { clientSocket.destroy(); } catch {}
        });
        local.on('close', () => {
          try { clientSocket.destroy(); } catch {}
        });
        clientSocket.on('error', () => {
          try { local.destroy(); } catch {}
        });
        clientSocket.on('close', () => {
          try { local.destroy(); } catch {}
        });
      });

      proxyServer = {
        close: () => {
          try { upstreamAgent.destroy(); } catch {}
          for (const proxied of proxiedAgents.values()) {
            try { proxied.destroy(); } catch {}
          }
          proxiedAgents.clear();
          try { proxy.close(); } catch {}
          try { tlsServer.close(); } catch {}
          try { httpServer.close(); } catch {}
        },
      };
      const initialRulesForPort = resolveRules();
      const desiredPort = Number(options.port || initialRulesForPort.proxyPort) || 0;
      const onProxyError = (err) => {
        if (err && err.code === 'EADDRINUSE' && desiredPort !== 0) {
          log('PROXY-PORT-IN-USE', desiredPort, 'falling back to ephemeral port');
          proxy.removeListener('error', onProxyError);
          proxy.on('error', reject);
          proxy.listen(0, '127.0.0.1');
          return;
        }
        reject(err);
      };
      proxy.on('error', onProxyError);
      proxy.once('listening', () => {
        proxy.removeListener('error', onProxyError);
        proxy.on('error', (err) => log('PROXY-SERVER-ERROR', String(err)));
        boundProxyPort = proxy.address().port;
        runtimeState.proxyPort = boundProxyPort;
        log('proxy listening on 127.0.0.1:' + boundProxyPort);
        resolve(boundProxyPort);
      });
      proxy.listen(desiredPort, '127.0.0.1');
    });
  });
}
