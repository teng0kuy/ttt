import fs from 'node:fs';
import http from 'node:http';

import {
  VERSION,
  CA_PATH,
  CA_BUNDLE_PATH,
  LOG_PATH,
  ENDPOINT_PATH,
  runtimeState,
  getConfigDir,
  rulesPath,
  log,
  loadJsonStrict,
  saveJson,
  loadFlags,
  loadDeny,
  loadRules,
} from './config.js';
import { formatUpstreamProxy, resolveEffectiveUpstreamProxy } from './proxy.js';

let controlServer = null;

export function stopControlServer() {
  if (controlServer) {
    try { controlServer.close(); } catch {}
    controlServer = null;
  }
  try {
    if (fs.existsSync(ENDPOINT_PATH)) {
      const raw = JSON.parse(fs.readFileSync(ENDPOINT_PATH, 'utf8'));
      if (raw && raw.pid === process.pid) {
        fs.rmSync(ENDPOINT_PATH, { force: true });
      }
    }
  } catch {}
}

export function startControlServer(rulesOrStore, proxyPort, options = {}) {
  const token = options.token || runtimeState.controlToken;
  const rulesFilePath = options.rulesFilePath || rulesPath();
  const isStore = rulesOrStore && typeof rulesOrStore.get === 'function';
  const getRules = () => (isStore ? rulesOrStore.get() : rulesOrStore);

  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const send = (statusCode, value) => {
        try {
          res.writeHead(statusCode, { 'content-type': 'application/json' });
          res.end(JSON.stringify(value));
        } catch {}
      };

      const providedToken = String(req.headers['x-codex-token'] || '');
      if (providedToken !== token) {
        send(403, { ok: false, error: 'forbidden' });
        return;
      }

      let pathname = '/';
      try {
        pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
      } catch {}

      if (pathname === '/status') {
        const currentRules = getRules();
        send(200, {
          ok: true,
          version: VERSION,
          mode: runtimeState.mode || 'cli',
          wsMode: currentRules.wsMode || 'mitm',
          unlockModels: currentRules.unlockModels !== false,
          blockTelemetry: currentRules.blockTelemetry !== false,
          chatgptEnabled: currentRules.chatgptEnabled !== false,
          domainAdaptiveRetry: currentRules.domainAdaptiveRetry !== false,
          autoAdapt: currentRules.autoAdapt === true,
          strictHosts: currentRules.strictHosts === true,
          configPatched: runtimeState.configPatched === true,
          modelsCachePatched: runtimeState.modelsCachePatched === true,
          binaryPatched: runtimeState.binaryPatched === true,
          caInstalled: runtimeState.caInstalled === true,
          desktopExe: runtimeState.desktopExe || '',
          desktopVersion: runtimeState.desktopVersion || '',
          desktopPid: runtimeState.desktopPid || 0,
          upstreamProxy: runtimeState.upstreamProxy || 'direct',
          flags: Object.keys(loadFlags()).length,
          deniedFlags: loadDeny().length,
          proxyPort,
          pacUrl: `http://127.0.0.1:${proxyPort}/proxy.pac`,
          codexHome: runtimeState.codexHome || '',
          caPath: CA_PATH,
          caBundlePath: CA_BUNDLE_PATH,
          caSpkiFingerprint: options.caSpkiFingerprint || '',
          stats: { ...runtimeState.stats },
          configDir: getConfigDir(),
          logPath: LOG_PATH,
        });
        return;
      }

      if (pathname === '/reload') {
        if (req.method !== 'POST') {
          send(405, { ok: false, error: 'method not allowed' });
          return;
        }
        try {
          const updated = isStore && typeof rulesOrStore.reload === 'function'
            ? rulesOrStore.reload()
            : loadRules(rulesFilePath);
          const selfPorts = [proxyPort, runtimeState.controlPort].filter((p) => Number.isInteger(p) && p > 0);
          runtimeState.upstreamProxy = formatUpstreamProxy(
            resolveEffectiveUpstreamProxy(updated, { env: process.env }, selfPorts).cfg
          );
          runtimeState.wsMode = updated.wsMode || 'mitm';
          send(200, {
            ok: true,
            reloaded: true,
            wsMode: runtimeState.wsMode,
            autoAdapt: updated.autoAdapt === true,
            strictHosts: updated.strictHosts === true,
            upstreamProxy: runtimeState.upstreamProxy,
          });
        } catch (error) {
          send(500, { ok: false, error: String(error) });
        }
        return;
      }

      if (pathname === '/auto-adapt') {
        if (req.method !== 'POST') {
          send(405, { ok: false, error: 'method not allowed' });
          return;
        }
        let raw;
        try {
          raw = loadJsonStrict(rulesFilePath);
        } catch (error) {
          log('AUTO-ADAPT rules.json parse error, refusing to overwrite:', String(error));
          send(500, { ok: false, error: 'rules.json is invalid JSON' });
          return;
        }
        const currentRules = getRules();
        const nextAutoAdapt = !(currentRules.autoAdapt === true);
        raw.autoAdapt = nextAutoAdapt;
        if (isStore && typeof rulesOrStore.setAutoAdapt === 'function') {
          rulesOrStore.setAutoAdapt(nextAutoAdapt);
        } else {
          currentRules.autoAdapt = nextAutoAdapt;
        }
        saveJson(rulesFilePath, raw);
        log('AUTO-ADAPT', nextAutoAdapt ? 'enabled' : 'disabled');
        send(200, { ok: true, autoAdapt: nextAutoAdapt });
        return;
      }

      if (pathname === '/rollback') {
        if (req.method !== 'POST') {
          send(405, { ok: false, error: 'method not allowed' });
          return;
        }
        send(200, { ok: true, action: 'rollback' });
        log('ROLLBACK requested from control endpoint');
        if (typeof options.onRollback === 'function') {
          setTimeout(() => {
            Promise.resolve(options.onRollback()).catch((error) => log('ROLLBACK-ERROR', String(error)));
          }, 150);
        }
        return;
      }

      if (pathname === '/quit') {
        if (req.method !== 'POST') {
          send(405, { ok: false, error: 'method not allowed' });
          return;
        }
        send(200, { ok: true, action: 'quit' });
        if (typeof options.onQuit === 'function') {
          setTimeout(() => {
            Promise.resolve(options.onQuit()).catch((error) => log('QUIT-ERROR', String(error)));
          }, 150);
        }
        return;
      }

      send(404, { ok: false, error: 'not found' });
    });

    controlServer = server;
    server.on('error', (error) => {
      log('CONTROL-ERROR', String(error));
      resolve(0);
    });
    server.listen(0, '127.0.0.1', () => {
      runtimeState.controlPort = server.address().port;
      if (options.writeEndpointFile !== false) {
        saveJson(ENDPOINT_PATH, {
          pid: process.pid,
          controlPort: runtimeState.controlPort,
          proxyPort,
          token,
          caPath: CA_PATH,
        });
      }
      log('CONTROL_PORT=' + runtimeState.controlPort);
      resolve(runtimeState.controlPort);
    });
  });
}
