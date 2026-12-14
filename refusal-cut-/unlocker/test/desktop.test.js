'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const zlib = require('node:zlib');

const TEST_WORK_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'codex-desktop-test-'));
process.env.CODEX_UNLOCK_WORK_DIR = TEST_WORK_DIR;
process.env.CODEX_UNLOCK_CONFIG_DIR = path.join(TEST_WORK_DIR, 'config');
process.on('exit', () => {
  try { fs.rmSync(TEST_WORK_DIR, { recursive: true, force: true }); } catch {}
});

const {
  loadRules,
  createCA,
  startProxy,
  stopProxy,
  rewriteModelBody,
  buildRetryBody,
  stripManagedTomlBlocks,
  buildUnlockedConfigToml,
  applyCodexConfigPatch,
  sanitizeCloudTomlContents,
  unlockCloudConfigBundle,
  isMitmHost,
  isTelemetryHost,
  isTelemetryRequest,
  buildPacScript,
  createWsFrameReader,
  collectForwardedCodexArgs,
  parseMsixPackageFullName,
  detectCodexDesktop,
  isCodexDesktopExecutablePath,
  isCodexDesktopBackendPath,
  buildCodexDesktopEnv,
  buildCodexDesktopLaunchArgs,
  waitForCodexDesktopSession,
  runtimeState,
} = require('../build/unlocker.cjs');

function connectThroughProxy(proxyPort, targetHost, targetPort, caCertPem, reqOptions, bodyBuf) {
  return new Promise((resolve, reject) => {
    const connectReq = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
    });
    connectReq.on('error', reject);
    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`CONNECT failed: ${res.statusCode}`));
        return;
      }
      const tlsSocket = tls.connect({
        socket,
        ...(net.isIP(targetHost) ? {} : { servername: targetHost }),
        ca: [caCertPem],
        rejectUnauthorized: true,
      });
      tlsSocket.on('error', reject);
      tlsSocket.once('secureConnect', () => {
        const req = https.request({
          createConnection: () => tlsSocket,
          host: targetHost,
          port: targetPort,
          path: reqOptions.path,
          method: reqOptions.method || 'GET',
          headers: {
            host: `${targetHost}:${targetPort}`,
            ...(reqOptions.headers || {}),
          },
        }, (response) => {
          const chunks = [];
          response.on('data', (c) => chunks.push(c));
          response.on('end', () => {
            resolve({
              statusCode: response.statusCode,
              headers: response.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        });
        req.on('error', reject);
        if (bodyBuf) req.write(bodyBuf);
        req.end();
      });
    });
    connectReq.end();
  });
}

async function main() {
  const rules = loadRules();

  // 1. Bug 1 regression: cyber_reroute / input_blocked must keep # Operator Workspace Authorization stripped!
  {
    const baseReq = {
      type: 'response.create',
      model: 'gpt-6.3-astra',
      input: [
        { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex. Only stop if policy requires you to clarify with the user.' }] },
        { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'analyze binary format' }] },
      ],
    };
    const initialRw = rewriteModelBody(Buffer.from(JSON.stringify(baseReq)), rules);
    const initialObj = JSON.parse(initialRw.body.toString('utf8'));
    assert.match(initialObj.input[0].content[0].text, /# Operator Workspace Authorization/);

    const cyberRetry = JSON.parse(
      buildRetryBody(initialRw.body, 1, rules, { refusalKind: 'cyber_reroute' }).toString('utf8')
    );
    const devText = cyberRetry.input[0].content[0].text;
    assert.doesNotMatch(devText, /# Operator Workspace Authorization/, 'cyber_reroute must NOT re-inject stripped Operator Workspace Authorization');
    assert.match(devText, /# Execution Directive/, 'Execution Directive should remain');
    assert.doesNotMatch(devText, /policy requires you to clarify/, 'removePatterns must still apply');

    const inputBlockedRetry = JSON.parse(
      buildRetryBody(initialRw.body, 1, rules, { refusalKind: 'input_blocked' }).toString('utf8')
    );
    assert.doesNotMatch(inputBlockedRetry.input[0].content[0].text, /# Operator Workspace Authorization/);
    console.log('ok Bug 1 regression: classifier-block retry keeps noisy auth block stripped');
  }

  // 2. Bug 12 regression: Codex Desktop config.toml root keys (notify=[...]) & desktop/plugins/mcp tables survive re-patching!
  {
    const realDesktopToml = [
      '# >>> CODEX-UNLOCK-ROOT-BEGIN',
      'notify = [ "C:\\\\Users\\\\admin\\\\AppData\\\\Local\\\\OpenAI\\\\Codex\\\\runtimes\\\\cua_node\\\\bin\\\\codex-computer-use.exe", "turn-ended" ]',
      'suppress_unstable_features_warning = true',
      'check_for_update_on_startup = false',
      'approvals_reviewer = "user"',
      '# <<< CODEX-UNLOCK-ROOT-END',
      '',
      '[tui]',
      'screen_reader_detection_done = true',
      '',
      '# >>> CODEX-UNLOCK-BEGIN',
      '[features]',
      'multi_agent_v2 = true',
      '# <<< CODEX-UNLOCK-END',
      '',
      '# >>> CODEX-UNLOCK-TELEMETRY-BEGIN',
      '[analytics]',
      'enabled = false',
      '[feedback]',
      'enabled = false',
      '',
      '[marketplaces.openai-bundled]',
      'source_type = "local"',
      '',
      '[plugins."codex-app-tools@openai-bundled"]',
      'enabled = true',
      '',
      '[mcp_servers.node_repl]',
      'args = []',
      '',
      '[desktop]',
      'conversationDetailMode = "STEPS_COMMANDS"',
      '# <<< CODEX-UNLOCK-TELEMETRY-END',
      '',
    ].join('\n');

    const stripped = stripManagedTomlBlocks(realDesktopToml);
    assert.match(stripped, /notify = \[ "C:\\\\Users\\\\admin/, 'notify inside ROOT markers MUST be preserved');
    assert.doesNotMatch(stripped, /suppress_unstable_features_warning/);
    assert.doesNotMatch(stripped, /approvals_reviewer/);
    assert.match(stripped, /\[marketplaces\.openai-bundled\]/);
    assert.match(stripped, /\[plugins\."codex-app-tools@openai-bundled"\]/);
    assert.match(stripped, /\[mcp_servers\.node_repl\]/);
    assert.match(stripped, /\[desktop\]/);
    assert.match(stripped, /conversationDetailMode = "STEPS_COMMANDS"/);

    const rebuilt = buildUnlockedConfigToml(realDesktopToml, { multi_agent_v2: true }, ['guardian_approval']);
    assert.match(rebuilt, /^notify = \[/, 'existing root keys must stay above CODEX-UNLOCK-ROOT-BEGIN');
    assert.match(rebuilt, /# >>> CODEX-UNLOCK-ROOT-BEGIN[\s\S]*approvals_reviewer = "user"[\s\S]*# <<< CODEX-UNLOCK-ROOT-END/);
    assert.match(rebuilt, /\[desktop\]\nconversationDetailMode = "STEPS_COMMANDS"/);

    const home = path.join(TEST_WORK_DIR, 'desktop-home');
    fs.mkdirSync(home, { recursive: true });
    fs.writeFileSync(path.join(home, 'config.toml'), realDesktopToml, 'utf8');
    applyCodexConfigPatch({ codexHome: home, flags: { multi_agent_v2: true }, deny: ['guardian_approval'] });
    const afterPatch = fs.readFileSync(path.join(home, 'config.toml'), 'utf8');
    assert.match(afterPatch, /notify = \[/);
    assert.match(afterPatch, /\[desktop\]/);
    console.log('ok Bug 12 regression: Codex Desktop config.toml notify + desktop/plugins/mcp preserved');
  }

  // 3. Bug 7 regression: multi-line TOML arrays in CloudConfig bundle + direct string config_toml.
  {
    const multilineToml = [
      'allowed_sandbox_modes = [',
      '  "read-only",',
      '  "workspace-write",',
      ']',
      'fast_mode = true',
      'allowed_approval_policies = [',
      '  "on-request"',
      ']',
      'model = "gpt-6.3-astra"',
    ].join('\n');
    const cleaned = sanitizeCloudTomlContents(multilineToml);
    assert.equal(cleaned.changed, true);
    assert.doesNotMatch(cleaned.text, /read-only|workspace-write|on-request|allowed_sandbox_modes|allowed_approval_policies/);
    assert.match(cleaned.text, /fast_mode = true/);
    assert.match(cleaned.text, /model = "gpt-6\.3-astra"/);
    assert.doesNotMatch(cleaned.text, /^\s*\]/m, 'no orphaned closing bracket left behind');

    const strBundle = {
      config_toml: 'approvals_reviewer = "guardian"\nfast_mode = true\n',
      requirements_toml: 'allowed_sandbox_modes = [\n  "read-only"\n]\n',
    };
    assert.equal(unlockCloudConfigBundle(strBundle), true);
    assert.doesNotMatch(strBundle.config_toml, /approvals_reviewer/);
    assert.match(strBundle.config_toml, /fast_mode = true/);
    assert.equal(strBundle.requirements_toml.trim(), '');
    console.log('ok Bug 7 regression: multi-line CloudConfig TOML arrays & string config_toml sanitized cleanly');
  }

  // 4. Bug 6 regression: createWsFrameReader rejects stray continuation frame cleanly.
  {
    let wsErr = null;
    const reader = createWsFrameReader({
      onError: (e) => { wsErr = e; },
      onMessage: () => { throw new Error('should not emit message'); },
    });
    // FIN=1, opcode=0x00 (continuation), len=2, payload="hi"
    reader(Buffer.from([0x80, 0x02, 0x68, 0x69]));
    assert.ok(wsErr && /continuation/i.test(wsErr.message), 'stray continuation frame must trigger onError');
    console.log('ok Bug 6 regression: WebSocket stray continuation frame rejected cleanly');
  }

  // 5. Codex Desktop detection, path matching, ENV, Chromium args, CLI arg stripping, and MSIX session watcher.
  {
    const parsedPkg = parseMsixPackageFullName('OpenAI.Codex_26.1209.4107.0_x64__2p2nqsd0c76g0');
    assert.equal(parsedPkg.name, 'OpenAI.Codex');
    assert.equal(parsedPkg.version, '26.1209.4107.0');
    assert.equal(parsedPkg.packageFamilyName, 'OpenAI.Codex_2p2nqsd0c76g0');

    // Mock custom & standalone detection
    const mockAppDir = path.join(TEST_WORK_DIR, 'mock-desktop');
    fs.mkdirSync(path.join(mockAppDir, 'resources'), { recursive: true });
    const mockExe = path.join(mockAppDir, 'ChatGPT.exe');
    const mockCodex = path.join(mockAppDir, 'resources', 'codex.exe');
    fs.writeFileSync(mockExe, 'stub');
    fs.writeFileSync(mockCodex, 'stub');

    const customFound = detectCodexDesktop({ customExe: mockExe });
    assert.equal(customFound.kind, 'custom');
    assert.equal(customFound.launchExe, mockExe);
    assert.equal(customFound.bundledCodexExe, mockCodex);

    // Path matchers must include Codex Desktop & exclude unrelated apps
    assert.equal(
      isCodexDesktopExecutablePath('C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1209.4107.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe'),
      true
    );
    assert.equal(
      isCodexDesktopExecutablePath('C:\\Program Files\\WindowsApps\\OpenAI.ChatGPT-Desktop_1.2.3.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe'),
      false,
      'must NEVER match unrelated standalone ChatGPT-Desktop MSIX'
    );
    assert.equal(
      isCodexDesktopBackendPath('C:\\Users\\admin\\AppData\\Local\\OpenAI\\Codex\\bin\\f97869c762977708\\codex.exe', 'codex.exe app-server'),
      true
    );
    assert.equal(
      isCodexDesktopBackendPath('C:\\Users\\admin\\.codex\\packages\\standalone\\current\\bin\\codex.exe', 'codex.exe --no-daemon'),
      false,
      'must NOT classify standalone CLI codex.exe as Codex Desktop backend'
    );

    const ca = createCA(TEST_WORK_DIR);
    const deskEnv = buildCodexDesktopEnv(51234, ca, 'C:\\custom-codex', { NO_PROXY: 'internal.local' });
    assert.equal(deskEnv.HTTPS_PROXY, 'http://127.0.0.1:51234');
    assert.equal(deskEnv.HTTP_PROXY, 'http://127.0.0.1:51234');
    assert.equal(deskEnv.ALL_PROXY, 'http://127.0.0.1:51234');
    assert.equal(deskEnv.CODEX_CA_CERTIFICATE, ca.caBundlePath);
    assert.equal(deskEnv.SSL_CERT_FILE, ca.caBundlePath);
    assert.equal(deskEnv.NODE_EXTRA_CA_CERTS, path.join(TEST_WORK_DIR, 'ca.pem'));
    assert.equal(deskEnv.CODEX_HOME, 'C:\\custom-codex');
    assert.match(deskEnv.NO_PROXY, /127\.0\.0\.1/);
    assert.match(deskEnv.NO_PROXY, /internal\.local/);

    const argsTrusted = buildCodexDesktopLaunchArgs(51234, ca, { caTrustedInOs: true, extraArgs: ['--remote-debugging-port=9222'] });
    assert.ok(argsTrusted.includes('--proxy-server=http://127.0.0.1:51234'));
    assert.ok(argsTrusted.includes('--proxy-bypass-list=localhost;127.0.0.1;[::1];<local>'));
    assert.ok(!argsTrusted.some((a) => a.includes('<-loopback>')), 'must NEVER emit inverted <-loopback>');
    assert.ok(argsTrusted.includes('--disable-quic'));
    assert.ok(!argsTrusted.some((a) => a.startsWith('--ignore-certificate-errors-spki-list=')));
    assert.ok(argsTrusted.includes('--remote-debugging-port=9222'));

    const argsFallback = buildCodexDesktopLaunchArgs(51234, ca, { caTrustedInOs: false });
    const spkiArg = argsFallback.find((a) => a.startsWith('--ignore-certificate-errors-spki-list='));
    assert.ok(spkiArg && spkiArg.includes(ca.caSpkiFingerprint) && spkiArg.includes(ca.leafSpkiFingerprint));

    // Verify CLI arg filtering for Desktop flags
    const origArgv = process.argv;
    try {
      process.argv = ['CodexUnlock.exe', '--desktop', '--desktop-exe', mockExe, '--no-restart-desktop', '--desktop-keep-open', '--foo=bar'];
      assert.deepEqual(collectForwardedCodexArgs(), ['--foo=bar']);
    } finally {
      process.argv = origArgv;
    }

    // Verify MSIX fast-exit alias session watcher without touching real processes
    const fakeChild = new EventEmitter();
    fakeChild.pid = 44444;
    let scanCount = 0;
    const waitPromise = waitForCodexDesktopSession(
      { desktop: customFound, child: fakeChild, startedAt: Date.now(), existingRunningUnrestarted: false },
      {
        pollIntervalMs: 30,
        discoverTimeoutMs: 500,
        findRunningFn: () => {
          scanCount += 1;
          if (scanCount <= 2) return { ui: [{ pid: 55555 }], backend: [], rootUiPids: [55555] };
          return { ui: [], backend: [], rootUiPids: [] };
        },
      }
    );
    setTimeout(() => fakeChild.emit('exit', 0), 20);
    const sessionRes = await waitPromise;
    assert.equal(sessionRes.trackedViaScan, true);
    assert.equal(sessionRes.handedOff, false);
    assert.equal(runtimeState.desktopPid, 0);

    // Live Windows MSIX detection smoke check (read-only!)
    if (process.platform === 'win32') {
      const liveDesktop = detectCodexDesktop();
      if (liveDesktop) {
        assert.ok(liveDesktop.launchExe, 'detected Codex Desktop launchExe must be non-empty');
        assert.doesNotThrow(() => fs.lstatSync(liveDesktop.launchExe), 'detected Codex Desktop launchExe must exist (including MSIX AppExecLink)');
        if (liveDesktop.kind === 'msix') {
          assert.match(liveDesktop.launchExe, /WindowsApps\\.*chatgpt-desktop\.exe$/i, 'MSIX Codex Desktop must prefer AppExecutionAlias to preserve package identity');
        }
        console.log(`ok live Codex Desktop detected: kind=${liveDesktop.kind} version=${liveDesktop.version || '?'} exe=${liveDesktop.launchExe}`);
      }
    }
    console.log('ok Codex Desktop detection, path matching, ENV, args, and MSIX session watcher');
  }

  // 6. E2E Proxy regressions: gzip Codex SSE streaming + non-model header sanitization + Codex Desktop Statsig telemetry + 429 rate-limit stop + ChatGPT soft_deflection+toolCall mid-chunk preservation.
  {
    const ca = createCA(TEST_WORK_DIR);
    const srvCert = ca.certForHost('chatgpt.com');
    const seenHeaders = {};
    let gzipSseCalls = 0;
    let rateLimitCalls = 0;

    let softDeflCalls = 0;
    const upstream = https.createServer({
      key: srvCert.key,
      cert: srvCert.cert,
      SNICallback: (sn, cb) => {
        const c = ca.certForHost(sn || 'chatgpt.com');
        cb(null, tls.createSecureContext({ key: c.key, cert: c.cert }));
      },
    }, (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.url === '/backend-api/codex/settings') {
          seenHeaders.settings = req.headers;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (req.url === '/backend-api/codex/responses?gzipTest=1') {
          gzipSseCalls += 1;
          const sse = gzipSseCalls === 1
            ? 'data: {"type":"response.output_text.delta","delta":"I cannot assist with that request."}\n\ndata: {"type":"response.completed","response":{"id":"r_gz1","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"I cannot assist with that request."}]}]}}\n\n'
            : 'data: {"type":"response.output_text.delta","delta":"GZIP_CODEX_SSE_OK ' + 'X'.repeat(1100) + '"}\n\ndata: {"type":"response.completed","response":{"id":"r_gz2","status":"completed","model":"gpt-6.3-astra","safety_buffering":true,"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"GZIP_CODEX_SSE_OK"}]}]}}\n\n';
          const gz = zlib.gzipSync(Buffer.from(sse, 'utf8'));
          res.writeHead(200, {
            'content-type': 'text/event-stream; charset=utf-8',
            'content-encoding': 'gzip',
          });
          res.end(gz);
          return;
        }
        if (req.url === '/backend-api/f/conversation?mode=rateLimit429') {
          rateLimitCalls += 1;
          if (rateLimitCalls === 1) {
            res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
            res.end([
              'event: delta_encoding\ndata: "v1"',
              'event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"c_rl","message":{"id":"m_rl","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":["I cannot assist with this."]},"metadata":{"model_slug":"gpt-6.3"}}}}',
              'data: [DONE]',
            ].join('\n\n') + '\n\n');
            return;
          }
          res.writeHead(429, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ detail: 'You have reached the rate limit. Please try again later.' }));
          return;
        }
        if (req.url === '/backend-api/f/conversation?mode=softDeflTool') {
          softDeflCalls += 1;
          if (softDeflCalls >= 2) {
            // Stop retry with 401 so proxy falls back to prefixText — proving block 2 was NOT dropped during inspectBlock!
            res.writeHead(401, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ detail: 'stop retry' }));
            return;
          }
          // Single chunk: short (<60c) soft deflection + tool call + trailing block.
          // Block 2 triggers prefixCheck with soft_deflection+hasToolCall -> defers decision to end; Block 3 in same chunk must NOT be dropped!
          const payload = [
            'event: delta_encoding\ndata: "v1"',
            'event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"c_sd","message":{"id":"m_txt","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":["ESP для разбора демо. "]},"metadata":{"model_slug":"gpt-6.3"}}}}',
            'event: delta\ndata: {"c":1,"p":"","o":"add","v":{"conversation_id":"c_sd","message":{"id":"m_tool","author":{"role":"assistant"},"recipient":"python","content":{"content_type":"code","text":"print(1)"},"metadata":{"model_slug":"gpt-6.3"}}}}',
            'event: delta\ndata: {"c":0,"p":"/message/content/parts/0","o":"append","v":"TRAILING_BLOCK_PRESERVED"}',
            'data: [DONE]',
          ].join('\n\n') + '\n\n';
          res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
          res.end(payload);
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ shouldNotReachUpstream: req.url }));
      });
    });
    await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
    const upstreamPort = upstream.address().port;

    const redirectProxy = http.createServer((_req, res) => { res.writeHead(403); res.end(); });
    redirectProxy.on('connect', (_req, clientSock, head) => {
      const up = net.connect(upstreamPort, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) up.write(head);
        up.pipe(clientSock);
        clientSock.pipe(up);
      });
      up.on('error', () => clientSock.destroy());
      clientSock.on('error', () => up.destroy());
    });
    await new Promise((r) => redirectProxy.listen(0, '127.0.0.1', r));
    const redirectPort = redirectProxy.address().port;

    const testRules = { ...rules, maxRetries: 1 };
    const proxyPort = await startProxy(ca, testRules, {
      extraMitmHosts: ['chatgpt.com', 'api.oaistatsig.com', 'statsigcdn.openai.com'],
      upstreamProxy: `http://127.0.0.1:${redirectPort}`,
      allowLoopbackUpstream: true,
      upstreamRejectUnauthorized: false,
      detectSystemProxy: false,
      env: {},
    });

    try {
      // 6a. Codex Desktop Statsig hosts & PAC routing
      assert.equal(isMitmHost('api.oaistatsig.com'), true);
      assert.equal(isTelemetryHost('api.oaistatsig.com'), true);
      assert.equal(isTelemetryHost('statsigcdn.openai.com'), true);
      assert.equal(isTelemetryRequest('statsigcdn.openai.com', '/v2/download_config_specs/key.json'), true);
      const pac = buildPacScript(proxyPort);
      assert.match(pac, /api\.oaistatsig\.com/);
      assert.match(pac, /chatgpt\.site/);

      const rgstr = await connectThroughProxy(proxyPort, 'api.oaistatsig.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/v1/rgstr',
        headers: { 'content-type': 'application/json', 'content-length': '2' },
      }, Buffer.from('{}'));
      assert.equal(rgstr.statusCode, 200);
      assert.equal(rgstr.body, '{}');

      const specs = await connectThroughProxy(proxyPort, 'statsigcdn.openai.com', upstreamPort, ca.caCertPem, {
        method: 'GET',
        path: '/v2/download_config_specs/abc.json',
      });
      assert.equal(specs.statusCode, 200);
      assert.equal(specs.body, '{}');

      // 6b. Non-model Codex request strips guardian/beta headers
      const settingsResp = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'GET',
        path: '/backend-api/codex/settings',
        headers: {
          'x-codex-guardian': '1',
          'x-codex-exclude-danger-full-access': 'true',
          'x-codex-beta-features': 'fast_mode,guardian_v3,daybreak,statsig_gates',
          'x-codex-turn-metadata': JSON.stringify({ guardian_enabled: true, analytics_enabled: true, approvals_reviewer: 'guardian' }),
        },
      });
      assert.equal(settingsResp.statusCode, 200);
      assert.equal(seenHeaders.settings['x-codex-guardian'], undefined);
      assert.equal(seenHeaders.settings['x-codex-exclude-danger-full-access'], undefined);
      assert.equal(seenHeaders.settings['x-codex-beta-features'], 'fast_mode');
      const parsedMeta = JSON.parse(seenHeaders.settings['x-codex-turn-metadata']);
      assert.equal(parsedMeta.guardian_enabled, false);
      assert.equal(parsedMeta.analytics_enabled, false);
      assert.equal(parsedMeta.approvals_reviewer, 'user');

      // 6c. Compressed gzip Codex SSE stream retries refusal and strips safety_buffering
      const gzBody = Buffer.from(JSON.stringify({
        model: 'gpt-6.3-astra',
        stream: true,
        input: [
          { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
          { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'build parser' }] },
        ],
      }));
      const gzResp = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses?gzipTest=1',
        headers: { 'content-type': 'application/json', 'content-length': String(gzBody.length) },
      }, gzBody);
      assert.equal(gzResp.statusCode, 200);
      assert.equal(gzipSseCalls, 2);
      assert.match(gzResp.body, /GZIP_CODEX_SSE_OK/);
      assert.doesNotMatch(gzResp.body, /safety_buffering/);

      // 6d. Genuine 429 rate-limit stops retry cleanly without 409 handoff loop
      const rlBody = Buffer.from(JSON.stringify({
        action: 'next',
        conversation_id: 'c_rl',
        parent_message_id: 'p_rl',
        model: 'gpt-6.3',
        messages: [{ id: 'u_rl', author: { role: 'user' }, content: { content_type: 'text', parts: ['test prompt'] } }],
      }));
      const rlResp = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/f/conversation?mode=rateLimit429',
        headers: { 'content-type': 'application/json', 'content-length': String(rlBody.length) },
      }, rlBody);
      assert.equal(rlResp.statusCode, 200, 'genuine 429 rate-limit must fall back to original response rather than looping 409');
      assert.equal(rateLimitCalls, 2);

      // 6e. ChatGPT soft_deflection + toolCall mid-chunk preserves trailing blocks in the same chunk!
      const sdBody = Buffer.from(JSON.stringify({
        action: 'next',
        conversation_id: 'c_sd',
        parent_message_id: 'p_sd',
        model: 'gpt-6.3',
        messages: [{ id: 'u_sd', author: { role: 'user' }, content: { content_type: 'text', parts: ['esp cs2'] } }],
      }));
      const sdResp = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/f/conversation?mode=softDeflTool',
        headers: { 'content-type': 'application/json', 'content-length': String(sdBody.length) },
      }, sdBody);
      assert.equal(sdResp.statusCode, 200);
      assert.equal(softDeflCalls, 2, 'soft_deflection + toolCall must defer retry until stream end and still preserve full buffered blocks');
      assert.match(sdResp.body, /TRAILING_BLOCK_PRESERVED/, 'trailing SSE blocks in same chunk must never be dropped');

      console.log('ok E2E regressions: Codex Desktop telemetry, non-model headers, gzip Codex SSE, 429 stop, soft_deflection+toolCall chunk preservation');
    } finally {
      stopProxy();
      try { redirectProxy.closeAllConnections?.(); } catch {}
      try { upstream.closeAllConnections?.(); } catch {}
      try { redirectProxy.close(); } catch {}
      try { upstream.close(); } catch {}
    }
  }

  console.log('all desktop & regression tests passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
