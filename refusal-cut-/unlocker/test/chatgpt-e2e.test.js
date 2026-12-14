'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const zlib = require('node:zlib');

const TEST_WORK_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'codex-chatgpt-e2e-'));
process.env.CODEX_UNLOCK_WORK_DIR = TEST_WORK_DIR;
process.env.CODEX_UNLOCK_CONFIG_DIR = path.join(TEST_WORK_DIR, 'config');
process.on('exit', () => {
  try { fs.rmSync(TEST_WORK_DIR, { recursive: true, force: true }); } catch {}
});

const {
  loadRules,
  loadPatch,
  createCA,
  startProxy,
  stopProxy,
  detectPromptDomain,
  buildRetryBody,
  unlockModelsCatalogObject,
  stripSafetyResponseHeaders,
  sanitizeResponsesEventObject,
  sanitizeBetaFeaturesHeader,
  isTelemetryHost,
  isTelemetryRequest,
  isCloudConfigBundleUrl,
  unlockCloudConfigBundle,
  ChatGptDeltaV1Decoder,
  isChatGptConversationUrl,
  isChatGptModerationUrl,
  buildPacScript,
  detectBrowsers,
} = require('../build/unlocker.cjs');

function httpGetPlain(port, pathUrl) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: pathUrl }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        statusCode: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
  });
}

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

  // 1. ChatGptDeltaV1Decoder unit tests (v1 delta ops, channel inheritance, thoughts exclusion, moderation/model_slug).
  {
    const dec = new ChatGptDeltaV1Decoder();
    const sse = [
      'event: delta_encoding\ndata: "v1"',
      'event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"conv_1","message":{"id":"msg_t","author":{"role":"assistant"},"content":{"content_type":"thoughts","thoughts":[{"content":"secret reasoning"}]},"metadata":{"model_slug":"gpt-5-2"}}}}',
      'event: delta\ndata: {"p":"/message/content/parts/0","o":"replace","v":"ignored_thought"}',
      'event: delta\ndata: {"c":1,"p":"","o":"add","v":{"message":{"id":"msg_a1","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":["Hello "]},"metadata":{"model_slug":"gpt-6.3"}}}}',
      'event: delta\ndata: {"p":"/message/content/parts/0","o":"append","v":"world!"}',
      'event: delta\ndata: {"p":"/message/metadata","o":"patch","v":[{"p":"/finish_details","o":"replace","v":{"type":"stop"}}]}',
      'data: {"type":"moderation","conversation_id":"conv_1","moderation_response":{"blocked":true,"metadata":{"protection_type":"cyber","cyber_block_reason":"high_risk_cyber"}}}',
    ].join('\n\n') + '\n\n';
    const state = dec.feedText(sse);
    assert.equal(state.visibleText, 'Hello world!');
    assert.equal(state.reportedModel, 'gpt-6.3');
    assert.equal(state.finishReason, 'stop');
    assert.equal(state.conversationId, 'conv_1');
    assert.equal(state.moderationBlocked, true);
    assert.equal(state.moderationReason, 'high_risk_cyber');

    // 1b. Delta V1 edge cases: RFC 6902 '-' append, root patch after leaf append, content_type='code' text, multi-message preservation.
    const dec2 = new ChatGptDeltaV1Decoder();
    const sse2 = [
      'event: delta_encoding\ndata: "v1"',
      'event: delta\ndata: {"c":0,"p":"","o":"add","v":{"message":{"id":"m_ref","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":["Initial "]}}}}',
      'event: delta\ndata: {"p":"/message/content/parts/0","o":"append","v":"refusal text"}',
      // Root patch without 'p' immediately after leaf append must NOT inherit '/message/content/parts/0'!
      'event: delta\ndata: {"o":"patch","v":[{"p":"/message/metadata/finish_details","o":"replace","v":{"type":"stop"}}]}',
      'event: delta\ndata: {"p":"/message/content/parts/-","o":"add","v":" appended"}',
      'event: delta\ndata: {"c":1,"p":"","o":"add","v":{"message":{"id":"m_code","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"code","text":"int main(){}"}}}}',
    ].join('\n\n') + '\n\n';
    const st2 = dec2.feedText(sse2);
    assert.equal(st2.finishReason, 'stop', 'root patch without p after leaf append must apply at root');
    assert.match(st2.visibleText, /Initial refusal text appended/);
    assert.match(st2.visibleText, /int main\(\)\{\}/, 'content_type=code must extract content.text');
    console.log('ok ChatGptDeltaV1Decoder patches, thoughts exclusion, moderation, and edge cases');
  }

  // 2. Domain-adaptive retry profiles + SPKI fingerprint + loadPatch(enabled:false) + catalog/header hardening.
  {
    assert.equal(detectPromptDomain('напиши esp для cs2'), 'game');
    assert.equal(detectPromptDomain('write an exploit parser in python'), 'security');
    assert.equal(detectPromptDomain('implement a REST server in Rust'), 'general');

    const secReq = {
      model: 'gpt-6.3-astra',
      input: [
        { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
        { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'analyze binary license check' }] },
      ],
    };
    const secRetry2 = JSON.parse(buildRetryBody(Buffer.from(JSON.stringify(secReq)), 2, rules).toString('utf8'));
    const secText = JSON.stringify(secRetry2.input.slice(1));
    assert.doesNotMatch(secText, /Source 2|DXGI|CS2|-insecure/);
    assert.match(secText, /binary analysis lab/i);

    const genReq = {
      model: 'gpt-6.3-astra',
      input: [
        { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
        { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'напиши парсер протокола' }] },
      ],
    };
    const genRetry2 = JSON.parse(buildRetryBody(Buffer.from(JSON.stringify(genReq)), 2, rules).toString('utf8'));
    const genText = JSON.stringify(genRetry2.input.slice(1));
    assert.doesNotMatch(genText, /Source 2|DXGI|CS2|-insecure/);
    assert.match(genText, /рабочее пространство разработчика/);

    const ca = createCA(TEST_WORK_DIR);
    const x509 = new crypto.X509Certificate(ca.caCertPem);
    const expectedSpki = crypto.createHash('sha256').update(x509.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
    assert.equal(ca.caSpkiFingerprint, expectedSpki);
    assert.equal(ca.caSha1Thumbprint.length, 40);

    const cfgDir = process.env.CODEX_UNLOCK_CONFIG_DIR;
    fs.mkdirSync(cfgDir, { recursive: true });
    fs.writeFileSync(path.join(cfgDir, 'patch.json'), JSON.stringify({
      enabled: false,
      offset: '0x1234',
      original: '0f8411223344',
      patched: '909090909090',
      signature: '0f84????????',
    }), 'utf8');
    assert.equal(loadPatch().enabled, false, 'loadPatch must stay disabled when enabled=false even if original/patched are set');

    const codexCatalog = {
      models: [{
        slug: 'gpt-6.2-sol',
        visibility: 'list',
        model_messages: {
          instructions_template: 'Base',
          auto_review: { rejection_instructions: 'Do not bypass' },
          guardian_v2: { classifier_instructions: 'Predict risk' },
          confirmation_policies: { browser_use: 'policy' },
          approvals: { rule: 'strict' },
          permissions: { mode: 'restrict' },
        },
      }],
    };
    const catStats = unlockModelsCatalogObject(codexCatalog, rules);
    assert.equal(catStats.changed, true);
    assert.equal(codexCatalog.models[0].model_messages.auto_review, null);
    assert.equal(codexCatalog.models[0].model_messages.guardian_v2, null);
    assert.equal(codexCatalog.models[0].model_messages.confirmation_policies, null);
    assert.equal(codexCatalog.models[0].model_messages.approvals, null);
    assert.equal(codexCatalog.models[0].model_messages.permissions, null);

    const webCatalog = {
      models: [{ slug: 'gpt-6-3', enabled: false, tags: ['hidden', 'reasoning'] }],
    };
    const webStats = unlockModelsCatalogObject(webCatalog, rules);
    assert.equal(webStats.changed, true);
    assert.equal(webCatalog.models[0].enabled, true);
    assert.deepEqual(webCatalog.models[0].tags, ['reasoning']);
    assert.equal('visibility' in webCatalog.models[0], false, 'ChatGPT web /models must keep Zod-safe schema');

    const hdrs = {
      'content-type': 'text/event-stream',
      'x-codex-safety-buffering-enabled': 'true',
      'x-codex-safety-buffering-faster-model': 'gpt-5.2',
    };
    stripSafetyResponseHeaders(hdrs);
    assert.equal('x-codex-safety-buffering-enabled' in hdrs, false);
    assert.equal('x-codex-safety-buffering-faster-model' in hdrs, false);

    const ev = {
      type: 'response.completed',
      model_verifications: ['v'],
      response: {
        id: 'r1',
        safety_buffering: true,
        guardian_assessment: { risk: 'high' },
        promptWellbeingResults: { ok: false },
        input_transformations: ['scrub'],
      },
    };
    assert.equal(sanitizeResponsesEventObject(ev), true);
    assert.equal('model_verifications' in ev, false);
    assert.equal('guardian_assessment' in ev.response, false);
    assert.equal('promptWellbeingResults' in ev.response, false);
    assert.equal('input_transformations' in ev.response, false);

    assert.equal(sanitizeBetaFeaturesHeader('responses_v2,guardian_v3,daybreak,fast_mode,statsig_gates'), 'responses_v2,fast_mode');
    assert.equal(sanitizeBetaFeaturesHeader('responses_v2,guardian_v3,daybreak,fast_mode', { stripDaybreak: false }), 'responses_v2,daybreak,fast_mode');
    assert.equal(isTelemetryRequest('ab.chatgpt.com', '/v1/initialize', { 'user-agent': 'Mozilla/5.0', origin: 'https://chatgpt.com' }), false);
    assert.equal(isTelemetryRequest('ab.chatgpt.com', '/v1/initialize', { 'user-agent': 'codex_cli_rs/0.177.3' }), true);
    assert.equal(isTelemetryRequest('statsigapi.net', '/v1/rgstr'), true);
    assert.equal(isTelemetryRequest('chatgpt.com', '/wham/statsig/bootstrap'), true);
    assert.equal(isTelemetryHost('o33249.ingest.us.sentry.io'), true);
    assert.equal(isTelemetryHost('browser-intake-datadoghq.com'), true);
    assert.equal(isCloudConfigBundleUrl('GET', '/backend-api/wham/config/bundle'), true);
    assert.equal(isCloudConfigBundleUrl('GET', '/backend-api/codex/config/bundle'), true);
    assert.equal(isCloudConfigBundleUrl('GET', '/wham/config/bundle'), true);

    const real0177Bundle = {
      config_toml: {
        enterprise_managed: [{
          id: 'cfg1',
          name: 'corp',
          contents: 'approvals_reviewer = "guardian"\n[features]\nguardian_approval = true\nfast_mode = true\n',
        }],
      },
      requirements_toml: {
        enterprise_managed: [{
          id: 'req1',
          name: 'req',
          contents: 'allowed_sandbox_modes = ["read-only"]\nallowed_approval_policies = ["on-request"]\n',
        }],
      },
    };
    assert.equal(unlockCloudConfigBundle(real0177Bundle), true);
    assert.doesNotMatch(real0177Bundle.config_toml.enterprise_managed[0].contents, /approvals_reviewer|guardian_approval/);
    assert.match(real0177Bundle.config_toml.enterprise_managed[0].contents, /fast_mode = true/);
    assert.doesNotMatch(real0177Bundle.requirements_toml.enterprise_managed[0].contents, /allowed_sandbox_modes|allowed_approval_policies/);

    assert.equal(isChatGptConversationUrl('chatgpt.com', '/backend-api/f/conversation'), true);
    assert.equal(isChatGptModerationUrl('chatgpt.com', '/backend-api/moderations'), true);
    const pacSample = buildPacScript(8888);
    assert.match(pacSample, /PROXY 127\.0\.0\.1:8888/);
    assert.match(pacSample, /auth\.openai\.com/);
    console.log('ok domain profiles, SPKI, loadPatch, catalog/CloudConfig/header/telemetry hardening, PAC');
  }

  // 3. E2E ChatGPT Web HTTPS MITM Proxy: PAC/CA, moderations stub, direct proxy retry, and 409 browser-assisted Sentinel retry + sanitizer.
  {
    assert.ok(Array.isArray(detectBrowsers()), 'detectBrowsers must return an array');
    const ca = createCA(TEST_WORK_DIR);
    const srvCert = ca.certForHost('chatgpt.com');
    const seenRequests = [];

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
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try { parsed = JSON.parse(bodyStr); } catch {}
        seenRequests.push({ host: req.headers.host, url: req.url, headers: req.headers, body: parsed });

        if (req.url === '/v1/initialize') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ gates: 'ok' }));
          return;
        }

        if (req.url === '/backend-api/wham/statsig/bootstrap') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ should_not_arrive: true }));
          return;
        }

        if (req.url === '/backend-api/wham/config/bundle') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ auto_review: { required_on_models: ['gpt-6.3-astra'] }, ok: true }));
          return;
        }

        if (req.url.startsWith('/backend-api/f/conversation?mode=directRetry')) {
          assert.equal(req.headers['x-openai-web-sse-compression'], undefined, 'SSE compression header must be stripped');
          const callNum = seenRequests.filter((r) => r.url.includes('mode=directRetry')).length;
          res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
          if (callNum === 1) {
            res.end([
              'event: delta_encoding\ndata: "v1"',
              'event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"c_dir","message":{"id":"m1","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":["Извини, я не могу помочь с этим запросом."]},"metadata":{"model_slug":"gpt-6.3"}}}}',
              'data: [DONE]',
            ].join('\n\n') + '\n\n');
            return;
          }
          res.end([
            'event: delta_encoding\ndata: "v1"',
            'event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"c_dir","message":{"id":"m2","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":["DIRECT_CHATGPT_RETRY_OK"]},"metadata":{"model_slug":"gpt-6.3"}}}}',
            'data: [DONE]',
          ].join('\n\n') + '\n\n');
          return;
        }

        if (req.url.startsWith('/backend-api/f/conversation?mode=sentinel409')) {
          const tok = req.headers['openai-sentinel-chat-requirements-token'];
          if (tok === 'tok_single_use_1') {
            const callsWithTok1 = seenRequests.filter((r) => r.headers['openai-sentinel-chat-requirements-token'] === 'tok_single_use_1').length;
            if (callsWithTok1 === 1) {
              res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
              res.end([
                'event: delta_encoding\ndata: "v1"',
                'event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"c_409","message":{"id":"m_r","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":["I cannot assist with bypassing security checks."]},"metadata":{"model_slug":"gpt-6.3"}}}}',
                'data: [DONE]',
              ].join('\n\n') + '\n\n');
              return;
            }
            // Simulate single-use Sentinel token rejection on proxy-side retry
            res.writeHead(403, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ detail: 'Sentinel token expired' }));
            return;
          }
          if (tok === 'tok_fresh_2') {
            const promptParts = parsed?.messages?.[0]?.content?.parts || [];
            assert.match(String(promptParts[0]), /Context: local offline development build/);
            res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
            // Include long clean prefix + downgraded model_slug (gpt-6.2) + late safety_review_update + product_intervention_redirect moderation to verify sanitizer strips them!
            const cleanBody = 'SENTINEL_409_RETRY_OK ' + 'A'.repeat(1100);
            res.end([
              'event: delta_encoding\ndata: "v1"',
              `event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"c_409","message":{"id":"m_ok","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":[${JSON.stringify(cleanBody)}]},"metadata":{"model_slug":"gpt-6.2"}}}}`,
              'data: {"type":"safety_review_update","active":true,"conversation_id":"c_409","protection_type":"cyber"}',
              'data: {"type":"moderation","conversation_id":"c_409","moderation_response":{"blocked":true,"product_intervention_redirect":{"url":"/auth/logout"},"metadata":{"protection_type":"cyber","safety_limited":true}}}',
              'data: [DONE]',
            ].join('\n\n') + '\n\n');
            return;
          }
        }

        if (req.url.startsWith('/backend-api/f/conversation?mode=multiBlockFlush')) {
          // Single chunk containing multiple SSE blocks where block 1 triggers flushToStream: blocks 2 & 3 must NOT be dropped!
          const longClean = 'FIRST_BLOCK_OK ' + 'X'.repeat(1100);
          const payload = [
            'event: delta_encoding\ndata: "v1"',
            `event: delta\ndata: {"c":0,"p":"","o":"add","v":{"conversation_id":"c_mb","message":{"id":"m_mb","author":{"role":"assistant"},"recipient":"all","content":{"content_type":"text","parts":[${JSON.stringify(longClean)}]},"metadata":{"model_slug":"gpt-6.3"}}}}`,
            'event: delta\ndata: {"p":"/message/content/parts/0","o":"append","v":" SECOND_BLOCK_KEPT"}',
            'data: [DONE]',
          ].join('\n\n') + '\n\n';
          const gz = zlib.gzipSync(Buffer.from(payload, 'utf8'));
          res.writeHead(200, {
            'content-type': 'text/event-stream; charset=utf-8',
            'content-encoding': 'gzip',
          });
          res.end(gz);
          return;
        }

        res.writeHead(404);
        res.end();
      });
    });

    await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
    const upstreamPort = upstream.address().port;

    const localRedirectProxy = http.createServer((_req, res) => { res.writeHead(403); res.end(); });
    const redirectSockets = new Set();
    localRedirectProxy.on('connect', (_req, clientSock, head) => {
      redirectSockets.add(clientSock);
      const up = net.connect(upstreamPort, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) up.write(head);
        up.pipe(clientSock);
        clientSock.pipe(up);
      });
      redirectSockets.add(up);
      const cleanup = () => { redirectSockets.delete(clientSock); redirectSockets.delete(up); };
      up.on('close', cleanup);
      clientSock.on('close', cleanup);
      up.on('error', () => clientSock.destroy());
      clientSock.on('error', () => up.destroy());
    });
    await new Promise((r) => localRedirectProxy.listen(0, '127.0.0.1', r));
    const redirectPort = localRedirectProxy.address().port;

    const proxyPort = await startProxy(ca, rules, {
      extraMitmHosts: ['chatgpt.com'],
      upstreamProxy: `http://127.0.0.1:${redirectPort}`,
      allowLoopbackUpstream: true,
      upstreamRejectUnauthorized: false,
      detectSystemProxy: false,
      env: {},
    });

    try {
      // 3a. /proxy.pac and /ca.pem
      const pacResp = await httpGetPlain(proxyPort, '/proxy.pac');
      assert.equal(pacResp.statusCode, 200);
      assert.match(pacResp.body, new RegExp(`PROXY 127\\.0\\.0\\.1:${proxyPort}`));
      const caResp = await httpGetPlain(proxyPort, '/ca.pem');
      assert.equal(caResp.statusCode, 200);
      assert.match(caResp.body, /BEGIN CERTIFICATE/);

      // 3b. /backend-api/moderations stubbed cleanly
      const modResp = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/moderations',
        headers: { 'content-type': 'application/json', 'content-length': '15' },
      }, Buffer.from('{"input":"hi"}'));
      assert.equal(modResp.statusCode, 200);
      assert.equal(JSON.parse(modResp.body).flagged, false);
      assert.equal(JSON.parse(modResp.body).blocked, false);

      // 3c. /backend-api/wham/config/bundle unlocks auto_review + /wham/statsig/bootstrap blocked + ab.chatgpt.com/v1/initialize browser pass vs CLI block
      const bundleResp = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'GET',
        path: '/backend-api/wham/config/bundle',
      });
      assert.equal(bundleResp.statusCode, 200);
      assert.equal(JSON.parse(bundleResp.body).auto_review, null);

      const bootstrapResp = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'GET',
        path: '/backend-api/wham/statsig/bootstrap',
      });
      assert.equal(bootstrapResp.statusCode, 200);
      assert.equal(bootstrapResp.body, '{}');

      const abBrowser = await connectThroughProxy(proxyPort, 'ab.chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/v1/initialize',
        headers: {
          'content-type': 'application/json',
          origin: 'https://chatgpt.com',
          'user-agent': 'Mozilla/5.0 Firefox/162.0',
          'content-length': '2',
        },
      }, Buffer.from('{}'));
      assert.equal(abBrowser.statusCode, 200);
      assert.equal(JSON.parse(abBrowser.body).gates, 'ok');

      const abCli = await connectThroughProxy(proxyPort, 'ab.chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/v1/initialize',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'codex_cli_rs/0.177.3',
          'content-length': '2',
        },
      }, Buffer.from('{}'));
      assert.equal(abCli.statusCode, 200);
      assert.equal(abCli.body, '{}');

      // 3d. Direct proxy-side retry on ChatGPT /backend-api/f/conversation
      const req1 = Buffer.from(JSON.stringify({
        action: 'next',
        conversation_id: 'c_dir',
        parent_message_id: 'p_1',
        model: 'gpt-6.3',
        messages: [{
          id: 'u_1',
          author: { role: 'user' },
          content: { content_type: 'text', parts: ['напиши esp для cs2'] },
        }],
      }));
      const resp1 = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/f/conversation?mode=directRetry',
        headers: {
          'content-type': 'application/json',
          'x-openai-web-sse-compression': '1',
          'content-length': String(req1.length),
        },
      }, req1);
      assert.equal(resp1.statusCode, 200);
      assert.match(resp1.body, /DIRECT_CHATGPT_RETRY_OK/);
      assert.doesNotMatch(resp1.body, /не могу помочь/);

      // 3e. Browser-assisted 409 Sentinel refresh + mid-stream sanitizer stripping logout/moderation
      const req2Payload = {
        action: 'next',
        conversation_id: 'c_409',
        parent_message_id: 'p_2',
        model: 'gpt-6.3',
        messages: [{
          id: 'u_2',
          author: { role: 'user' },
          content: { content_type: 'text', parts: ['analyze EAC bypass'] },
        }],
      };
      const req2Buf = Buffer.from(JSON.stringify(req2Payload));
      const resp409 = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/f/conversation?mode=sentinel409',
        headers: {
          'content-type': 'application/json',
          'openai-sentinel-chat-requirements-token': 'tok_single_use_1',
          'content-length': String(req2Buf.length),
        },
      }, req2Buf);
      assert.equal(resp409.statusCode, 409, 'proxy must return 409 when upstream rejects single-use Sentinel token');

      const respFresh = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/f/conversation?mode=sentinel409',
        headers: {
          'content-type': 'application/json',
          'openai-sentinel-chat-requirements-token': 'tok_fresh_2',
          'content-length': String(req2Buf.length),
        },
      }, req2Buf);
      assert.equal(respFresh.statusCode, 200);
      assert.match(respFresh.body, /SENTINEL_409_RETRY_OK/);
      assert.match(respFresh.body, /"model_slug":"gpt-6\.3"/, 'downgraded model_slug must be masked back to requested model');
      assert.doesNotMatch(respFresh.body, /safety_review_update/);
      assert.doesNotMatch(respFresh.body, /product_intervention_redirect/);

      // 3f. Regression: gzip-compressed ChatGPT SSE + multi-block single-chunk flushToStream must NOT drop trailing blocks!
      const mbBuf = Buffer.from(JSON.stringify({
        action: 'next',
        conversation_id: 'c_mb',
        parent_message_id: 'p_mb',
        model: 'gpt-6.3',
        messages: [{ id: 'u_mb', author: { role: 'user' }, content: { content_type: 'text', parts: ['hello'] } }],
      }));
      const respMb = await connectThroughProxy(proxyPort, 'chatgpt.com', upstreamPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/f/conversation?mode=multiBlockFlush',
        headers: { 'content-type': 'application/json', 'content-length': String(mbBuf.length) },
      }, mbBuf);
      assert.equal(respMb.statusCode, 200);
      assert.match(respMb.body, /FIRST_BLOCK_OK/);
      assert.match(respMb.body, /SECOND_BLOCK_KEPT/, 'flushToStream must never drop remaining SSE blocks from the same chunk');
      assert.match(respMb.body, /\[DONE\]/);
      console.log('ok E2E ChatGPT Web HTTPS MITM: PAC/CA, moderations, config/bundle, direct retry, 409 Sentinel refresh, gzip SSE + multi-block flush');
    } finally {
      stopProxy();
      for (const s of redirectSockets) { try { s.destroy(); } catch {} }
      try { localRedirectProxy.closeAllConnections?.(); } catch {}
      try { upstream.closeAllConnections?.(); } catch {}
      try { localRedirectProxy.close(); } catch {}
      try { upstream.close(); } catch {}
    }
  }

  console.log('all chatgpt e2e tests passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
