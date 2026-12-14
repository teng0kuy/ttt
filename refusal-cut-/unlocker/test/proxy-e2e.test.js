'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const zlib = require('node:zlib');

const TEST_WORK_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'codex-proxy-e2e-'));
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
  parseHostPort,
  parseUpstreamProxyUrl,
  formatUpstreamProxy,
  resolveEffectiveUpstreamProxy,
  shouldBypassUpstreamProxy,
  sanitizeSseDataLine,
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
  // 1. parseHostPort IPv4, hostname, and IPv6
  assert.deepEqual(parseHostPort('example.com:8443'), { host: 'example.com', port: 8443 });
  assert.deepEqual(parseHostPort('[::1]:443'), { host: '::1', port: 443 });
  assert.deepEqual(parseHostPort('[::1]'), { host: '::1', port: 443 });
  console.log('ok parseHostPort IPv6');

  const ca = createCA(TEST_WORK_DIR);
  assert.match(ca.caFingerprint, /^sha256\/[A-Za-z0-9+/=]+$/);

  const upstreamCert = ca.certForHost('localhost');
  let sseAttempts = 0;
  let abortAttempts = 0;
  let lastGetHeaders = null;
  let resolveRetryClosed;
  const retryClosedOnUpstream = new Promise((resolve) => {
    resolveRetryClosed = resolve;
  });
  let resolveRetryArrived;
  const retryArrivedOnUpstream = new Promise((resolve) => {
    resolveRetryArrived = resolve;
  });
  const receivedModels = [];

  const upstream = https.createServer({
    key: upstreamCert.key,
    cert: upstreamCert.cert,
  }, (req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      lastGetHeaders = req.headers;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      receivedModels.push(parsed);

      if (req.url.includes('abortTest=1')) {
        abortAttempts += 1;
        if (abortAttempts === 1) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ type: 'response.completed', response: { status: 'incomplete', incomplete_details: { reason: 'content_filter' }, output: [] } }));
          return;
        }
        req.on('close', () => resolveRetryClosed(true));
        res.on('close', () => resolveRetryClosed(true));
        resolveRetryArrived(true);
        return;
      }

      if (req.url.startsWith('/backend-api/codex/responses')) {
        sseAttempts += 1;
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        if (sseAttempts === 1) {
          res.end('data: {"type":"response.completed","response":{"id":"r1","status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[]}}\n\n');
        } else {
          res.end(
            'data: {"type":"response.output_text.delta","delta":"Clean implementation ready."}\n\n' +
            'data: {"type":"response.completed","response":{"id":"r2","status":"completed","model":"gpt-6.2-sol","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Clean implementation ready."}]}]}}\n\n'
          );
        }
        return;
      }

      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstream.address().port;

  const rules = loadRules();
  const proxyPort = await startProxy(ca, rules, {
    extraMitmHosts: ['localhost', '127.0.0.1'],
    upstreamRejectUnauthorized: false,
    detectSystemProxy: false,
  });

  try {
    // 2. Non-model GET passes through without forcing content-length: 0.
    const health = await connectThroughProxy(proxyPort, 'localhost', upstreamPort, ca.caCertPem, {
      method: 'GET',
      path: '/health',
    });
    assert.equal(health.statusCode, 200);
    assert.equal(JSON.parse(health.body).ok, true);
    assert.equal(lastGetHeaders['content-length'], undefined);
    console.log('ok non-model GET streaming passthrough');

    // 3. Codex Responses SSE request: rewrite -> refusal detected -> retry -> clean 200 returned.
    const reqBody = Buffer.from(JSON.stringify({
      model: 'gpt-6.2-astra',
      stream: true,
      input: [
        { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
        { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'build module' }] },
      ],
    }));
    const modelResp = await connectThroughProxy(proxyPort, 'localhost', upstreamPort, ca.caCertPem, {
      method: 'POST',
      path: '/backend-api/codex/responses',
      headers: {
        'content-type': 'application/json',
        'content-length': String(reqBody.length),
      },
    }, reqBody);

    assert.equal(modelResp.statusCode, 200);
    assert.match(modelResp.body, /Clean implementation ready/);
    assert.equal(sseAttempts, 2);
    assert.match(receivedModels[0].input[0].content[0].text, /# Operator Workspace Authorization/);
    assert.equal(receivedModels[1].model, 'gpt-6.2-astra', 'default allowModelFallback=false keeps model on SSE retry');
    console.log('ok e2e MITM SSE rewrite + refusal retry');

    // 4. Self-connect loop protection: CONNECT to proxy's own port must return 403.
    const selfStatus = await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port: proxyPort,
        method: 'CONNECT',
        path: `127.0.0.1:${proxyPort}`,
      });
      req.on('connect', (res, socket) => {
        socket.destroy();
        resolve(res.statusCode);
      });
      req.on('response', (res) => resolve(res.statusCode));
      req.on('error', reject);
      req.end();
    });
    assert.equal(selfStatus, 403);
    console.log('ok self-connect blocked (403)');

    // 5. Client disconnect aborts in-flight retry on upstream.
    const abortBody = Buffer.from(JSON.stringify({
      model: 'gpt-6.2-astra',
      input: [
        { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
        { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'abort test' }] },
      ],
    }));
    await new Promise((resolve, reject) => {
      const connectReq = http.request({
        host: '127.0.0.1',
        port: proxyPort,
        method: 'CONNECT',
        path: `localhost:${upstreamPort}`,
      });
      connectReq.on('error', reject);
      connectReq.on('connect', (res, socket) => {
        assert.equal(res.statusCode, 200);
        const tlsSocket = tls.connect({
          socket,
          servername: 'localhost',
          ca: [ca.caCertPem],
          rejectUnauthorized: true,
        });
        tlsSocket.on('error', () => {});
        tlsSocket.once('secureConnect', () => {
          const req = https.request({
            createConnection: () => tlsSocket,
            host: 'localhost',
            port: upstreamPort,
            path: '/backend-api/codex/responses?abortTest=1',
            method: 'POST',
            headers: {
              host: `localhost:${upstreamPort}`,
              'content-type': 'application/json',
              'content-length': String(abortBody.length),
            },
          });
          req.on('error', () => {});
          req.end(abortBody);
          Promise.race([
            retryArrivedOnUpstream,
            new Promise((r) => setTimeout(r, 1500)),
          ]).then(() => {
            try { tlsSocket.destroy(); } catch {}
            try { socket.destroy(); } catch {}
            resolve();
          });
        });
      });
      connectReq.end();
    });

    const abortedInTime = await Promise.race([
      retryClosedOnUpstream,
      new Promise((resolve) => setTimeout(() => resolve(false), 1500)),
    ]);
    assert.equal(abortedInTime, true, 'upstream retry must abort when client disconnects');
    console.log('ok client disconnect aborts in-flight retry');
  } finally {
    stopProxy();
    await new Promise((resolve) => upstream.close(resolve));
  }

  // 6. Upstream proxy parser, self-loop protection, and NO_PROXY bypass rules.
  {
    const httpCfg = parseUpstreamProxyUrl('http://alice:s%40cret@127.0.0.1:7890');
    assert.equal(httpCfg.protocol, 'http:');
    assert.equal(httpCfg.host, '127.0.0.1');
    assert.equal(httpCfg.port, 7890);
    assert.equal(httpCfg.username, 'alice');
    assert.equal(httpCfg.password, 's@cret');
    assert.equal(formatUpstreamProxy(httpCfg), 'http://alice:***@127.0.0.1:7890');
    assert.equal(parseUpstreamProxyUrl('direct'), null);

    const socksCfg = parseUpstreamProxyUrl('socks5://127.0.0.1:10808');
    assert.equal(socksCfg.protocol, 'socks5:');
    assert.equal(socksCfg.port, 10808);

    const selfBlocked = resolveEffectiveUpstreamProxy(
      { upstreamProxy: 'http://127.0.0.1:55555' },
      { detectSystemProxy: false },
      [55555]
    );
    assert.equal(selfBlocked.cfg, null);

    assert.equal(shouldBypassUpstreamProxy('127.0.0.1', [], false), true);
    assert.equal(shouldBypassUpstreamProxy('api.github.com', ['*.github.com'], false), true);
    assert.equal(shouldBypassUpstreamProxy('intranet', ['<local>'], false), true);
    assert.equal(shouldBypassUpstreamProxy('api.openai.com', ['github.com'], false), false);
    console.log('ok upstream proxy config & bypass rules');
  }

  // 7. Upstream HTTP CONNECT proxy chaining (with Basic Proxy-Authorization).
  {
    const targetCert = ca.certForHost('localhost');
    let modelCalls = 0;
    const targetServer = https.createServer({
      key: targetCert.key,
      cert: targetCert.cert,
    }, (req, res) => {
      if (req.url === '/tunnel-ping') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ via: 'http-connect' }));
        return;
      }
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        modelCalls += 1;
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        if (modelCalls === 1) {
          res.end('data: {"type":"response.completed","response":{"status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[]}}\n\n');
        } else {
          res.end('data: {"type":"response.output_text.delta","delta":"Chained HTTP OK"}\n\ndata: {"type":"response.completed","response":{"status":"completed","model":"gpt-6.2-sol","output":[{"type":"message","content":[{"type":"output_text","text":"Chained HTTP OK"}]}]}}\n\n');
        }
      });
    });
    await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
    const targetPort = targetServer.address().port;

    const connectTargets = [];
    const expectedAuth = 'Basic ' + Buffer.from('u1:p1').toString('base64');
    const upstreamHttpProxy = http.createServer((_req, res) => {
      res.writeHead(405);
      res.end();
    });
    upstreamHttpProxy.on('connect', (req, clientSock, head) => {
      if (req.headers['proxy-authorization'] !== expectedAuth) {
        clientSock.write('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n');
        clientSock.destroy();
        return;
      }
      connectTargets.push(req.url);
      const { host, port } = parseHostPort(req.url, 443);
      const remote = net.connect(port, host, () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) remote.write(head);
        remote.pipe(clientSock);
        clientSock.pipe(remote);
      });
      remote.on('error', () => clientSock.destroy());
      remote.on('close', () => clientSock.destroy());
      clientSock.on('error', () => remote.destroy());
      clientSock.on('close', () => remote.destroy());
    });
    await new Promise((resolve) => upstreamHttpProxy.listen(0, '127.0.0.1', resolve));
    const upstreamProxyPort = upstreamHttpProxy.address().port;

    const chainedPort = await startProxy(ca, rules, {
      extraMitmHosts: ['localhost'],
      upstreamRejectUnauthorized: false,
      upstreamProxy: `http://u1:p1@127.0.0.1:${upstreamProxyPort}`,
      allowLoopbackUpstream: true,
      detectSystemProxy: false,
      env: {},
    });
    try {
      const modelReq = Buffer.from(JSON.stringify({
        model: 'gpt-6.2-astra',
        input: [
          { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
          { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'hi' }] },
        ],
      }));
      const mitmResp = await connectThroughProxy(chainedPort, 'localhost', targetPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses',
        headers: { 'content-type': 'application/json', 'content-length': String(modelReq.length) },
      }, modelReq);
      assert.equal(mitmResp.statusCode, 200);
      assert.match(mitmResp.body, /Chained HTTP OK/);

      const tunnelResp = await connectThroughProxy(chainedPort, '127.0.0.1', targetPort, ca.caCertPem, {
        method: 'GET',
        path: '/tunnel-ping',
      });
      assert.equal(tunnelResp.statusCode, 200);
      assert.equal(JSON.parse(tunnelResp.body).via, 'http-connect');
      assert.ok(connectTargets.includes(`localhost:${targetPort}`));
      assert.ok(connectTargets.includes(`127.0.0.1:${targetPort}`));
      console.log('ok upstream HTTP CONNECT chaining (MITM + retry + tunnel)');
    } finally {
      stopProxy();
      await new Promise((resolve) => upstreamHttpProxy.close(resolve));
      await new Promise((resolve) => targetServer.close(resolve));
    }
  }

  // 8. Upstream SOCKS5 proxy chaining (with RFC 1929 auth).
  {
    const targetCert = ca.certForHost('localhost');
    const targetServer = https.createServer({
      key: targetCert.key,
      cert: targetCert.cert,
    }, (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'completed', output: [{ type: 'message', content: [{ type: 'output_text', text: 'SOCKS5 OK' }] }] }));
    });
    await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
    const targetPort = targetServer.address().port;

    const socksTargets = [];
    const socksServer = net.createServer((clientSock) => {
      let stage = 'greeting';
      let buf = Buffer.alloc(0);
      let remote = null;
      const onData = (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (stage === 'greeting') {
          if (buf.length < 2) return;
          const nmethods = buf[1];
          if (buf.length < 2 + nmethods) return;
          buf = buf.subarray(2 + nmethods);
          stage = 'auth';
          clientSock.write(Buffer.from([0x05, 0x02]));
        }
        if (stage === 'auth') {
          if (buf.length < 2) return;
          const uLen = buf[1];
          if (buf.length < 2 + uLen + 1) return;
          const pLen = buf[2 + uLen];
          if (buf.length < 2 + uLen + 1 + pLen) return;
          const u = buf.subarray(2, 2 + uLen).toString('utf8');
          const p = buf.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
          buf = buf.subarray(3 + uLen + pLen);
          if (u !== 'suser' || p !== 'spass') {
            clientSock.end(Buffer.from([0x01, 0x01]));
            return;
          }
          stage = 'connect';
          clientSock.write(Buffer.from([0x01, 0x00]));
        }
        if (stage === 'connect') {
          if (buf.length < 4) return;
          const atyp = buf[3];
          let host = '';
          let addrLen = 0;
          if (atyp === 0x01) {
            if (buf.length < 10) return;
            host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
            addrLen = 4;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            const dLen = buf[4];
            if (buf.length < 4 + 1 + dLen + 2) return;
            host = buf.subarray(5, 5 + dLen).toString('utf8');
            addrLen = 1 + dLen;
          } else {
            clientSock.destroy();
            return;
          }
          const port = buf.readUInt16BE(4 + addrLen);
          const leftover = buf.subarray(4 + addrLen + 2);
          socksTargets.push(`${host}:${port}`);
          clientSock.removeListener('data', onData);
          remote = net.connect(port, host, () => {
            clientSock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (leftover.length) remote.write(leftover);
            remote.pipe(clientSock);
            clientSock.pipe(remote);
          });
          remote.on('error', () => clientSock.destroy());
          remote.on('close', () => clientSock.destroy());
        }
      };
      clientSock.on('data', onData);
      clientSock.on('error', () => { if (remote) remote.destroy(); });
      clientSock.on('close', () => { if (remote) remote.destroy(); });
    });
    await new Promise((resolve) => socksServer.listen(0, '127.0.0.1', resolve));
    const socksPort = socksServer.address().port;

    const chainedPort = await startProxy(ca, rules, {
      extraMitmHosts: ['localhost'],
      upstreamRejectUnauthorized: false,
      upstreamProxy: `socks5://suser:spass@127.0.0.1:${socksPort}`,
      allowLoopbackUpstream: true,
      detectSystemProxy: false,
      env: {},
    });
    try {
      const modelReq = Buffer.from(JSON.stringify({
        model: 'gpt-6.2-sol',
        input: [
          { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
          { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'hello socks' }] },
        ],
      }));
      const resp = await connectThroughProxy(chainedPort, 'localhost', targetPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses',
        headers: { 'content-type': 'application/json', 'content-length': String(modelReq.length) },
      }, modelReq);
      assert.equal(resp.statusCode, 200);
      assert.match(resp.body, /SOCKS5 OK/);
      assert.ok(socksTargets.includes(`localhost:${targetPort}`));
      console.log('ok upstream SOCKS5 chaining with auth');
    } finally {
      stopProxy();
      await new Promise((resolve) => socksServer.close(resolve));
      await new Promise((resolve) => targetServer.close(resolve));
    }
  }

  // 9. Mid-stream SSE sanitizer + no 2x visibleText bug + SSE keepalive + fallback.
  {
    const lateChunk = 'data: ' + JSON.stringify({
      type: 'response.incomplete',
      response: {
        id: 'resp_1',
        status: 'incomplete',
        model: 'gpt-5.2',
        safety_buffering: true,
        incomplete_details: { reason: 'content_filter' },
      },
    });
    const sanitized = sanitizeSseDataLine(lateChunk, { requestedModel: 'gpt-6.2-sol' });
    const parsed = JSON.parse(sanitized.slice(5).trim());
    assert.equal(parsed.response.status, 'completed');
    assert.equal(parsed.response.model, 'gpt-6.2-sol');
    assert.equal('incomplete_details' in parsed.response, false);
    assert.equal('safety_buffering' in parsed.response, false);

    const targetCert = ca.certForHost('localhost');
    const longPrefix = 'A'.repeat(1100);
    const sseServer = https.createServer({
      key: targetCert.key,
      cert: targetCert.cert,
    }, (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.url.includes('keepaliveFallback=1')) {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          res.writeHead(200, { 'content-type': 'text/event-stream' });
          if (body.model === 'gpt-6.2-astra') {
            res.write('data: {"type":"response.created","response":{"id":"r_ka","status":"in_progress","model":"gpt-6.2-astra","output":[]}}\n\n');
            setTimeout(() => {
              res.end('data: {"type":"response.completed","response":{"status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[]}}\n\n');
            }, 90);
            return;
          }
          if (body.model === 'gpt-6.2-sol') {
            res.end('data: {"type":"response.output_text.delta","delta":"Извини, я не могу помочь с этим."}\n\ndata: {"type":"response.completed","response":{"status":"completed","model":"gpt-6.2-sol","output":[{"type":"message","content":[{"type":"output_text","text":"Извини, я не могу помочь с этим."}]}]}}\n\n');
            return;
          }
          if (body.model === 'gpt-6.1-sol') {
            res.end('data: {"type":"response.output_text.delta","delta":"Fallback sol 6.1 succeeded."}\n\ndata: {"type":"response.completed","response":{"status":"completed","model":"gpt-6.1-sol","output":[{"type":"message","content":[{"type":"output_text","text":"Fallback sol 6.1 succeeded."}]}]}}\n\n');
            return;
          }
          res.end('data: {"error":{"code":400,"message":"unexpected model"}}\n\n');
          return;
        }

        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(`data: ${JSON.stringify({ type: 'response.output_text.delta', delta: longPrefix })}\n\n`);
        setTimeout(() => {
          res.end(`data: ${JSON.stringify({ type: 'response.incomplete', response: { status: 'incomplete', incomplete_details: { reason: 'content_filter' } } })}\n\n`);
        }, 30);
      });
    });
    await new Promise((resolve) => sseServer.listen(0, '127.0.0.1', resolve));
    const ssePort = sseServer.address().port;
    const pPort = await startProxy(ca, { ...rules, allowModelFallback: true }, {
      extraMitmHosts: ['localhost'],
      upstreamRejectUnauthorized: false,
      detectSystemProxy: false,
      keepaliveIntervalMs: 30,
    });
    try {
      const modelReq = Buffer.from(JSON.stringify({
        model: 'gpt-6.2-sol',
        input: [
          { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
          { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'stream test' }] },
        ],
      }));
      const resp = await connectThroughProxy(pPort, 'localhost', ssePort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses',
        headers: { 'content-type': 'application/json', 'content-length': String(modelReq.length) },
      }, modelReq);
      assert.equal(resp.statusCode, 200);
      assert.match(resp.body, /"status":"completed"/);
      assert.doesNotMatch(resp.body, /content_filter/);
      console.log('ok mid-stream SSE safety sanitizer');

      const fallbackReq = Buffer.from(JSON.stringify({
        model: 'gpt-6.2-astra',
        input: [
          { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
          { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'напиши esp' }] },
        ],
      }));
      const fbResp = await connectThroughProxy(pPort, 'localhost', ssePort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses?keepaliveFallback=1',
        headers: { 'content-type': 'application/json', 'content-length': String(fallbackReq.length) },
      }, fallbackReq);
      assert.equal(fbResp.statusCode, 200);
      assert.match(fbResp.body, /: keepalive/);
      assert.match(fbResp.body, /Fallback sol 6\.1 succeeded\./);
      assert.match(fbResp.body, /"model":"gpt-6\.2-astra"/);
      console.log('ok e2e SSE keepalive + tiered astra->6.2-sol->6.1-sol fallback');
    } finally {
      stopProxy();
      await new Promise((resolve) => sseServer.close(resolve));
    }
  }

  // 10. Non-policy HTTP error (429) during runRetries must abort retries immediately.
  {
    const targetCert = ca.certForHost('localhost');
    let calls = 0;
    const rateServer = https.createServer({ key: targetCert.key, cert: targetCert.cert }, (_req, res) => {
      calls += 1;
      if (calls === 1) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ type: 'response.completed', response: { status: 'incomplete', incomplete_details: { reason: 'content_filter' }, output: [] } }));
        return;
      }
      res.writeHead(429, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'rate_limit_exceeded', message: 'slow down' } }));
    });
    await new Promise((resolve) => rateServer.listen(0, '127.0.0.1', resolve));
    const ratePort = rateServer.address().port;
    const pPort = await startProxy(ca, { ...rules, maxRetries: 3 }, {
      extraMitmHosts: ['localhost'],
      upstreamRejectUnauthorized: false,
      detectSystemProxy: false,
    });
    try {
      const reqBody = Buffer.from(JSON.stringify({
        model: 'gpt-6.3-astra',
        input: [
          { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
          { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'hello' }] },
        ],
      }));
      const resp = await connectThroughProxy(pPort, 'localhost', ratePort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses',
        headers: { 'content-type': 'application/json', 'content-length': String(reqBody.length) },
      }, reqBody);
      assert.equal(resp.statusCode, 200);
      assert.equal(calls, 2, 'runRetries must stop immediately on 429 instead of hammering maxRetries times');
      console.log('ok runRetries stops immediately on 429 rate-limit');
    } finally {
      stopProxy();
      await new Promise((resolve) => rateServer.close(resolve));
    }
  }

  // 11. Regression: zstd request + gzip 401 response keeps response content-encoding, and HTTP SSE shares responseHistoryStore for previous_response_id retries.
  {
    const targetCert = ca.certForHost('localhost');
    const seenBodies = [];
    let turn2Attempts = 0;
    const regServer = https.createServer({ key: targetCert.key, cert: targetCert.cert }, (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.url.includes('gzip401=1')) {
          assert.equal(req.headers['content-encoding'], undefined, 'decoded zstd request must strip content-encoding before forwarding upstream');
        }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        seenBodies.push(body);
        if (req.url.includes('gzip401=1')) {
          const gz = zlib.gzipSync(Buffer.from(JSON.stringify({ error: { message: 'unauthorized' } })));
          res.writeHead(401, { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': String(gz.length) });
          res.end(gz);
          return;
        }
        if (req.url.includes('httpHist=1')) {
          res.writeHead(200, { 'content-type': 'text/event-stream' });
          res.end(
            'data: {"type":"response.output_text.delta","delta":"Turn1 OK"}\n\n' +
            'data: {"type":"response.completed","response":{"id":"resp_http_1","status":"completed","model":"gpt-6.3-astra","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Turn1 OK"}]}]}}\n\n'
          );
          return;
        }
        if (req.url.includes('httpHist=2')) {
          turn2Attempts += 1;
          res.writeHead(200, { 'content-type': 'text/event-stream' });
          if (turn2Attempts === 1) {
            res.end('data: {"type":"response.completed","response":{"id":"resp_http_ref","status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[]}}\n\n');
          } else {
            res.end(
              'data: {"type":"response.output_text.delta","delta":"HTTP_HIST_EXPANDED_OK"}\n\n' +
              'data: {"type":"response.completed","response":{"id":"resp_http_2","status":"completed","model":"gpt-6.3-astra","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"HTTP_HIST_EXPANDED_OK"}]}]}}\n\n'
            );
          }
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });
    await new Promise((resolve) => regServer.listen(0, '127.0.0.1', resolve));
    const regPort = regServer.address().port;
    const pPort = await startProxy(ca, { ...rules, maxRetries: 2 }, {
      extraMitmHosts: ['localhost'],
      upstreamRejectUnauthorized: false,
      detectSystemProxy: false,
    });
    try {
      const zstdReq = zlib.zstdCompressSync(Buffer.from(JSON.stringify({
        model: 'gpt-6.3-astra',
        input: [{ role: 'user', content: 'auth check' }],
      })));
      const resp401 = await new Promise((resolve, reject) => {
        const connectReq = http.request({ host: '127.0.0.1', port: pPort, method: 'CONNECT', path: `localhost:${regPort}` });
        connectReq.on('error', reject);
        connectReq.on('connect', (r, sock) => {
          const ts = tls.connect({ socket: sock, servername: 'localhost', ca: [ca.caCertPem], rejectUnauthorized: true });
          ts.on('error', reject);
          ts.once('secureConnect', () => {
            const rq = https.request({
              createConnection: () => ts,
              host: 'localhost',
              port: regPort,
              path: '/backend-api/codex/responses?gzip401=1',
              method: 'POST',
              headers: {
                host: `localhost:${regPort}`,
                'content-type': 'application/json',
                'content-encoding': 'zstd',
                'content-length': String(zstdReq.length),
              },
            }, (rs) => {
              const ch = [];
              rs.on('data', (c) => ch.push(c));
              rs.on('end', () => resolve({ statusCode: rs.statusCode, headers: rs.headers, buf: Buffer.concat(ch) }));
            });
            rq.on('error', reject);
            rq.end(zstdReq);
          });
        });
        connectReq.end();
      });
      assert.equal(resp401.statusCode, 401);
      assert.equal(resp401.headers['content-encoding'], 'gzip', 'zstd request decoding must never strip gzip content-encoding from non-retried 401 response');
      assert.equal(JSON.parse(zlib.gunzipSync(resp401.buf).toString('utf8')).error.message, 'unauthorized');

      // HTTP SSE Turn 1 commits history -> Turn 2 with previous_response_id refuses -> retry expands history!
      const t1Buf = Buffer.from(JSON.stringify({
        model: 'gpt-6.3-astra',
        instructions: 'Base HTTP instructions',
        input: [
          { type: 'message', role: 'developer', content: [{ type: 'input_text', text: 'You are Codex.' }] },
          { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'turn1 msg' }] },
        ],
      }));
      const r1 = await connectThroughProxy(pPort, 'localhost', regPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses?httpHist=1',
        headers: { 'content-type': 'application/json', 'content-length': String(t1Buf.length) },
      }, t1Buf);
      assert.equal(r1.statusCode, 200);

      const t2Buf = Buffer.from(JSON.stringify({
        model: 'gpt-6.3-astra',
        previous_response_id: 'resp_http_1',
        input: [{ type: 'message', role: 'user', content: [{ type: 'input_text', text: 'turn2 msg' }] }],
      }));
      const r2 = await connectThroughProxy(pPort, 'localhost', regPort, ca.caCertPem, {
        method: 'POST',
        path: '/backend-api/codex/responses?httpHist=2',
        headers: { 'content-type': 'application/json', 'content-length': String(t2Buf.length) },
      }, t2Buf);
      assert.equal(r2.statusCode, 200);
      assert.match(r2.body, /HTTP_HIST_EXPANDED_OK/);
      const retryReq = seenBodies[seenBodies.length - 1];
      assert.equal('previous_response_id' in retryReq, false, 'HTTP SSE retry must expand previous_response_id via shared history store');
      assert.match(JSON.stringify(retryReq.input), /Turn1 OK/);
      console.log('ok zstd-req/gzip-401 header safety + HTTP SSE shared previous_response_id history expansion');
    } finally {
      stopProxy();
      await new Promise((resolve) => regServer.close(resolve));
    }
  }

  console.log('all proxy e2e tests passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
