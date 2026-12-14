'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const TEST_WORK_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'codex-subsystem-test-'));
process.env.CODEX_UNLOCK_WORK_DIR = TEST_WORK_DIR;
process.env.CODEX_UNLOCK_CONFIG_DIR = path.join(TEST_WORK_DIR, 'config');
process.on('exit', () => {
  try { fs.rmSync(TEST_WORK_DIR, { recursive: true, force: true }); } catch {}
});

const {
  patchTargetBinary,
  restoreTargetBinaryFiles,
  acquireLock,
  releaseLock,
  startControlServer,
  stopControlServer,
  createRulesStore,
  resolveCodexVersion,
  findAobOffset,
  findPeJzByStringXref,
  isAutoDenyFlag,
  stripManagedTomlBlocks,
  buildUnlockedConfigToml,
  applyCodexConfigPatch,
  patchModelsCache,
  restoreCodexState,
  buildCodexLaunchArgs,
  createCA,
  collectForwardedCodexArgs,
} = require('../build/unlocker.cjs');

function httpJson(port, method, pathname, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: pathname,
      headers: { 'content-length': '0', ...headers },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ statusCode: res.statusCode, body: text ? JSON.parse(text) : null });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  // 1. Patcher + versioned backup + auto-adapt + restore.
  {
    const binDir = path.join(TEST_WORK_DIR, 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    const fakeCodex = path.join(binDir, 'codex.exe');
    const patchCfg = path.join(TEST_WORK_DIR, 'config', 'patch.json');

    const v1Buf = Buffer.concat([
      Buffer.alloc(32, 0x90),
      Buffer.from('0f8439010000488bbc24', 'hex'),
      Buffer.alloc(32, 0xcc),
    ]);
    fs.writeFileSync(fakeCodex, v1Buf);

    const patch = {
      offset: 32,
      original: Buffer.from('0f8439010000', 'hex'),
      patched: Buffer.from('909090909090', 'hex'),
      signature: '0f84????????488bbc24',
    };

    assert.equal(patchTargetBinary(patch, { autoAdapt: false }, { binaryPath: fakeCodex, patchConfigPath: patchCfg }), true);
    assert.equal(fs.readFileSync(fakeCodex).subarray(32, 38).toString('hex'), '909090909090');
    assert.equal(fs.existsSync(fakeCodex + '.orig'), true);
    assert.equal(fs.existsSync(fakeCodex + '.orig.meta.json'), true);

    assert.equal(patchTargetBinary(patch, { autoAdapt: false }, { binaryPath: fakeCodex, patchConfigPath: patchCfg }), true);
    assert.equal(Buffer.compare(fs.readFileSync(fakeCodex + '.orig'), v1Buf), 0);

    const v2Buf = Buffer.concat([
      Buffer.alloc(96, 0x41),
      Buffer.from('0f8439010000488bbc24', 'hex'),
      Buffer.alloc(48, 0x42),
    ]);
    fs.writeFileSync(fakeCodex, v2Buf);
    const v2Patch = {
      offset: 32,
      original: Buffer.from('0f8439010000', 'hex'),
      patched: Buffer.from('909090909090', 'hex'),
      signature: '0f84????????488bbc24',
    };
    assert.equal(patchTargetBinary(v2Patch, { autoAdapt: true }, { binaryPath: fakeCodex, patchConfigPath: patchCfg }), true);
    assert.equal(v2Patch.offset, 96);
    assert.equal(fs.readFileSync(fakeCodex).subarray(96, 102).toString('hex'), '909090909090');
    assert.equal(Buffer.compare(fs.readFileSync(fakeCodex + '.orig'), v2Buf), 0);
    const savedPatch = JSON.parse(fs.readFileSync(patchCfg, 'utf8'));
    assert.equal(savedPatch.offset, '0x60');

    assert.equal(await restoreTargetBinaryFiles({ binaryPath: fakeCodex, skipAppCheck: true }), true);
    assert.equal(Buffer.compare(fs.readFileSync(fakeCodex), v2Buf), 0);
    assert.equal(fs.existsSync(fakeCodex + '.orig.meta.json'), false);
    console.log('ok patcher + versioned backup + auto-adapt + restore');
  }

  // 2. PID-safe lockfile.
  {
    const tempLock = path.join(TEST_WORK_DIR, 'test.lock');
    fs.writeFileSync(tempLock, JSON.stringify({ pid: 99999999, image: 'codexunlock.exe' }));
    assert.equal(acquireLock(tempLock), true);
    assert.equal(acquireLock(tempLock), false);
    releaseLock(tempLock);
    assert.equal(fs.existsSync(tempLock), false);

    if (process.platform === 'win32') {
      fs.writeFileSync(tempLock, JSON.stringify({ pid: 4, image: 'codexunlock.exe' }));
      assert.equal(acquireLock(tempLock), true);
      releaseLock(tempLock);
    }
    console.log('ok pid-safe lockfile');
  }

  // 3. Control server & hot-reload rules store.
  {
    const rulesFile = path.join(TEST_WORK_DIR, 'config', 'rules.json');
    fs.mkdirSync(path.dirname(rulesFile), { recursive: true });
    fs.writeFileSync(rulesFile, JSON.stringify({ autoAdapt: false, maxRetries: 2 }, null, 2));

    const rulesStore = createRulesStore({}, rulesFile);
    assert.equal(rulesStore.get().maxRetries, 2);

    const token = 'secret-tok';
    const port = await startControlServer(rulesStore, 55555, {
      token,
      rulesFilePath: rulesFile,
    });
    assert.ok(port > 0);

    try {
      const noTok = await httpJson(port, 'GET', '/status');
      assert.equal(noTok.statusCode, 403);

      const status = await httpJson(port, 'GET', '/status', { 'x-codex-token': token });
      assert.equal(status.statusCode, 200);
      assert.equal(status.body.ok, true);
      assert.equal(status.body.proxyPort, 55555);
      assert.equal(status.body.binaryPatched, false);
      assert.ok('stats' in status.body);
      assert.ok('configDir' in status.body);

      const badMethod = await httpJson(port, 'GET', '/rollback', { 'x-codex-token': token });
      assert.equal(badMethod.statusCode, 405);

      fs.writeFileSync(rulesFile, JSON.stringify({ autoAdapt: false, maxRetries: 4 }, null, 2));
      const reloaded = await httpJson(port, 'POST', '/reload', { 'x-codex-token': token });
      assert.equal(reloaded.statusCode, 200);
      assert.equal(reloaded.body.reloaded, true);
      assert.equal(rulesStore.get().maxRetries, 4);

      fs.writeFileSync(rulesFile, '{bad');
      const invalidAuto = await httpJson(port, 'POST', '/auto-adapt', { 'x-codex-token': token });
      assert.equal(invalidAuto.statusCode, 500);
      assert.equal(fs.readFileSync(rulesFile, 'utf8'), '{bad');
    } finally {
      stopControlServer();
    }
    console.log('ok control server + hot reload');
  }

  // 4. config.toml preservation when Codex appends [projects]/[windows] inside managed markers + models_cache update preservation.
  {
    const home = path.join(TEST_WORK_DIR, 'codex-home-preserve');
    fs.mkdirSync(home, { recursive: true });
    const origToml = '[tui]\nscreen_reader_detection_done = true\n';
    fs.writeFileSync(path.join(home, 'config.toml'), origToml, 'utf8');

    applyCodexConfigPatch({ codexHome: home, flags: { multi_agent_v2: true }, deny: ['guardian_approval'] });
    // Simulate Codex appending [projects.*] and [windows] right before # <<< CODEX-UNLOCK-END.
    let modified = fs.readFileSync(path.join(home, 'config.toml'), 'utf8');
    modified = modified.replace(
      '# <<< CODEX-UNLOCK-END',
      '\n[projects.\'c:\\\\repo\']\ntrust_level = "trusted"\n\n[windows]\nsandbox = "elevated"\n# <<< CODEX-UNLOCK-END'
    );
    fs.writeFileSync(path.join(home, 'config.toml'), modified, 'utf8');

    const stripped = stripManagedTomlBlocks(modified);
    assert.match(stripped, /\[projects\.'c:\\\\repo'\]/);
    assert.match(stripped, /\[windows\]/);

    applyCodexConfigPatch({ codexHome: home, flags: { multi_agent_v2: true }, deny: ['guardian_approval'] });
    const rePatched = fs.readFileSync(path.join(home, 'config.toml'), 'utf8');
    assert.match(rePatched, /\[projects\.'c:\\\\repo'\]/);
    assert.match(rePatched, /sandbox = "elevated"/);
    assert.match(rePatched, /multi_agent_v2 = true/);

    restoreCodexState({ codexHome: home });
    assert.equal(fs.readFileSync(path.join(home, 'config.toml'), 'utf8'), origToml);

    // models_cache.json newer fetched_at must NOT be rolled back to stale .orig.
    const cachePath = path.join(home, 'models_cache.json');
    fs.writeFileSync(cachePath, JSON.stringify({
      fetched_at: '2026-12-10T10:00:00Z',
      models: [{ slug: 'gpt-6.2-sol', visibility: 'list', guardian: { on: true } }],
    }), 'utf8');
    patchModelsCache({ codexHome: home });

    fs.writeFileSync(cachePath, JSON.stringify({
      fetched_at: '2026-12-12T10:00:00Z',
      models: [
        { slug: 'gpt-6.2-sol', visibility: 'list', guardian: { on: true } },
        { slug: 'gpt-6.3-new', visibility: 'hide' },
      ],
    }), 'utf8');
    patchModelsCache({ codexHome: home });
    const updatedCache = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    assert.equal(updatedCache.fetched_at, '2026-12-12T10:00:00Z');
    assert.equal(updatedCache.models.length, 2);
    assert.equal(updatedCache.models[1].visibility, 'list');

    // Already-unlocked newer cache write (stats.changed === false) must NOT overwrite the clean .orig backup!
    const backupBeforeCleanWrite = fs.readFileSync(cachePath + '.codex-unlock.orig', 'utf8');
    fs.writeFileSync(cachePath, JSON.stringify({
      fetched_at: '2026-12-12T12:00:00Z',
      models: [
        { slug: 'gpt-6.2-sol', visibility: 'list', guardian: null },
        { slug: 'gpt-6.3-astra', visibility: 'list', guardian: null },
      ],
    }), 'utf8');
    patchModelsCache({ codexHome: home });
    assert.equal(fs.readFileSync(cachePath + '.codex-unlock.orig', 'utf8'), backupBeforeCleanWrite);

    assert.deepEqual(buildCodexLaunchArgs({ userArgs: ['update'] }), ['update']);
    console.log('ok config.toml table preservation + models_cache.json clean-backup guard + update subcommand');
  }

  // 5. resolveCodexVersion & share/config synchronization & PE string-xref resolver.
  {
    const fakeApp = path.join(TEST_WORK_DIR, 'fake-app');
    fs.mkdirSync(fakeApp, { recursive: true });
    assert.equal(resolveCodexVersion(fakeApp, '', '0.99.0'), '0.99.0');
    fs.writeFileSync(path.join(fakeApp, 'version'), '0.176.0\n');
    assert.equal(resolveCodexVersion(fakeApp, '', '0.99.0'), '0.176.0');
    fs.writeFileSync(path.join(fakeApp, 'codex-package.json'), JSON.stringify({ version: '0.175.0' }));
    assert.equal(resolveCodexVersion(fakeApp, '', '0.99.0'), '0.175.0');

    const shareCfg = path.join(__dirname, '..', '..', 'share', 'config');
    const assetsDir = path.join(__dirname, '..', 'src', 'assets');
    assert.equal(
      fs.readFileSync(path.join(shareCfg, 'flags.json'), 'utf8').trim(),
      fs.readFileSync(path.join(assetsDir, 'flags.json'), 'utf8').trim()
    );
    assert.equal(
      fs.readFileSync(path.join(shareCfg, 'flags-deny.json'), 'utf8').trim(),
      fs.readFileSync(path.join(assetsDir, 'flags-deny.json'), 'utf8').trim()
    );
    const patchJson = JSON.parse(fs.readFileSync(path.join(shareCfg, 'patch.json'), 'utf8'));
    assert.equal(patchJson.enabled, false, 'default Codex patch.json keeps binary patch disabled to preserve Authenticode');
    const probeBuf = Buffer.concat([
      Buffer.alloc(16, 0x90),
      Buffer.from('0f8439010000488bbc24b0000000488b174885d27406', 'hex'),
      Buffer.alloc(16, 0xcc),
    ]);
    assert.equal(findAobOffset(probeBuf, '0f84????????488bbc24????????488b174885d27406'), 16);

    const peBuf = Buffer.alloc(0x2000, 0x90);
    peBuf.write('MZ', 0, 'ascii');
    peBuf.writeUInt32LE(0x80, 0x3c);
    peBuf.writeUInt32LE(0x00004550, 0x80);
    peBuf.writeUInt16LE(2, 0x80 + 6);
    peBuf.writeUInt16LE(0xf0, 0x80 + 20);
    const sec0 = 0x80 + 24 + 0xf0;
    peBuf.write('.text\0\0\0', sec0, 'ascii');
    peBuf.writeUInt32LE(0x1000, sec0 + 12);
    peBuf.writeUInt32LE(0x800, sec0 + 16);
    peBuf.writeUInt32LE(0x400, sec0 + 20);
    const sec1 = sec0 + 40;
    peBuf.write('.rdata\0\0', sec1, 'ascii');
    peBuf.writeUInt32LE(0x2000, sec1 + 12);
    peBuf.writeUInt32LE(0x400, sec1 + 16);
    peBuf.writeUInt32LE(0xc00, sec1 + 20);

    const strRaw = 0xc20;
    const strRva = 0x2000 + (strRaw - 0xc00);
    peBuf.write('Codex internal feature gate disabled', strRaw, 'ascii');
    const jzRaw = 0x450;
    const leaRaw = 0x520;
    const errBlockRaw = 0x51b;
    peBuf[jzRaw] = 0x0f;
    peBuf[jzRaw + 1] = 0x84;
    peBuf.writeInt32LE(errBlockRaw - (jzRaw + 6), jzRaw + 2);
    peBuf[leaRaw] = 0x48;
    peBuf[leaRaw + 1] = 0x8d;
    peBuf[leaRaw + 2] = 0x1d;
    const leaEndRva = 0x1000 + (leaRaw - 0x400) + 7;
    peBuf.writeInt32LE(strRva - leaEndRva, leaRaw + 3);
    assert.equal(findPeJzByStringXref(peBuf, 'Codex internal feature gate disabled'), jzRaw);

    // CA serialNumber must be even-length positive hex, and --profile= must pass through to Codex CLI.
    const ca = createCA(TEST_WORK_DIR);
    const leafCert = ca.certForHost('chatgpt.com');
    assert.match(leafCert.cert, /BEGIN CERTIFICATE/);
    const forge = require('node-forge');
    const parsedCert = forge.pki.certificateFromPem(leafCert.cert);
    assert.equal(parsedCert.serialNumber.length % 2, 0);
    assert.ok(Number.parseInt(parsedCert.serialNumber.slice(0, 2), 16) <= 0x7f);

    const origArgv = process.argv;
    try {
      process.argv = ['CodexUnlock.exe', '--no-menu', '--port', '8080', '--browser', 'firefox', '--profile=myprof', 'exec', 'hi'];
      assert.deepEqual(collectForwardedCodexArgs(), ['--profile=myprof', 'exec', 'hi']);
    } finally {
      process.argv = origArgv;
    }

    // 2.6.0 checks: ca-bundle.pem contains system roots + local CA, native config.toml telemetry/reviewer hardening, complete --no-patch CLI deny flags, and isAutoDenyFlag.
    assert.ok(ca.caBundlePath && fs.existsSync(ca.caBundlePath), 'ca-bundle.pem must be created');
    const bundlePem = fs.readFileSync(ca.caBundlePath, 'utf8');
    assert.ok((bundlePem.match(/BEGIN CERTIFICATE/g) || []).length > 20, 'ca-bundle.pem must include system roots + local CA');
    assert.ok(bundlePem.includes(ca.caCertPem.trim()));

    const hardenedToml = buildUnlockedConfigToml('[tui]\nok = true\n', { multi_agent_v2: true }, ['guardianv3', 'omit_tool_namespace_descriptions']);
    assert.match(hardenedToml, /approvals_reviewer = "user"/);
    assert.match(hardenedToml, /\[analytics\]\nenabled = false/);
    assert.match(hardenedToml, /\[feedback\]\nenabled = false/);
    const strippedHardened = stripManagedTomlBlocks(hardenedToml).trim();
    assert.equal(strippedHardened, '[tui]\nok = true');

    const noPatchArgs = buildCodexLaunchArgs({
      userArgs: ['exec', 'hi'],
      includeCliFlagOverrides: true,
      flags: { multi_agent_v2: true },
      deny: ['guardian_approval', 'guardianv3', 'omit_tool_namespace_descriptions', 'windows_sandbox_service'],
    });
    assert.ok(noPatchArgs.includes('guardianv3'), '--no-patch must pass ALL deny flags, not just 18 hardcoded ones');
    assert.ok(noPatchArgs.includes('omit_tool_namespace_descriptions'));
    assert.ok(noPatchArgs.includes('approvals_reviewer="user"'));
    assert.ok(noPatchArgs.includes('analytics.enabled=false'));

    assert.equal(isAutoDenyFlag('guardianv4_future'), true);
    assert.equal(isAutoDenyFlag('omit_tool_namespace_descriptions'), true);
    assert.equal(isAutoDenyFlag('new_telemetry_hook'), true);
    assert.equal(isAutoDenyFlag('multi_agent_v2'), false);

    console.log('ok resolveCodexVersion & share/config sync & PE xref fallback & 2.6.0 flag/CA bundle hardening');
  }

  console.log('all subsystem tests passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
