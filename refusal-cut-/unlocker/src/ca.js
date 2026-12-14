import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import forge from 'node-forge';

function restrictPrivateKeyPermissions(filePath) {
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {}
  if (process.platform === 'win32') {
    try {
      const username = os.userInfo().username;
      const domain = process.env.USERDOMAIN || '';
      const principal = domain && !username.includes('\\') ? `${domain}\\${username}` : username;
      if (principal) {
        try {
          execFileSync('icacls', [filePath, '/inheritance:r', '/grant:r', `${principal}:F`], {
            stdio: 'ignore',
            windowsHide: true,
            timeout: 4000,
          });
        } catch {
          if (principal !== username && username) {
            execFileSync('icacls', [filePath, '/inheritance:r', '/grant:r', `${username}:F`], {
              stdio: 'ignore',
              windowsHide: true,
              timeout: 4000,
            });
          }
        }
      }
    } catch {}
  }
}

function certDerSha256Base64(cert) {
  const asn1 = forge.pki.certificateToAsn1(cert);
  const derBytes = forge.asn1.toDer(asn1).getBytes();
  const digest = crypto.createHash('sha256').update(Buffer.from(derBytes, 'binary')).digest('base64');
  return `sha256/${digest}`;
}

function certDerSha1Hex(cert) {
  const asn1 = forge.pki.certificateToAsn1(cert);
  const derBytes = forge.asn1.toDer(asn1).getBytes();
  return crypto.createHash('sha1').update(Buffer.from(derBytes, 'binary')).digest('hex').toUpperCase();
}

function certSpkiSha256Base64(certPem) {
  const spkiDer = crypto.createPublicKey(certPem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest('base64');
}

function randomPositiveSerialHex() {
  const bytes = crypto.randomBytes(16);
  bytes[0] = (bytes[0] & 0x7f) | 0x01;
  return bytes.toString('hex');
}

export function inspectCaCertPem(pemText) {
  const raw = String(pemText || '');
  if (!raw.includes('BEGIN CERTIFICATE')) {
    return {
      valid: false,
      hasKeyCertSign: false,
      hasSki: false,
      serialNumber: '',
      notAfter: '',
      sha1Thumbprint: '',
      spkiFingerprint: '',
    };
  }
  try {
    const cert = forge.pki.certificateFromPem(raw);
    const ku = cert.getExtension('keyUsage');
    const hasKeyCertSign = Boolean(ku && ku.keyCertSign === true);
    const hasSki = Boolean(cert.getExtension('subjectKeyIdentifier'));
    return {
      valid: true,
      hasKeyCertSign,
      hasSki,
      serialNumber: String(cert.serialNumber || ''),
      notAfter: cert.validity?.notAfter ? cert.validity.notAfter.toISOString() : '',
      sha1Thumbprint: certDerSha1Hex(cert),
      spkiFingerprint: certSpkiSha256Base64(raw),
    };
  } catch {
    return {
      valid: false,
      hasKeyCertSign: false,
      hasSki: false,
      serialNumber: '',
      notAfter: '',
      sha1Thumbprint: '',
      spkiFingerprint: '',
    };
  }
}

export function isWindowsUserCaInstalled(thumbprint) {
  if (process.platform !== 'win32' || !thumbprint) return false;
  const clean = String(thumbprint).replace(/[^0-9a-f]/gi, '').toUpperCase();
  if (clean.length !== 40) return false;
  try {
    const out = execFileSync('certutil', ['-user', '-verifystore', 'Root', clean], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      windowsHide: true,
      timeout: 5000,
    });
    const compact = out.replace(/\s+/g, '').toUpperCase();
    return compact.includes(clean) || /CertUtil:\s+-verifystore command completed successfully/i.test(out);
  } catch {
    return false;
  }
}

export function installWindowsUserCa(caCertPath, thumbprint = '', log = () => {}) {
  if (process.platform !== 'win32') return false;
  if (!caCertPath || !fs.existsSync(caCertPath)) return false;
  if (thumbprint && isWindowsUserCaInstalled(thumbprint)) {
    return true;
  }
  try {
    execFileSync('certutil', ['-user', '-addstore', '-f', 'Root', caCertPath], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      timeout: 60000,
    });
    if (thumbprint && !isWindowsUserCaInstalled(thumbprint)) {
      log('CA install not confirmed in Windows CurrentUser\\Root:', thumbprint);
      return false;
    }
    log('CA installed in Windows CurrentUser\\Root:', thumbprint || caCertPath);
    return true;
  } catch (error) {
    log('CA install failed:', String(error));
    return false;
  }
}

export function uninstallWindowsUserCa(thumbprint, log = () => {}) {
  if (process.platform !== 'win32') return false;
  const clean = String(thumbprint || '').replace(/[^0-9a-f]/gi, '').toUpperCase();
  if (clean.length !== 40) return false;
  try {
    execFileSync('certutil', ['-user', '-delstore', 'Root', clean], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      timeout: 8000,
    });
    log('CA removed from Windows CurrentUser\\Root:', clean);
    return true;
  } catch {
    return false;
  }
}

export function uninstallWindowsUserCaByName(commonName = 'Codex Unlock CA', log = () => {}) {
  if (process.platform !== 'win32' || !commonName) return false;
  try {
    const out = execFileSync('certutil', ['-user', '-delstore', 'Root', commonName], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      timeout: 8000,
    });
    const removed = !/not found|не найден|0x80092004/i.test(out);
    if (removed) log('CA removed by CN from Windows CurrentUser\\Root:', commonName);
    return removed;
  } catch {
    return false;
  }
}

function generateLeafKeyPairPem() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
  return {
    publicKeyPem: publicKey,
    publicKeyObj: forge.pki.publicKeyFromPem(publicKey),
    privateKeyPem: privateKey,
  };
}

const MAX_CERT_CACHE = 128;

export function createCA(workDir, log = () => {}) {
  const dir = workDir;
  fs.mkdirSync(dir, { recursive: true });
  const caCertPath = path.join(dir, 'ca.pem');
  const caKeyPath = path.join(dir, 'ca-key.pem');
  const caBundlePath = path.join(dir, 'ca-bundle.pem');
  let caKey;
  let caCert;

  try {
    if (fs.existsSync(caCertPath) && fs.existsSync(caKeyPath)) {
      caCert = forge.pki.certificateFromPem(fs.readFileSync(caCertPath, 'utf8'));
      caKey = forge.pki.privateKeyFromPem(fs.readFileSync(caKeyPath, 'utf8'));
      const expectedPub = forge.pki.publicKeyToPem(forge.pki.setRsaPublicKey(caKey.n, caKey.e));
      const actualPub = forge.pki.publicKeyToPem(caCert.publicKey);
      const ku = caCert.getExtension('keyUsage');
      const hasKeyCertSign = Boolean(ku && ku.keyCertSign === true);
      const hasSki = Boolean(caCert.getExtension('subjectKeyIdentifier'));
      if (expectedPub !== actualPub) {
        log('CA key mismatch detected; regenerating CA');
        caCert = null;
        caKey = null;
      } else if (!hasKeyCertSign || !hasSki) {
        const oldThumb = certDerSha1Hex(caCert);
        uninstallWindowsUserCa(oldThumb, log);
        log('CA missing keyUsage/SKI (legacy cert); regenerating CA');
        caCert = null;
        caKey = null;
      } else if (caCert.validity.notAfter.getTime() < Date.now() + 30 * 86400000) {
        log('CA expiring soon; regenerating CA');
        caCert = null;
        caKey = null;
      }
    }
  } catch (error) {
    log('CA load failed; regenerating:', String(error));
    caCert = null;
    caKey = null;
  }

  if (!caCert || !caKey) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });
    caKey = forge.pki.privateKeyFromPem(privateKey);
    caCert = forge.pki.createCertificate();
    caCert.publicKey = forge.pki.publicKeyFromPem(publicKey);
    caCert.serialNumber = randomPositiveSerialHex();
    caCert.validity.notBefore = new Date(Date.now() - 86400000);
    caCert.validity.notAfter = new Date(Date.now() + 730 * 86400000);
    const attrs = [{ name: 'commonName', value: 'Codex Unlock CA' }];
    caCert.setSubject(attrs);
    caCert.setIssuer(attrs);
    caCert.setExtensions([
      { name: 'basicConstraints', cA: true, critical: true },
      { name: 'keyUsage', keyCertSign: true, cRLSign: true, digitalSignature: true, critical: true },
      { name: 'subjectKeyIdentifier' },
    ]);
    caCert.sign(caKey, forge.md.sha256.create());
    fs.writeFileSync(caCertPath, forge.pki.certificateToPem(caCert), 'utf8');
    fs.writeFileSync(caKeyPath, privateKey, { encoding: 'utf8', mode: 0o600 });
    restrictPrivateKeyPermissions(caKeyPath);
    log('CA generated:', caCertPath);
  } else {
    log('CA loaded:', caCertPath);
  }

  const issuer = caCert.subject.attributes;
  const caCertPem = forge.pki.certificateToPem(caCert);
  try {
    const roots = Array.isArray(tls.rootCertificates) ? tls.rootCertificates : [];
    const bundleText = [...roots, caCertPem.trim()].join('\n') + '\n';
    const existingBundle = fs.existsSync(caBundlePath) ? fs.readFileSync(caBundlePath, 'utf8') : '';
    if (existingBundle !== bundleText) {
      fs.writeFileSync(caBundlePath, bundleText, 'utf8');
    }
  } catch (error) {
    log('CA-BUNDLE-WARN', String(error));
  }
  const caFingerprint = certDerSha256Base64(caCert);
  const caSpkiFingerprint = certSpkiSha256Base64(caCertPem);
  const caSha1Thumbprint = certDerSha1Hex(caCert);
  const caSkiBytes = caCert.generateSubjectKeyIdentifier().getBytes();
  // Pre-generate one shared leaf RSA-2048 keypair via native OpenSSL (crypto)
  // so per-host cert issuance never stalls the event loop in pure-JS RSA math.
  const sharedLeafKey = generateLeafKeyPairPem();
  const leafSpkiFingerprint = certSpkiSha256Base64(sharedLeafKey.publicKeyPem);
  const cache = new Map();

  function certForHost(host) {
    const key = String(host || 'localhost').toLowerCase().replace(/^\[|\]$/g, '');
    if (cache.has(key)) {
      const hit = cache.get(key);
      cache.delete(key);
      cache.set(key, hit);
      return hit;
    }
    const cert = forge.pki.createCertificate();
    cert.publicKey = sharedLeafKey.publicKeyObj;
    const serialBytes = crypto.randomBytes(16);
    serialBytes[0] = (serialBytes[0] & 0x7f) | 0x01;
    cert.serialNumber = serialBytes.toString('hex');
    cert.validity.notBefore = new Date(Date.now() - 86400000);
    cert.validity.notAfter = new Date(Date.now() + 365 * 86400000);
    const subject = [{ name: 'commonName', value: key }];
    cert.setSubject(subject);
    cert.setIssuer(issuer);
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(key) || key.includes(':');
    const altName = isIp ? { type: 7, ip: key } : { type: 2, value: key };
    cert.setExtensions([
      { name: 'basicConstraints', cA: false },
      { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectKeyIdentifier' },
      { name: 'authorityKeyIdentifier', keyIdentifier: caSkiBytes },
      { name: 'subjectAltName', altNames: [altName] },
    ]);
    cert.sign(caKey, forge.md.sha256.create());
    const value = {
      key: sharedLeafKey.privateKeyPem,
      cert: forge.pki.certificateToPem(cert) + caCertPem,
    };
    if (cache.size >= MAX_CERT_CACHE) {
      const oldest = cache.keys().next().value;
      if (oldest !== undefined) cache.delete(oldest);
    }
    cache.set(key, value);
    return value;
  }

  return {
    caCertPem,
    caBundlePath,
    caFingerprint,
    caSpkiFingerprint,
    leafSpkiFingerprint,
    caSha1Thumbprint,
    certForHost,
  };
}
