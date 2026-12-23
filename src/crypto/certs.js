'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const net = require('node:net');
const { requestHttpUrl } = require('../protocol/http_tunnel');

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency ASN.1 DER Encoder for X.509 v3 & PKCS#10 CSR
// ---------------------------------------------------------------------------

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeTLV(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), encodeLength(buf.length), buf]);
}

function encodeSequence(items) {
  return encodeTLV(0x30, Buffer.concat(items));
}

function encodeSet(items) {
  return encodeTLV(0x31, Buffer.concat(items));
}

function encodeContext(tagNumber, content, constructed = true) {
  const tag = (constructed ? 0xa0 : 0x80) | (tagNumber & 0x1f);
  return encodeTLV(tag, content);
}

function encodeBoolean(val) {
  return encodeTLV(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function encodeInteger(value) {
  let buf;
  if (Buffer.isBuffer(value)) {
    // Strip leading redundant 0x00 bytes while preserving positive sign bit
    let i = 0;
    while (i < value.length - 1 && value[i] === 0x00) i++;
    buf = value.subarray(i);
    if (buf[0] & 0x80) {
      buf = Buffer.concat([Buffer.from([0x00]), buf]);
    }
  } else if (typeof value === 'number') {
    if (value === 0) {
      buf = Buffer.from([0x00]);
    } else {
      const arr = [];
      let n = value;
      while (n > 0) {
        arr.unshift(n & 0xff);
        n = Math.floor(n / 256);
      }
      if (arr[0] & 0x80) arr.unshift(0x00);
      buf = Buffer.from(arr);
    }
  } else {
    throw new TypeError('encodeInteger expects number or Buffer');
  }
  return encodeTLV(0x02, buf);
}

function encodeBitString(buf, unusedBits = 0) {
  return encodeTLV(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function encodeOctetString(buf) {
  return encodeTLV(0x04, buf);
}

function encodeNull() {
  return Buffer.from([0x05, 0x00]);
}

function encodeOID(oidStr) {
  const parts = oidStr.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length < 2) throw new Error(`Invalid OID: ${oidStr}`);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const enc = [val & 0x7f];
    val >>>= 7;
    while (val > 0) {
      enc.unshift((val & 0x7f) | 0x80);
      val >>>= 7;
    }
    out.push(...enc);
  }
  return encodeTLV(0x06, Buffer.from(out));
}

function encodeUTF8String(str) {
  return encodeTLV(0x0c, Buffer.from(str, 'utf8'));
}

function encodePrintableString(str) {
  return encodeTLV(0x13, Buffer.from(str, 'ascii'));
}

function encodeTime(date) {
  const y = date.getUTCFullYear();
  const pad = (n) => String(n).padStart(2, '0');
  const m = pad(date.getUTCMonth() + 1);
  const d = pad(date.getUTCDate());
  const H = pad(date.getUTCHours());
  const M = pad(date.getUTCMinutes());
  const S = pad(date.getUTCSeconds());
  if (y >= 1950 && y <= 2049) {
    const yy = String(y).slice(-2);
    return encodeTLV(0x17, Buffer.from(`${yy}${m}${d}${H}${M}${S}Z`, 'ascii'));
  }
  return encodeTLV(0x18, Buffer.from(`${y}${m}${d}${H}${M}${S}Z`, 'ascii'));
}

function encodeName(attrs) {
  const oidMap = {
    CN: '2.5.4.3',
    O: '2.5.4.10',
    OU: '2.5.4.11',
    C: '2.5.4.6',
  };
  const rdns = [];
  for (const [k, v] of Object.entries(attrs)) {
    const oid = oidMap[k];
    if (!oid || !v) continue;
    const valNode = k === 'C' ? encodePrintableString(v) : encodeUTF8String(v);
    rdns.push(encodeSet([encodeSequence([encodeOID(oid), valNode])]));
  }
  return encodeSequence(rdns);
}

function ipToBuffer(ip) {
  if (net.isIPv4(ip)) {
    return Buffer.from(ip.split('.').map((octet) => Number.parseInt(octet, 10)));
  }
  if (net.isIPv6(ip)) {
    // Expand :: shorthand to 8 16-bit groups
    const halves = ip.split('::');
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    const groups = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
    const buf = Buffer.alloc(16);
    for (let i = 0; i < 8; i++) {
      buf.writeUInt16BE(Number.parseInt(groups[i] || '0', 16), i * 2);
    }
    return buf;
  }
  return null;
}

function encodeExtension(oid, valueDer, critical = false) {
  const items = [encodeOID(oid)];
  if (critical) items.push(encodeBoolean(true));
  items.push(encodeOctetString(valueDer));
  return encodeSequence(items);
}

function encodeSanExtension(sans) {
  const entries = [];
  const seen = new Set();
  for (const item of sans) {
    if (!item || seen.has(item)) continue;
    seen.add(item);
    const ipBuf = ipToBuffer(item);
    if (ipBuf) {
      entries.push(encodeContext(7, ipBuf, false)); // iPAddress
    } else {
      entries.push(encodeContext(2, Buffer.from(item, 'ascii'), false)); // dNSName
    }
  }
  return encodeExtension('2.5.29.17', encodeSequence(entries), false);
}

function derToPem(der, label) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

// OID 1.2.840.10045.4.3.2 = ecdsa-with-SHA256
const ALG_ECDSA_SHA256 = encodeSequence([encodeOID('1.2.840.10045.4.3.2')]);

function generateSerialBuffer() {
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 0x01;
  return serial;
}

function generateECKeyPair() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function createSignedCertificate({
  subject,
  issuer,
  publicKey,
  signerPrivateKey,
  validDays = 365,
  isCA = false,
  sans = [],
}) {
  const now = new Date();
  const notBefore = new Date(now.getTime() - 5 * 60 * 1000);
  const notAfter = new Date(now.getTime() + validDays * 86400 * 1000);

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });

  const extensions = [];
  // Basic Constraints (2.5.29.19)
  extensions.push(
    encodeExtension(
      '2.5.29.19',
      isCA ? encodeSequence([encodeBoolean(true)]) : encodeSequence([]),
      true
    )
  );

  // Key Usage (2.5.29.15): CA = keyCertSign(bit 5) + cRLSign(bit 6); Leaf = digitalSignature(bit 0) + keyEncipherment(bit 2)
  if (isCA) {
    extensions.push(encodeExtension('2.5.29.15', encodeBitString(Buffer.from([0x06]), 1), true));
  } else {
    extensions.push(encodeExtension('2.5.29.15', encodeBitString(Buffer.from([0xa0]), 5), true));
    // Extended Key Usage: serverAuth + clientAuth
    extensions.push(
      encodeExtension(
        '2.5.29.37',
        encodeSequence([encodeOID('1.3.6.1.5.5.7.3.1'), encodeOID('1.3.6.1.5.5.7.3.2')]),
        false
      )
    );
  }

  if (sans.length > 0) {
    extensions.push(encodeSanExtension(sans));
  }

  const tbs = encodeSequence([
    encodeContext(0, encodeInteger(2), true), // v3
    encodeInteger(generateSerialBuffer()),
    ALG_ECDSA_SHA256,
    encodeName(issuer),
    encodeSequence([encodeTime(notBefore), encodeTime(notAfter)]),
    encodeName(subject),
    spkiDer,
    encodeContext(3, encodeSequence(extensions), true),
  ]);

  const sig = crypto.sign('sha256', tbs, { key: signerPrivateKey, dsaEncoding: 'der' });
  const certDer = encodeSequence([tbs, ALG_ECDSA_SHA256, encodeBitString(sig, 0)]);
  return {
    der: certDer,
    pem: derToPem(certDer, 'CERTIFICATE'),
  };
}

function createCSR(domain, keyPair) {
  const spkiDer = keyPair.publicKey.export({ type: 'spki', format: 'der' });
  const sanExt = encodeSanExtension([domain]);
  // extensionRequest OID 1.2.840.113549.1.9.14
  const extReqAttr = encodeSequence([
    encodeOID('1.2.840.113549.1.9.14'),
    encodeSet([encodeSequence([sanExt])]),
  ]);

  const cri = encodeSequence([
    encodeInteger(0),
    encodeName({ CN: domain }),
    spkiDer,
    encodeContext(0, extReqAttr, true),
  ]);
  const sig = crypto.sign('sha256', cri, { key: keyPair.privateKey, dsaEncoding: 'der' });
  return encodeSequence([cri, ALG_ECDSA_SHA256, encodeBitString(sig, 0)]);
}

// ---------------------------------------------------------------------------
// Local Root CA & Dynamic SNI Certificate Authority
// ---------------------------------------------------------------------------

class CertManager {
  constructor(options = {}) {
    this.certDir = options.certDir || null;
    this.caCertPem = null;
    this.caKeyObj = null;
    this.caKeyPem = null;
    this.cache = new Map(); // hostname -> { key, cert, leafCert, ca }
    this.ctxCache = new Map(); // hostname|caHash -> tls.SecureContext
    this.maxCache = options.maxCache || 512;
    this._initCA();
  }

  _initCA() {
    if (this.certDir) {
      fs.mkdirSync(this.certDir, { recursive: true });
      const caCertPath = path.join(this.certDir, 'ca.crt');
      const caKeyPath = path.join(this.certDir, 'ca.key');
      if (fs.existsSync(caCertPath) && fs.existsSync(caKeyPath)) {
        this.caCertPem = fs.readFileSync(caCertPath, 'utf8');
        this.caKeyPem = fs.readFileSync(caKeyPath, 'utf8');
        this.caKeyObj = crypto.createPrivateKey(this.caKeyPem);
        return;
      }
    }

    const kp = generateECKeyPair();
    const subject = { CN: 'xgrok Root CA', O: 'xgrok Self-Hosted Edge' };
    const cert = createSignedCertificate({
      subject,
      issuer: subject,
      publicKey: kp.publicKey,
      signerPrivateKey: kp.privateKey,
      validDays: 3650,
      isCA: true,
    });

    this.caCertPem = cert.pem;
    this.caKeyObj = kp.privateKey;
    this.caKeyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' });

    if (this.certDir) {
      fs.writeFileSync(path.join(this.certDir, 'ca.crt'), this.caCertPem, 'utf8');
      fs.writeFileSync(path.join(this.certDir, 'ca.key'), this.caKeyPem, { mode: 0o600 });
    }
  }

  issueCert(hostname, extraSans = []) {
    const cleanHost = (hostname || 'localhost').toLowerCase().replace(/:\d+$/, '');
    const cacheKey = `${cleanHost}|${extraSans.join(',')}`;
    const existing = this.cache.get(cacheKey);
    if (existing) return existing;

    const kp = generateECKeyPair();
    const sans = [cleanHost, 'localhost', '127.0.0.1', '::1', ...extraSans];
    // Include wildcard parent when issuing a domain cert
    if (!net.isIP(cleanHost) && !cleanHost.startsWith('*.') && cleanHost.includes('.')) {
      sans.push(`*.${cleanHost}`);
    }

    const cert = createSignedCertificate({
      subject: { CN: cleanHost, O: 'xgrok Edge' },
      issuer: { CN: 'xgrok Root CA', O: 'xgrok Self-Hosted Edge' },
      publicKey: kp.publicKey,
      signerPrivateKey: this.caKeyObj,
      validDays: 365,
      isCA: false,
      sans,
    });

    const keyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const fullChainPem = `${cert.pem}${this.caCertPem}`;
    const entry = {
      key: keyPem,
      cert: fullChainPem,
      leafCert: cert.pem,
      ca: this.caCertPem,
    };

    if (this.cache.size >= this.maxCache) {
      const oldest = this.cache.keys().next().value;
      this.cache.delete(oldest);
    }
    this.cache.set(cacheKey, entry);
    return entry;
  }

  getSecureContext(hostname, clientCaPem = null) {
    const cleanHost = (hostname || 'localhost').toLowerCase().replace(/:\d+$/, '');
    const caTag = clientCaPem ? crypto.createHash('sha256').update(clientCaPem).digest('hex').slice(0, 16) : 'noca';
    const ctxKey = `${cleanHost}|${caTag}`;
    const cachedCtx = this.ctxCache.get(ctxKey);
    if (cachedCtx) return cachedCtx;

    const issued = this.issueCert(cleanHost);
    const ctx = tls.createSecureContext({
      key: issued.key,
      cert: issued.cert,
      ca: clientCaPem || undefined,
    });
    if (this.ctxCache.size >= this.maxCache) {
      this.ctxCache.delete(this.ctxCache.keys().next().value);
    }
    this.ctxCache.set(ctxKey, ctx);
    return ctx;
  }
}

// ---------------------------------------------------------------------------
// ACME v2 HTTP-01 Client (RFC 8555) for Let's Encrypt Production / Staging
// ---------------------------------------------------------------------------

function b64url(buf) {
  return (Buffer.isBuffer(buf) ? buf : Buffer.from(buf))
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function derSigToJose(derSig, size = 32) {
  // Parse ASN.1 SEQUENCE { INTEGER r, INTEGER s } -> raw R || S (64 bytes for P-256)
  let offset = 2;
  if (derSig[1] & 0x80) offset += derSig[1] & 0x7f;
  if (derSig[offset] !== 0x02) throw new Error('Invalid ECDSA DER signature');
  const rLen = derSig[offset + 1];
  const r = derSig.subarray(offset + 2, offset + 2 + rLen);
  offset = offset + 2 + rLen;
  if (derSig[offset] !== 0x02) throw new Error('Invalid ECDSA DER signature (s)');
  const sLen = derSig[offset + 1];
  const s = derSig.subarray(offset + 2, offset + 2 + sLen);

  const padTrim = (part) => {
    let p = part;
    while (p.length > size && p[0] === 0x00) p = p.subarray(1);
    if (p.length < size) return Buffer.concat([Buffer.alloc(size - p.length), p]);
    return p;
  };
  return Buffer.concat([padTrim(r), padTrim(s)]);
}

class AcmeManager {
  constructor(options = {}) {
    this.email = options.email || null;
    this.staging = Boolean(options.staging);
    this.directoryUrl =
      options.directoryUrl ||
      (this.staging
        ? 'https://acme-staging-v02.api.letsencrypt.org/directory'
        : 'https://acme-v02.api.letsencrypt.org/directory');
    this.certDir = options.certDir || null;
    this.challenges = new Map(); // token -> keyAuthorization
    this.issued = new Map(); // domain -> { key, cert }
    this.pending = new Map(); // domain -> Promise
    this._directory = null;
    this._accountUrl = null;
    this._accountKey = null;
    this._jwk = null;
    this._thumbprint = null;
  }

  getChallengeResponse(token) {
    return this.challenges.get(token) || null;
  }

  _ensureAccountKey() {
    if (this._accountKey) return;
    if (this.certDir) {
      fs.mkdirSync(this.certDir, { recursive: true });
      const keyPath = path.join(this.certDir, 'acme-account.key');
      if (fs.existsSync(keyPath)) {
        this._accountKey = crypto.createPrivateKey(fs.readFileSync(keyPath, 'utf8'));
      }
    }
    if (!this._accountKey) {
      const kp = generateECKeyPair();
      this._accountKey = kp.privateKey;
      if (this.certDir) {
        fs.writeFileSync(
          path.join(this.certDir, 'acme-account.key'),
          kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
          { mode: 0o600 }
        );
      }
    }
    const pubJwk = crypto.createPublicKey(this._accountKey).export({ format: 'jwk' });
    this._jwk = { crv: pubJwk.crv, kty: pubJwk.kty, x: pubJwk.x, y: pubJwk.y };
    const canonical = JSON.stringify(this._jwk);
    this._thumbprint = b64url(crypto.createHash('sha256').update(canonical).digest());
  }

  _httpRequest(urlStr, method = 'GET', headers = {}, body = null) {
    return requestHttpUrl(urlStr, { method, headers, body, timeoutMs: 15000 });
  }

  async _getDirectory() {
    if (this._directory) return this._directory;
    const res = await this._httpRequest(this.directoryUrl, 'GET');
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`ACME directory fetch failed: HTTP ${res.status}`);
    }
    this._directory = JSON.parse(res.body.toString('utf8'));
    return this._directory;
  }

  async _getNonce() {
    const dir = await this._getDirectory();
    const res = await this._httpRequest(dir.newNonce, 'HEAD');
    const nonce = res.headers['replay-nonce'];
    if (!nonce) throw new Error('ACME server returned no replay-nonce');
    return nonce;
  }

  async _signedRequest(url, payload, useJwk = false) {
    this._ensureAccountKey();
    const nonce = await this._getNonce();
    const protectedObj = { alg: 'ES256', nonce, url };
    if (useJwk) {
      protectedObj.jwk = this._jwk;
    } else {
      protectedObj.kid = this._accountUrl;
    }
    const protectedB64 = b64url(JSON.stringify(protectedObj));
    const payloadB64 = payload === '' ? '' : b64url(JSON.stringify(payload));
    const signingInput = Buffer.from(`${protectedB64}.${payloadB64}`, 'ascii');
    const derSig = crypto.sign('sha256', signingInput, {
      key: this._accountKey,
      dsaEncoding: 'der',
    });
    const sigB64 = b64url(derSigToJose(derSig, 32));
    const body = JSON.stringify({
      protected: protectedB64,
      payload: payloadB64,
      signature: sigB64,
    });
    const res = await this._httpRequest(
      url,
      'POST',
      { 'Content-Type': 'application/jose+json', 'Content-Length': Buffer.byteLength(body) },
      body
    );
    if (res.status >= 400) {
      throw new Error(`ACME POST ${url} failed (${res.status}): ${res.body.toString('utf8')}`);
    }
    return res;
  }

  async _ensureAccount() {
    if (this._accountUrl) return this._accountUrl;
    const dir = await this._getDirectory();
    const payload = {
      termsOfServiceAgreed: true,
      ...(this.email ? { contact: [`mailto:${this.email}`] } : {}),
    };
    const res = await this._signedRequest(dir.newAccount, payload, true);
    this._accountUrl = res.headers.location;
    if (!this._accountUrl) throw new Error('ACME newAccount missing Location header');
    return this._accountUrl;
  }

  loadCached(domain) {
    const existing = this.issued.get(domain);
    if (existing) return existing;
    if (!this.certDir) return null;
    const safe = domain.replace(/[^a-zA-Z0-9.-]/g, '_');
    const certPath = path.join(this.certDir, `acme-${safe}.crt`);
    const keyPath = path.join(this.certDir, `acme-${safe}.key`);
    if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
      const entry = {
        cert: fs.readFileSync(certPath, 'utf8'),
        key: fs.readFileSync(keyPath, 'utf8'),
      };
      this.issued.set(domain, entry);
      return entry;
    }
    return null;
  }

  async obtainCertificate(domain) {
    const cached = this.loadCached(domain);
    if (cached) return cached;
    if (this.pending.has(domain)) return this.pending.get(domain);

    const job = (async () => {
      await this._ensureAccount();
      const dir = await this._getDirectory();
      const orderRes = await this._signedRequest(dir.newOrder, {
        identifiers: [{ type: 'dns', value: domain }],
      });
      const orderUrl = orderRes.headers.location;
      const order = JSON.parse(orderRes.body.toString('utf8'));

      for (const authzUrl of order.authorizations) {
        const authzRes = await this._signedRequest(authzUrl, '');
        const authz = JSON.parse(authzRes.body.toString('utf8'));
        if (authz.status === 'valid') continue;
        const http01 = authz.challenges.find((c) => c.type === 'http-01');
        if (!http01) throw new Error(`No http-01 challenge offered for ${domain}`);
        const keyAuth = `${http01.token}.${this._thumbprint}`;
        this.challenges.set(http01.token, keyAuth);
        try {
          await this._signedRequest(http01.url, {});
          // Poll authorization up to 30s
          let valid = false;
          for (let i = 0; i < 15; i++) {
            await new Promise((r) => setTimeout(r, 2000));
            const poll = JSON.parse((await this._signedRequest(authzUrl, '')).body.toString('utf8'));
            if (poll.status === 'valid') {
              valid = true;
              break;
            }
            if (poll.status === 'invalid') {
              throw new Error(`ACME challenge failed for ${domain}: ${JSON.stringify(poll)}`);
            }
          }
          if (!valid) throw new Error(`ACME challenge timed out for ${domain}`);
        } finally {
          this.challenges.delete(http01.token);
        }
      }

      const domainKp = generateECKeyPair();
      const csrDer = createCSR(domain, domainKp);
      await this._signedRequest(order.finalize, { csr: b64url(csrDer) });

      let certUrl = null;
      for (let i = 0; i < 15; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        const polled = JSON.parse((await this._signedRequest(orderUrl, '')).body.toString('utf8'));
        if (polled.status === 'valid' && polled.certificate) {
          certUrl = polled.certificate;
          break;
        }
        if (polled.status === 'invalid') {
          throw new Error(`ACME finalize invalid for ${domain}`);
        }
      }
      if (!certUrl) throw new Error(`ACME certificate not ready for ${domain}`);

      const certRes = await this._signedRequest(certUrl, '');
      const entry = {
        cert: certRes.body.toString('utf8'),
        key: domainKp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      };
      this.issued.set(domain, entry);
      if (this.certDir) {
        const safe = domain.replace(/[^a-zA-Z0-9.-]/g, '_');
        fs.writeFileSync(path.join(this.certDir, `acme-${safe}.crt`), entry.cert, 'utf8');
        fs.writeFileSync(path.join(this.certDir, `acme-${safe}.key`), entry.key, { mode: 0o600 });
      }
      return entry;
    })();

    this.pending.set(domain, job);
    try {
      return await job;
    } finally {
      this.pending.delete(domain);
    }
  }
}

function createDynamicTlsOptions({
  certManager,
  defaultHost = 'localhost',
  customCertPath = null,
  customKeyPath = null,
  clientCaPath = null,
  acmeManager = null,
}) {
  const clientCaPem = clientCaPath ? fs.readFileSync(clientCaPath, 'utf8') : null;
  let fixedCert = null;
  if (customCertPath && customKeyPath) {
    fixedCert = {
      cert: fs.readFileSync(customCertPath, 'utf8'),
      key: fs.readFileSync(customKeyPath, 'utf8'),
    };
  }
  const fallback = fixedCert || certManager.issueCert(defaultHost);
  const fixedCtx = fixedCert ? tls.createSecureContext({ ...fixedCert, ca: clientCaPem || undefined }) : null;

  return {
    key: fallback.key,
    cert: fallback.cert,
    ca: clientCaPem || undefined,
    requestCert: Boolean(clientCaPem),
    rejectUnauthorized: Boolean(clientCaPem),
    minVersion: 'TLSv1.2',
    SNICallback(servername, cb) {
      try {
        if (fixedCtx) {
          cb(null, fixedCtx);
          return;
        }
        if (acmeManager && servername && !net.isIP(servername) && servername !== 'localhost') {
          const acmeEntry = acmeManager.loadCached(servername);
          if (acmeEntry) {
            if (!acmeEntry._ctx) {
              acmeEntry._ctx = tls.createSecureContext({ ...acmeEntry, ca: clientCaPem || undefined });
            }
            cb(null, acmeEntry._ctx);
            return;
          }
        }
        const ctx = certManager.getSecureContext(servername || defaultHost, clientCaPem);
        cb(null, ctx);
      } catch (err) {
        cb(err);
      }
    },
  };
}

module.exports = {
  CertManager,
  AcmeManager,
  createSignedCertificate,
  createCSR,
  createDynamicTlsOptions,
  generateECKeyPair,
};
