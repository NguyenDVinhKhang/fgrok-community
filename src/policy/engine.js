'use strict';

const crypto = require('node:crypto');
const zlib = require('node:zlib');
const util = require('node:util');

const { evaluateCel, matchCidr, normalizeIp, resolveIpGeoAndTags, getSafeRegExp } = require('./cel');
const { timingSafeStrEqual, requestHttpUrl } = require('../protocol/http_tunnel');
const { verifyWebhook } = require('./webhooks');
const { JwksCache } = require('./jwks');

const brotliCompressAsync = util.promisify(zlib.brotliCompress);
const gzipAsync = util.promisify(zlib.gzip);
const deflateAsync = util.promisify(zlib.deflate);

// ---------------------------------------------------------------------------
// Traffic Policy Engine (ngrok v3 compatible — 16 Actions + CEL + JWKS + 26 Webhooks)
// ---------------------------------------------------------------------------

function parseDurationMs(val, fallbackMs = 60000) {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val !== 'string') return fallbackMs;
  const m = val.trim().match(/^(\d+(?:\.\d+)?)\s*(ms|s|m|h)$/i);
  if (!m) return fallbackMs;
  const n = Number(m[1]);
  const unit = m[2].toLowerCase();
  if (unit === 'ms') return n;
  if (unit === 's') return n * 1000;
  if (unit === 'm') return n * 60000;
  if (unit === 'h') return n * 3600000;
  return fallbackMs;
}

function interpolateTemplate(template, ctx) {
  return String(template).replace(/\$\{([^}]+)\}/g, (_, pathExpr) => {
    const parts = pathExpr.trim().split('.');
    let cur = ctx;
    for (const p of parts) {
      if (cur && typeof cur === 'object' && Object.hasOwn(cur, p)) cur = cur[p];
      else return '';
    }
    return cur === undefined || cur === null ? '' : String(cur);
  });
}

function b64urlToBuf(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      try {
        out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
      }
    }
  }
  return out;
}

function isSafeRelativeRedirect(url) {
  if (typeof url !== 'string' || !url.startsWith('/')) return false;
  // Block protocol-relative open redirects (`//evil.com`, `/\evil.com`)
  if (url.startsWith('//') || url.startsWith('/\\')) return false;
  return true;
}

// ---------------------------------------------------------------------------
// JWT Validation (HS256/384/512, RS256/384/512, ES256/384/512, EdDSA + JWKS)
// ---------------------------------------------------------------------------

async function verifyJwt(config, reqHeaders, queryObj, jwksCache = null) {
  const headerName = (config.header || 'authorization').toLowerCase();
  let token = null;
  const rawAuth = reqHeaders[headerName];
  if (rawAuth) {
    const val = Array.isArray(rawAuth) ? rawAuth[0] : String(rawAuth);
    token = val.toLowerCase().startsWith('bearer ') ? val.slice(7).trim() : val.trim();
  }
  if (!token && config.query_param && queryObj && queryObj[config.query_param]) {
    token = String(queryObj[config.query_param]);
  }
  if (!token) return { ok: false, reason: 'Missing JWT token' };

  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, reason: 'Malformed JWT structure' };
  let header;
  let payload;
  try {
    header = JSON.parse(b64urlToBuf(parts[0]).toString('utf8'));
    payload = JSON.parse(b64urlToBuf(parts[1]).toString('utf8'));
  } catch {
    return { ok: false, reason: 'Invalid JWT JSON encoding' };
  }

  const alg = String(header.alg || '');
  if (!alg || alg.toLowerCase() === 'none') {
    return { ok: false, reason: 'JWT algorithm "none" rejected' };
  }
  const allowedAlgs = Array.isArray(config.algorithms)
    ? config.algorithms
    : ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];
  if (!allowedAlgs.includes(alg)) {
    return { ok: false, reason: `Disallowed JWT alg: ${alg}` };
  }

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
  const sigBuf = b64urlToBuf(parts[2]);

  let sigValid = false;
  try {
    if (alg.startsWith('HS')) {
      const hashAlg = alg === 'HS512' ? 'sha512' : alg === 'HS384' ? 'sha384' : 'sha256';
      const expected = crypto.createHmac(hashAlg, String(config.secret || '')).update(signingInput).digest();
      sigValid = sigBuf.length === expected.length && crypto.timingSafeEqual(sigBuf, expected);
    } else {
      let pubKey = null;
      if (config.public_key) {
        pubKey = crypto.createPublicKey(config.public_key);
      } else if (jwksCache && (config.jwks_uri || config.oidc_issuer)) {
        pubKey = await jwksCache.getPublicKey(config, header.kid || null, alg);
      }
      if (!pubKey) return { ok: false, reason: 'No matching JWT public key / JWKS key found' };

      if (alg === 'EdDSA') {
        sigValid = crypto.verify(null, signingInput, pubKey, sigBuf);
      } else if (alg.startsWith('RS')) {
        const hashAlg = alg === 'RS512' ? 'sha512' : alg === 'RS384' ? 'sha384' : 'sha256';
        sigValid = crypto.verify(hashAlg, signingInput, pubKey, sigBuf);
      } else if (alg.startsWith('ES')) {
        const hashAlg = alg === 'ES512' ? 'sha512' : alg === 'ES384' ? 'sha384' : 'sha256';
        sigValid = crypto.verify(hashAlg, signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, sigBuf);
      }
    }
  } catch {
    sigValid = false;
  }

  if (!sigValid) return { ok: false, reason: 'Invalid JWT signature' };

  const now = Math.floor(Date.now() / 1000);
  const skew = Number(config.clock_skew_seconds || 5);
  if (typeof payload.exp === 'number' && now > payload.exp + skew) {
    return { ok: false, reason: 'JWT expired' };
  }
  if (typeof payload.nbf === 'number' && now + skew < payload.nbf) {
    return { ok: false, reason: 'JWT not yet valid (nbf)' };
  }
  if (config.issuer && payload.iss !== config.issuer) {
    return { ok: false, reason: 'JWT issuer mismatch' };
  }
  if (config.audience) {
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(config.audience)) {
      return { ok: false, reason: 'JWT audience mismatch' };
    }
  }

  return { ok: true, claims: payload };
}

// ---------------------------------------------------------------------------
// Bounded Token-Bucket Rate Limiter & Circuit Breaker (OOM-safe eviction)
// ---------------------------------------------------------------------------

class RateLimiterStore {
  constructor(maxEntries = 10000) {
    this.maxEntries = maxEntries;
    this.buckets = new Map(); // key -> { tokens, lastMs, windowMs }
  }

  _evictIfNeeded(now) {
    if (this.buckets.size < this.maxEntries) return;
    // Prune stale buckets whose window has fully refilled first
    for (const [k, b] of this.buckets) {
      if (now - b.lastMs >= b.windowMs) {
        this.buckets.delete(k);
        if (this.buckets.size < this.maxEntries * 0.9) return;
      }
    }
    while (this.buckets.size >= this.maxEntries) {
      this.buckets.delete(this.buckets.keys().next().value);
    }
  }

  consume(key, capacity, windowMs) {
    const now = Date.now();
    let bucket = this.buckets.get(key);
    const refillPerMs = capacity / windowMs;
    if (!bucket) {
      this._evictIfNeeded(now);
      bucket = { tokens: capacity, lastMs: now, windowMs };
      this.buckets.set(key, bucket);
    } else {
      const elapsed = Math.max(0, now - bucket.lastMs);
      bucket.tokens = Math.min(capacity, bucket.tokens + elapsed * refillPerMs);
      bucket.lastMs = now;
      bucket.windowMs = windowMs;
    }

    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true, remaining: Math.floor(bucket.tokens), retryAfterSec: 0 };
    }

    const waitMs = Math.ceil((1 - bucket.tokens) / refillPerMs);
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec: Math.max(1, Math.ceil(waitMs / 1000)),
    };
  }
}

class CircuitBreakerStore {
  constructor(maxEntries = 2000) {
    this.maxEntries = maxEntries;
    this.circuits = new Map();
  }

  _get(key) {
    let c = this.circuits.get(key);
    if (!c) {
      if (this.circuits.size >= this.maxEntries) {
        this.circuits.delete(this.circuits.keys().next().value);
      }
      c = { state: 'CLOSED', outcomes: [], openedAt: 0 };
      this.circuits.set(key, c);
    }
    return c;
  }

  allow(key, config = {}) {
    const c = this._get(key);
    const resetMs = parseDurationMs(config.tripped_duration || config.reset_timeout_ms, 15000);
    if (c.state === 'OPEN') {
      if (Date.now() - c.openedAt >= resetMs) {
        c.state = 'HALF_OPEN';
        return { allowed: true, state: c.state };
      }
      return { allowed: false, state: c.state };
    }
    return { allowed: true, state: c.state };
  }

  record(key, isFailure, config = {}) {
    const c = this._get(key);
    const now = Date.now();
    const windowMs = parseDurationMs(config.rolling_window || config.window_ms, 30000);
    const minReqs = Number(config.volume_threshold || config.min_requests || 5);
    const threshold = Number(config.error_threshold || 0.5);

    if (c.state === 'HALF_OPEN') {
      if (isFailure) {
        c.state = 'OPEN';
        c.openedAt = now;
      } else {
        c.state = 'CLOSED';
        c.outcomes = [];
      }
      return c.state;
    }

    c.outcomes.push({ ts: now, fail: Boolean(isFailure) });
    const cutoff = now - windowMs;
    while (c.outcomes.length > 0 && c.outcomes[0].ts < cutoff) c.outcomes.shift();
    if (c.outcomes.length > 2000) c.outcomes.splice(0, c.outcomes.length - 2000);

    if (c.outcomes.length >= minReqs) {
      const fails = c.outcomes.reduce((acc, o) => acc + (o.fail ? 1 : 0), 0);
      if (fails / c.outcomes.length >= threshold) {
        c.state = 'OPEN';
        c.openedAt = now;
      }
    }
    return c.state;
  }

  snapshot() {
    const out = {};
    for (const [k, c] of this.circuits.entries()) {
      out[k] = { state: c.state, samples: c.outcomes.length };
    }
    return out;
  }
}

// ---------------------------------------------------------------------------
// OAuth / OIDC Edge Gate Helper (CSRF-signed state, Open-Redirect safe, Builtin Form)
// ---------------------------------------------------------------------------

function signOAuthSession(payloadObj, secret) {
  const dataB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(dataB64).digest('base64url');
  return `${dataB64}.${sig}`;
}

function verifyOAuthSession(cookieVal, secret) {
  if (!cookieVal) return null;
  const idx = cookieVal.indexOf('.');
  if (idx <= 0) return null;
  const dataB64 = cookieVal.slice(0, idx);
  const sig = cookieVal.slice(idx + 1);
  const expected = crypto.createHmac('sha256', secret).update(dataB64).digest('base64url');
  if (!timingSafeStrEqual(sig, expected)) return null;
  try {
    const obj = JSON.parse(Buffer.from(dataB64, 'base64url').toString('utf8'));
    if (obj.exp && Date.now() > obj.exp) return null;
    return obj;
  } catch {
    return null;
  }
}

function renderBuiltinLoginHtml(loginPath, nextPath, errorMsg = '') {
  const safeNext = isSafeRelativeRedirect(nextPath) ? nextPath : '/';
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
  return `<!doctype html><html><head><meta charset="utf-8"><title>xgrok — Sign In</title>
<style>body{margin:0;background:#0b0f14;color:#e6edf3;font-family:system-ui,sans-serif;display:flex;height:100vh;align-items:center;justify-content:center}
form{background:#111720;border:1px solid #253042;border-radius:10px;padding:24px;width:340px;display:flex;flex-direction:column;gap:12px}
input{background:#0b0f14;color:#e6edf3;border:1px solid #253042;border-radius:6px;padding:9px 10px}
button{background:#1f6feb;color:#fff;border:0;border-radius:6px;padding:10px;font-weight:600;cursor:pointer}
.err{color:#f85149;font-size:13px}</style></head><body>
<form method="POST" action="${esc(loginPath)}">
<h3 style="margin:0">xgrok Access Gate</h3>
${errorMsg ? `<div class="err">${esc(errorMsg)}</div>` : ''}
<input name="email" type="email" placeholder="Email (e.g. operator@local.dev)" required>
<input name="passcode" type="password" placeholder="Passcode" required>
<input name="next" type="hidden" value="${esc(safeNext)}">
<button type="submit">Continue</button>
</form></body></html>`;
}

async function httpPostJson(urlStr, formOrJson, isForm = false, extraHeaders = {}) {
  const payload = isForm ? new URLSearchParams(formOrJson).toString() : JSON.stringify(formOrJson);
  const res = await requestHttpUrl(urlStr, {
    method: 'POST',
    headers: {
      'Content-Type': isForm ? 'application/x-www-form-urlencoded' : 'application/json',
      Accept: 'application/json',
      ...extraHeaders,
    },
    body: payload,
    timeoutMs: 10000,
  });
  try {
    return JSON.parse(res.body.toString('utf8'));
  } catch {
    return {};
  }
}

async function httpGetJson(urlStr, headers = {}) {
  const res = await requestHttpUrl(urlStr, {
    method: 'GET',
    headers: { Accept: 'application/json', 'User-Agent': 'xgrok/3.1', ...headers },
    timeoutMs: 10000,
  });
  try {
    return JSON.parse(res.body.toString('utf8'));
  } catch {
    return {};
  }
}

// ---------------------------------------------------------------------------
// Policy Introspection Helpers (enables zero-buffering streaming when possible)
// ---------------------------------------------------------------------------

function policyNeedsRequestBody(policy) {
  if (!policy || typeof policy !== 'object') return false;
  const rules = Array.isArray(policy.on_http_request)
    ? policy.on_http_request
    : Array.isArray(policy.inbound)
      ? policy.inbound
      : [];
  for (const r of rules) {
    for (const a of r.actions || []) {
      const t = String(a.type || '').toLowerCase();
      if (t === 'verify-webhook' || t === 'oauth' || t === 'oidc') return true;
    }
  }
  return false;
}

function policyNeedsResponseBuffer(policy) {
  if (!policy || typeof policy !== 'object') return false;
  const rules = Array.isArray(policy.on_http_response)
    ? policy.on_http_response
    : Array.isArray(policy.outbound)
      ? policy.outbound
      : [];
  for (const r of rules) {
    for (const a of r.actions || []) {
      if (String(a.type || '').toLowerCase() === 'compress-response') return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// TrafficPolicyEngine
// ---------------------------------------------------------------------------

class TrafficPolicyEngine {
  constructor(options = {}) {
    this.rateLimiters = new RateLimiterStore(options.maxRateLimitEntries || 10000);
    this.circuitBreakers = new CircuitBreakerStore(options.maxCircuitEntries || 2000);
    this.jwksCache = options.jwksCache || new JwksCache();
    this.geoCidrMap = options.geoCidrMap || null;
    this.oauthSecret = options.oauthSecret || crypto.randomBytes(32).toString('hex');
    this.onLog = typeof options.onLog === 'function' ? options.onLog : null;
  }

  normalizePolicy(policy) {
    if (!policy || typeof policy !== 'object') {
      return { on_tcp_connect: [], on_http_request: [], on_http_response: [] };
    }
    return {
      on_tcp_connect: Array.isArray(policy.on_tcp_connect) ? policy.on_tcp_connect : [],
      on_http_request: Array.isArray(policy.on_http_request)
        ? policy.on_http_request
        : Array.isArray(policy.inbound)
          ? policy.inbound
          : [],
      on_http_response: Array.isArray(policy.on_http_response)
        ? policy.on_http_response
        : Array.isArray(policy.outbound)
          ? policy.outbound
          : [],
    };
  }

  _ruleMatches(rule, ctx) {
    const exprs = Array.isArray(rule.expressions)
      ? rule.expressions
      : rule.expression
        ? [rule.expression]
        : [];
    if (exprs.length === 0) return true;
    return exprs.every((e) => evaluateCel(e, ctx));
  }

  evaluateTcpConnect(policy, connInfo, endpointKey = 'default') {
    const norm = this.normalizePolicy(policy);
    const clientIp = normalizeIp(connInfo.clientIp || '');
    const ipMeta = resolveIpGeoAndTags(clientIp, this.geoCidrMap);
    const ctx = {
      conn: {
        client_ip: clientIp,
        is_private_ip: ipMeta.isPrivate,
        ip_tags: ipMeta.tags,
        geo: { country_code: ipMeta.countryCode },
        server_name: connInfo.serverName || '',
        tls: {
          terminated: Boolean(connInfo.tlsTerminated),
          client_cert: connInfo.clientCert || { subject: '' },
        },
      },
    };
    const matchedActions = [];

    for (const rule of norm.on_tcp_connect) {
      if (!this._ruleMatches(rule, ctx)) continue;
      for (const action of rule.actions || []) {
        const type = String(action.type || '').toLowerCase();
        const cfg = action.config || {};
        matchedActions.push(type);

        if (type === 'deny' || type === 'close-connection') {
          return { allow: false, reason: 'Denied by on_tcp_connect policy', matchedActions };
        }
        if (type === 'restrict-ips') {
          if (!this._checkRestrictIps(clientIp, cfg)) {
            return { allow: false, reason: `IP ${clientIp} rejected by restrict-ips`, matchedActions };
          }
        }
        if (type === 'rate-limit') {
          const cap = Number(cfg.capacity || 60);
          const win = parseDurationMs(cfg.rate || cfg.rate_window || cfg.window, 60000);
          const rl = this.rateLimiters.consume(`tcp:${endpointKey}:${clientIp}`, cap, win);
          if (!rl.allowed) {
            return { allow: false, reason: 'TCP rate limit exceeded', matchedActions };
          }
        }
        if (type === 'terminate-tls' || type === 'mutual-tls') {
          const certOk = Boolean(connInfo.clientCertAuthorized || (connInfo.clientCert && connInfo.clientCert.authorized));
          if ((type === 'mutual-tls' || cfg.mutual_tls_certificate_authorities) && !certOk) {
            return { allow: false, reason: 'Mutual TLS client certificate required', matchedActions };
          }
        }
        if (type === 'log' && this.onLog) {
          this.onLog({ phase: 'on_tcp_connect', endpoint: endpointKey, clientIp, metadata: cfg.metadata || {} });
        }
      }
    }
    return { allow: true, matchedActions };
  }

  _checkRestrictIps(clientIp, cfg) {
    const denyList = Array.isArray(cfg.deny) ? cfg.deny : [];
    const allowList = Array.isArray(cfg.allow) ? cfg.allow : [];
    for (const cidr of denyList) {
      if (matchCidr(clientIp, cidr)) return false;
    }
    if (allowList.length > 0) {
      return allowList.some((cidr) => matchCidr(clientIp, cidr));
    }
    return true;
  }

  async evaluateHttpRequest(policy, reqState, endpointKey = 'default') {
    const norm = this.normalizePolicy(policy);
    const clientIp = normalizeIp(reqState.clientIp || '');
    const ipMeta = resolveIpGeoAndTags(clientIp, this.geoCidrMap);
    const parsedUrl = new URL(reqState.url, `${reqState.scheme || 'http'}://${reqState.host || 'localhost'}`);
    const queryObj = Object.fromEntries(parsedUrl.searchParams.entries());

    const ctx = {
      req: {
        method: reqState.method,
        url: reqState.url,
        path: parsedUrl.pathname,
        host: reqState.host || '',
        scheme: reqState.scheme || 'http',
        query: queryObj,
        headers: reqState.headers,
        content_type: reqState.headers['content-type'] || '',
        content_length: Number(reqState.headers['content-length'] || (reqState.body ? reqState.body.length : 0)),
        user_agent: reqState.headers['user-agent'] || '',
      },
      conn: {
        client_ip: clientIp,
        is_private_ip: ipMeta.isPrivate,
        ip_tags: ipMeta.tags,
        geo: { country_code: ipMeta.countryCode },
        server_name: reqState.serverName || reqState.host || '',
        tls: {
          terminated: Boolean(reqState.tlsTerminated),
          client_cert: reqState.clientCert || { subject: '' },
        },
      },
    };

    const matchedActions = [];
    const activeCircuitBreakers = [];
    let forwardInternal = null;

    for (const rule of norm.on_http_request) {
      if (!this._ruleMatches(rule, ctx)) continue;
      for (const action of rule.actions || []) {
        const type = String(action.type || '').toLowerCase();
        const cfg = action.config || {};
        matchedActions.push(type);

        if (type === 'mutual-tls' || (type === 'terminate-tls' && cfg.mutual_tls_certificate_authorities)) {
          if (!(reqState.clientCert && reqState.clientCert.authorized)) {
            return {
              handled: true,
              response: {
                statusCode: 401,
                headers: { 'content-type': 'application/json' },
                body: Buffer.from(JSON.stringify({ error: 'Unauthorized', detail: 'Mutual TLS client certificate required' })),
              },
              matchedActions,
            };
          }
          continue;
        }

        if (type === 'restrict-ips') {
          const checkIp =
            cfg.trust_forwarded && reqState.headers['x-forwarded-for']
              ? normalizeIp(String(reqState.headers['x-forwarded-for']).split(',')[0])
              : clientIp;
          if (!this._checkRestrictIps(checkIp, cfg)) {
            return {
              handled: true,
              response: {
                statusCode: 403,
                headers: { 'content-type': 'application/json' },
                body: Buffer.from(JSON.stringify({ error: 'Forbidden', detail: `IP ${checkIp} blocked by restrict-ips` })),
              },
              matchedActions,
            };
          }
          continue;
        }

        if (type === 'basic-auth') {
          const realm = cfg.realm || 'xgrok';
          const creds = Array.isArray(cfg.credentials) ? cfg.credentials : [];
          const authHeader = reqState.headers['authorization'] || '';
          let ok = false;
          if (authHeader.startsWith('Basic ')) {
            const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
            ok = creds.some((c) => {
              if (typeof c === 'string') return timingSafeStrEqual(decoded, c);
              if (c && typeof c === 'object') return timingSafeStrEqual(decoded, `${c.username}:${c.password}`);
              return false;
            });
          }
          if (!ok) {
            return {
              handled: true,
              response: {
                statusCode: 401,
                headers: {
                  'www-authenticate': `Basic realm="${realm}"`,
                  'content-type': 'application/json',
                },
                body: Buffer.from(JSON.stringify({ error: 'Unauthorized', detail: 'Basic authentication required' })),
              },
              matchedActions,
            };
          }
          continue;
        }

        if (type === 'jwt-validation') {
          const res = await verifyJwt(cfg, reqState.headers, queryObj, this.jwksCache);
          if (!res.ok) {
            return {
              handled: true,
              response: {
                statusCode: 401,
                headers: { 'content-type': 'application/json' },
                body: Buffer.from(JSON.stringify({ error: 'Unauthorized', detail: res.reason })),
              },
              matchedActions,
            };
          }
          if (res.claims && res.claims.sub) reqState.headers['x-xgrok-jwt-sub'] = String(res.claims.sub);
          reqState.headers['x-xgrok-jwt-claims'] = JSON.stringify(res.claims || {});
          continue;
        }

        if (type === 'oauth' || type === 'oidc') {
          const oauthResult = await this._handleOAuth(cfg, reqState, parsedUrl);
          if (oauthResult.handled) {
            return { handled: true, response: oauthResult.response, matchedActions };
          }
          continue;
        }

        if (type === 'verify-webhook') {
          const fullUrl = `${reqState.scheme || 'https'}://${reqState.host || 'localhost'}${reqState.url}`;
          const res = verifyWebhook(cfg, reqState.headers, reqState.body || Buffer.alloc(0), fullUrl, reqState.method);
          if (res.challengeResponse) {
            return { handled: true, response: res.challengeResponse, matchedActions };
          }
          if (!res.ok) {
            return {
              handled: true,
              response: {
                statusCode: 401,
                headers: { 'content-type': 'application/json' },
                body: Buffer.from(JSON.stringify({ error: 'Webhook verification failed', detail: res.reason })),
              },
              matchedActions,
            };
          }
          continue;
        }

        if (type === 'rate-limit') {
          const capacity = Number(cfg.capacity || 60);
          const windowMs = parseDurationMs(cfg.rate || cfg.window || '60s', 60000);
          const rlKey = cfg.key ? String(interpolateTemplate(cfg.key, ctx)) : `${endpointKey}:${clientIp}`;
          const rl = this.rateLimiters.consume(rlKey, capacity, windowMs);
          if (!rl.allowed) {
            return {
              handled: true,
              response: {
                statusCode: 429,
                headers: {
                  'content-type': 'application/json',
                  'retry-after': String(rl.retryAfterSec),
                  'x-ratelimit-limit': String(capacity),
                  'x-ratelimit-remaining': '0',
                },
                body: Buffer.from(JSON.stringify({ error: 'Too Many Requests', retry_after: rl.retryAfterSec })),
              },
              matchedActions,
            };
          }
          reqState.rateLimitHeaders = {
            'x-ratelimit-limit': String(capacity),
            'x-ratelimit-remaining': String(rl.remaining),
          };
          continue;
        }

        if (type === 'circuit-breaker') {
          const cbKey = cfg.name ? `${endpointKey}:${cfg.name}` : endpointKey;
          const decision = this.circuitBreakers.allow(cbKey, cfg);
          if (!decision.allowed) {
            return {
              handled: true,
              response: {
                statusCode: 503,
                headers: {
                  'content-type': 'application/json',
                  'x-xgrok-circuit-breaker': 'open',
                },
                body: Buffer.from(JSON.stringify({ error: 'Service Unavailable', detail: 'Circuit breaker is OPEN' })),
              },
              matchedActions,
            };
          }
          activeCircuitBreakers.push({ key: cbKey, config: cfg });
          continue;
        }

        if (type === 'url-rewrite') {
          const fromRe = getSafeRegExp(cfg.from || '^$');
          if (fromRe) {
            const nextUrl = reqState.url.replace(fromRe, String(cfg.to || ''));
            reqState.url = nextUrl;
            ctx.req.url = nextUrl;
            ctx.req.path = nextUrl.split('?')[0];
          }
          continue;
        }

        if (type === 'redirect') {
          const fromRe = cfg.from ? getSafeRegExp(cfg.from) : null;
          const location = fromRe
            ? reqState.url.replace(fromRe, String(cfg.to || '/'))
            : interpolateTemplate(cfg.to || '/', ctx);
          return {
            handled: true,
            response: {
              statusCode: Number(cfg.status_code || 302),
              headers: { location },
              body: Buffer.alloc(0),
            },
            matchedActions,
          };
        }

        if (type === 'add-headers') {
          for (const [k, v] of Object.entries(cfg.headers || {})) {
            reqState.headers[k.toLowerCase()] = interpolateTemplate(v, ctx);
          }
          continue;
        }

        if (type === 'remove-headers') {
          for (const n of Array.isArray(cfg.headers) ? cfg.headers : []) {
            delete reqState.headers[String(n).toLowerCase()];
          }
          continue;
        }

        if (type === 'custom-response' || type === 'deny') {
          const statusCode = Number(cfg.status_code || (type === 'deny' ? 403 : 200));
          const headers = { 'content-type': 'text/plain; charset=utf-8' };
          if (cfg.headers) {
            for (const [k, v] of Object.entries(cfg.headers)) {
              headers[k.toLowerCase()] = interpolateTemplate(v, ctx);
            }
          }
          const content =
            cfg.content !== undefined
              ? interpolateTemplate(cfg.content, ctx)
              : cfg.body !== undefined
                ? interpolateTemplate(cfg.body, ctx)
                : type === 'deny'
                  ? 'Forbidden'
                  : '';
          return {
            handled: true,
            response: { statusCode, headers, body: Buffer.from(content, 'utf8') },
            matchedActions,
          };
        }

        if (type === 'forward-internal') {
          forwardInternal = String(cfg.url || cfg.target || '');
          continue;
        }

        if (type === 'log' && this.onLog) {
          this.onLog({
            phase: 'on_http_request',
            endpoint: endpointKey,
            method: reqState.method,
            url: reqState.url,
            clientIp,
            metadata: cfg.metadata || {},
          });
        }
      }
    }

    return { handled: false, forwardInternal, matchedActions, activeCircuitBreakers };
  }

  async _handleOAuth(cfg, reqState, parsedUrl) {
    const provider = String(cfg.provider || 'builtin').toLowerCase();
    const cookieName = cfg.cookie_name || '__xgrok_oauth';
    const secret = cfg.session_secret || this.oauthSecret;
    const allowEmails = Array.isArray(cfg.allow_emails) ? cfg.allow_emails.map((e) => e.toLowerCase()) : [];
    const allowDomains = Array.isArray(cfg.allow_domains) ? cfg.allow_domains.map((d) => d.toLowerCase()) : [];
    const callbackPath = cfg.callback_path || '/_xgrok/oauth/callback';
    const loginPath = cfg.login_path || '/_xgrok/oauth/login';
    const maxAgeSec = Number(cfg.session_max_age_seconds || 86400);

    const checkIdentityAllowed = (email) => {
      const lower = String(email || '').toLowerCase();
      if (allowEmails.length === 0 && allowDomains.length === 0) return true;
      if (allowEmails.includes(lower)) return true;
      const dom = lower.split('@')[1] || '';
      return allowDomains.includes(dom);
    };

    const issueCookieRedirect = (email, nextRaw) => {
      const safeNext = isSafeRelativeRedirect(nextRaw) ? nextRaw : '/';
      const tokenVal = signOAuthSession({ email, provider, exp: Date.now() + maxAgeSec * 1000 }, secret);
      return {
        handled: true,
        response: {
          statusCode: 302,
          headers: {
            location: safeNext,
            'set-cookie': [
              `${cookieName}=${encodeURIComponent(tokenVal)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}`,
            ],
          },
          body: Buffer.alloc(0),
        },
      };
    };

    // Real Builtin HTML Passcode/Password Login Portal when `passcode` or `users` is configured
    const hasBuiltinPasscode = Boolean(cfg.passcode || cfg.password || (cfg.users && typeof cfg.users === 'object'));
    if (provider === 'builtin' && hasBuiltinPasscode && parsedUrl.pathname === loginPath) {
      if (reqState.method === 'POST') {
        const form = new URLSearchParams((reqState.body || Buffer.alloc(0)).toString('utf8'));
        const email = String(form.get('email') || '').trim().toLowerCase();
        const passcode = String(form.get('passcode') || '');
        const nextPath = String(form.get('next') || '/');

        let credOk = false;
        if (cfg.users && typeof cfg.users === 'object' && Object.hasOwn(cfg.users, email)) {
          credOk = timingSafeStrEqual(passcode, String(cfg.users[email]));
        } else if (cfg.passcode || cfg.password) {
          credOk = timingSafeStrEqual(passcode, String(cfg.passcode || cfg.password));
        }

        if (!credOk || !checkIdentityAllowed(email)) {
          return {
            handled: true,
            response: {
              statusCode: 401,
              headers: { 'content-type': 'text/html; charset=utf-8' },
              body: Buffer.from(renderBuiltinLoginHtml(loginPath, nextPath, 'Invalid credentials or email not allowed'), 'utf8'),
            },
          };
        }
        return issueCookieRedirect(email, nextPath);
      }

      const nextPath = parsedUrl.searchParams.get('next') || '/';
      return {
        handled: true,
        response: {
          statusCode: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
          body: Buffer.from(renderBuiltinLoginHtml(loginPath, nextPath), 'utf8'),
        },
      };
    }

    // OAuth2 Callback handling (with signed state CSRF check + open-redirect protection)
    if (parsedUrl.pathname === callbackPath) {
      if (provider === 'builtin' && hasBuiltinPasscode) {
        return {
          handled: true,
          response: {
            statusCode: 403,
            headers: { 'content-type': 'application/json' },
            body: Buffer.from(JSON.stringify({ error: 'Direct OAuth callback disabled when passcode login is active' })),
          },
        };
      }
      let email = null;
      const rawState = parsedUrl.searchParams.get('state') || '';
      const verifiedState = verifyOAuthSession(rawState, secret);
      if (!verifiedState) {
        return {
          handled: true,
          response: {
            statusCode: 400,
            headers: { 'content-type': 'application/json' },
            body: Buffer.from(JSON.stringify({ error: 'Invalid or expired OAuth CSRF state' })),
          },
        };
      }
      const nextUrl = verifiedState.next;

      if (provider === 'builtin' || provider === 'mock') {
        const expectedCode = cfg.mock_code || 'valid_code';
        const code = parsedUrl.searchParams.get('code') || '';
        email = parsedUrl.searchParams.get('email') || cfg.default_email || 'operator@local.dev';
        if (!timingSafeStrEqual(code, expectedCode)) {
          return {
            handled: true,
            response: {
              statusCode: 401,
              headers: { 'content-type': 'application/json' },
              body: Buffer.from(JSON.stringify({ error: 'Invalid OAuth code' })),
            },
          };
        }
      } else {
        const code = parsedUrl.searchParams.get('code');
        if (!code) {
          return {
            handled: true,
            response: { statusCode: 400, headers: { 'content-type': 'text/plain' }, body: Buffer.from('Missing code') },
          };
        }
        const preset = {
          github: {
            tokenUrl: 'https://github.com/login/oauth/access_token',
            userInfoUrl: 'https://api.github.com/user',
          },
          google: {
            tokenUrl: 'https://oauth2.googleapis.com/token',
            userInfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
          },
          microsoft: {
            tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
            userInfoUrl: 'https://graph.microsoft.com/oidc/userinfo',
          },
        }[provider] || {};

        const tokenUrl = cfg.token_url || preset.tokenUrl;
        const userInfoUrl = cfg.userinfo_url || preset.userInfoUrl;
        const redirectUri = `${reqState.scheme || 'https'}://${reqState.host}${callbackPath}`;

        const tokenRes = await httpPostJson(
          tokenUrl,
          {
            client_id: cfg.client_id || '',
            client_secret: cfg.client_secret || '',
            code,
            redirect_uri: redirectUri,
            grant_type: 'authorization_code',
          },
          true
        );
        const accessToken = tokenRes.access_token;
        if (!accessToken) {
          return {
            handled: true,
            response: { statusCode: 401, headers: { 'content-type': 'text/plain' }, body: Buffer.from('OAuth exchange failed') },
          };
        }
        const profile = await httpGetJson(userInfoUrl, { Authorization: `Bearer ${accessToken}` });
        email = profile.email || profile.login || profile.sub || '';
      }

      if (!checkIdentityAllowed(email)) {
        return {
          handled: true,
          response: {
            statusCode: 403,
            headers: { 'content-type': 'application/json' },
            body: Buffer.from(JSON.stringify({ error: 'Forbidden', detail: `Identity ${email} not in allowlist` })),
          },
        };
      }

      return issueCookieRedirect(email, nextUrl);
    }

    // Verify existing signed session cookie
    const cookies = parseCookies(reqState.headers['cookie']);
    const sess = verifyOAuthSession(cookies[cookieName], secret);
    if (sess && checkIdentityAllowed(sess.email)) {
      reqState.headers['x-xgrok-auth-email'] = sess.email;
      reqState.headers['x-xgrok-auth-provider'] = sess.provider;
      return { handled: false };
    }

    // Redirect unauthenticated user
    const safeOrig = isSafeRelativeRedirect(reqState.url) ? reqState.url : '/';
    if (provider === 'builtin' && hasBuiltinPasscode) {
      return {
        handled: true,
        response: {
          statusCode: 302,
          headers: { location: `${loginPath}?next=${encodeURIComponent(safeOrig)}` },
          body: Buffer.alloc(0),
        },
      };
    }

    const signedState = signOAuthSession({ next: safeOrig, exp: Date.now() + 600000 }, secret);
    if (provider === 'builtin' || provider === 'mock') {
      const loginUrl = `${callbackPath}?code=${encodeURIComponent(cfg.mock_code || 'valid_code')}&email=${encodeURIComponent(cfg.default_email || 'operator@local.dev')}&state=${encodeURIComponent(signedState)}`;
      return {
        handled: true,
        response: {
          statusCode: 302,
          headers: { location: loginUrl, 'x-xgrok-oauth-provider': provider },
          body: Buffer.alloc(0),
        },
      };
    }

    const redirectUri = `${reqState.scheme || 'https'}://${reqState.host}${callbackPath}`;
    const authUrls = {
      github: 'https://github.com/login/oauth/authorize',
      google: 'https://accounts.google.com/o/oauth2/v2/auth',
      microsoft: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    };
    const baseAuth = cfg.auth_url || authUrls[provider] || authUrls.github;
    const scope = encodeURIComponent((cfg.scopes || ['openid', 'email']).join(' '));
    const loc = `${baseAuth}?response_type=code&client_id=${encodeURIComponent(cfg.client_id || '')}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${scope}&state=${encodeURIComponent(signedState)}`;
    return {
      handled: true,
      response: { statusCode: 302, headers: { location: loc }, body: Buffer.alloc(0) },
    };
  }

  async evaluateHttpResponse(policy, reqState, resState, activeCircuitBreakers = [], endpointKey = 'default') {
    const norm = this.normalizePolicy(policy);
    const matchedActions = [];

    const isFail = resState.statusCode >= 500;
    for (const cb of activeCircuitBreakers) {
      this.circuitBreakers.record(cb.key, isFail, cb.config);
    }

    if (reqState.rateLimitHeaders) {
      for (const [k, v] of Object.entries(reqState.rateLimitHeaders)) {
        resState.headers[k] = v;
      }
    }

    const ctx = {
      req: {
        method: reqState.method,
        url: reqState.url,
        path: String(reqState.url || '/').split('?')[0],
        host: reqState.host || '',
        headers: reqState.headers,
      },
      conn: { client_ip: normalizeIp(reqState.clientIp || '') },
      res: { status_code: resState.statusCode, headers: resState.headers },
    };

    for (const rule of norm.on_http_response) {
      if (!this._ruleMatches(rule, ctx)) continue;
      for (const action of rule.actions || []) {
        const type = String(action.type || '').toLowerCase();
        const cfg = action.config || {};
        matchedActions.push(type);

        if (type === 'add-headers') {
          for (const [k, v] of Object.entries(cfg.headers || {})) {
            resState.headers[k.toLowerCase()] = interpolateTemplate(v, ctx);
          }
          continue;
        }

        if (type === 'remove-headers') {
          for (const n of Array.isArray(cfg.headers) ? cfg.headers : []) {
            delete resState.headers[String(n).toLowerCase()];
          }
          continue;
        }

        if (type === 'compress-response') {
          const alreadyEncoded = Boolean(resState.headers['content-encoding']);
          const minBytes = Number(cfg.min_bytes !== undefined ? cfg.min_bytes : 256);
          const maxBytes = Number(cfg.max_bytes !== undefined ? cfg.max_bytes : 8 * 1024 * 1024);
          const accept = String(reqState.headers['accept-encoding'] || '').toLowerCase();
          const algorithms = Array.isArray(cfg.algorithms) ? cfg.algorithms : ['br', 'gzip', 'deflate'];
          if (!alreadyEncoded && resState.body && resState.body.length >= minBytes && resState.body.length <= maxBytes) {
            if (algorithms.includes('br') && accept.includes('br')) {
              resState.body = await brotliCompressAsync(resState.body, {
                params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 },
              });
              resState.headers['content-encoding'] = 'br';
              resState.headers['content-length'] = String(resState.body.length);
              resState.headers['vary'] = 'Accept-Encoding';
            } else if (algorithms.includes('gzip') && accept.includes('gzip')) {
              resState.body = await gzipAsync(resState.body, { level: 6 });
              resState.headers['content-encoding'] = 'gzip';
              resState.headers['content-length'] = String(resState.body.length);
              resState.headers['vary'] = 'Accept-Encoding';
            } else if (algorithms.includes('deflate') && accept.includes('deflate')) {
              resState.body = await deflateAsync(resState.body, { level: 6 });
              resState.headers['content-encoding'] = 'deflate';
              resState.headers['content-length'] = String(resState.body.length);
              resState.headers['vary'] = 'Accept-Encoding';
            }
          }
          continue;
        }

        if (type === 'log' && this.onLog) {
          this.onLog({
            phase: 'on_http_response',
            endpoint: endpointKey,
            statusCode: resState.statusCode,
            method: reqState.method,
            url: reqState.url,
            metadata: cfg.metadata || {},
          });
        }
      }
    }

    return { matchedActions };
  }
}

module.exports = {
  TrafficPolicyEngine,
  verifyWebhook,
  verifyJwt,
  JwksCache,
  RateLimiterStore,
  CircuitBreakerStore,
  policyNeedsRequestBody,
  policyNeedsResponseBuffer,
};
