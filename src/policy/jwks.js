'use strict';

const crypto = require('node:crypto');
const { requestHttpUrl } = require('../protocol/http_tunnel');

// ---------------------------------------------------------------------------
// Automatic JWKS & OIDC Discovery Cache (Auth0, Clerk, Firebase, Cognito, Keycloak)
// Zero-dependency: uses native Node crypto.createPublicKey({ key: jwk, format: 'jwk' }).
// ---------------------------------------------------------------------------

async function fetchJsonUrl(urlStr, timeoutMs = 8000) {
  const res = await requestHttpUrl(urlStr, {
    method: 'GET',
    headers: { Accept: 'application/json', 'User-Agent': 'xgrok/3.1' },
    timeoutMs,
  });
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`JWKS/OIDC fetch failed (${res.status}) from ${urlStr}`);
  }
  const data = JSON.parse(res.body.toString('utf8'));
  const cc = String(res.headers['cache-control'] || '');
  const maxAgeMatch = cc.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Math.max(10, Number(maxAgeMatch[1])) * 1000 : 600000;
  return { data, ttlMs };
}

function isAllowedJwksUrl(urlStr, allowHttp = false) {
  try {
    const u = new URL(urlStr);
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:') {
      if (allowHttp) return true;
      return u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '::1';
    }
    return false;
  } catch {
    return false;
  }
}

class JwksCache {
  constructor(options = {}) {
    this.cache = new Map(); // jwksUri -> { keys: [{ kid, alg, keyObj }], expiresAt, lastFetchMs }
    this.oidcCache = new Map(); // issuer -> { jwksUri, expiresAt }
    this.minRefreshCooldownMs = options.minRefreshCooldownMs !== undefined ? options.minRefreshCooldownMs : 2000;
  }

  async resolveJwksUri(config) {
    if (config.jwks_uri) return String(config.jwks_uri);
    const issuer = config.oidc_issuer || config.issuer;
    if (!issuer || !/^https?:\/\//i.test(String(issuer))) return null;

    const cleanIss = String(issuer).replace(/\/+$/, '');
    const cached = this.oidcCache.get(cleanIss);
    if (cached && Date.now() < cached.expiresAt) return cached.jwksUri;

    const discoveryUrl = `${cleanIss}/.well-known/openid-configuration`;
    if (!isAllowedJwksUrl(discoveryUrl, Boolean(config.allow_http_jwks))) {
      throw new Error(`Insecure OIDC discovery URL blocked: ${discoveryUrl}`);
    }
    const { data, ttlMs } = await fetchJsonUrl(discoveryUrl);
    if (!data.jwks_uri) throw new Error(`OIDC discovery at ${discoveryUrl} missing jwks_uri`);
    this.oidcCache.set(cleanIss, { jwksUri: data.jwks_uri, expiresAt: Date.now() + ttlMs });
    return data.jwks_uri;
  }

  async _fetchKeys(jwksUri, allowHttp = false) {
    if (!isAllowedJwksUrl(jwksUri, allowHttp)) {
      throw new Error(`Insecure jwks_uri blocked (HTTPS required): ${jwksUri}`);
    }
    const { data, ttlMs } = await fetchJsonUrl(jwksUri);
    const rawKeys = Array.isArray(data.keys) ? data.keys : [];
    const parsed = [];
    for (const jwk of rawKeys) {
      if (!jwk || (jwk.use && jwk.use !== 'sig')) continue;
      try {
        const keyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
        parsed.push({ kid: jwk.kid || null, alg: jwk.alg || null, kty: jwk.kty, keyObj });
      } catch {
        // skip unsupported JWK entry
      }
    }
    const entry = { keys: parsed, expiresAt: Date.now() + ttlMs, lastFetchMs: Date.now() };
    this.cache.set(jwksUri, entry);
    return entry;
  }

  async getPublicKey(config, kid, alg) {
    const jwksUri = await this.resolveJwksUri(config);
    if (!jwksUri) return null;

    const allowHttp = Boolean(config.allow_http_jwks);
    let entry = this.cache.get(jwksUri);
    const now = Date.now();
    if (!entry || now >= entry.expiresAt) {
      entry = await this._fetchKeys(jwksUri, allowHttp);
    }

    const findMatch = (keys) => {
      if (kid) {
        const exact = keys.find((k) => k.kid === kid);
        if (exact) return exact.keyObj;
      }
      if (!kid && keys.length > 0) {
        const byAlg = keys.find((k) => !k.alg || k.alg === alg);
        return (byAlg || keys[0]).keyObj;
      }
      return null;
    };

    let matched = findMatch(entry.keys);
    // Automatic key-rotation refetch when JWT carries a new unknown `kid`
    if (!matched && kid && Date.now() - entry.lastFetchMs >= this.minRefreshCooldownMs) {
      entry = await this._fetchKeys(jwksUri, allowHttp);
      matched = findMatch(entry.keys);
    }
    return matched;
  }
}

module.exports = { JwksCache };
