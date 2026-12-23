'use strict';

const crypto = require('node:crypto');
const { timingSafeStrEqual } = require('../protocol/http_tunnel');

// ---------------------------------------------------------------------------
// 26 Third-Party Webhook Cryptographic Verifiers (Raw Body Buffer)
// Supports HMAC-SHA256/512/SHA1, Multi-Sig (Svix/Clerk/Resend/Stripe/PagerDuty),
// Ed25519 (Discord), ECDSA P-256 (SendGrid), Zoom CRC Challenge Handshake.
// ---------------------------------------------------------------------------

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// Table-driven simple HMAC providers: [header, algo, encoding, prefix]
const SIMPLE_HMAC_PROVIDERS = {
  github: { header: 'x-hub-signature-256', algo: 'sha256', encoding: 'hex', prefix: 'sha256=' },
  bitbucket: { header: 'x-hub-signature', algo: 'sha256', encoding: 'hex', prefix: 'sha256=' },
  shopify: { header: 'x-shopify-hmac-sha256', algo: 'sha256', encoding: 'base64', prefix: '' },
  linear: { header: 'linear-signature', algo: 'sha256', encoding: 'hex', prefix: '' },
  lemonsqueezy: { header: 'x-signature', algo: 'sha256', encoding: 'hex', prefix: '' },
  sentry: { header: 'sentry-hook-signature', algo: 'sha256', encoding: 'hex', prefix: '' },
  dropbox: { header: 'x-dropbox-signature', algo: 'sha256', encoding: 'hex', prefix: '' },
  vercel: { header: 'x-vercel-signature', algo: 'sha1', encoding: 'hex', prefix: '' },
  intercom: { header: 'x-hub-signature', algo: 'sha1', encoding: 'hex', prefix: 'sha1=' },
  postmark: { header: 'x-postmark-signature', algo: 'sha256', encoding: 'base64', prefix: '' },
};

// Static token header providers (constant-time)
const STATIC_TOKEN_PROVIDERS = {
  gitlab: 'x-gitlab-token',
  telegram: 'x-telegram-bot-api-secret-token',
};

function verifyWebhook(config, reqHeaders, rawBody, fullUrl, method = 'POST') {
  const provider = String(config.provider || 'hmac-sha256').toLowerCase();
  const secret = String(config.secret || '');
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody || '');
  const nowSec = Math.floor(Date.now() / 1000);
  const toleranceSec = Number(config.tolerance_seconds || 300);

  const getH = (name) => {
    const v = reqHeaders[name.toLowerCase()];
    return Array.isArray(v) ? v[0] : v;
  };

  // 1. Static token providers (GitLab, Telegram)
  if (provider in STATIC_TOKEN_PROVIDERS) {
    const hdr = STATIC_TOKEN_PROVIDERS[provider];
    const token = getH(hdr);
    if (!token) return { ok: false, reason: `Missing ${provider} header ${hdr}` };
    return timingSafeStrEqual(token, secret)
      ? { ok: true }
      : { ok: false, reason: `Invalid ${provider} webhook token` };
  }

  // 2. Table-driven HMAC providers (GitHub, Bitbucket, Shopify, Linear, LemonSqueezy, Sentry, Dropbox, Vercel, Intercom, Postmark)
  if (provider in SIMPLE_HMAC_PROVIDERS) {
    const spec = SIMPLE_HMAC_PROVIDERS[provider];
    const sig = getH(spec.header);
    if (!sig) return { ok: false, reason: `Missing ${provider} signature header ${spec.header}` };
    const expected = spec.prefix + crypto.createHmac(spec.algo, secret).update(bodyBuf).digest(spec.encoding);
    return timingSafeStrEqual(sig, expected)
      ? { ok: true }
      : { ok: false, reason: `Invalid ${provider} webhook signature` };
  }

  // 3. Stripe & Calendly (`t=<ts>,v1=<hex>`)
  if (provider === 'stripe' || provider === 'calendly') {
    const hdrName = provider === 'stripe' ? 'stripe-signature' : 'calendly-webhook-signature';
    const header = getH(hdrName);
    if (!header) return { ok: false, reason: `Missing ${hdrName} header` };
    let ts = null;
    const v1Sigs = [];
    for (const part of header.split(',')) {
      const [k, v] = part.trim().split('=');
      if (k === 't') ts = Number.parseInt(v, 10);
      if (k === 'v1' && v) v1Sigs.push(v);
    }
    if (!ts || v1Sigs.length === 0) return { ok: false, reason: `Malformed ${hdrName} header` };
    if (Math.abs(nowSec - ts) > toleranceSec) {
      return { ok: false, reason: `${provider} webhook timestamp outside replay tolerance` };
    }
    const payload = Buffer.concat([Buffer.from(`${ts}.`, 'utf8'), bodyBuf]);
    const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
    return v1Sigs.some((s) => timingSafeStrEqual(s, expected))
      ? { ok: true }
      : { ok: false, reason: `Invalid ${provider} webhook signature` };
  }

  // 4. Slack (`v0:<ts>:<body>`)
  if (provider === 'slack') {
    const sig = getH('x-slack-signature');
    const tsRaw = getH('x-slack-request-timestamp');
    if (!sig || !tsRaw) return { ok: false, reason: 'Missing Slack signature headers' };
    const ts = Number.parseInt(tsRaw, 10);
    if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) {
      return { ok: false, reason: 'Slack webhook timestamp outside replay tolerance' };
    }
    const base = Buffer.concat([Buffer.from(`v0:${tsRaw}:`, 'utf8'), bodyBuf]);
    const expected = 'v0=' + crypto.createHmac('sha256', secret).update(base).digest('hex');
    return timingSafeStrEqual(sig, expected)
      ? { ok: true }
      : { ok: false, reason: 'Invalid Slack webhook signature' };
  }

  // 5. Svix / Clerk / Resend / WorkOS Standard Webhooks (`svix-id`, `svix-timestamp`, `svix-signature: v1,<b64>`)
  if (provider === 'svix' || provider === 'clerk' || provider === 'resend' || provider === 'workos') {
    const id = getH('svix-id') || getH('webhook-id');
    const tsRaw = getH('svix-timestamp') || getH('webhook-timestamp');
    const sigHeader = getH('svix-signature') || getH('webhook-signature');
    if (!id || !tsRaw || !sigHeader) {
      return { ok: false, reason: `Missing ${provider} (Svix) signature headers` };
    }
    const ts = Number.parseInt(tsRaw, 10);
    if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) {
      return { ok: false, reason: `${provider} webhook timestamp outside replay tolerance` };
    }
    const keyBuf = secret.startsWith('whsec_')
      ? Buffer.from(secret.slice(6), 'base64')
      : Buffer.from(secret, 'utf8');
    const signedPayload = Buffer.concat([Buffer.from(`${id}.${tsRaw}.`, 'utf8'), bodyBuf]);
    const expected = crypto.createHmac('sha256', keyBuf).update(signedPayload).digest('base64');
    const candidates = sigHeader
      .split(/\s+/)
      .map((s) => s.trim())
      .filter((s) => s.startsWith('v1,'))
      .map((s) => s.slice(3));
    return candidates.some((c) => timingSafeStrEqual(c, expected))
      ? { ok: true }
      : { ok: false, reason: `Invalid ${provider} webhook signature` };
  }

  // 6. Discord Ed25519 (`X-Signature-Ed25519` + `X-Signature-Timestamp`)
  if (provider === 'discord') {
    const sigHex = getH('x-signature-ed25519');
    const ts = getH('x-signature-timestamp');
    const pubKeyHex = config.public_key || secret;
    if (!sigHex || !ts || !pubKeyHex) {
      return { ok: false, reason: 'Missing Discord Ed25519 signature headers or public_key' };
    }
    const tsNum = Number.parseInt(ts, 10);
    if (toleranceSec > 0 && (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > toleranceSec)) {
      return { ok: false, reason: 'Discord webhook timestamp outside replay tolerance' };
    }
    try {
      const pubKeyObj = pubKeyHex.includes('BEGIN PUBLIC KEY')
        ? crypto.createPublicKey(pubKeyHex)
        : crypto.createPublicKey({
            key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubKeyHex, 'hex')]),
            format: 'der',
            type: 'spki',
          });
      const msg = Buffer.concat([Buffer.from(ts, 'utf8'), bodyBuf]);
      const valid = crypto.verify(null, msg, pubKeyObj, Buffer.from(sigHex, 'hex'));
      return valid ? { ok: true } : { ok: false, reason: 'Invalid Discord Ed25519 signature' };
    } catch {
      return { ok: false, reason: 'Malformed Discord Ed25519 key or signature' };
    }
  }

  // 7. SendGrid ECDSA P-256 (`X-Twilio-Email-Event-Webhook-Signature` + `Timestamp`)
  if (provider === 'sendgrid') {
    const sigB64 = getH('x-twilio-email-event-webhook-signature');
    const ts = getH('x-twilio-email-event-webhook-timestamp');
    const pubKeyRaw = config.public_key || secret;
    if (!sigB64 || !ts || !pubKeyRaw) {
      return { ok: false, reason: 'Missing SendGrid ECDSA headers or public_key' };
    }
    const tsNum = Number.parseInt(ts, 10);
    if (toleranceSec > 0 && (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > toleranceSec)) {
      return { ok: false, reason: 'SendGrid webhook timestamp outside replay tolerance' };
    }
    try {
      const pubKey = pubKeyRaw.includes('BEGIN PUBLIC KEY')
        ? crypto.createPublicKey(pubKeyRaw)
        : crypto.createPublicKey(`-----BEGIN PUBLIC KEY-----\n${pubKeyRaw}\n-----END PUBLIC KEY-----`);
      const payload = Buffer.concat([Buffer.from(ts, 'utf8'), bodyBuf]);
      const valid = crypto.verify('sha256', payload, pubKey, Buffer.from(sigB64, 'base64'));
      return valid ? { ok: true } : { ok: false, reason: 'Invalid SendGrid ECDSA signature' };
    } catch {
      return { ok: false, reason: 'Malformed SendGrid ECDSA key or signature' };
    }
  }

  // 8. Zoom (`x-zm-signature` + automatic `endpoint.url_validation` CRC handshake response)
  if (provider === 'zoom') {
    // Handle Zoom URL validation challenge automatically when enabled (default true)
    if (config.auto_challenge !== false) {
      try {
        const parsed = JSON.parse(bodyBuf.toString('utf8'));
        if (parsed && parsed.event === 'endpoint.url_validation' && parsed.payload && parsed.payload.plainToken) {
          const plainToken = String(parsed.payload.plainToken);
          const encryptedToken = crypto.createHmac('sha256', secret).update(plainToken).digest('hex');
          return {
            ok: true,
            challengeResponse: {
              statusCode: 200,
              headers: { 'content-type': 'application/json' },
              body: Buffer.from(JSON.stringify({ plainToken, encryptedToken }), 'utf8'),
            },
          };
        }
      } catch {
        // non-JSON body continues to signature check
      }
    }
    const sig = getH('x-zm-signature');
    const ts = getH('x-zm-request-timestamp');
    if (!sig || !ts) return { ok: false, reason: 'Missing Zoom signature headers' };
    const tsNum = Number.parseInt(ts, 10);
    if (toleranceSec > 0 && (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > toleranceSec)) {
      return { ok: false, reason: 'Zoom webhook timestamp outside replay tolerance' };
    }
    const msg = Buffer.concat([Buffer.from(`v0:${ts}:`, 'utf8'), bodyBuf]);
    const expected = 'v0=' + crypto.createHmac('sha256', secret).update(msg).digest('hex');
    return timingSafeStrEqual(sig, expected)
      ? { ok: true }
      : { ok: false, reason: 'Invalid Zoom webhook signature' };
  }

  // 9. Twilio (`X-Twilio-Signature` Base64 HMAC-SHA1)
  if (provider === 'twilio') {
    const sig = getH('x-twilio-signature');
    if (!sig) return { ok: false, reason: 'Missing X-Twilio-Signature' };
    let dataStr = config.url || fullUrl || '';
    const ct = String(getH('content-type') || '');
    if (ct.includes('application/x-www-form-urlencoded')) {
      const params = new URLSearchParams(bodyBuf.toString('utf8'));
      const keys = Array.from(new Set(params.keys())).sort();
      for (const k of keys) dataStr += k + params.get(k);
    }
    const expected = crypto.createHmac('sha1', secret).update(dataStr, 'utf8').digest('base64');
    return timingSafeStrEqual(sig, expected)
      ? { ok: true }
      : { ok: false, reason: 'Invalid Twilio webhook signature' };
  }

  // 10. HubSpot v3 (`X-HubSpot-Signature-v3` Base64 HMAC-SHA256 `method + uri + body + ts`)
  if (provider === 'hubspot') {
    const sig = getH('x-hubspot-signature-v3');
    const tsRaw = getH('x-hubspot-request-timestamp');
    if (!sig || !tsRaw) return { ok: false, reason: 'Missing HubSpot v3 signature headers' };
    const tsMs = Number.parseInt(tsRaw, 10);
    if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > toleranceSec * 1000) {
      return { ok: false, reason: 'HubSpot webhook timestamp outside replay tolerance' };
    }
    const uri = config.url || fullUrl || '';
    const payload = `${String(method).toUpperCase()}${uri}${bodyBuf.toString('utf8')}${tsRaw}`;
    const expected = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('base64');
    return timingSafeStrEqual(sig, expected)
      ? { ok: true }
      : { ok: false, reason: 'Invalid HubSpot v3 webhook signature' };
  }

  // 11. Paddle (`Paddle-Signature: ts=...;h1=<hex>`)
  if (provider === 'paddle') {
    const hdr = getH('paddle-signature');
    if (!hdr) return { ok: false, reason: 'Missing Paddle-Signature header' };
    let ts = null;
    const h1s = [];
    for (const part of hdr.split(';')) {
      const [k, v] = part.trim().split('=');
      if (k === 'ts') ts = v;
      if (k === 'h1' && v) h1s.push(v);
    }
    if (!ts || h1s.length === 0) return { ok: false, reason: 'Malformed Paddle-Signature' };
    const tsNum = Number.parseInt(ts, 10);
    if (toleranceSec > 0 && (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > toleranceSec)) {
      return { ok: false, reason: 'Paddle webhook timestamp outside replay tolerance' };
    }
    const payload = Buffer.concat([Buffer.from(`${ts}:`, 'utf8'), bodyBuf]);
    const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
    return h1s.some((s) => timingSafeStrEqual(s, expected))
      ? { ok: true }
      : { ok: false, reason: 'Invalid Paddle webhook signature' };
  }

  // 12. PagerDuty (`X-PagerDuty-Signature: v1=<hex>,v1=<hex>`)
  if (provider === 'pagerduty') {
    const hdr = getH('x-pagerduty-signature');
    if (!hdr) return { ok: false, reason: 'Missing X-PagerDuty-Signature' };
    const expected = crypto.createHmac('sha256', secret).update(bodyBuf).digest('hex');
    const sigs = hdr
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.startsWith('v1='))
      .map((s) => s.slice(3));
    return sigs.some((s) => timingSafeStrEqual(s, expected))
      ? { ok: true }
      : { ok: false, reason: 'Invalid PagerDuty webhook signature' };
  }

  // 13. Square (`x-square-hmacsha256-signature` Base64 HMAC-SHA256 of `notificationUrl + rawBody`)
  if (provider === 'square') {
    const sig = getH('x-square-hmacsha256-signature');
    if (!sig) return { ok: false, reason: 'Missing Square signature header' };
    const payload = Buffer.concat([Buffer.from(config.url || fullUrl || '', 'utf8'), bodyBuf]);
    const expected = crypto.createHmac('sha256', secret).update(payload).digest('base64');
    return timingSafeStrEqual(sig, expected)
      ? { ok: true }
      : { ok: false, reason: 'Invalid Square webhook signature' };
  }

  // 14. Mailgun (JSON `signature: { timestamp, token, signature }`)
  if (provider === 'mailgun') {
    try {
      const parsed = JSON.parse(bodyBuf.toString('utf8'));
      const sigObj = parsed && parsed.signature ? parsed.signature : parsed;
      if (!sigObj || !sigObj.timestamp || !sigObj.token || !sigObj.signature) {
        return { ok: false, reason: 'Missing Mailgun signature fields' };
      }
      const tsNum = Number.parseInt(String(sigObj.timestamp), 10);
      if (toleranceSec > 0 && (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > toleranceSec)) {
        return { ok: false, reason: 'Mailgun webhook timestamp outside replay tolerance' };
      }
      const expected = crypto
        .createHmac('sha256', secret)
        .update(`${sigObj.timestamp}${sigObj.token}`, 'utf8')
        .digest('hex');
      return timingSafeStrEqual(sigObj.signature, expected)
        ? { ok: true }
        : { ok: false, reason: 'Invalid Mailgun webhook signature' };
    } catch {
      return { ok: false, reason: 'Invalid Mailgun JSON body' };
    }
  }

  // 15. Generic HMAC-SHA256 / HMAC-SHA512
  const algo = provider === 'hmac-sha512' ? 'sha512' : 'sha256';
  const headerName = config.header || (algo === 'sha512' ? 'x-signature-512' : 'x-signature-256');
  const prefix = config.prefix !== undefined ? config.prefix : `${algo}=`;
  const encoding = config.encoding || 'hex';
  const sig = getH(headerName);
  if (!sig) return { ok: false, reason: `Missing webhook signature header ${headerName}` };
  const expected = prefix + crypto.createHmac(algo, secret).update(bodyBuf).digest(encoding);
  return timingSafeStrEqual(sig, expected)
    ? { ok: true }
    : { ok: false, reason: `Invalid ${provider} webhook signature` };
}

module.exports = { verifyWebhook };
