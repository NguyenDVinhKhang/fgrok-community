'use strict';

const crypto = require('node:crypto');
const { requestHttpUrl } = require('../protocol/http_tunnel');

// ---------------------------------------------------------------------------
// Cloud Event Destinations / Log Sinks (Zero-Dependency)
// Supported types: datadog, s3 (AWS SigV4 / R2 / MinIO), discord, slack, telegram, webhook
// ---------------------------------------------------------------------------

function sendHttpRequest(urlStr, { method = 'POST', headers = {}, body = Buffer.alloc(0), timeoutMs = 8000 }) {
  return requestHttpUrl(urlStr, { method, headers, body, timeoutMs, maxBytes: 1024 * 1024 });
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmac(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

/**
 * Pure Node.js AWS Signature Version 4 (AWS4-HMAC-SHA256) PUT request builder
 * for AWS S3, Cloudflare R2, and MinIO log archiving.
 */
function buildS3SigV4Request({ endpoint, bucket, key, region = 'us-east-1', accessKeyId, secretAccessKey, body }) {
  const payload = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(payload);

  const base = endpoint
    ? String(endpoint).replace(/\/+$/, '')
    : `https://${bucket}.s3.${region}.amazonaws.com`;
  const cleanKey = String(key).replace(/^\/+/, '');
  const fullUrl = endpoint ? `${base}/${bucket}/${cleanKey}` : `${base}/${cleanKey}`;
  const u = new URL(fullUrl);

  const canonicalHeaders =
    `host:${u.host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
  const canonicalRequest = [
    'PUT',
    u.pathname,
    u.search ? u.search.slice(1) : '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, 's3');
  const kSigning = hmac(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return {
    url: fullUrl,
    headers: {
      Host: u.host,
      'Content-Type': 'application/x-ndjson',
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
      Authorization: authorization,
    },
    body: payload,
  };
}

class EventSinkManager {
  constructor(destinations = [], options = {}) {
    this.destinations = Array.isArray(destinations) ? destinations.filter(Boolean) : [];
    this.maxQueue = options.maxQueue || 2000;
    this.maxBatch = options.maxBatch || 50;
    this.flushIntervalMs = options.flushIntervalMs || 2000;
    this.queue = [];
    this._flushing = false;
    this._timer = null;

    if (this.destinations.length > 0 && this.flushIntervalMs > 0) {
      this._timer = setInterval(() => {
        this.flush().catch(() => {});
      }, this.flushIntervalMs);
      this._timer.unref();
    }
  }

  emitEvent(eventName, payload = {}) {
    if (this.destinations.length === 0) return;
    if (this.queue.length >= this.maxQueue) {
      // Bounded queue: drop oldest entry to guarantee zero OOM under sink outage
      this.queue.shift();
    }
    this.queue.push({
      ts: new Date().toISOString(),
      event: eventName,
      service: 'xgrok',
      ...payload,
    });
    if (this.queue.length >= this.maxBatch) {
      this.flush().catch(() => {});
    }
  }

  async flush() {
    if (this._flushing || this.queue.length === 0 || this.destinations.length === 0) return;
    this._flushing = true;
    try {
      const batch = this.queue.splice(0, this.maxBatch);
      await Promise.allSettled(this.destinations.map((dest) => this._deliver(dest, batch)));
    } finally {
      this._flushing = false;
    }
  }

  async _deliver(dest, batch) {
    const type = String(dest.type || 'webhook').toLowerCase();
    const filter = Array.isArray(dest.events) && dest.events.length > 0 ? new Set(dest.events) : null;
    const events = filter ? batch.filter((e) => filter.has(e.event)) : batch;
    if (events.length === 0) return;

    if (type === 'datadog') {
      const url = dest.url || `https://http-intake.logs.${dest.site || 'datadoghq.com'}/api/v2/logs`;
      const ddPayload = events.map((ev) => ({
        ddsource: 'xgrok',
        service: dest.service || 'xgrok-edge',
        hostname: dest.hostname || 'xgrokd',
        message: JSON.stringify(ev),
        ...ev,
      }));
      await sendHttpRequest(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'DD-API-KEY': String(dest.api_key || ''),
        },
        body: Buffer.from(JSON.stringify(ddPayload), 'utf8'),
      });
      return;
    }

    if (type === 's3') {
      const ndjson = events.map((e) => JSON.stringify(e)).join('\n') + '\n';
      const prefix = String(dest.prefix || 'xgrok-logs').replace(/\/+$/, '');
      const key = `${prefix}/${Date.now()}-${crypto.randomBytes(4).toString('hex')}.ndjson`;
      const req = buildS3SigV4Request({
        endpoint: dest.endpoint,
        bucket: dest.bucket || 'xgrok-logs',
        key,
        region: dest.region || 'us-east-1',
        accessKeyId: dest.access_key_id || '',
        secretAccessKey: dest.secret_access_key || '',
        body: ndjson,
      });
      await sendHttpRequest(req.url, { method: 'PUT', headers: req.headers, body: req.body });
      return;
    }

    if (type === 'discord' || type === 'slack') {
      const lines = events
        .slice(0, 10)
        .map((e) => `[${e.event}] ${e.endpoint || e.path || ''} ${e.statusCode || ''} (${e.clientIp || ''})`)
        .join('\n');
      const body = type === 'discord' ? { content: `\`\`\`\n${lines}\n\`\`\`` } : { text: lines };
      await sendHttpRequest(dest.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: Buffer.from(JSON.stringify(body), 'utf8'),
      });
      return;
    }

    if (type === 'telegram') {
      const url = dest.url || `https://api.telegram.org/bot${dest.bot_token}/sendMessage`;
      const text = events
        .slice(0, 10)
        .map((e) => `[${e.event}] ${e.endpoint || e.path || ''} ${e.statusCode || ''}`)
        .join('\n');
      await sendHttpRequest(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: Buffer.from(JSON.stringify({ chat_id: dest.chat_id, text }), 'utf8'),
      });
      return;
    }

    // Generic webhook / Vector / Loki / Splunk HEC
    await sendHttpRequest(dest.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(dest.headers || {}),
      },
      body: Buffer.from(JSON.stringify({ events }), 'utf8'),
    });
  }

  async close() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    await this.flush().catch(() => {});
  }
}

module.exports = {
  EventSinkManager,
  buildS3SigV4Request,
};
