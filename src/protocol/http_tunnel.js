'use strict';

const { PassThrough } = require('node:stream');
const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');

const XGROK_VERSION = '3.1.0';

// ---------------------------------------------------------------------------
// Chunked Byte Accumulator (avoids O(n^2) Buffer.concat & large slab pinning)
// ---------------------------------------------------------------------------

class ByteAccumulator {
  constructor() {
    this.chunks = [];
    this.length = 0;
  }

  push(chunk) {
    if (!chunk || chunk.length === 0) return;
    this.chunks.push(chunk);
    this.length += chunk.length;
  }

  peek(n) {
    if (n <= 0) return Buffer.alloc(0);
    if (this.length < n) return null;
    if (this.chunks[0].length >= n) return this.chunks[0].subarray(0, n);
    let gathered = 0;
    let count = 0;
    while (count < this.chunks.length && gathered < n) {
      gathered += this.chunks[count].length;
      count++;
    }
    const prefix = Buffer.concat(this.chunks.slice(0, count), gathered);
    this.chunks.splice(0, count, prefix);
    return prefix.subarray(0, n);
  }

  consume(n) {
    if (n <= 0) return Buffer.alloc(0);
    if (this.length < n) {
      throw new RangeError(`ByteAccumulator underflow: requested ${n}, available ${this.length}`);
    }
    // Fast path: single chunk exact match (zero-copy)
    if (this.chunks.length === 1 && n === this.chunks[0].length) {
      const exact = this.chunks[0];
      this.chunks = [];
      this.length = 0;
      return exact;
    }
    // Fast path: head chunk satisfies n bytes without touching trailing chunks
    const first = this.chunks[0];
    if (first.length >= n) {
      const out = Buffer.from(first.subarray(0, n));
      if (first.length === n) {
        this.chunks.shift();
      } else {
        const remLen = first.length - n;
        this.chunks[0] =
          remLen < 4096 && first.buffer.byteLength >= 65536
            ? Buffer.from(first.subarray(n))
            : first.subarray(n);
      }
      this.length -= n;
      return out;
    }
    // Multi-chunk prefix copy: touch only the head chunks needed for n bytes
    const out = Buffer.allocUnsafe(n);
    let copied = 0;
    while (copied < n) {
      const head = this.chunks[0];
      const take = Math.min(n - copied, head.length);
      head.copy(out, copied, 0, take);
      copied += take;
      if (take === head.length) {
        this.chunks.shift();
      } else {
        const remLen = head.length - take;
        this.chunks[0] =
          remLen < 4096 && head.buffer.byteLength >= 65536
            ? Buffer.from(head.subarray(take))
            : head.subarray(take);
      }
    }
    this.length -= n;
    return out;
  }
}

// ---------------------------------------------------------------------------
// Streaming HTTP/SSE/gRPC Sub-Frame Protocol over XMuxStream
// Layout: [type (1B), length (4B uint32 BE), payload (length B)]
//   0x01 HEADERS  : UTF-8 JSON { method/statusCode, url, headers, httpVersion, ... }
//   0x02 DATA     : raw body chunk (<= 32 KiB)
//   0x03 TRAILERS : UTF-8 JSON { 'grpc-status': '0', ... }
//   0x04 END      : 0 bytes (clean message EOF)
// ---------------------------------------------------------------------------

const HT = Object.freeze({
  HEADERS: 0x01,
  DATA: 0x02,
  TRAILERS: 0x03,
  END: 0x04,
});

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'proxy-authenticate',
  'proxy-authorization',
]);

function timingSafeStrEqual(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Normalize HTTP headers to lowercase keys while preserving multi-value `set-cookie` as string[]
 * and stripping HTTP/2 pseudo-headers (`:...`).
 */
function normalizeHeaders(rawHeaders) {
  const out = {};
  if (!rawHeaders || typeof rawHeaders !== 'object') return out;
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (v === undefined || k.startsWith(':')) continue;
    const lk = k.toLowerCase();
    if (lk === 'set-cookie') {
      if (Array.isArray(v)) out[lk] = v.map(String);
      else out[lk] = [String(v)];
    } else {
      out[lk] = Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return out;
}

function stripHopByHopHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const lk = k.toLowerCase();
    if (lk.startsWith(':') || HOP_BY_HOP.has(lk)) continue;
    out[lk] = v;
  }
  return out;
}

function encodeSubFrame(type, payloadBuf = null) {
  const len = payloadBuf ? payloadBuf.length : 0;
  const hdr = Buffer.allocUnsafe(5);
  hdr[0] = type;
  hdr.writeUInt32BE(len >>> 0, 1);
  return len > 0 ? Buffer.concat([hdr, payloadBuf]) : hdr;
}

function writeHttpHeader(stream, hdrObj) {
  const buf = Buffer.from(JSON.stringify(hdrObj), 'utf8');
  return stream.write(encodeSubFrame(HT.HEADERS, buf));
}

function writeHttpData(stream, chunk) {
  if (!chunk || chunk.length === 0) return true;
  const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  let ok = true;
  const maxChunk = 32 * 1024;
  for (let off = 0; off < buf.length; off += maxChunk) {
    const slice = buf.subarray(off, Math.min(buf.length, off + maxChunk));
    ok = stream.write(encodeSubFrame(HT.DATA, slice));
  }
  return ok;
}

function writeHttpTrailers(stream, trailersObj) {
  if (!trailersObj || Object.keys(trailersObj).length === 0) return true;
  const buf = Buffer.from(JSON.stringify(trailersObj), 'utf8');
  return stream.write(encodeSubFrame(HT.TRAILERS, buf));
}

function writeHttpEnd(stream) {
  if (!stream.destroyed && !stream.writableEnded) {
    stream.write(encodeSubFrame(HT.END));
    stream.end();
  }
}

/**
 * Open a streaming reader on an XMuxStream: resolves IMMEDIATELY as soon as the
 * 0x01 HEADERS sub-frame arrives, streaming 0x02 DATA chunks live through `bodyStream`
 * without buffering EOF, and resolving `trailersPromise` when 0x03/0x04 arrives.
 */
function openHttpTunnelReader(stream, headerTimeoutMs = 30000) {
  return new Promise((resolveHeader, rejectHeader) => {
    const acc = new ByteAccumulator();
    let headerSettled = false;
    let bodyStream = null;
    let pausedForDrain = false;
    let trailers = {};
    let resolveTrailers;
    const trailersPromise = new Promise((r) => {
      resolveTrailers = r;
    });
    let ended = false;

    const timer = setTimeout(() => {
      if (!headerSettled) {
        headerSettled = true;
        const err = new Error('Upstream XMux HTTP header timeout');
        stream.destroy(err);
        rejectHeader(err);
      }
    }, headerTimeoutMs);
    timer.unref();

    const finishBody = () => {
      if (ended) return;
      ended = true;
      if (bodyStream && !bodyStream.writableEnded) bodyStream.end();
      resolveTrailers(trailers);
    };

    const failAll = (err) => {
      clearTimeout(timer);
      if (!headerSettled) {
        headerSettled = true;
        rejectHeader(err);
      } else if (bodyStream && !bodyStream.destroyed) {
        bodyStream.destroy(err);
      }
      resolveTrailers(trailers);
    };

    stream.on('data', (chunk) => {
      acc.push(chunk);
      while (acc.length >= 5) {
        const hdr = acc.peek(5);
        const type = hdr[0];
        const len = hdr.readUInt32BE(1);
        if (len > 8 * 1024 * 1024) {
          failAll(new Error(`HTTP sub-frame exceeds 8 MiB limit: ${len}`));
          return;
        }
        if (acc.length < 5 + len) return;

        const frame = acc.consume(5 + len);
        const payload = len > 0 ? frame.subarray(5) : Buffer.alloc(0);

        if (type === HT.HEADERS) {
          if (!headerSettled) {
            headerSettled = true;
            clearTimeout(timer);
            try {
              const header = JSON.parse(payload.toString('utf8'));
              bodyStream = new PassThrough({ highWaterMark: 256 * 1024 });
              resolveHeader({ header, bodyStream, trailersPromise });
            } catch (err) {
              rejectHeader(err);
              return;
            }
          }
        } else if (type === HT.DATA) {
          if (bodyStream && payload.length > 0) {
            if (!bodyStream.write(payload) && !pausedForDrain) {
              pausedForDrain = true;
              stream.pause();
              bodyStream.once('drain', () => {
                pausedForDrain = false;
                if (!stream.destroyed) stream.resume();
              });
            }
          }
        } else if (type === HT.TRAILERS) {
          try {
            trailers = { ...trailers, ...JSON.parse(payload.toString('utf8')) };
          } catch {
            // ignore malformed trailers
          }
        } else if (type === HT.END) {
          finishBody();
          return;
        }
      }
    });

    stream.on('end', () => {
      clearTimeout(timer);
      if (!headerSettled) {
        headerSettled = true;
        rejectHeader(new Error('XMux HTTP stream ended before HEADERS frame'));
      } else {
        finishBody();
      }
    });

    stream.on('error', failAll);
  });
}

function readBoundedBody(readable, maxBytes = 16 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let done = false;
    readable.on('data', (c) => {
      if (done) return;
      total += c.length;
      if (total > maxBytes) {
        done = true;
        if (typeof readable.destroy === 'function') {
          readable.destroy(new Error(`Body exceeds limit (${maxBytes} bytes)`));
        }
        reject(new Error(`Body exceeds limit (${maxBytes} bytes)`));
        return;
      }
      chunks.push(c);
    });
    readable.on('error', (err) => {
      if (done) return;
      done = true;
      reject(err);
    });
    readable.on('end', () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });
  });
}

async function readBoundedJson(req, maxBytes = 2 * 1024 * 1024) {
  const buf = await readBoundedBody(req, maxBytes);
  const txt = buf.toString('utf8').trim();
  if (!txt) return {};
  return JSON.parse(txt);
}

/**
 * Shared full-duplex stream/socket splicer with guaranteed single-invocation teardown.
 * Preserves buffered writes on graceful half-close (never destroys a backpressured peer
 * before its queued tail chunks flush), enforces a bounded drain deadline so a stalled peer
 * cannot leak sockets/streams forever, and aborts immediately on errors/resets.
 */
function spliceDuplex(a, b, onDone = null, { drainTimeoutMs = 15000 } = {}) {
  let finished = false;
  let aClosed = false;
  let bClosed = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    if (typeof onDone === 'function') onDone();
  };

  const tearDownPeer = (closedSide, peer, hadError) => {
    if (peer.destroyed) return;
    // Abrupt reset/error or premature close before EOF: tear down peer immediately
    if (hadError || !closedSide.readableEnded) {
      peer.destroy();
      return;
    }
    // Graceful EOF: allow peer to finish flushing any backpressured write queue before closing,
    // bounded by drainTimeoutMs so a stalled/unresponsive peer cannot pin memory or activeConns forever.
    if (!peer.writableEnded) {
      peer.end();
    }
    if (peer.writableFinished) {
      peer.destroy();
    } else {
      let drainTimer = null;
      const onFinishOrClose = () => {
        if (drainTimer) {
          clearTimeout(drainTimer);
          drainTimer = null;
        }
        peer.off('finish', onFinishOrClose);
        peer.off('close', onFinishOrClose);
        if (!peer.destroyed) peer.destroy();
      };
      peer.once('finish', onFinishOrClose);
      peer.once('close', onFinishOrClose);
      if (drainTimeoutMs > 0) {
        drainTimer = setTimeout(() => {
          drainTimer = null;
          peer.off('finish', onFinishOrClose);
          peer.off('close', onFinishOrClose);
          if (!peer.destroyed) peer.destroy();
        }, drainTimeoutMs);
        drainTimer.unref();
      }
    }
  };

  a.on('error', () => {
    finish();
    if (!b.destroyed) b.destroy();
  });
  b.on('error', () => {
    finish();
    if (!a.destroyed) a.destroy();
  });
  a.once('close', (hadError) => {
    aClosed = true;
    tearDownPeer(a, b, hadError);
    if (aClosed && bClosed) finish();
  });
  b.once('close', (hadError) => {
    bClosed = true;
    tearDownPeer(b, a, hadError);
    if (aClosed && bClosed) finish();
  });

  a.pipe(b);
  b.pipe(a);
}

/**
 * DNS Rebinding guard for local control/inspector HTTP listeners (:4040 / :4050).
 * Rejects browser cross-origin DNS-rebinding Host headers when bound to loopback.
 */
function isAllowedLocalHostHeader(hostHeader, bindHost = '127.0.0.1') {
  if (!hostHeader) return true;
  const bh = String(bindHost || '').toLowerCase();
  if (bh === '0.0.0.0' || bh === '::') return true;
  // Extract hostname without port, preserving bracketed IPv6 and stripping trailing dot
  const raw = String(hostHeader).trim().toLowerCase();
  let hostname = raw;
  if (raw.startsWith('[')) {
    const close = raw.indexOf(']');
    hostname = close > 0 ? raw.slice(0, close + 1) : raw;
  } else {
    const colon = raw.lastIndexOf(':');
    if (colon > 0) hostname = raw.slice(0, colon);
  }
  hostname = hostname.replace(/\.+$/, '');
  const allowed = new Set(['127.0.0.1', 'localhost', '[::1]', '::1', bh]);
  return allowed.has(hostname);
}

/**
 * Full local listener protection (DNS Rebinding + Cross-Origin CSRF + WebSocket Hijacking).
 * Allows same-origin browser UI and CLI/SDK clients (no Origin), rejects cross-site origins & no-cors mutations.
 */
function isAllowedLocalRequest(req, bindHost = '127.0.0.1') {
  const hdrs = (req && req.headers) || {};
  if (!isAllowedLocalHostHeader(hdrs.host, bindHost)) return false;

  const bh = String(bindHost || '').toLowerCase();
  if (bh === '0.0.0.0' || bh === '::') return true;

  if (hdrs.origin !== undefined) {
    const rawOrigin = String(hdrs.origin).trim();
    if (!rawOrigin || rawOrigin.toLowerCase() === 'null') return false;
    try {
      const ou = new URL(rawOrigin);
      if (!isAllowedLocalHostHeader(ou.host, bindHost)) return false;
    } catch {
      return false;
    }
  }

  const fetchSite = String(hdrs['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite === 'cross-site') return false;

  const method = String((req && req.method) || 'GET').toUpperCase();
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const fetchMode = String(hdrs['sec-fetch-mode'] || '').toLowerCase();
    if (fetchMode === 'no-cors') return false;
  }

  return true;
}

/**
 * Shared bounded outbound HTTP/HTTPS client (prevents OOM from oversized external responses).
 */
function requestHttpUrl(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = 10000, maxBytes = 4 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === 'http:' ? http : https;
    const payload =
      body === null || body === undefined
        ? null
        : Buffer.isBuffer(body)
          ? body
          : Buffer.from(String(body), 'utf8');
    const outHeaders = { ...headers };
    if (payload !== null && !Object.keys(outHeaders).some((k) => k.toLowerCase() === 'content-length')) {
      outHeaders['Content-Length'] = String(payload.length);
    }
    const req = mod.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        path: `${u.pathname}${u.search}`,
        method,
        headers: outHeaders,
        agent: false,
        timeout: timeoutMs,
      },
      (res) => {
        readBoundedBody(res, maxBytes)
          .then((buf) => resolve({ status: res.statusCode || 0, headers: res.headers, body: buf }))
          .catch(reject);
      }
    );
    req.on('timeout', () => req.destroy(new Error(`HTTP request timeout: ${urlStr}`)));
    req.on('error', reject);
    if (payload !== null && payload.length > 0) req.write(payload);
    req.end();
  });
}

module.exports = {
  XGROK_VERSION,
  HT,
  ByteAccumulator,
  timingSafeStrEqual,
  normalizeHeaders,
  stripHopByHopHeaders,
  writeHttpHeader,
  writeHttpData,
  writeHttpTrailers,
  writeHttpEnd,
  openHttpTunnelReader,
  readBoundedBody,
  readBoundedJson,
  spliceDuplex,
  isAllowedLocalHostHeader,
  isAllowedLocalRequest,
  requestHttpUrl,
};
