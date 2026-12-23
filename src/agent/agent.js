'use strict';

const http = require('node:http');
const https = require('node:https');
const http2 = require('node:http2');
const net = require('node:net');
const tls = require('node:tls');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const { performance } = require('node:perf_hooks');

const { XMuxSession } = require('../protocol/xmux');
const {
  XGROK_VERSION,
  normalizeHeaders,
  stripHopByHopHeaders,
  writeHttpHeader,
  writeHttpData,
  writeHttpTrailers,
  writeHttpEnd,
  openHttpTunnelReader,
  readBoundedBody,
  spliceDuplex,
} = require('../protocol/http_tunnel');
const { parseTargetAddr } = require('../config/yaml');
const { MetricsTracker } = require('../metrics/tracker');
const { TrafficPolicyEngine } = require('../policy/engine');
const { normalizeIp } = require('../policy/cel');
const { EventSinkManager } = require('../telemetry/sinks');
const { handleStaticRequest } = require('./static_server');
const { LocalInspectorServer } = require('./inspector');
const { PublicRelayAdapter } = require('./public_relay');
const { XgrokEdgeServer } = require('../server/edge');

const MAX_CAPTURE_BYTES = 2 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Streaming Local Upstream Forwarders (HTTP/1.1, HTTPS, HTTP/2 & gRPC, file://)
// ---------------------------------------------------------------------------

function isLocalDevHost(host) {
  return ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(String(host).toLowerCase());
}
function appendBounded(chunks, state, chunk) {
  if (!chunk || chunk.length === 0 || state.captured >= MAX_CAPTURE_BYTES) return;
  const remain = MAX_CAPTURE_BYTES - state.captured;
  const slice = chunk.length > remain ? chunk.subarray(0, remain) : chunk;
  chunks.push(Buffer.from(slice));
  state.captured += slice.length;
}

/**
 * Forward a streaming request to an HTTP/2 or gRPC upstream (`h2c` / `h2`),
 * preserving streaming DATA chunks and response HTTP/2 TRAILERS (`grpc-status`, etc.).
 */
function streamHttp2Upstream(
  target,
  { method, url, headers, bodyStream, bodyBuf, hostHeader, cancelStream, onResponseHead, onData, onTrailers }
) {
  return new Promise((resolve, reject) => {
    const scheme = target.scheme === 'https' || target.scheme === 'h2' ? 'https' : 'http';
    const authority = `${scheme}://${target.host}:${target.port}`;
    const client = http2.connect(authority, { rejectUnauthorized: !isLocalDevHost(target.host) });
    let settled = false;

    const cleanupCancel = () => {
      if (cancelStream) cancelStream.off('close', onCancel);
    };
    const finishOk = (val) => {
      if (settled) return;
      settled = true;
      cleanupCancel();
      client.close();
      resolve(val);
    };
    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      cleanupCancel();
      client.destroy();
      reject(err);
    };
    const onCancel = () => {
      if (!settled) finishErr(new Error('Downstream tunnel stream closed'));
    };
    if (cancelStream) cancelStream.once('close', onCancel);

    client.on('error', finishErr);

    const cleanHdrs = stripHopByHopHeaders(headers);
    const outAuthority =
      hostHeader === 'rewrite'
        ? `${target.host}:${target.port}`
        : hostHeader && hostHeader !== 'preserve'
          ? hostHeader
          : cleanHdrs.host || `${target.host}:${target.port}`;
    delete cleanHdrs.host;

    const reqHeaders = {
      ':method': method || 'POST',
      ':path': url || '/',
      ':authority': outAuthority,
      ...cleanHdrs,
    };

    const req = client.request(reqHeaders);
    let statusCode = 200;
    let resHeaders = {};
    let resTrailers = {};
    const capChunks = [];
    const capState = { captured: 0 };
    let pausedForDrain = false;

    req.on('response', (hdrs) => {
      statusCode = Number(hdrs[':status'] || 200);
      resHeaders = normalizeHeaders(hdrs);
      if (onResponseHead) onResponseHead({ statusCode, statusMessage: 'OK', headers: resHeaders });
    });

    req.on('data', (chunk) => {
      appendBounded(capChunks, capState, chunk);
      if (onData && onData(chunk) === false && cancelStream && !pausedForDrain) {
        pausedForDrain = true;
        req.pause();
        cancelStream.once('drain', () => {
          pausedForDrain = false;
          if (!req.destroyed) req.resume();
        });
      }
    });

    req.on('trailers', (tr) => {
      resTrailers = normalizeHeaders(tr);
      if (onTrailers) onTrailers(resTrailers);
    });

    req.on('end', () => {
      finishOk({
        statusCode,
        statusMessage: 'OK',
        headers: resHeaders,
        trailers: resTrailers,
        capturedBody: Buffer.concat(capChunks),
      });
    });

    req.on('error', finishErr);

    if (bodyStream) {
      bodyStream.on('error', (err) => req.destroy(err));
      bodyStream.pipe(req);
    } else {
      if (bodyBuf && bodyBuf.length > 0) req.write(bodyBuf);
      req.end();
    }
  });
}

/**
 * Forward a streaming request to an HTTP/1.1, HTTPS, or file:// local upstream,
 * flushing chunks immediately for SSE / large downloads while enforcing backpressure & abort cleanup.
 */
function streamHttp1Upstream(
  target,
  {
    method,
    url,
    headers,
    bodyStream,
    bodyBuf,
    hostHeader,
    httpAgent,
    httpsAgent,
    cancelStream,
    onResponseHead,
    onData,
    onTrailers,
  }
) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let activeCleanup = () => {};
    const onCancel = () => {
      if (settled) return;
      settled = true;
      activeCleanup();
      reject(new Error('Downstream tunnel stream closed'));
    };
    const detachCancel = () => {
      if (cancelStream) cancelStream.off('close', onCancel);
    };
    if (cancelStream) cancelStream.once('close', onCancel);

    if (target.scheme === 'file') {
      try {
        const res = handleStaticRequest(target.filePath, method, url, headers);
        if (onResponseHead) {
          onResponseHead({
            statusCode: res.statusCode,
            statusMessage: res.statusMessage,
            headers: res.headers,
          });
        }
        if (res.bodyStream) {
          activeCleanup = () => {
            if (!res.bodyStream.destroyed) res.bodyStream.destroy();
          };
          const capChunks = [];
          const capState = { captured: 0 };
          let pausedForDrain = false;
          res.bodyStream.on('data', (chunk) => {
            appendBounded(capChunks, capState, chunk);
            if (onData && onData(chunk) === false && cancelStream && !pausedForDrain) {
              pausedForDrain = true;
              res.bodyStream.pause();
              cancelStream.once('drain', () => {
                pausedForDrain = false;
                if (!res.bodyStream.destroyed) res.bodyStream.resume();
              });
            }
          });
          res.bodyStream.on('error', (err) => {
            if (settled) return;
            settled = true;
            detachCancel();
            reject(err);
          });
          res.bodyStream.on('end', () => {
            if (settled) return;
            settled = true;
            detachCancel();
            resolve({
              statusCode: res.statusCode,
              statusMessage: res.statusMessage,
              headers: res.headers,
              trailers: {},
              capturedBody: Buffer.concat(capChunks),
            });
          });
          return;
        }
        const b = res.body || Buffer.alloc(0);
        if (b.length > 0 && onData) onData(b);
        settled = true;
        detachCancel();
        resolve({
          statusCode: res.statusCode,
          statusMessage: res.statusMessage,
          headers: res.headers,
          trailers: {},
          capturedBody: b,
        });
      } catch (err) {
        if (!settled) {
          settled = true;
          detachCancel();
          reject(err);
        }
      }
      return;
    }

    const outHeaders = stripHopByHopHeaders(headers);
    if (hostHeader === 'rewrite') {
      outHeaders['host'] = `${target.host}:${target.port}`;
    } else if (hostHeader && hostHeader !== 'preserve') {
      outHeaders['host'] = hostHeader;
    }
    if (bodyBuf !== undefined && bodyBuf !== null) {
      if (bodyBuf.length > 0 || !['GET', 'HEAD'].includes(String(method || 'GET').toUpperCase())) {
        outHeaders['content-length'] = String(bodyBuf.length);
      } else {
        delete outHeaders['content-length'];
      }
    } else if (bodyStream && !outHeaders['content-length']) {
      outHeaders['transfer-encoding'] = 'chunked';
    }

    const mod = target.scheme === 'https' ? https : http;
    const req = mod.request(
      {
        hostname: target.host,
        port: target.port,
        path: url || '/',
        method: method || 'GET',
        headers: outHeaders,
        agent:
          target.scheme === 'https'
            ? httpsAgent !== undefined
              ? httpsAgent
              : false
            : httpAgent !== undefined
              ? httpAgent
              : false,
        rejectUnauthorized: !isLocalDevHost(target.host),
      },
      (res) => {
        activeCleanup = () => {
          if (!res.destroyed) res.destroy();
          if (!req.destroyed) req.destroy();
        };
        const resHdrs = normalizeHeaders(res.headers);
        if (onResponseHead) {
          onResponseHead({
            statusCode: res.statusCode || 200,
            statusMessage: res.statusMessage || 'OK',
            headers: resHdrs,
          });
        }
        const capChunks = [];
        const capState = { captured: 0 };
        let pausedForDrain = false;
        res.on('data', (chunk) => {
          appendBounded(capChunks, capState, chunk);
          if (onData && onData(chunk) === false && cancelStream && !pausedForDrain) {
            pausedForDrain = true;
            res.pause();
            cancelStream.once('drain', () => {
              pausedForDrain = false;
              if (!res.destroyed) res.resume();
            });
          }
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          detachCancel();
          const trailers = normalizeHeaders(res.trailers || {});
          if (Object.keys(trailers).length > 0 && onTrailers) onTrailers(trailers);
          resolve({
            statusCode: res.statusCode || 200,
            statusMessage: res.statusMessage || 'OK',
            headers: resHdrs,
            trailers,
            capturedBody: Buffer.concat(capChunks),
          });
        });
        res.on('error', (err) => {
          if (settled) return;
          settled = true;
          detachCancel();
          reject(err);
        });
      }
    );

    activeCleanup = () => {
      if (!req.destroyed) req.destroy();
    };
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      detachCancel();
      reject(err);
    });
    if (bodyStream) {
      bodyStream.on('error', (err) => req.destroy(err));
      bodyStream.pipe(req);
    } else {
      if (bodyBuf && bodyBuf.length > 0) req.write(bodyBuf);
      req.end();
    }
  });
}

// ---------------------------------------------------------------------------
// XgrokAgent — Full ngrok-compatible Local Agent (v3.1.0)
// ---------------------------------------------------------------------------

class XgrokAgent extends EventEmitter {
  constructor(options = {}) {
    super();
    this.serverAddr = options.serverAddr || '127.0.0.1:4443';
    this.authtoken = options.authtoken || '';
    this.rejectUnauthorized = options.rejectUnauthorized;
    this.caPem = options.caPem || null;
    this.standalone = Boolean(options.standalone);
    this.standaloneOpts = options.standaloneOpts || {};
    this.publicRelay = Boolean(options.publicRelay);
    this.relayProvider = options.relayProvider || 'localhost.run';
    this.sshTarget = options.sshTarget || null;
    this.sshRemotePort = options.sshRemotePort || 80;

    this.webAddr = options.webAddr !== undefined ? options.webAddr : '127.0.0.1:4040';
    this.inspectorDbPath = options.inspectorDbPath || ':memory:';
    this.autoReconnect = options.autoReconnect !== false;

    this.status = 'starting';
    this.startedAt = Date.now();
    this.sessionId = null;
    this.mux = null;
    this.embeddedServer = null;
    this.inspector = null;
    this.sinks = new EventSinkManager(options.eventDestinations || []);
    this.policyEngine = new TrafficPolicyEngine({
      geoCidrMap: options.geoCidrMap || null,
      onLog: (entry) => this.sinks.emitEvent(entry.phase || 'policy_log', entry),
    });
    this.httpAgent = new http.Agent({ keepAlive: true, maxSockets: 128 });
    this.httpsAgent = new https.Agent({ keepAlive: true, maxSockets: 128, rejectUnauthorized: true });

    this.tunnels = new Map();
    this.tunnelById = new Map();
    this.stopped = false;
    this._reconnectTimer = null;
    this._backoffMs = 250;
  }

  _parseAddr(addrStr) {
    const idx = String(addrStr).lastIndexOf(':');
    if (idx <= 0) return { host: '127.0.0.1', port: 4443 };
    return {
      host: addrStr.slice(0, idx).replace(/^\[|\]$/g, ''),
      port: Number.parseInt(addrStr.slice(idx + 1), 10),
    };
  }

  async start(initialEndpoints = []) {
    this.stopped = false;

    if (this.webAddr && this.webAddr !== 'false' && this.webAddr !== 'none') {
      const { host, port } = this._parseAddr(this.webAddr);
      this.inspector = new LocalInspectorServer(this, {
        host,
        port,
        dbPath: this.inspectorDbPath,
      });
      await this.inspector.start();
    }

    if (this.publicRelay) {
      this.status = 'online';
      for (const ep of initialEndpoints) await this.startTunnel(ep);
      return this.getStatus();
    }

    if (this.standalone) {
      this.embeddedServer = new XgrokEdgeServer({
        baseDomain: this.standaloneOpts.baseDomain || 'xgrok.local',
        host: this.standaloneOpts.host || '127.0.0.1',
        controlPort: this.standaloneOpts.controlPort !== undefined ? this.standaloneOpts.controlPort : 0,
        httpPort: this.standaloneOpts.httpPort !== undefined ? this.standaloneOpts.httpPort : 0,
        httpsPort: this.standaloneOpts.httpsPort !== undefined ? this.standaloneOpts.httpsPort : 0,
        adminPort: this.standaloneOpts.adminPort !== undefined ? this.standaloneOpts.adminPort : null,
        authtoken: this.authtoken || null,
        requireAuth: Boolean(this.authtoken),
        certDir: this.standaloneOpts.certDir || null,
        eventDestinations: this.standaloneOpts.eventDestinations || [],
        geoCidrMap: this.standaloneOpts.geoCidrMap || null,
      });
      const addrs = await this.embeddedServer.start();
      this.serverAddr = `127.0.0.1:${addrs.controlPort}`;
    }

    await this._connectEdge();

    for (const ep of initialEndpoints) {
      await this.startTunnel(ep);
    }
    return this.getStatus();
  }

  async _connectEdge({ deferOnline = false } = {}) {
    if (this.mux && !this.mux.closed) {
      const prev = this.mux;
      this.mux = null;
      prev.close();
    }

    const { host, port } = this._parseAddr(this.serverAddr);
    const socket = await new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          host,
          port,
          servername: net.isIP(host) ? undefined : host,
          rejectUnauthorized: !isLocalDevHost(host) || this.rejectUnauthorized === true,
          ca: this.caPem || undefined,
          minVersion: 'TLSv1.2',
        },
        () => {
          if (typeof sock.setNoDelay === 'function') sock.setNoDelay(true);
          resolve(sock);
        }
      );
      sock.once('error', reject);
    });

    const mux = new XMuxSession(socket, { isClient: true, pingIntervalMs: 15000 });
    this.mux = mux;

    mux.on('stream', (stream, meta) => this._handleIncomingStream(stream, meta));
    mux.on('error', () => {});
    mux.on('close', () => {
      const wasActive = this.mux === mux;
      if (wasActive) this.mux = null;
      if (this.stopped || !wasActive || mux._suppressReconnect) return;
      this.status = 'reconnecting';
      this.emit('disconnect');
      if (this.autoReconnect && !this.publicRelay) {
        this._scheduleReconnect();
      }
    });

    let authRes;
    try {
      authRes = await mux.requestControl('auth', {
        authtoken: this.authtoken,
        version: XGROK_VERSION,
      });
    } catch (err) {
      mux._suppressReconnect = true;
      if (this.mux === mux) this.mux = null;
      mux.close(err);
      throw err;
    }
    this.sessionId = authRes.sessionId;
    if (!deferOnline) {
      this.status = 'online';
      this._backoffMs = 250;
    }
    await mux.ping().catch(() => {});
  }

  _scheduleReconnect() {
    if (this.stopped || this._reconnectTimer) return;
    const delay = this._backoffMs + Math.floor(Math.random() * 200);
    this._backoffMs = Math.min(15000, this._backoffMs * 2);
    this._reconnectTimer = setTimeout(async () => {
      this._reconnectTimer = null;
      if (this.stopped) return;
      try {
        await this._connectEdge({ deferOnline: true });
        for (const [, rec] of this.tunnels) {
          const res = await this.mux.requestControl('open_tunnel', {
            name: rec.config.name,
            proto: rec.config.proto,
            domain: rec.config.domain,
            subdomain: rec.config.subdomain,
            remotePort: rec.config.remotePort,
            internal: rec.config.internal,
            poolingEnabled: rec.config.poolingEnabled,
            poolStrategy: rec.config.poolStrategy,
            terminateAt: rec.config.terminateAt,
            trafficPolicy: rec.config.trafficPolicy,
          });
          this.tunnelById.delete(rec.tunnelId);
          rec.tunnelId = res.tunnelId;
          rec.publicUrl = res.publicUrl;
          this.tunnelById.set(rec.tunnelId, rec);
        }
        this.status = 'online';
        this._backoffMs = 250;
        this.emit('reconnect');
      } catch {
        // Tear down partially-registered session so it never leaks as a ghost session holding endpoints
        if (this.mux) {
          const failedMux = this.mux;
          failedMux._suppressReconnect = true;
          this.mux = null;
          failedMux.close();
        }
        this.status = 'reconnecting';
        this._scheduleReconnect();
      }
    }, delay);
    this._reconnectTimer.unref();
  }

  async startTunnel(rawConfig) {
    const cfg = {
      name: rawConfig.name || `tunnel_${this.tunnels.size + 1}`,
      proto: String(rawConfig.proto || 'https').toLowerCase(),
      addr: String(rawConfig.addr || '80'),
      domain: rawConfig.domain || null,
      subdomain: rawConfig.subdomain || null,
      remotePort: rawConfig.remotePort || null,
      internal: Boolean(rawConfig.internal || (rawConfig.domain && String(rawConfig.domain).endsWith('.internal'))),
      poolingEnabled: Boolean(rawConfig.poolingEnabled || rawConfig.pooling_enabled),
      poolStrategy: rawConfig.poolStrategy || rawConfig.pool_strategy || 'round-robin',
      hostHeader: rawConfig.hostHeader || rawConfig.host_header || null,
      upstreamProtocol: rawConfig.upstreamProtocol || rawConfig.upstream_protocol || null,
      terminateAt: rawConfig.terminateAt || rawConfig.terminate_at || (rawConfig.proto === 'tls' ? 'upstream' : 'edge'),
      inspect: rawConfig.inspect !== false,
      trafficPolicy: rawConfig.trafficPolicy || rawConfig.traffic_policy || null,
    };

    const target = parseTargetAddr(cfg.addr);
    const metrics = new MetricsTracker();

    if (this.publicRelay) {
      const rec = {
        config: cfg,
        target,
        tunnelId: `relay_${cfg.name}`,
        publicUrl: '',
        metrics,
        localGateway: null,
        localSockets: new Set(),
        relay: null,
      };
      await this._startLocalRelayGateway(rec);
      this.tunnels.set(cfg.name, rec);
      this.tunnelById.set(rec.tunnelId, rec);
      return this._formatTunnelApi(rec);
    }

    if (!this.mux || this.mux.closed) {
      throw new Error('Agent is not connected to xgrokd Edge server');
    }

    const res = await this.mux.requestControl('open_tunnel', {
      name: cfg.name,
      proto: cfg.proto,
      domain: cfg.domain,
      subdomain: cfg.subdomain,
      remotePort: cfg.remotePort,
      internal: cfg.internal,
      poolingEnabled: cfg.poolingEnabled,
      poolStrategy: cfg.poolStrategy,
      terminateAt: cfg.terminateAt,
      trafficPolicy: cfg.trafficPolicy,
    });

    const rec = {
      config: cfg,
      target,
      tunnelId: res.tunnelId,
      publicUrl: res.publicUrl,
      metrics,
      localGateway: null,
      localSockets: new Set(),
      relay: null,
    };
    this.tunnels.set(cfg.name, rec);
    this.tunnelById.set(rec.tunnelId, rec);
    return this._formatTunnelApi(rec);
  }

  async _startLocalRelayGateway(rec) {
    const gateway = http.createServer(async (req, res) => {
      const startMs = performance.now();
      const clientIp = normalizeIp(
        (req.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']).split(',')[0] : null) ||
          req.socket.remoteAddress ||
          '127.0.0.1'
      );
      let rawBody;
      try {
        rawBody = await readBoundedBody(req, 16 * 1024 * 1024);
      } catch (err) {
        if (!res.writableEnded && !res.destroyed) {
          const isTooLarge = err && /exceeds limit/i.test(String(err.message));
          const errBuf = Buffer.from(JSON.stringify({ error: isTooLarge ? 'Payload Too Large' : 'Bad Request', detail: err.message }));
          res.writeHead(isTooLarge ? 413 : 400, {
            'content-type': 'application/json',
            'content-length': String(errBuf.length),
          });
          res.end(errBuf);
        }
        return;
      }
      const headers = normalizeHeaders(req.headers);

      const reqState = {
        method: req.method || 'GET',
        url: req.url || '/',
        host: req.headers.host || 'localhost',
        scheme: 'https',
        headers,
        body: rawBody,
        clientIp,
        serverName: req.headers.host || '',
        tlsTerminated: true,
      };

      let matchedActions = [];
      let activeCbs = [];
      if (rec.config.trafficPolicy) {
        let pRes;
        try {
          pRes = await this.policyEngine.evaluateHttpRequest(rec.config.trafficPolicy, reqState, rec.config.name);
        } catch (err) {
          const errBuf = Buffer.from(JSON.stringify({ error: 'Policy evaluation error', detail: err.message }));
          res.writeHead(500, { 'content-type': 'application/json', 'content-length': String(errBuf.length) });
          res.end(errBuf);
          return;
        }
        matchedActions = pRes.matchedActions || [];
        activeCbs = pRes.activeCircuitBreakers || [];
        if (pRes.handled) {
          const r = pRes.response;
          res.writeHead(r.statusCode, { ...r.headers, 'content-length': String(r.body.length) });
          res.end(r.body);
          this._recordAndEmit(rec, reqState, r, performance.now() - startMs, matchedActions);
          return;
        }
      }

      try {
        const upRes = await this._forwardUpstreamHttp(rec, {
          method: reqState.method,
          url: reqState.url,
          headers: reqState.headers,
          bodyBuf: reqState.body,
          hostHeader: rec.config.hostHeader || 'rewrite',
        });
        const resState = {
          statusCode: upRes.statusCode,
          statusMessage: upRes.statusMessage,
          headers: upRes.headers,
          body: upRes.capturedBody,
        };
        if (rec.config.trafficPolicy) {
          await this.policyEngine.evaluateHttpResponse(rec.config.trafficPolicy, reqState, resState, activeCbs, rec.config.name);
        }
        const outResHeaders = stripHopByHopHeaders(resState.headers);
        const isNoBodyStatus =
          resState.statusCode === 204 ||
          resState.statusCode === 304 ||
          (resState.statusCode >= 100 && resState.statusCode < 200);
        const isHead = String(reqState.method || '').toUpperCase() === 'HEAD';
        if (isNoBodyStatus) {
          delete outResHeaders['content-length'];
        } else if (!isHead) {
          outResHeaders['content-length'] = String(resState.body.length);
        }
        res.writeHead(resState.statusCode, resState.statusMessage, outResHeaders);
        res.end(isHead || isNoBodyStatus ? undefined : resState.body);
        this._recordAndEmit(rec, reqState, resState, performance.now() - startMs, matchedActions);
      } catch (err) {
        const errBody = Buffer.from(JSON.stringify({ error: 'Bad Gateway', detail: err.message }));
        if (!res.writableEnded && !res.destroyed) {
          res.writeHead(502, { 'content-type': 'application/json', 'content-length': String(errBody.length) });
          res.end(errBody);
        }
      }
    });

    gateway.on('connection', (sock) => {
      rec.localSockets.add(sock);
      sock.on('close', () => rec.localSockets.delete(sock));
    });

    gateway.on('upgrade', async (req, socket, head) => {
      socket.on('error', () => {});
      if (typeof socket.setNoDelay === 'function') socket.setNoDelay(true);
      if (rec.config.trafficPolicy) {
        const clientIp = normalizeIp(
          (req.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']).split(',')[0] : null) ||
            socket.remoteAddress ||
            '127.0.0.1'
        );
        let pRes;
        try {
          pRes = await this.policyEngine.evaluateHttpRequest(
            rec.config.trafficPolicy,
            {
              method: req.method || 'GET',
              url: req.url || '/',
              host: req.headers.host || 'localhost',
              scheme: 'https',
              headers: normalizeHeaders(req.headers),
              body: Buffer.alloc(0),
              clientIp,
              serverName: req.headers.host || '',
              tlsTerminated: true,
            },
            rec.config.name
          );
        } catch {
          if (!socket.destroyed) {
            socket.write('HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n');
            socket.destroy();
          }
          return;
        }
        if (pRes.handled) {
          socket.write(
            `HTTP/1.1 ${pRes.response.statusCode} Rejected\r\nContent-Length: ${pRes.response.body.length}\r\n\r\n`
          );
          socket.write(pRes.response.body);
          socket.destroy();
          return;
        }
      }
      this._bridgeWebSocketUpgrade(
        rec,
        { method: req.method || 'GET', url: req.url || '/', headers: req.headers },
        head,
        socket,
        null,
        rec.config.hostHeader || 'rewrite'
      );
    });

    await new Promise((resolve, reject) => {
      gateway.once('error', reject);
      gateway.listen(0, '127.0.0.1', resolve);
    });
    rec.localGateway = gateway;
    const localPort = gateway.address().port;

    const relay = new PublicRelayAdapter({
      provider: this.relayProvider,
      localPort,
      subdomain: rec.config.subdomain,
      sshTarget: this.sshTarget,
      sshRemotePort: this.sshRemotePort,
    });
    rec.relay = relay;
    const publicUrl = await relay.start();
    rec.publicUrl = publicUrl;
    relay.on('url', (newUrl) => {
      rec.publicUrl = newUrl;
    });
  }

  async stopTunnel(name) {
    const rec = this.tunnels.get(name);
    if (!rec) return false;
    this.tunnels.delete(name);
    this.tunnelById.delete(rec.tunnelId);
    rec.metrics.close();

    if (rec.relay) await rec.relay.stop();
    if (rec.localGateway) {
      for (const s of rec.localSockets) s.destroy();
      await new Promise((r) => rec.localGateway.close(() => r()));
    }
    if (this.mux && !this.mux.closed && !this.publicRelay) {
      await this.mux.requestControl('close_tunnel', { tunnelId: rec.tunnelId }).catch(() => {});
    }
    return true;
  }

  getTunnelPolicy(tunnelName) {
    const rec = this.tunnels.get(tunnelName);
    return rec ? rec.config.trafficPolicy : null;
  }

  async updateTunnelPolicy(tunnelName, newPolicy) {
    const rec = this.tunnels.get(tunnelName);
    if (!rec) throw new Error(`Tunnel "${tunnelName}" not found`);
    rec.config.trafficPolicy = newPolicy;
    if (this.mux && !this.mux.closed && !this.publicRelay) {
      await this.mux.requestControl('update_policy', {
        tunnelId: rec.tunnelId,
        trafficPolicy: newPolicy,
      });
    }
    return true;
  }

  // -------------------------------------------------------------------------
  // Incoming Stream Handlers from Edge (HTTP/1.1 + HTTP/2/gRPC + SSE + WS + TCP/TLS)
  // -------------------------------------------------------------------------

  _handleIncomingStream(stream, meta) {
    const rec = this.tunnelById.get(meta.tunnelId);
    if (!rec) {
      stream.destroy(new Error(`Unknown tunnelId ${meta.tunnelId}`));
      return;
    }

    if (meta.proto === 'http') {
      this._handleHttpStream(rec, stream, meta);
      return;
    }
    if (meta.proto === 'ws') {
      this._handleWsStream(rec, stream, meta);
      return;
    }
    this._handleRawSocketStream(rec, stream);
  }

  _forwardUpstreamHttp(rec, opts) {
    const headers = { ...(opts.headers || {}) };
    if (opts.bodyBuf !== undefined && opts.bodyBuf !== null) {
      delete headers['content-length'];
    }
    const ct = String(headers['content-type'] || '').toLowerCase();
    const useHttp2 =
      rec.target.scheme === 'h2c' ||
      rec.target.scheme === 'h2' ||
      rec.config.upstreamProtocol === 'http2' ||
      ct.startsWith('application/grpc');

    const forwarder = useHttp2 ? streamHttp2Upstream : streamHttp1Upstream;
    return forwarder(rec.target, {
      ...opts,
      headers,
      hostHeader: opts.hostHeader !== undefined ? opts.hostHeader : rec.config.hostHeader,
      httpAgent: this.httpAgent,
      httpsAgent: this.httpsAgent,
    });
  }

  _bridgeWebSocketUpgrade(rec, meta, head, clientStream, onDone = null, hostHeaderOverride = undefined) {
    const target = rec.target;
    const hostHeader = hostHeaderOverride !== undefined ? hostHeaderOverride : rec.config.hostHeader;
    const onConnect = () => {
      const hdrs = { ...(meta.headers || {}) };
      if (hostHeader === 'rewrite') {
        hdrs['host'] = `${target.host}:${target.port}`;
      } else if (hostHeader && hostHeader !== 'preserve') {
        hdrs['host'] = hostHeader;
      }
      const lines = [`${meta.method || 'GET'} ${meta.url || '/'} HTTP/1.1`];
      for (const [k, v] of Object.entries(hdrs)) {
        lines.push(`${k}: ${v}`);
      }
      upstreamSock.write(`${lines.join('\r\n')}\r\n\r\n`);
      if (head && head.length > 0) upstreamSock.write(head);
      spliceDuplex(clientStream, upstreamSock, onDone);
    };

    const upstreamSock =
      target.scheme === 'https'
        ? tls.connect({ host: target.host, port: target.port, rejectUnauthorized: !isLocalDevHost(target.host) }, onConnect)
        : net.connect(target.port, target.host, onConnect);
    if (typeof upstreamSock.setNoDelay === 'function') upstreamSock.setNoDelay(true);

    upstreamSock.on('error', () => {
      if (typeof onDone === 'function') onDone();
      if (!clientStream.destroyed) clientStream.destroy();
    });
  }

  async _handleHttpStream(rec, stream, meta) {
    const startMs = performance.now();
    rec.metrics.connOpen();
    let headerSent = false;

    try {
      const reader = await openHttpTunnelReader(stream);
      const { method, url, headers = {}, clientIp, matchedActions } = reader.header;

      const upperMethod = String(method || 'GET').toUpperCase();
      const isBodyless =
        !headers['transfer-encoding'] &&
        (headers['content-length'] === '0' ||
          (!headers['content-length'] && (upperMethod === 'GET' || upperMethod === 'HEAD')));

      // Capture <= 2 MiB of incoming request body for :4040 Inspector while streaming live with backpressure
      const reqCapChunks = [];
      const reqCapState = { captured: 0 };
      const forwardOpts = {
        method,
        url,
        headers,
        cancelStream: stream,
        onResponseHead: (head) => {
          headerSent = true;
          writeHttpHeader(stream, head);
        },
        onData: (chunk) => writeHttpData(stream, chunk),
        onTrailers: (trailers) => {
          writeHttpTrailers(stream, trailers);
        },
      };

      if (isBodyless) {
        reader.bodyStream.on('error', () => {});
        reader.bodyStream.resume();
        forwardOpts.bodyBuf = Buffer.alloc(0);
      } else {
        const reqForwardStream = new PassThrough({ highWaterMark: 256 * 1024 });
        let reqPaused = false;
        reader.bodyStream.on('data', (c) => {
          appendBounded(reqCapChunks, reqCapState, c);
          if (!reqForwardStream.write(c) && !reqPaused) {
            reqPaused = true;
            reader.bodyStream.pause();
            reqForwardStream.once('drain', () => {
              reqPaused = false;
              if (!reader.bodyStream.destroyed) reader.bodyStream.resume();
            });
          }
        });
        reader.bodyStream.on('end', () => reqForwardStream.end());
        reader.bodyStream.on('error', (err) => reqForwardStream.destroy(err));
        forwardOpts.bodyStream = reqForwardStream;
      }

      const upRes = await this._forwardUpstreamHttp(rec, forwardOpts);

      writeHttpEnd(stream);

      const durationMs = performance.now() - startMs;
      rec.metrics.connClose(durationMs);
      this._recordAndEmit(
        rec,
        { method, url, headers, body: Buffer.concat(reqCapChunks), clientIp: clientIp || meta.clientIp },
        { statusCode: upRes.statusCode, statusMessage: upRes.statusMessage, headers: upRes.headers, body: upRes.capturedBody },
        durationMs,
        matchedActions || []
      );
    } catch (err) {
      const durationMs = performance.now() - startMs;
      rec.metrics.connClose(durationMs);
      if (!headerSent && !stream.destroyed) {
        const errBody = Buffer.from(
          JSON.stringify({ error: 'ERR_XGROK_UPSTREAM_REFUSED', detail: err.message }),
          'utf8'
        );
        try {
          const isConnectRefused = Boolean(
            err && ['ECONNREFUSED', 'ENOTFOUND', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL'].includes(err.code)
          );
          writeHttpHeader(stream, {
            statusCode: 502,
            statusMessage: 'Bad Gateway',
            upstreamRefused: true,
            connectError: isConnectRefused,
            headers: {
              'content-type': 'application/json',
              'content-length': String(errBody.length),
            },
          });
          writeHttpData(stream, errBody);
          writeHttpEnd(stream);
        } catch {
          stream.destroy();
        }
      } else {
        stream.destroy();
      }
    }
  }

  _handleWsStream(rec, stream, meta) {
    const startMs = performance.now();
    rec.metrics.connOpen();
    let closed = false;
    const onDone = () => {
      if (closed) return;
      closed = true;
      rec.metrics.connClose(performance.now() - startMs);
    };
    this._bridgeWebSocketUpgrade(rec, meta, null, stream, onDone);
  }

  _handleRawSocketStream(rec, stream) {
    const startMs = performance.now();
    rec.metrics.connOpen();
    const upstreamSock = net.connect({ port: rec.target.port, host: rec.target.host, allowHalfOpen: true });
    if (typeof upstreamSock.setNoDelay === 'function') upstreamSock.setNoDelay(true);
    spliceDuplex(stream, upstreamSock, () => rec.metrics.connClose(performance.now() - startMs));
  }

  _recordAndEmit(rec, reqState, upRes, durationMs, matchedActions = [], replayedFrom = null) {
    rec.metrics.httpRequest(durationMs);
    let summary = {
      ts: new Date().toISOString(),
      tunnel_name: rec.config.name,
      method: reqState.method,
      path: reqState.url,
      status_code: upRes.statusCode,
      duration_ms: durationMs,
    };
    if (this.inspector && rec.config.inspect) {
      summary = this.inspector.recordHttpTransaction({
        tunnelName: rec.config.name,
        publicUrl: rec.publicUrl,
        clientIp: reqState.clientIp || '127.0.0.1',
        method: reqState.method,
        path: reqState.url,
        statusCode: upRes.statusCode,
        statusMessage: upRes.statusMessage,
        durationMs,
        reqHeaders: reqState.headers,
        reqBody: reqState.body,
        resHeaders: upRes.headers,
        resBody: upRes.body,
        matchedActions,
        replayedFrom,
      });
    }
    this.sinks.emitEvent('http_request_complete', {
      endpoint: rec.publicUrl,
      tunnel: rec.config.name,
      method: reqState.method,
      path: reqState.url,
      statusCode: upRes.statusCode,
      durationMs: Number(durationMs.toFixed(2)),
      clientIp: reqState.clientIp || '127.0.0.1',
    });
    this.emit('http_transaction', summary);
    return summary;
  }

  // -------------------------------------------------------------------------
  // Replay & Modify-and-Replay Directly to Local Upstream
  // -------------------------------------------------------------------------

  async replayRequest(origTx, tunnelName, overrides = null) {
    const rec = this.tunnels.get(tunnelName) || this.tunnels.values().next().value;
    if (!rec) throw new Error('No active tunnel available for replay');

    const method = (overrides && overrides.method) || origTx.method || 'GET';
    const url = (overrides && overrides.path) || origTx.path || '/';
    const headers = {
      ...(origTx.request && origTx.request.headers ? origTx.request.headers : {}),
      ...(overrides && overrides.headers ? overrides.headers : {}),
    };
    const bodyBuf =
      overrides && overrides.body !== undefined
        ? Buffer.from(String(overrides.body), 'utf8')
        : Buffer.from((origTx.request && origTx.request.body_b64) || '', 'base64');

    const startMs = performance.now();
    const upRes = await this._forwardUpstreamHttp(rec, {
      method,
      url,
      headers,
      bodyBuf,
      hostHeader: rec.config.hostHeader || 'rewrite',
    });
    const durationMs = performance.now() - startMs;
    const summary = this._recordAndEmit(
      rec,
      { method, url, headers, body: bodyBuf, clientIp: '127.0.0.1' },
      { statusCode: upRes.statusCode, statusMessage: upRes.statusMessage, headers: upRes.headers, body: upRes.capturedBody },
      durationMs,
      ['replay'],
      origTx.id
    );
    return this.inspector ? this.inspector.getTransactionById(summary.id) : summary;
  }

  _formatTunnelApi(rec) {
    return {
      name: rec.config.name,
      ID: rec.tunnelId,
      uri: `/api/tunnels/${encodeURIComponent(rec.config.name)}`,
      public_url: rec.publicUrl,
      proto: rec.config.proto,
      config: {
        addr: rec.config.addr,
        inspect: rec.config.inspect,
        pooling_enabled: rec.config.poolingEnabled,
        internal: rec.config.internal,
      },
      metrics: rec.metrics.snapshot(),
    };
  }

  getTunnelsApiList() {
    return Array.from(this.tunnels.values()).map((r) => this._formatTunnelApi(r));
  }

  getStatus() {
    const inspAddr = this.inspector ? this.inspector.address() : null;
    return {
      status: this.status,
      version: XGROK_VERSION,
      mode: this.publicRelay ? `public-relay (${this.relayProvider})` : this.standalone ? 'standalone-edge' : 'self-hosted-edge',
      session_id: this.sessionId,
      server_addr: this.publicRelay ? this.relayProvider : this.serverAddr,
      rtt_ms: this.mux ? Number((this.mux.rttMs || 0).toFixed(3)) : 0,
      uptime_seconds: Math.floor((Date.now() - this.startedAt) / 1000),
      web_interface: inspAddr ? `http://${inspAddr.host}:${inspAddr.port}` : null,
      tunnels_count: this.tunnels.size,
      embedded_edge: this.embeddedServer ? this.embeddedServer.addresses() : null,
    };
  }

  async close() {
    this.stopped = true;
    this.status = 'closed';
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }

    await this.sinks.close();

    for (const name of Array.from(this.tunnels.keys())) {
      await this.stopTunnel(name);
    }

    if (this.mux) {
      this.mux.close();
      this.mux = null;
    }

    if (this.inspector) {
      await this.inspector.close();
      this.inspector = null;
    }

    if (this.embeddedServer) {
      await this.embeddedServer.close();
      this.embeddedServer = null;
    }

    this.httpAgent.destroy();
    this.httpsAgent.destroy();
  }
}

module.exports = {
  XgrokAgent,
  streamHttp1Upstream,
  streamHttp2Upstream,
};
