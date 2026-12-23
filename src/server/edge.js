'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const http2 = require('node:http2');
const net = require('node:net');
const tls = require('node:tls');
const { EventEmitter } = require('node:events');

const { CertManager, AcmeManager, createDynamicTlsOptions } = require('../crypto/certs');
const { XMuxSession } = require('../protocol/xmux');
const { peekSocketClientHello, PrefixedSocket } = require('../protocol/sni');
const {
  XGROK_VERSION,
  timingSafeStrEqual,
  normalizeHeaders,
  stripHopByHopHeaders,
  writeHttpHeader,
  writeHttpData,
  writeHttpEnd,
  openHttpTunnelReader,
  readBoundedBody,
  readBoundedJson,
  spliceDuplex,
  isAllowedLocalRequest,
} = require('../protocol/http_tunnel');
const { TrafficPolicyEngine, policyNeedsRequestBody, policyNeedsResponseBuffer } = require('../policy/engine');
const { normalizeIp } = require('../policy/cel');
const { EventSinkManager } = require('../telemetry/sinks');
const { EdgeStore } = require('./store');

// ---------------------------------------------------------------------------
// Endpoint Pool (Round-Robin / Least-Connections / Lowest-Latency + Failover)
// ---------------------------------------------------------------------------

class EndpointPool {
  constructor(key, proto, strategy = 'round-robin') {
    this.key = key;
    this.proto = proto;
    this.strategy = strategy;
    this.members = [];
    this._rrIndex = 0;
  }

  add(member) {
    this.members.push(member);
  }

  removeByTunnelId(tunnelId) {
    this.members = this.members.filter((m) => m.tunnelId !== tunnelId);
  }

  isEmpty() {
    return this.members.length === 0;
  }

  pick(excludeIds = new Set()) {
    const alive = this.members.filter((m) => !m.session.closed && !excludeIds.has(m.tunnelId));
    if (alive.length === 0) return null;
    if (alive.length === 1) return alive[0];

    if (this.strategy === 'least-connections') {
      return alive.reduce((best, cur) => (cur.activeConns < best.activeConns ? cur : best), alive[0]);
    }
    if (this.strategy === 'lowest-latency') {
      return alive.reduce(
        (best, cur) => ((cur.session.rttMs || 9999) < (best.session.rttMs || 9999) ? cur : best),
        alive[0]
      );
    }
    const picked = alive[this._rrIndex % alive.length];
    this._rrIndex = (this._rrIndex + 1) % 1000000;
    return picked;
  }
}

function writeEdgeHead(req, res, statusCode, statusMessage, headersObj) {
  const isH2 = req.httpVersionMajor >= 2;
  const clean = isH2 ? stripHopByHopHeaders(headersObj) : { ...headersObj };
  if (isH2) {
    res.writeHead(statusCode, clean);
  } else {
    res.writeHead(statusCode, statusMessage || 'OK', clean);
  }
}

function extractClientIp(socket) {
  if (!socket) return '';
  const direct = socket._xgrokRemoteAddress || (socket._parent && socket._parent._xgrokRemoteAddress) || socket.remoteAddress;
  return normalizeIp(direct || '');
}

// ---------------------------------------------------------------------------
// XgrokEdgeServer — Full Self-Hosted ngrok Cloud Edge (HTTP/1.1 + HTTP/2 + gRPC + WS + TCP + TLS SNI)
// ---------------------------------------------------------------------------

class XgrokEdgeServer extends EventEmitter {
  constructor(options = {}) {
    super();
    this.baseDomain = (options.baseDomain || 'xgrok.local').toLowerCase();
    this.host = options.host || '127.0.0.1';
    this.controlPort = options.controlPort !== undefined ? options.controlPort : 4443;
    this.httpPort = options.httpPort !== undefined ? options.httpPort : 8080;
    this.httpsPort = options.httpsPort !== undefined ? options.httpsPort : 8443;
    this.adminHost = options.adminHost || '127.0.0.1';
    this.adminPort = options.adminPort !== undefined ? options.adminPort : 4050;
    this.tcpPortRange = options.tcpPortRange || [20000, 20999];
    this.requireAuth = Boolean(options.requireAuth);
    this.adminToken = options.adminToken || null;
    const loopback = (h) => ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(String(h).toLowerCase());
    if (!loopback(this.host) && !this.requireAuth) throw new Error('Non-loopback edge listener requires tunnel authentication');
    if (this.adminPort !== null && !loopback(this.adminHost) && !this.adminToken) throw new Error('Non-loopback admin requires an admin token');
    this.publicHost = options.publicHost || null;
    this.authDeadlineMs = options.authDeadlineMs || 10000;

    this.certManager = options.certManager || new CertManager({ certDir: options.certDir || null });
    this.acmeManager = options.acmeEmail
      ? new AcmeManager({
          email: options.acmeEmail,
          staging: Boolean(options.acmeStaging),
          certDir: options.certDir || null,
        })
      : null;

    this.tlsOptions = createDynamicTlsOptions({
      certManager: this.certManager,
      defaultHost: this.baseDomain,
      customCertPath: options.tlsCert || null,
      customKeyPath: options.tlsKey || null,
      clientCaPath: options.clientCa || null,
      acmeManager: this.acmeManager,
    });

    this.store = new EdgeStore(options.dbPath || ':memory:');
    if (options.authtoken) {
      this.store.ensureToken(options.authtoken, 'master');
    }

    this.sinks = new EventSinkManager(options.eventDestinations || []);

    this.policyEngine = new TrafficPolicyEngine({
      oauthSecret: options.oauthSecret,
      geoCidrMap: options.geoCidrMap || null,
      onLog: (entry) => {
        this.store.appendAudit(entry.phase || 'policy_log', entry.endpoint, entry.clientIp, entry);
        this.sinks.emitEvent(entry.phase || 'policy_log', entry);
      },
    });

    this.sessions = new Map();
    this.tunnels = new Map();
    this.httpPools = new Map();
    this.internalPools = new Map();
    this.tlsPassthroughPools = new Map();
    this.tcpBindings = new Map();

    this.activeSockets = new Set();
    this.controlServer = null;
    this.httpServer = null;
    this.httpsH2Server = null;
    this.httpsUnifiedTcpServer = null;
    this.adminServer = null;
    this.started = false;
  }

  async start() {
    if (this.started) return this.addresses();

    // 1. Control TLS Server (Agent -> Edge XMux)
    this.controlServer = tls.createServer(
      {
        key: this.tlsOptions.key,
        cert: this.tlsOptions.cert,
        SNICallback: this.tlsOptions.SNICallback,
        minVersion: 'TLSv1.2',
      },
      (tlsSock) => this._handleControlConnection(tlsSock)
    );
    await this._listen(this.controlServer, this.controlPort, this.host);

    // 2. Public HTTP/1.1 Edge Server
    this.httpServer = http.createServer((req, res) => this._handleEdgeHttp(req, res, 'http'));
    this.httpServer.on('upgrade', (req, socket, head) => this._handleEdgeUpgrade(req, socket, head, 'http'));
    this._trackServerSockets(this.httpServer);
    await this._listen(this.httpServer, this.httpPort, this.host);

    // 3. Unified HTTPS (HTTP/2 + HTTP/1.1 + WebSocket) + Zero-Termination TLS SNI Passthrough
    this.httpsH2Server = http2.createSecureServer(
      {
        key: this.tlsOptions.key,
        cert: this.tlsOptions.cert,
        ca: this.tlsOptions.ca,
        requestCert: this.tlsOptions.requestCert,
        rejectUnauthorized: this.tlsOptions.rejectUnauthorized,
        SNICallback: this.tlsOptions.SNICallback,
        minVersion: 'TLSv1.2',
        allowHTTP1: true,
      },
      (req, res) => this._handleEdgeHttp(req, res, 'https')
    );
    this.httpsH2Server.on('upgrade', (req, socket, head) => this._handleEdgeUpgrade(req, socket, head, 'https'));
    this.httpsH2Server.on('tlsClientError', () => {
      // Ignore probe/scanner TLS handshake errors cleanly
    });

    this.httpsUnifiedTcpServer = net.createServer((rawSocket) => this._handleUnifiedTlsConnection(rawSocket));
    this._trackServerSockets(this.httpsUnifiedTcpServer);
    await this._listen(this.httpsUnifiedTcpServer, this.httpsPort, this.host);

    // 4. Optional Admin REST API & Cloud Dashboard
    if (this.adminPort !== null && this.adminPort !== false) {
      this.adminServer = http.createServer((req, res) => this._handleAdminHttp(req, res));
      this._trackServerSockets(this.adminServer);
      await this._listen(this.adminServer, this.adminPort, this.adminHost);
    }

    this.started = true;
    return this.addresses();
  }

  addresses() {
    return {
      controlPort: this.controlServer ? this.controlServer.address().port : null,
      httpPort: this.httpServer ? this.httpServer.address().port : null,
      httpsPort: this.httpsUnifiedTcpServer ? this.httpsUnifiedTcpServer.address().port : null,
      adminPort: this.adminServer ? this.adminServer.address().port : null,
      baseDomain: this.baseDomain,
    };
  }

  _listen(server, port, host) {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        resolve();
      });
    });
  }

  _trackServerSockets(server) {
    server.on('connection', (sock) => {
      this.activeSockets.add(sock);
      sock.on('close', () => this.activeSockets.delete(sock));
    });
  }

  // -------------------------------------------------------------------------
  // Control Channel (XMux Session Management + Unauthenticated Socket Deadline)
  // -------------------------------------------------------------------------

  _handleControlConnection(tlsSock) {
    if (typeof tlsSock.setNoDelay === 'function') tlsSock.setNoDelay(true);
    this.activeSockets.add(tlsSock);
    tlsSock.on('close', () => this.activeSockets.delete(tlsSock));

    const sessionId = `sess_${crypto.randomBytes(6).toString('hex')}`;
    const clientIp = normalizeIp(tlsSock.remoteAddress || '127.0.0.1');
    const mux = new XMuxSession(tlsSock, { isClient: false, pingIntervalMs: 15000 });
    const sessionRecord = {
      id: sessionId,
      mux,
      clientIp,
      authenticated: !this.requireAuth,
      tokenInfo: null,
      tunnels: new Set(),
      connectedAt: new Date().toISOString(),
      authTimer: null,
    };
    this.sessions.set(sessionId, sessionRecord);

    // Prevent unauthenticated idle socket DoS on control plane
    if (this.requireAuth) {
      sessionRecord.authTimer = setTimeout(() => {
        if (!sessionRecord.authenticated && !mux.closed) {
          this.store.appendAudit('session_auth_timeout', null, clientIp, { sessionId });
          mux.close(new Error('Control authentication deadline exceeded'));
        }
      }, this.authDeadlineMs);
      sessionRecord.authTimer.unref();
    }

    mux.on('control', async (msg) => {
      if (msg.kind !== 'req') return;
      try {
        await this._handleControlRpc(sessionRecord, msg);
      } catch (err) {
        mux.replyControl(msg.reqId, false, { error: err.message });
      }
    });

    mux.on('error', () => {});
    mux.on('close', () => this._cleanupSession(sessionId));
  }

  async _handleControlRpc(sess, msg) {
    const { reqId, op } = msg;

    if (op === 'auth') {
      const token = msg.authtoken || '';
      if (this.requireAuth) {
        const verified = this.store.verifyToken(token);
        if (!verified) {
          this.store.appendAudit('auth_failed', null, sess.clientIp, { sessionId: sess.id });
          this.sinks.emitEvent('auth_failed', { clientIp: sess.clientIp, sessionId: sess.id });
          sess.mux.replyControl(reqId, false, { error: 'Invalid or revoked authtoken' });
          sess.mux.close();
          return;
        }
        sess.tokenInfo = verified;
        sess.authenticated = true;
      } else if (token) {
        sess.tokenInfo = this.store.verifyToken(token);
        sess.authenticated = true;
      } else {
        sess.authenticated = true;
      }
      if (sess.authTimer) {
        clearTimeout(sess.authTimer);
        sess.authTimer = null;
      }
      this.store.appendAudit('session_auth', null, sess.clientIp, { sessionId: sess.id });
      sess.mux.replyControl(reqId, true, {
        sessionId: sess.id,
        baseDomain: this.baseDomain,
        httpPort: this.addresses().httpPort,
        httpsPort: this.addresses().httpsPort,
      });
      return;
    }

    if (!sess.authenticated) {
      sess.mux.replyControl(reqId, false, { error: 'Not authenticated' });
      return;
    }

    if (op === 'open_tunnel') {
      const result = await this._registerTunnel(sess, msg);
      sess.mux.replyControl(reqId, true, result);
      return;
    }

    if (op === 'close_tunnel') {
      this._unregisterTunnel(msg.tunnelId);
      sess.mux.replyControl(reqId, true, { closed: true });
      return;
    }

    if (op === 'update_policy') {
      const member = this.tunnels.get(msg.tunnelId);
      if (!member || member.sessionId !== sess.id) {
        sess.mux.replyControl(reqId, false, { error: 'Tunnel not found in session' });
        return;
      }
      member.policy = msg.trafficPolicy || null;
      sess.mux.replyControl(reqId, true, { updated: true });
      return;
    }

    sess.mux.replyControl(reqId, false, { error: `Unknown control op: ${op}` });
  }

  async _registerTunnel(sess, cfg) {
    const proto = String(cfg.proto || 'https').toLowerCase();
    const tunnelId = `tun_${crypto.randomBytes(6).toString('hex')}`;
    const poolingEnabled = Boolean(cfg.poolingEnabled);
    const poolStrategy = cfg.poolStrategy || 'round-robin';
    const internal = Boolean(cfg.internal || (cfg.domain && String(cfg.domain).endsWith('.internal')));

    const member = {
      tunnelId,
      name: cfg.name || tunnelId,
      sessionId: sess.id,
      session: sess.mux,
      proto,
      internal,
      poolingEnabled,
      poolStrategy,
      policy: cfg.trafficPolicy || null,
      terminateAt: cfg.terminateAt || (proto === 'tls' ? 'upstream' : 'edge'),
      activeConns: 0,
      publicUrl: '',
      bindKey: '',
      createdAt: new Date().toISOString(),
    };

    const assertDomainOwnership = (hostname) => {
      const reserved = this.store.getReservedDomain(hostname);
      if (reserved && reserved.owner_token_id) {
        if (!sess.tokenInfo || reserved.owner_token_id !== sess.tokenInfo.id) {
          throw new Error(`Domain "${hostname}" is reserved by another token (${reserved.domain})`);
        }
      }
    };

    if (proto === 'tcp') {
      const requestedPort = cfg.remotePort ? Number.parseInt(cfg.remotePort, 10) : 0;
      if (requestedPort > 0) {
        const reserved = this.store.getReservedTcpPort(requestedPort);
        if (reserved && reserved.owner_token_id && (!sess.tokenInfo || reserved.owner_token_id !== sess.tokenInfo.id)) {
          throw new Error(`TCP port ${requestedPort} is reserved by another token`);
        }
      }
      const boundPort = await this._bindTcpTunnel(member, requestedPort);
      member.bindKey = String(boundPort);
      const hostDisp = this.publicHost || this.baseDomain;
      member.publicUrl = `tcp://${hostDisp}:${boundPort}`;
    } else if (proto === 'tls' && member.terminateAt !== 'edge') {
      const hostname = this._resolveHostname(cfg, internal);
      assertDomainOwnership(hostname);
      this._attachToPool(this.tlsPassthroughPools, hostname, member);
      member.bindKey = hostname;
      const p = this.addresses().httpsPort;
      member.publicUrl = `tls://${hostname}${p === 443 ? '' : `:${p}`}`;
    } else if (internal) {
      const hostname = this._resolveHostname(cfg, true);
      this._attachToPool(this.internalPools, hostname, member);
      member.bindKey = hostname;
      member.publicUrl = `https://${hostname}`;
    } else {
      const hostname = this._resolveHostname(cfg, false);
      assertDomainOwnership(hostname);
      this._attachToPool(this.httpPools, hostname, member);
      member.bindKey = hostname;
      const p = proto === 'http' ? this.addresses().httpPort : this.addresses().httpsPort;
      const defaultPort = proto === 'http' ? 80 : 443;
      member.publicUrl = `${proto}://${hostname}${p === defaultPort ? '' : `:${p}`}`;
    }

    this.tunnels.set(tunnelId, member);
    sess.tunnels.add(tunnelId);
    this.store.appendAudit('tunnel_open', member.publicUrl, sess.clientIp, {
      tunnelId,
      proto,
      poolingEnabled,
      internal,
    });
    this.sinks.emitEvent('tunnel_open', {
      endpoint: member.publicUrl,
      proto,
      clientIp: sess.clientIp,
      poolingEnabled,
    });

    return {
      tunnelId,
      publicUrl: member.publicUrl,
      hostname: member.bindKey,
      proto,
      internal,
      poolingEnabled,
    };
  }

  _resolveHostname(cfg, internal) {
    if (cfg.domain) {
      return String(cfg.domain).toLowerCase().trim().replace(/:\d+$/, '');
    }
    if (cfg.subdomain) {
      const sub = String(cfg.subdomain).toLowerCase().replace(/[^a-z0-9-]/g, '');
      return internal ? `${sub}.internal` : `${sub}.${this.baseDomain}`;
    }
    const rand = crypto.randomBytes(4).toString('hex');
    return internal ? `${rand}.internal` : `${rand}.${this.baseDomain}`;
  }

  _attachToPool(poolMap, key, member) {
    let pool = poolMap.get(key);
    if (pool && !pool.isEmpty()) {
      const existingAllowsPooling = pool.members.every((m) => m.poolingEnabled);
      if (!member.poolingEnabled || !existingAllowsPooling) {
        throw new Error(`Endpoint "${key}" is already bound (enable pooling_enabled to load-balance)`);
      }
      pool.add(member);
    } else {
      pool = new EndpointPool(key, member.proto, member.poolStrategy);
      pool.add(member);
      poolMap.set(key, pool);
    }
  }

  async _bindTcpTunnel(member, requestedPort) {
    if (requestedPort > 0 && this.tcpBindings.has(requestedPort)) {
      const binding = this.tcpBindings.get(requestedPort);
      const existingAllowsPooling = binding.pool.members.every((m) => m.poolingEnabled);
      if (!member.poolingEnabled || !existingAllowsPooling) {
        throw new Error(`TCP port ${requestedPort} is already in use`);
      }
      binding.pool.add(member);
      return requestedPort;
    }

    const pool = new EndpointPool(String(requestedPort || 'dynamic'), 'tcp', member.poolStrategy);
    pool.add(member);

    const tryPort = (port) =>
      new Promise((resolve, reject) => {
        const srv = net.createServer({ allowHalfOpen: true }, (clientSock) => this._handleTcpIngress(binding, clientSock));
        const binding = { server: srv, pool, sockets: new Set(), port: 0 };
        srv.on('connection', (s) => {
          binding.sockets.add(s);
          this.activeSockets.add(s);
          s.on('close', () => {
            binding.sockets.delete(s);
            this.activeSockets.delete(s);
          });
        });
        srv.once('error', (err) => reject(err));
        srv.listen(port, this.host, () => {
          binding.port = srv.address().port;
          pool.key = String(binding.port);
          this.tcpBindings.set(binding.port, binding);
          resolve(binding.port);
        });
      });

    if (requestedPort > 0) return await tryPort(requestedPort);

    const [startP, endP] = this.tcpPortRange;
    if (startP > 0 && endP >= startP) {
      const maxAttempts = Math.min(25, endP - startP + 1);
      for (let i = 0; i < maxAttempts; i++) {
        const cand = startP + Math.floor(Math.random() * (endP - startP + 1));
        if (this.tcpBindings.has(cand)) continue;
        try {
          return await tryPort(cand);
        } catch {
          // try another port
        }
      }
    }
    return await tryPort(0);
  }

  _unregisterTunnel(tunnelId) {
    const member = this.tunnels.get(tunnelId);
    if (!member) return;
    this.tunnels.delete(tunnelId);
    const sess = this.sessions.get(member.sessionId);
    if (sess) sess.tunnels.delete(tunnelId);

    if (member.proto === 'tcp') {
      const port = Number.parseInt(member.bindKey, 10);
      const binding = this.tcpBindings.get(port);
      if (binding) {
        binding.pool.removeByTunnelId(tunnelId);
        if (binding.pool.isEmpty()) {
          this.tcpBindings.delete(port);
          for (const s of binding.sockets) s.destroy();
          binding.server.close();
        }
      }
      return;
    }

    const map =
      member.proto === 'tls' && member.terminateAt !== 'edge'
        ? this.tlsPassthroughPools
        : member.internal
          ? this.internalPools
          : this.httpPools;
    const pool = map.get(member.bindKey);
    if (pool) {
      pool.removeByTunnelId(tunnelId);
      if (pool.isEmpty()) map.delete(member.bindKey);
    }
  }

  _cleanupSession(sessionId) {
    const sess = this.sessions.get(sessionId);
    if (!sess) return;
    if (sess.authTimer) {
      clearTimeout(sess.authTimer);
      sess.authTimer = null;
    }
    this.sessions.delete(sessionId);
    for (const tid of Array.from(sess.tunnels)) {
      this._unregisterTunnel(tid);
    }
    this.store.appendAudit('session_close', null, sess.clientIp, { sessionId });
  }

  _lookupPool(poolMap, rawHost) {
    const host = String(rawHost || '').toLowerCase().trim().replace(/:\d+$/, '');
    if (!host) return null;
    if (poolMap.has(host)) return poolMap.get(host);
    const dotIdx = host.indexOf('.');
    if (dotIdx > 0) {
      const wild = `*${host.slice(dotIdx)}`;
      if (poolMap.has(wild)) return poolMap.get(wild);
    }
    return null;
  }

  // -------------------------------------------------------------------------
  // Unified Port :443 / HTTPS (HTTP/2 + HTTP/1.1 + WS) + TLS SNI Passthrough
  // -------------------------------------------------------------------------

  async _handleUnifiedTlsConnection(rawSocket) {
    if (typeof rawSocket.setNoDelay === 'function') rawSocket.setNoDelay(true);
    rawSocket.on('error', () => {
      if (!rawSocket.destroyed) rawSocket.destroy();
    });

    let peek;
    try {
      peek = await peekSocketClientHello(rawSocket, 4000);
    } catch {
      rawSocket.destroy();
      return;
    }

    if (rawSocket.destroyed || peek.buffer.length === 0) {
      rawSocket.destroy();
      return;
    }

    // Branch 1: Zero-Termination TLS SNI Passthrough
    if (peek.parsed.isTls && peek.parsed.serverName) {
      const passthroughPool = this._lookupPool(this.tlsPassthroughPools, peek.parsed.serverName);
      if (passthroughPool) {
        this._pipeTlsPassthrough(passthroughPool, rawSocket, peek.buffer, peek.parsed.serverName);
        return;
      }
    }

    // Branch 2: Edge TLS Termination + ALPN HTTP/2 & HTTP/1.1 & WebSocket
    const prefixed = new PrefixedSocket(rawSocket, peek.buffer);
    prefixed._xgrokRemoteAddress = rawSocket.remoteAddress;
    this.httpsH2Server.emit('connection', prefixed);
  }

  _pipeTlsPassthrough(pool, clientSocket, peekBuf, serverName) {
    const clientIp = normalizeIp(clientSocket.remoteAddress || '');
    const member = pool.pick();
    if (!member) {
      clientSocket.destroy();
      return;
    }

    const decision = this.policyEngine.evaluateTcpConnect(
      member.policy,
      { clientIp, serverName, tlsTerminated: false },
      pool.key
    );
    if (!decision.allow) {
      clientSocket.destroy();
      return;
    }

    member.activeConns++;
    let stream;
    try {
      stream = member.session.openStream({
        tunnelId: member.tunnelId,
        proto: 'tls',
        clientIp,
        serverName,
      });
    } catch {
      member.activeConns--;
      clientSocket.destroy();
      return;
    }

    stream.write(peekBuf);
    spliceDuplex(clientSocket, stream, () => {
      member.activeConns = Math.max(0, member.activeConns - 1);
    });
    clientSocket.resume();
  }

  // -------------------------------------------------------------------------
  // TCP Ingress Handler
  // -------------------------------------------------------------------------

  _handleTcpIngress(binding, clientSocket) {
    if (typeof clientSocket.setNoDelay === 'function') clientSocket.setNoDelay(true);
    const clientIp = normalizeIp(clientSocket.remoteAddress || '');
    const member = binding.pool.pick();
    if (!member) {
      clientSocket.destroy();
      return;
    }

    const decision = this.policyEngine.evaluateTcpConnect(
      member.policy,
      { clientIp, serverName: '', tlsTerminated: false },
      `tcp:${binding.port}`
    );
    if (!decision.allow) {
      clientSocket.destroy();
      return;
    }

    member.activeConns++;
    let stream;
    try {
      stream = member.session.openStream({
        tunnelId: member.tunnelId,
        proto: 'tcp',
        clientIp,
        remotePort: binding.port,
      });
    } catch {
      member.activeConns--;
      clientSocket.destroy();
      return;
    }

    spliceDuplex(clientSocket, stream, () => {
      member.activeConns = Math.max(0, member.activeConns - 1);
    });
  }

  // -------------------------------------------------------------------------
  // Public HTTP/1.1 & HTTP/2 & gRPC & SSE Streaming Edge Handler
  // -------------------------------------------------------------------------

  async _handleEdgeHttp(req, res, scheme) {
    const reqUrl = req.url || req.headers[':path'] || '/';
    const reqMethod = req.method || req.headers[':method'] || 'GET';

    // 1. ACME HTTP-01 Challenge Responder
    if (this.acmeManager && reqUrl.startsWith('/.well-known/acme-challenge/')) {
      const token = reqUrl.slice('/.well-known/acme-challenge/'.length).split('?')[0];
      const keyAuth = this.acmeManager.getChallengeResponse(token);
      if (keyAuth) {
        writeEdgeHead(req, res, 200, 'OK', { 'content-type': 'text/plain' });
        res.end(keyAuth);
        return;
      }
    }

    const rawHost = String(req.headers[':authority'] || req.headers.host || '');
    const hostname = rawHost.toLowerCase().replace(/:\d+$/, '');
    const clientIp = extractClientIp(req.socket);
    const pool = this._lookupPool(this.httpPools, hostname);

    if (!pool || pool.isEmpty()) {
      const errBuf = Buffer.from(
        JSON.stringify({
          error: 'ERR_XGROK_TUNNEL_NOT_FOUND',
          message: `No active xgrok tunnel registered for host "${hostname}"`,
        })
      );
      writeEdgeHead(req, res, 404, 'Not Found', {
        'content-type': 'application/json',
        'content-length': String(errBuf.length),
      });
      res.end(errBuf);
      return;
    }

    const headers = normalizeHeaders(req.headers);
    headers['host'] = rawHost;
    headers['x-forwarded-for'] = headers['x-forwarded-for']
      ? `${headers['x-forwarded-for']}, ${clientIp}`
      : clientIp;
    headers['x-forwarded-proto'] = scheme;
    headers['x-forwarded-host'] = rawHost;

    let peerCertSubject = '';
    let peerAuthorized = false;
    if (req.socket && typeof req.socket.getPeerCertificate === 'function') {
      try {
        const pc = req.socket.getPeerCertificate();
        if (pc && pc.subject) peerCertSubject = pc.subject.CN || JSON.stringify(pc.subject);
        peerAuthorized = Boolean(req.socket.authorized);
      } catch {
        // no peer cert
      }
    }

    const tried = new Set();
    let targetPool = pool;
    let member = targetPool.pick(tried);
    if (!member) {
      writeEdgeHead(req, res, 502, 'Bad Gateway', { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad Gateway', message: 'No healthy agent in endpoint pool' }));
      return;
    }

    const requestPolicy = member.policy || null;
    const upperMethod = String(reqMethod || 'GET').toUpperCase();
    const mayCarryBody = Boolean(
      req.headers['transfer-encoding'] ||
        (req.headers['content-length'] && req.headers['content-length'] !== '0') ||
        (!['GET', 'HEAD'].includes(upperMethod) && !req.readableEnded)
    );

    // Buffer request body ONLY when required by policy (verify-webhook / oauth POST) or multi-member failover
    const mustBufferReq =
      policyNeedsRequestBody(requestPolicy) ||
      (targetPool.members.length > 1 && mayCarryBody);

    let rawBody = null;
    if (mustBufferReq) {
      try {
        rawBody = await readBoundedBody(req, 16 * 1024 * 1024);
      } catch (err) {
        writeEdgeHead(req, res, 413, 'Payload Too Large', { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
        return;
      }
    }

    const reqState = {
      method: reqMethod,
      url: reqUrl,
      host: rawHost,
      scheme,
      headers,
      body: rawBody || Buffer.alloc(0),
      clientIp,
      serverName: hostname,
      tlsTerminated: scheme === 'https',
      clientCert: { subject: peerCertSubject, authorized: peerAuthorized },
    };

    // Execute Edge Traffic Policy (on_http_request)
    let policyResult = { handled: false, forwardInternal: null, matchedActions: [], activeCircuitBreakers: [] };
    if (member.policy) {
      try {
        policyResult = await this.policyEngine.evaluateHttpRequest(member.policy, reqState, targetPool.key);
      } catch (err) {
        writeEdgeHead(req, res, 500, 'Internal Server Error', { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Policy evaluation error', detail: err.message }));
        return;
      }
      if (policyResult.handled) {
        const r = policyResult.response;
        const outHeaders = { ...r.headers, 'content-length': String(r.body.length) };
        writeEdgeHead(req, res, r.statusCode, 'Policy', outHeaders);
        res.end(r.body);
        if (r.statusCode >= 400) {
          this.sinks.emitEvent('policy_deny', {
            endpoint: pool.key,
            statusCode: r.statusCode,
            method: reqMethod,
            path: reqUrl,
            clientIp,
            actions: policyResult.matchedActions,
          });
        }
        return;
      }
    }

    // Support `forward-internal` routing to `.internal` pool
    if (policyResult.forwardInternal) {
      const targetInternalHost = policyResult.forwardInternal
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '')
        .toLowerCase();
      const internalPool = this._lookupPool(this.internalPools, targetInternalHost);
      if (!internalPool || internalPool.isEmpty()) {
        writeEdgeHead(req, res, 502, 'Bad Gateway', { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'ERR_XGROK_INTERNAL_NOT_FOUND',
            message: `Internal endpoint "${targetInternalHost}" is not online`,
          })
        );
        return;
      }
      targetPool = internalPool;
      tried.clear();
      member = targetPool.pick(tried);
      if (rawBody === null && targetPool.members.length > 1 && mayCarryBody) {
        try {
          rawBody = await readBoundedBody(req, 16 * 1024 * 1024);
          reqState.body = rawBody;
        } catch (err) {
          writeEdgeHead(req, res, 413, 'Payload Too Large', { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
          return;
        }
      }
    }

    // Dispatch over XMux streaming sub-frames with failover
    let reader = null;
    let lastErr = null;
    let usedMember = null;
    let usedStream = null;

    while (member) {
      tried.add(member.tunnelId);
      member.activeConns++;
      let cleanupReqListeners = null;
      try {
        const stream = member.session.openStream({
          tunnelId: member.tunnelId,
          proto: 'http',
          clientIp,
          scheme,
          host: rawHost,
        });

        writeHttpHeader(stream, {
          method: reqState.method,
          url: reqState.url,
          headers: reqState.headers,
          httpVersionMajor: req.httpVersionMajor || 1,
          clientIp,
          scheme,
          host: rawHost,
          matchedActions: policyResult.matchedActions,
        });

        if (rawBody !== null) {
          if (rawBody.length > 0) writeHttpData(stream, rawBody);
          writeHttpEnd(stream);
        } else if (req.readableEnded) {
          writeHttpEnd(stream);
        } else {
          // True streaming request body directly over XMux with backpressure (O(1) RAM)
          let reqPaused = false;
          const onReqData = (chunk) => {
            if (!writeHttpData(stream, chunk) && !reqPaused) {
              reqPaused = true;
              req.pause();
              stream.once('drain', () => {
                reqPaused = false;
                if (!req.destroyed) req.resume();
              });
            }
          };
          const onReqEnd = () => writeHttpEnd(stream);
          const onReqErr = () => {
            if (!stream.destroyed) stream.destroy();
          };
          req.on('data', onReqData);
          req.on('end', onReqEnd);
          req.on('error', onReqErr);
          cleanupReqListeners = () => {
            req.off('data', onReqData);
            req.off('end', onReqEnd);
            req.off('error', onReqErr);
          };
        }

        reader = await openHttpTunnelReader(stream);
        if (reader.header.upstreamRefused === true) {
          const idempotentBodyless = !mayCarryBody && ['GET', 'HEAD', 'OPTIONS'].includes(upperMethod);
          const safeConnectRetry = reader.header.connectError === true && (rawBody !== null || !mayCarryBody);
          const nextMember = idempotentBodyless || safeConnectRetry ? targetPool.pick(tried) : null;
          if (nextMember) {
            if (cleanupReqListeners) cleanupReqListeners();
            member.activeConns = Math.max(0, member.activeConns - 1);
            if (reader.bodyStream) {
              reader.bodyStream.on('error', () => {});
              reader.bodyStream.destroy();
            }
            if (!stream.destroyed) stream.destroy();
            lastErr = new Error('Upstream refused connection');
            member = nextMember;
            continue;
          }
        }
        usedMember = member;
        usedStream = stream;
        break;
      } catch (err) {
        if (cleanupReqListeners) cleanupReqListeners();
        member.activeConns = Math.max(0, member.activeConns - 1);
        lastErr = err;
        // Can only retry safely if request body was buffered or request has no body
        if (rawBody === null && mayCarryBody) break;
        member = targetPool.pick(tried);
      }
    }

    if (!reader || !usedMember) {
      for (const cb of policyResult.activeCircuitBreakers || []) {
        this.policyEngine.circuitBreakers.record(cb.key, true, cb.config);
      }
      writeEdgeHead(req, res, 502, 'Bad Gateway', { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad Gateway', detail: lastErr ? lastErr.message : 'Upstream failed' }));
      return;
    }

    let connReleased = false;
    const releaseConn = () => {
      if (connReleased) return;
      connReleased = true;
      usedMember.activeConns = Math.max(0, usedMember.activeConns - 1);
    };

    // Abort upstream XMux stream & release activeConns immediately if client closes mid-stream (SSE/download)
    res.once('close', () => {
      releaseConn();
      if (!res.writableFinished && usedStream && !usedStream.destroyed) {
        usedStream.destroy();
      }
    });

    const resHeaders = normalizeHeaders(reader.header.headers || {});
    delete resHeaders['transfer-encoding'];

    const ct = String(resHeaders['content-type'] || '').toLowerCase();
    const isRealtimeStream = ct.includes('text/event-stream') || ct.startsWith('application/grpc');
    const activePolicy = requestPolicy || usedMember.policy || null;
    const mustBufferRes = !isRealtimeStream && policyNeedsResponseBuffer(activePolicy);

    if (mustBufferRes) {
      let bodyBuf;
      try {
        bodyBuf = await readBoundedBody(reader.bodyStream, 32 * 1024 * 1024);
      } catch (err) {
        releaseConn();
        writeEdgeHead(req, res, 502, 'Bad Gateway', { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
        return;
      }
      const trailers = await reader.trailersPromise;
      releaseConn();

      const resState = {
        statusCode: reader.header.statusCode || 200,
        statusMessage: reader.header.statusMessage || 'OK',
        headers: resHeaders,
        body: bodyBuf,
      };
      await this.policyEngine.evaluateHttpResponse(
        activePolicy,
        reqState,
        resState,
        policyResult.activeCircuitBreakers,
        pool.key
      );
      resState.headers['content-length'] = String(resState.body.length);
      writeEdgeHead(req, res, resState.statusCode, resState.statusMessage, resState.headers);
      if (trailers && Object.keys(trailers).length > 0 && typeof res.addTrailers === 'function') {
        res.addTrailers(trailers);
      }
      res.end(resState.body);
      if (resState.statusCode >= 500) {
        this.sinks.emitEvent('http_5xx', { endpoint: pool.key, statusCode: resState.statusCode, path: reqUrl, clientIp });
      }
      return;
    }

    // True Zero-Buffering Live Streaming path with backpressure (SSE, gRPC + Trailers, large file downloads)
    const resState = {
      statusCode: reader.header.statusCode || 200,
      statusMessage: reader.header.statusMessage || 'OK',
      headers: resHeaders,
      body: null,
    };
    await this.policyEngine.evaluateHttpResponse(
      activePolicy,
      reqState,
      resState,
      policyResult.activeCircuitBreakers,
      pool.key
    );

    if (isRealtimeStream) {
      delete resState.headers['content-length'];
    }
    writeEdgeHead(req, res, resState.statusCode, resState.statusMessage, resState.headers);
    if (typeof res.flushHeaders === 'function') res.flushHeaders();

    let bodyPaused = false;
    reader.bodyStream.on('data', (chunk) => {
      if (!res.destroyed && !res.write(chunk) && !bodyPaused) {
        bodyPaused = true;
        reader.bodyStream.pause();
        res.once('drain', () => {
          bodyPaused = false;
          if (!reader.bodyStream.destroyed) reader.bodyStream.resume();
        });
      }
    });
    reader.bodyStream.on('error', () => {
      releaseConn();
      if (!res.destroyed) res.end();
    });
    reader.bodyStream.on('end', async () => {
      const trailers = await reader.trailersPromise;
      releaseConn();
      if (!res.destroyed) {
        if (trailers && Object.keys(trailers).length > 0 && typeof res.addTrailers === 'function') {
          try {
            res.addTrailers(trailers);
          } catch {
            // ignore trailer errors on HTTP/1.0
          }
        }
        res.end();
      }
      if (resState.statusCode >= 500) {
        this.sinks.emitEvent('http_5xx', { endpoint: pool.key, statusCode: resState.statusCode, path: reqUrl, clientIp });
      }
    });
  }

  // -------------------------------------------------------------------------
  // Public WebSocket / HTTP Upgrade Passthrough over XMux
  // -------------------------------------------------------------------------

  async _handleEdgeUpgrade(req, socket, head, scheme) {
    socket.on('error', () => {});
    if (typeof socket.setNoDelay === 'function') socket.setNoDelay(true);
    const rawHost = String(req.headers.host || '');
    const hostname = rawHost.toLowerCase().replace(/:\d+$/, '');
    const clientIp = extractClientIp(socket);
    const pool = this._lookupPool(this.httpPools, hostname);
    const member = pool ? pool.pick() : null;

    if (!member) {
      socket.write('HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n');
      socket.destroy();
      return;
    }

    if (member.policy) {
      let pRes;
      try {
        pRes = await this.policyEngine.evaluateHttpRequest(
          member.policy,
          {
            method: req.method || 'GET',
            url: req.url || '/',
            host: rawHost,
            scheme,
            headers: normalizeHeaders(req.headers),
            body: Buffer.alloc(0),
            clientIp,
            serverName: hostname,
            tlsTerminated: scheme === 'https',
          },
          pool.key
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

    member.activeConns++;
    let stream;
    try {
      stream = member.session.openStream({
        tunnelId: member.tunnelId,
        proto: 'ws',
        clientIp,
        scheme,
        host: rawHost,
        method: req.method || 'GET',
        url: req.url || '/',
        headers: req.headers,
      });
    } catch {
      member.activeConns--;
      socket.destroy();
      return;
    }

    if (head && head.length > 0) stream.write(head);
    spliceDuplex(socket, stream, () => {
      member.activeConns = Math.max(0, member.activeConns - 1);
    });
  }

  // -------------------------------------------------------------------------
  // Admin REST API & Cloud Control Dashboard (:4050) — Timing-Safe & DNS-Rebinding Guarded
  // -------------------------------------------------------------------------

  _checkAdminAuth(req, urlObj) {
    if (!this.adminToken) return true;
    const auth = String(req.headers['authorization'] || '');
    if (auth.startsWith('Bearer ')) {
      return timingSafeStrEqual(auth.slice(7).trim(), this.adminToken);
    }
    if (auth.startsWith('Basic ')) {
      const dec = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
      const colon = dec.indexOf(':');
      const pass = colon >= 0 ? dec.slice(colon + 1) : dec;
      return timingSafeStrEqual(pass, this.adminToken);
    }
    const qTok = urlObj.searchParams.get('token');
    if (qTok) return timingSafeStrEqual(qTok, this.adminToken);
    return false;
  }

  async _handleAdminHttp(req, res) {
    const sendJson = (code, obj, extraHeaders = {}) => {
      const buf = Buffer.from(JSON.stringify(obj, null, 2));
      res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': String(buf.length), ...extraHeaders });
      res.end(buf);
    };

    if (!isAllowedLocalRequest(req, this.adminHost)) {
      sendJson(403, { error: 'Forbidden', detail: 'Cross-origin or DNS Rebinding request rejected' });
      return;
    }

    const u = new URL(req.url || '/', 'http://localhost');
    if (!this._checkAdminAuth(req, u)) {
      sendJson(401, { error: 'Unauthorized admin request' }, { 'WWW-Authenticate': 'Basic realm="xgrokd-admin"' });
      return;
    }

    try {
      if (req.method === 'GET' && u.pathname === '/') {
        const html = this._renderAdminDashboardHtml();
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && u.pathname === '/admin/api/status') {
        sendJson(200, {
          status: 'online',
          version: XGROK_VERSION,
          addresses: this.addresses(),
          sessions: this.sessions.size,
          tunnels: this.tunnels.size,
          httpPools: this.httpPools.size,
          internalPools: this.internalPools.size,
          tlsPassthroughPools: this.tlsPassthroughPools.size,
          tcpBindings: this.tcpBindings.size,
          circuitBreakers: this.policyEngine.circuitBreakers.snapshot(),
        });
        return;
      }

      if (req.method === 'GET' && u.pathname === '/admin/api/sessions') {
        const list = Array.from(this.sessions.values()).map((s) => ({
          id: s.id,
          clientIp: s.clientIp,
          connectedAt: s.connectedAt,
          rttMs: Number((s.mux.rttMs || 0).toFixed(2)),
          tunnels: Array.from(s.tunnels),
        }));
        sendJson(200, { sessions: list });
        return;
      }

      if (req.method === 'GET' && u.pathname === '/admin/api/endpoints') {
        const list = Array.from(this.tunnels.values()).map((t) => ({
          tunnelId: t.tunnelId,
          name: t.name,
          proto: t.proto,
          bindKey: t.bindKey,
          publicUrl: t.publicUrl,
          internal: t.internal,
          poolingEnabled: t.poolingEnabled,
          activeConns: t.activeConns,
          sessionId: t.sessionId,
        }));
        sendJson(200, { endpoints: list });
        return;
      }

      if (u.pathname === '/admin/api/tokens') {
        if (req.method === 'GET') {
          sendJson(200, { tokens: this.store.listTokens() });
          return;
        }
        if (req.method === 'POST') {
          const body = await readBoundedJson(req);
          sendJson(201, this.store.createToken(body.label || 'agent', body.token || null));
          return;
        }
      }

      if (req.method === 'DELETE' && u.pathname.startsWith('/admin/api/tokens/')) {
        const id = decodeURIComponent(u.pathname.slice('/admin/api/tokens/'.length));
        sendJson(200, { revoked: this.store.revokeToken(id) });
        return;
      }

      if (u.pathname === '/admin/api/domains') {
        if (req.method === 'GET') {
          sendJson(200, { domains: this.store.listReservedDomains() });
          return;
        }
        if (req.method === 'POST') {
          const body = await readBoundedJson(req);
          if (!body.domain) {
            sendJson(400, { error: 'domain is required' });
            return;
          }
          sendJson(201, this.store.reserveDomain(body.domain, body.owner_token_id || null));
          return;
        }
      }

      if (req.method === 'DELETE' && u.pathname.startsWith('/admin/api/domains/')) {
        const dom = decodeURIComponent(u.pathname.slice('/admin/api/domains/'.length));
        sendJson(200, { deleted: this.store.deleteReservedDomain(dom) });
        return;
      }

      if (u.pathname === '/admin/api/tcp-addresses') {
        if (req.method === 'GET') {
          sendJson(200, { tcp_addresses: this.store.listReservedTcpPorts() });
          return;
        }
        if (req.method === 'POST') {
          const body = await readBoundedJson(req);
          if (!body.port) {
            sendJson(400, { error: 'port is required' });
            return;
          }
          sendJson(201, this.store.reserveTcpPort(body.port, body.owner_token_id || null));
          return;
        }
      }

      if (req.method === 'GET' && u.pathname === '/admin/api/audit') {
        const limit = u.searchParams.get('limit') || '100';
        sendJson(200, { audit: this.store.listAudit(limit) });
        return;
      }

      sendJson(404, { error: 'Not Found' });
    } catch (err) {
      sendJson(400, { error: err.message });
    }
  }

  _renderAdminDashboardHtml() {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><title>xgrokd v3.1 — Self-Hosted Cloud Edge Dashboard</title>
<style>
  body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:#0d1117; color:#e6edf3; padding:24px; }
  h1 { margin:0 0 8px; font-size:20px; color:#58a6ff; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; margin:16px 0; }
  .card { background:#161b22; border:1px solid #30363d; border-radius:8px; padding:14px; }
  .k { font-size:12px; color:#8b949e; text-transform:uppercase; }
  .v { font-size:22px; font-weight:700; margin-top:4px; }
  table { width:100%; border-collapse:collapse; background:#161b22; border:1px solid #30363d; margin-top:14px; }
  th,td { padding:8px 10px; border-bottom:1px solid #21262d; text-align:left; font-size:13px; }
  th { color:#8b949e; background:#0d1117; }
  .badge { padding:2px 6px; border-radius:4px; background:#238636; color:#fff; font-size:11px; }
</style>
</head>
<body>
  <h1>xgrokd v3.1 — Self-Hosted Edge Control Plane (HTTP/2 + gRPC + TLS SNI)</h1>
  <div class="grid" id="stats"></div>
  <h3>Active Endpoints</h3>
  <table><thead><tr><th>Name</th><th>Proto</th><th>Public URL</th><th>Pooling</th><th>Active Conns</th></tr></thead><tbody id="eps"></tbody></table>
  <h3>Active Agent Sessions</h3>
  <table><thead><tr><th>Session ID</th><th>Client IP</th><th>RTT (ms)</th><th>Tunnels</th><th>Connected At</th></tr></thead><tbody id="sess"></tbody></table>
<script>
function esc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
const tok = new URLSearchParams(location.search).get('token');
const hdrs = tok ? { Authorization: 'Bearer ' + tok } : {};
async function refresh(){
  const [st, ep, se] = await Promise.all([
    fetch('/admin/api/status', { headers: hdrs }).then(r=>r.json()),
    fetch('/admin/api/endpoints', { headers: hdrs }).then(r=>r.json()),
    fetch('/admin/api/sessions', { headers: hdrs }).then(r=>r.json())
  ]);
  document.getElementById('stats').innerHTML = [
    ['Base Domain', st.baseDomain || (st.addresses && st.addresses.baseDomain)],
    ['Sessions', st.sessions],
    ['Tunnels', st.tunnels],
    ['HTTP / HTTPS+H2 / Control', st.addresses.httpPort + ' / ' + st.addresses.httpsPort + ' / ' + st.addresses.controlPort]
  ].map(([k,v]) => '<div class="card"><div class="k">'+esc(k)+'</div><div class="v">'+esc(v)+'</div></div>').join('');
  document.getElementById('eps').innerHTML = (ep.endpoints||[]).map(e =>
    '<tr><td>'+esc(e.name)+'</td><td><span class="badge">'+esc(e.proto)+'</span></td><td>'+esc(e.publicUrl)+'</td><td>'+esc(e.poolingEnabled)+'</td><td>'+esc(e.activeConns)+'</td></tr>'
  ).join('') || '<tr><td colspan="5" style="color:#8b949e">No endpoints online</td></tr>';
  document.getElementById('sess').innerHTML = (se.sessions||[]).map(s =>
    '<tr><td>'+esc(s.id)+'</td><td>'+esc(s.clientIp)+'</td><td>'+esc(s.rttMs)+'</td><td>'+esc((s.tunnels||[]).length)+'</td><td>'+esc(s.connectedAt)+'</td></tr>'
  ).join('') || '<tr><td colspan="5" style="color:#8b949e">No active sessions</td></tr>';
}
refresh(); setInterval(refresh, 2500);
</script>
</body></html>`;
  }

  async close() {
    await this.sinks.close();
    if (!this.started) {
      this.store.close();
      return;
    }
    this.started = false;

    for (const [, sess] of this.sessions) {
      if (sess.authTimer) clearTimeout(sess.authTimer);
      sess.mux.close();
    }
    this.sessions.clear();

    for (const [, b] of this.tcpBindings) {
      for (const s of b.sockets) s.destroy();
      await new Promise((r) => b.server.close(() => r()));
    }
    this.tcpBindings.clear();

    for (const s of this.activeSockets) {
      if (!s.destroyed) s.destroy();
    }
    this.activeSockets.clear();

    const closeSrv = (srv) => {
      if (!srv) return Promise.resolve();
      if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
      return new Promise((r) => srv.close(() => r()));
    };
    if (this.httpsH2Server && typeof this.httpsH2Server.closeAllConnections === 'function') {
      this.httpsH2Server.closeAllConnections();
    }
    await Promise.all([
      closeSrv(this.controlServer),
      closeSrv(this.httpServer),
      closeSrv(this.httpsUnifiedTcpServer),
      closeSrv(this.adminServer),
    ]);

    this.store.close();
  }
}

module.exports = {
  XgrokEdgeServer,
  EndpointPool,
};
