'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const http2 = require('node:http2');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const zlib = require('node:zlib');

const {
  XgrokEdgeServer,
  XgrokAgent,
  XMuxSession,
  CertManager,
  parseYaml,
  normalizeConfig,
  matchCidr,
  evaluateCel,
  EventSinkManager,
  isPrivateIp,
  resolveIpGeoAndTags,
} = require('../src/index');
const { acceptWebSocketUpgrade } = require('../src/protocol/ws_frame');
const { PublicRelayAdapter, URL_PATTERNS } = require('../src/agent/public_relay');
const { buildPolicyFromFlags } = require('../src/cli/main');

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

function rawHttpReq({
  port,
  isHttps = false,
  method = 'GET',
  path: reqPath = '/',
  hostHeader = 'localhost',
  servername,
  headers = {},
  body = null,
}) {
  return new Promise((resolve, reject) => {
    const mod = isHttps ? https : http;
    const bodyBuf = body === null ? null : Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
    const hdrs = {
      Host: hostHeader,
      ...headers,
    };
    if (bodyBuf) hdrs['Content-Length'] = String(bodyBuf.length);
    const req = mod.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers: hdrs,
        agent: false,
        servername: isHttps ? servername || hostHeader.replace(/:\d+$/, '') : undefined,
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            rawBody: buf,
            text: buf.toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

function makeJwtHS256(payloadObj, secret) {
  const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${sig}`;
}

function makeJwtRS256(payloadObj, privateKey) {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`, 'ascii'), privateKey).toString('base64url');
  return `${h}.${p}.${sig}`;
}

// ---------------------------------------------------------------------------
// 1. XMux Binary Multiplexing (>512 KiB Window Backpressure + Concurrent + RTT)
// ---------------------------------------------------------------------------

test('XMux: concurrent large streams (>600 KiB window updates) & PING RTT', async () => {
  const server = net.createServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  let serverMux;
  const serverReady = new Promise((resolve) => {
    server.once('connection', (sock) => {
      serverMux = new XMuxSession(sock, { isClient: false, pingIntervalMs: 0 });
      serverMux.on('stream', (st) => {
        // Echo everything back to client
        st.pipe(st);
      });
      resolve();
    });
  });

  const clientSock = await new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1', () => resolve(s));
    s.once('error', reject);
  });
  await serverReady;
  const clientMux = new XMuxSession(clientSock, { isClient: true, pingIntervalMs: 0 });

  try {
    const rtt = await clientMux.ping();
    assert.ok(rtt > 0 && rtt < 2000, `Unexpected RTT: ${rtt}`);

    // Fire 3 concurrent 640 KiB streams (> 2.5x the 256 KiB window to force WINDOW_UPDATE cycles)
    const sizes = [640 * 1024, 520 * 1024, 700 * 1024];
    await Promise.all(
      sizes.map(async (sz, idx) => {
        const payload = crypto.randomBytes(sz);
        const expectedHash = crypto.createHash('sha256').update(payload).digest('hex');
        const st = clientMux.openStream({ idx });
        const receivedChunks = [];
        const done = new Promise((resolve, reject) => {
          st.on('data', (c) => receivedChunks.push(c));
          st.on('end', () => resolve(Buffer.concat(receivedChunks)));
          st.on('error', reject);
        });
        st.end(payload);
        const echoed = await done;
        assert.equal(echoed.length, payload.length);
        assert.equal(crypto.createHash('sha256').update(echoed).digest('hex'), expectedHash);
      })
    );
  } finally {
    clientMux.close();
    serverMux.close();
    await new Promise((r) => server.close(() => r()));
  }
});

// ---------------------------------------------------------------------------
// 2. HTTP/HTTPS Wildcard, Host Rewrite, WebSocket Upgrade, TCP & TLS SNI Passthrough
// ---------------------------------------------------------------------------

test('Core Tunnels: HTTPS Wildcard, Host Rewrite, WebSocket Duplex, TCP & Zero-Termination TLS SNI', async () => {
  // Backend 1: HTTP + RFC6455 WebSocket Echo Server
  const httpBackend = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        url: req.url,
        host: req.headers.host,
        xfp: req.headers['x-forwarded-proto'],
      })
    );
  });
  httpBackend.on('upgrade', (req, socket) => {
    const ws = acceptWebSocketUpgrade(req, socket);
    if (ws) {
      ws.on('message', (msg) => ws.sendText(`echo:${msg}`));
    }
  });
  await new Promise((r) => httpBackend.listen(0, '127.0.0.1', r));
  const httpPort = httpBackend.address().port;

  // Backend 2: Raw TCP Echo Server
  const tcpBackend = net.createServer((sock) => {
    sock.on('data', (d) => sock.write(Buffer.concat([Buffer.from('TCP_OK:'), d])));
  });
  await new Promise((r) => tcpBackend.listen(0, '127.0.0.1', r));
  const tcpBackendPort = tcpBackend.address().port;

  // Backend 3: Own-Cert TLS Server for Zero-Termination TLS SNI Passthrough
  const ownCertMgr = new CertManager();
  const ownCert = ownCertMgr.issueCert('vault-backend.only');
  const tlsBackend = tls.createServer({ key: ownCert.key, cert: ownCert.cert }, (sock) => {
    sock.write('END_TO_END_TLS_SECRET');
    sock.end();
  });
  await new Promise((r) => tlsBackend.listen(0, '127.0.0.1', r));
  const tlsBackendPort = tlsBackend.address().port;

  const edge = new XgrokEdgeServer({
    baseDomain: 'xgrok.test',
    host: '127.0.0.1',
    controlPort: 0,
    httpPort: 0,
    httpsPort: 0,
    adminPort: 0,
    authtoken: 'master_tok',
    requireAuth: true,
  });
  const addrs = await edge.start();

  const agent = new XgrokAgent({
    serverAddr: `127.0.0.1:${addrs.controlPort}`,
    authtoken: 'master_tok',
    webAddr: false,
  });

  try {
    await agent.start([
      {
        name: 'wild_web',
        proto: 'https',
        addr: String(httpPort),
        domain: '*.apps.xgrok.test',
        hostHeader: 'rewrite',
      },
      {
        name: 'raw_tcp_dyn',
        proto: 'tcp',
        addr: `127.0.0.1:${tcpBackendPort}`,
      },
      {
        name: 'vault_tls',
        proto: 'tls',
        domain: 'vault.xgrok.test',
        terminateAt: 'upstream',
        addr: `127.0.0.1:${tlsBackendPort}`,
      },
    ]);

    // 2A. Wildcard HTTPS + Host Rewrite
    const r1 = await rawHttpReq({
      port: addrs.httpsPort,
      isHttps: true,
      path: '/hello?x=1',
      hostHeader: 'tenant1.apps.xgrok.test',
    });
    assert.equal(r1.status, 200);
    const body1 = JSON.parse(r1.text);
    assert.equal(body1.url, '/hello?x=1');
    assert.equal(body1.host, `127.0.0.1:${httpPort}`);
    assert.equal(body1.xfp, 'https');

    // 2B. WebSocket full-duplex upgrade over HTTPS Edge -> XMux -> Agent -> Local WS
    const wsEcho = await new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          host: '127.0.0.1',
          port: addrs.httpsPort,
          servername: 'ws.apps.xgrok.test',
          rejectUnauthorized: false,
        },
        () => {
          const key = crypto.randomBytes(16).toString('base64');
          sock.write(
            [
              'GET /chat HTTP/1.1',
              'Host: ws.apps.xgrok.test',
              'Upgrade: websocket',
              'Connection: Upgrade',
              `Sec-WebSocket-Key: ${key}`,
              'Sec-WebSocket-Version: 13',
              '\r\n',
            ].join('\r\n')
          );
        }
      );
      let upgraded = false;
      let buf = Buffer.alloc(0);
      sock.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (!upgraded) {
          const idx = buf.indexOf('\r\n\r\n');
          if (idx >= 0) {
            const head = buf.subarray(0, idx).toString('ascii');
            assert.ok(head.includes('101 Switching Protocols'), `Expected 101, got: ${head}`);
            upgraded = true;
            buf = buf.subarray(idx + 4);
            // Send a masked RFC 6455 text frame "ping-ws"
            const msg = Buffer.from('ping-ws', 'utf8');
            const mask = crypto.randomBytes(4);
            const masked = Buffer.alloc(msg.length);
            for (let i = 0; i < msg.length; i++) masked[i] = msg[i] ^ mask[i & 3];
            sock.write(Buffer.concat([Buffer.from([0x81, 0x80 | msg.length]), mask, masked]));
          }
        }
        if (upgraded && buf.length >= 2) {
          const len = buf[1] & 0x7f;
          if (buf.length >= 2 + len) {
            const payload = buf.subarray(2, 2 + len).toString('utf8');
            sock.destroy();
            resolve(payload);
          }
        }
      });
      sock.on('error', reject);
    });
    assert.equal(wsEcho, 'echo:ping-ws');

    // 2C. Raw TCP Tunnel
    const tcpTunnel = agent.getTunnelsApiList().find((t) => t.name === 'raw_tcp_dyn');
    const tcpPort = Number(tcpTunnel.public_url.split(':').pop());
    const tcpResp = await new Promise((resolve, reject) => {
      const s = net.connect(tcpPort, '127.0.0.1', () => s.write('hello_tcp'));
      s.once('data', (d) => {
        s.end();
        resolve(d.toString('utf8'));
      });
      s.once('error', reject);
    });
    assert.equal(tcpResp, 'TCP_OK:hello_tcp');

    // 2D. Zero-Termination TLS SNI Passthrough on the SAME unified httpsPort!
    // Must receive the backend's own certificate CN="vault-backend.only", proving Edge NEVER terminated TLS!
    const tlsPassRes = await new Promise((resolve, reject) => {
      const s = tls.connect(
        {
          host: '127.0.0.1',
          port: addrs.httpsPort,
          servername: 'vault.xgrok.test',
          rejectUnauthorized: false,
        },
        () => {
          const peer = s.getPeerCertificate();
          const chunks = [];
          s.on('data', (c) => chunks.push(c));
          s.on('end', () => resolve({ cn: peer.subject.CN, data: Buffer.concat(chunks).toString('utf8') }));
        }
      );
      s.on('error', reject);
    });
    assert.equal(tlsPassRes.cn, 'vault-backend.only');
    assert.equal(tlsPassRes.data, 'END_TO_END_TLS_SECRET');
  } finally {
    await agent.close();
    await edge.close();
    if (typeof httpBackend.closeAllConnections === 'function') httpBackend.closeAllConnections();
    await Promise.all([
      new Promise((r) => httpBackend.close(() => r())),
      new Promise((r) => tcpBackend.close(() => r())),
      new Promise((r) => tlsBackend.close(() => r())),
    ]);
  }
});

// ---------------------------------------------------------------------------
// 3. Endpoint Pooling (Load Balancing + Automatic Failover) & Internal Mesh
// ---------------------------------------------------------------------------

test('Endpoint Pooling Load Balancing, Failover & .internal forward-internal Mesh', async () => {
  const srvA = http.createServer((req, res) => {
    res.writeHead(200);
    res.end('backend-A');
  });
  const srvB = http.createServer((req, res) => {
    res.writeHead(200);
    res.end('backend-B');
  });
  const srvInternal = http.createServer((req, res) => {
    res.writeHead(200);
    res.end(`internal-auth:${req.url}`);
  });
  await Promise.all([
    new Promise((r) => srvA.listen(0, '127.0.0.1', r)),
    new Promise((r) => srvB.listen(0, '127.0.0.1', r)),
    new Promise((r) => srvInternal.listen(0, '127.0.0.1', r)),
  ]);

  const edge = new XgrokEdgeServer({
    baseDomain: 'pool.local',
    host: '127.0.0.1',
    controlPort: 0,
    httpPort: 0,
    httpsPort: 0,
    adminPort: null,
  });
  const addrs = await edge.start();

  const agent1 = new XgrokAgent({ serverAddr: `127.0.0.1:${addrs.controlPort}`, webAddr: false, autoReconnect: false });
  const agent2 = new XgrokAgent({ serverAddr: `127.0.0.1:${addrs.controlPort}`, webAddr: false, autoReconnect: false });

  const gwPolicy = {
    on_http_request: [
      {
        expressions: ["req.path.startsWith('/secret-auth/')"],
        actions: [{ type: 'forward-internal', config: { url: 'https://auth.internal' } }],
      },
    ],
  };

  try {
    await agent1.start([
      { name: 'p1', proto: 'http', addr: String(srvA.address().port), domain: 'lb.pool.local', poolingEnabled: true, trafficPolicy: gwPolicy },
      { name: 'auth_int', proto: 'https', addr: String(srvInternal.address().port), domain: 'auth.internal', internal: true },
    ]);
    await agent2.start([
      { name: 'p2', proto: 'http', addr: String(srvB.address().port), domain: 'lb.pool.local', poolingEnabled: true, trafficPolicy: gwPolicy },
    ]);

    // Round-robin distributes across A and B
    const hits = new Set();
    for (let i = 0; i < 4; i++) {
      const r = await rawHttpReq({ port: addrs.httpPort, path: '/', hostHeader: 'lb.pool.local' });
      assert.equal(r.status, 200);
      hits.add(r.text);
    }
    assert.ok(hits.has('backend-A') && hits.has('backend-B'), `Expected both A and B, got: ${[...hits]}`);

    // Internal endpoint reachable via forward-internal policy, NOT directly exposed publicly
    const intOk = await rawHttpReq({ port: addrs.httpPort, path: '/secret-auth/verify', hostHeader: 'lb.pool.local' });
    assert.equal(intOk.status, 200);
    assert.equal(intOk.text, 'internal-auth:/secret-auth/verify');

    const intDirect = await rawHttpReq({ port: addrs.httpPort, path: '/verify', hostHeader: 'auth.internal' });
    assert.equal(intDirect.status, 404);

    // Zero-downtime failover when agent1 disconnects
    await agent1.close();
    await new Promise((r) => setTimeout(r, 80));
    const afterFail = await rawHttpReq({ port: addrs.httpPort, path: '/', hostHeader: 'lb.pool.local' });
    assert.equal(afterFail.status, 200);
    assert.equal(afterFail.text, 'backend-B');
  } finally {
    await agent1.close();
    await agent2.close();
    await edge.close();
    await Promise.all([
      new Promise((r) => srvA.close(() => r())),
      new Promise((r) => srvB.close(() => r())),
      new Promise((r) => srvInternal.close(() => r())),
    ]);
  }
});

// ---------------------------------------------------------------------------
// 4. Static file:// Server (index.html, Range 206, Path Traversal 403)
// ---------------------------------------------------------------------------

test('Static file:// Server: index.html, Range 206 Partial Content, Path Traversal 403', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xgrok-static-'));
  fs.writeFileSync(path.join(tmpDir, 'index.html'), '<h1>Hello xgrok static</h1>', 'utf8');
  fs.writeFileSync(path.join(tmpDir, 'data.txt'), '0123456789ABCDEF', 'utf8');

  const agent = new XgrokAgent({ standalone: true, webAddr: false });
  try {
    const fileUrl = `file:///${tmpDir.replace(/\\/g, '/')}`;
    await agent.start([{ name: 'files', proto: 'http', addr: fileUrl, domain: 'files.xgrok.local' }]);
    const edgePort = agent.embeddedServer.addresses().httpPort;

    const rIdx = await rawHttpReq({ port: edgePort, path: '/', hostHeader: 'files.xgrok.local' });
    assert.equal(rIdx.status, 200);
    assert.ok(rIdx.text.includes('Hello xgrok static'));

    const rRange = await rawHttpReq({
      port: edgePort,
      path: '/data.txt',
      hostHeader: 'files.xgrok.local',
      headers: { Range: 'bytes=0-4' },
    });
    assert.equal(rRange.status, 206);
    assert.equal(rRange.text, '01234');
    assert.equal(rRange.headers['content-range'], 'bytes 0-4/16');

    const rTrav = await rawHttpReq({ port: edgePort, path: '/../../etc/passwd', hostHeader: 'files.xgrok.local' });
    assert.equal(rTrav.status, 403);
  } finally {
    await agent.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. All 16 Traffic Policy Actions + CEL Evaluator (Live over Edge)
// ---------------------------------------------------------------------------

test('Traffic Policy Engine: CEL, IP CIDR, BasicAuth, JWT (HS256/RS256), OAuth, 4 Webhooks, RateLimit, CircuitBreaker, Rewrite/Redirect/Compress', async () => {
  // Unit verify CIDR normalization & CEL
  assert.equal(matchCidr('::ffff:127.0.0.1', '127.0.0.0/8'), true);
  assert.equal(matchCidr('10.20.30.40', '10.0.0.0/8'), true);
  assert.equal(matchCidr('192.168.1.5', '10.0.0.0/8'), false);
  assert.equal(matchCidr('2001:db8::1', '2001:db8::/32'), true);
  assert.equal(
    evaluateCel("req.method == 'POST' && req.path.startsWith('/api') && inCidr(conn.client_ip, '127.0.0.0/8')", {
      req: { method: 'POST', path: '/api/v1' },
      conn: { client_ip: '127.0.0.1' },
    }),
    true
  );

  // Controllable backend
  let failUpstream = false;
  const backend = http.createServer((req, res) => {
    if (failUpstream) {
      res.writeHead(500);
      res.end('boom');
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bigPad = 'x'.repeat(512);
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Secret-Leak': 'remove-me' });
      res.end(
        JSON.stringify({
          path: req.url,
          reqHeaders: req.headers,
          body: Buffer.concat(chunks).toString('utf8'),
          pad: bigPad,
        })
      );
    });
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const bPort = backend.address().port;

  // Keys for RS256 JWT & Discord Ed25519 Webhook
  const rsaKp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaPubPem = rsaKp.publicKey.export({ type: 'spki', format: 'pem' });
  const edKp = crypto.generateKeyPairSync('ed25519');
  const edPubDer = edKp.publicKey.export({ type: 'spki', format: 'der' });
  const edPubHex = edPubDer.subarray(edPubDer.length - 32).toString('hex');

  const agent = new XgrokAgent({ standalone: true, webAddr: false });
  try {
    await agent.start([
      {
        name: 'pol_suite',
        proto: 'http',
        addr: String(bPort),
        domain: 'pol.xgrok.local',
        trafficPolicy: {
          on_http_request: [
            {
              expressions: ["req.path == '/ip-blocked'"],
              actions: [{ type: 'restrict-ips', config: { deny: ['127.0.0.0/8'] } }],
            },
            {
              expressions: ["req.path == '/basic'"],
              actions: [{ type: 'basic-auth', config: { credentials: ['ops:s3cr3t'] } }],
            },
            {
              expressions: ["req.path == '/jwt-hs'"],
              actions: [{ type: 'jwt-validation', config: { secret: 'jwt_key_123', issuer: 'xgrok' } }],
            },
            {
              expressions: ["req.path == '/jwt-rs'"],
              actions: [{ type: 'jwt-validation', config: { public_key: rsaPubPem, algorithms: ['RS256'] } }],
            },
            {
              expressions: ["req.path.startsWith('/oauth') || req.path == '/_xgrok/oauth/callback'"],
              actions: [
                {
                  type: 'oauth',
                  config: {
                    provider: 'builtin',
                    mock_code: 'ok123',
                    allow_domains: ['corp.dev'],
                    default_email: 'he@corp.dev',
                  },
                },
              ],
            },
            {
              expressions: ["req.path == '/wh/github'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'github', secret: 'gh_sec' } }],
            },
            {
              expressions: ["req.path == '/wh/stripe'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'stripe', secret: 'st_sec' } }],
            },
            {
              expressions: ["req.path == '/wh/slack'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'slack', secret: 'sl_sec' } }],
            },
            {
              expressions: ["req.path == '/wh/discord'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'discord', public_key: edPubHex } }],
            },
            {
              expressions: ["req.path == '/limited'"],
              actions: [{ type: 'rate-limit', config: { capacity: 2, rate: '60s' } }],
            },
            {
              expressions: ["req.path == '/cb'"],
              actions: [
                {
                  type: 'circuit-breaker',
                  config: { name: 'cb1', error_threshold: 0.5, min_requests: 2, reset_timeout_ms: 150 },
                },
              ],
            },
            {
              expressions: ["req.path.startsWith('/old/')"],
              actions: [{ type: 'redirect', config: { from: '^/old/(.*)$', to: '/new/$1', status_code: 301 } }],
            },
            {
              expressions: ["req.path.startsWith('/v1/')"],
              actions: [
                { type: 'url-rewrite', config: { from: '^/v1/(.*)$', to: '/v2/$1' } },
                { type: 'add-headers', config: { headers: { 'x-injected': 'client-${conn.client_ip}' } } },
                { type: 'remove-headers', config: { headers: ['x-drop-me'] } },
              ],
            },
            {
              expressions: ["req.path == '/mock'"],
              actions: [
                {
                  type: 'custom-response',
                  config: { status_code: 201, headers: { 'content-type': 'application/json' }, content: '{"mock":true}' },
                },
              ],
            },
          ],
          on_http_response: [
            {
              actions: [
                { type: 'add-headers', config: { headers: { 'x-edge': 'xgrok' } } },
                { type: 'remove-headers', config: { headers: ['x-secret-leak'] } },
                { type: 'compress-response', config: { algorithms: ['br', 'gzip'], min_bytes: 128 } },
              ],
            },
          ],
        },
      },
    ]);

    const port = agent.embeddedServer.addresses().httpPort;
    const call = (reqPath, opts = {}) => rawHttpReq({ port, path: reqPath, hostHeader: 'pol.xgrok.local', ...opts });

    // IP restrict
    assert.equal((await call('/ip-blocked')).status, 403);

    // Basic Auth
    assert.equal((await call('/basic')).status, 401);
    const basicOk = await call('/basic', {
      headers: { Authorization: `Basic ${Buffer.from('ops:s3cr3t').toString('base64')}` },
    });
    assert.equal(basicOk.status, 200);

    // JWT HS256 (valid + expired)
    const validHs = makeJwtHS256({ sub: 'u1', iss: 'xgrok', exp: Math.floor(Date.now() / 1000) + 60 }, 'jwt_key_123');
    const expHs = makeJwtHS256({ sub: 'u1', iss: 'xgrok', exp: Math.floor(Date.now() / 1000) - 60 }, 'jwt_key_123');
    assert.equal((await call('/jwt-hs', { headers: { Authorization: `Bearer ${expHs}` } })).status, 401);
    const jwtOk = await call('/jwt-hs', { headers: { Authorization: `Bearer ${validHs}` } });
    assert.equal(jwtOk.status, 200);
    assert.equal(JSON.parse(jwtOk.text).reqHeaders['x-xgrok-jwt-sub'], 'u1');

    // JWT RS256
    const validRs = makeJwtRS256({ sub: 'rsa-user', exp: Math.floor(Date.now() / 1000) + 60 }, rsaKp.privateKey);
    assert.equal((await call('/jwt-rs', { headers: { Authorization: `Bearer ${validRs}` } })).status, 200);

    // OAuth full login + cookie flow
    const o1 = await call('/oauth/panel');
    assert.equal(o1.status, 302);
    const o2 = await call(o1.headers.location);
    assert.equal(o2.status, 302);
    const setCookie = String(o2.headers['set-cookie']).split(';')[0];
    const o3 = await call('/oauth/panel', { headers: { Cookie: setCookie } });
    assert.equal(o3.status, 200);
    assert.equal(JSON.parse(o3.text).reqHeaders['x-xgrok-auth-email'], 'he@corp.dev');

    // Webhook: GitHub
    const ghBody = '{"action":"opened"}';
    const ghSig = 'sha256=' + crypto.createHmac('sha256', 'gh_sec').update(ghBody).digest('hex');
    assert.equal((await call('/wh/github', { method: 'POST', body: ghBody, headers: { 'X-Hub-Signature-256': 'sha256=bad' } })).status, 401);
    assert.equal((await call('/wh/github', { method: 'POST', body: ghBody, headers: { 'X-Hub-Signature-256': ghSig } })).status, 200);

    // Webhook: Stripe (valid + stale replay rejected)
    const stBody = '{"type":"invoice.paid"}';
    const nowSec = Math.floor(Date.now() / 1000);
    const stSig = crypto.createHmac('sha256', 'st_sec').update(`${nowSec}.${stBody}`).digest('hex');
    const oldSec = nowSec - 600;
    const oldSig = crypto.createHmac('sha256', 'st_sec').update(`${oldSec}.${stBody}`).digest('hex');
    assert.equal((await call('/wh/stripe', { method: 'POST', body: stBody, headers: { 'Stripe-Signature': `t=${oldSec},v1=${oldSig}` } })).status, 401);
    assert.equal((await call('/wh/stripe', { method: 'POST', body: stBody, headers: { 'Stripe-Signature': `t=${nowSec},v1=${stSig}` } })).status, 200);

    // Webhook: Slack
    const slBody = '{"event":"app_mention"}';
    const slSig = 'v0=' + crypto.createHmac('sha256', 'sl_sec').update(`v0:${nowSec}:${slBody}`).digest('hex');
    assert.equal(
      (await call('/wh/slack', { method: 'POST', body: slBody, headers: { 'X-Slack-Request-Timestamp': String(nowSec), 'X-Slack-Signature': slSig } })).status,
      200
    );

    // Webhook: Discord Ed25519
    const dcBody = '{"type":1}';
    const dcTs = String(nowSec);
    const dcSig = crypto.sign(null, Buffer.from(`${dcTs}${dcBody}`, 'utf8'), edKp.privateKey).toString('hex');
    assert.equal(
      (await call('/wh/discord', { method: 'POST', body: dcBody, headers: { 'X-Signature-Timestamp': dcTs, 'X-Signature-Ed25519': dcSig } })).status,
      200
    );

    // Rate Limit (capacity 2 -> 3rd gets 429 + Retry-After)
    assert.equal((await call('/limited')).status, 200);
    assert.equal((await call('/limited')).status, 200);
    const rl3 = await call('/limited');
    assert.equal(rl3.status, 429);
    assert.ok(Number(rl3.headers['retry-after']) >= 1);

    // Circuit Breaker (2 failures -> OPEN 503 -> wait 180ms -> recover CLOSED 200)
    failUpstream = true;
    assert.equal((await call('/cb')).status, 500);
    assert.equal((await call('/cb')).status, 500);
    const tripped = await call('/cb');
    assert.equal(tripped.status, 503);
    assert.equal(tripped.headers['x-xgrok-circuit-breaker'], 'open');
    failUpstream = false;
    await new Promise((r) => setTimeout(r, 180));
    assert.equal((await call('/cb')).status, 200);

    // Redirect + Custom Response
    const redir = await call('/old/docs');
    assert.equal(redir.status, 301);
    assert.equal(redir.headers.location, '/new/docs');

    const mockRes = await call('/mock');
    assert.equal(mockRes.status, 201);
    assert.equal(mockRes.text, '{"mock":true}');

    // URL Rewrite + Request/Response Header Manipulation + Brotli & Gzip Compression
    const rBr = await call('/v1/items', {
      headers: { 'Accept-Encoding': 'br', 'X-Drop-Me': 'bye' },
    });
    assert.equal(rBr.status, 200);
    assert.equal(rBr.headers['content-encoding'], 'br');
    assert.equal(rBr.headers['x-edge'], 'xgrok');
    assert.equal(rBr.headers['x-secret-leak'], undefined);
    const decodedBr = JSON.parse(zlib.brotliDecompressSync(rBr.rawBody).toString('utf8'));
    assert.equal(decodedBr.path, '/v2/items');
    assert.equal(decodedBr.reqHeaders['x-injected'], 'client-127.0.0.1');
    assert.equal(decodedBr.reqHeaders['x-drop-me'], undefined);

    const rGz = await call('/v1/items', { headers: { 'Accept-Encoding': 'gzip' } });
    assert.equal(rGz.headers['content-encoding'], 'gzip');
    assert.equal(JSON.parse(zlib.gunzipSync(rGz.rawBody).toString('utf8')).path, '/v2/items');
  } finally {
    await agent.close();
    await new Promise((r) => backend.close(() => r()));
  }
});

// ---------------------------------------------------------------------------
// 6. Local Agent Inspector (:4040): REST API, Replay, Modify-and-Replay, Live WS & Hot Policy
// ---------------------------------------------------------------------------

test('Inspector :4040 API: metrics, dynamic tunnels, Replay, Edit-Replay, Live WS & Policy Hot-Reload', async () => {
  const seenPayloads = [];
  const backend = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const txt = Buffer.concat(chunks).toString('utf8');
      seenPayloads.push({ method: req.method, url: req.url, body: txt });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: txt, url: req.url }));
    });
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const bPort = backend.address().port;

  const agent = new XgrokAgent({ standalone: true, webAddr: '127.0.0.1:0' });
  try {
    await agent.start([{ name: 'insp_app', proto: 'http', addr: String(bPort), domain: 'insp.xgrok.local' }]);
    const edgePort = agent.embeddedServer.addresses().httpPort;
    const inspPort = agent.inspector.address().port;

    // Connect live WebSocket to /api/ws
    const wsEvents = [];
    const ws = new WebSocket(`ws://127.0.0.1:${inspPort}/api/ws`);
    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = reject;
    });
    ws.onmessage = (ev) => wsEvents.push(JSON.parse(ev.data));

    // Fire 1 traffic request through Edge
    const r1 = await rawHttpReq({
      port: edgePort,
      method: 'POST',
      path: '/hook/order',
      hostHeader: 'insp.xgrok.local',
      headers: { 'Content-Type': 'application/json' },
      body: '{"order":101}',
    });
    assert.equal(r1.status, 200);
    await new Promise((r) => setTimeout(r, 80));

    // Verify WS live event pushed
    assert.ok(wsEvents.some((e) => e.type === 'http_request' && e.data.path === '/hook/order'));

    // Verify GET /api/tunnels metrics structure
    const tunList = JSON.parse((await rawHttpReq({ port: inspPort, path: '/api/tunnels' })).text);
    assert.equal(tunList.tunnels.length, 1);
    assert.equal(tunList.tunnels[0].metrics.http.count, 1);
    assert.ok('p50' in tunList.tunnels[0].metrics.http && 'rate1' in tunList.tunnels[0].metrics.http);

    // Verify GET /api/requests/http & detail
    const reqs = JSON.parse((await rawHttpReq({ port: inspPort, path: '/api/requests/http' })).text);
    assert.equal(reqs.requests.length, 1);
    const origId = reqs.requests[0].id;
    const detail = JSON.parse((await rawHttpReq({ port: inspPort, path: `/api/requests/http/${origId}` })).text);
    assert.equal(detail.request.body_text, '{"order":101}');
    assert.ok(detail.curl.includes('curl -X POST'));

    // Verify 1-Click Replay
    const rep1 = await rawHttpReq({
      port: inspPort,
      method: 'POST',
      path: '/api/requests/http',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: origId }),
    });
    assert.equal(rep1.status, 201);
    assert.equal(JSON.parse(rep1.text).replayed_from, origId);

    // Verify Modify-and-Replay
    const rep2 = await rawHttpReq({
      port: inspPort,
      method: 'POST',
      path: '/api/requests/http',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: origId,
        overrides: { path: '/hook/order-v2', body: '{"order":202}' },
      }),
    });
    assert.equal(rep2.status, 201);
    assert.equal(seenPayloads.length, 3);
    assert.equal(seenPayloads[2].url, '/hook/order-v2');
    assert.equal(seenPayloads[2].body, '{"order":202}');

    // Verify Live Policy Hot-Reload via PUT /api/policy
    const putPol = await rawHttpReq({
      port: inspPort,
      method: 'PUT',
      path: '/api/policy?tunnel=insp_app',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        policy: {
          on_http_response: [
            { actions: [{ type: 'add-headers', config: { headers: { 'x-hot-policy': 'live-ok' } } }] },
          ],
        },
      }),
    });
    assert.equal(putPol.status, 200);
    const rAfterPol = await rawHttpReq({ port: edgePort, path: '/check', hostHeader: 'insp.xgrok.local' });
    assert.equal(rAfterPol.headers['x-hot-policy'], 'live-ok');

    // Dynamic Tunnel Create & Delete via /api/tunnels
    const createRes = await rawHttpReq({
      port: inspPort,
      method: 'POST',
      path: '/api/tunnels',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'dyn2', proto: 'http', addr: String(bPort), domain: 'dyn2.xgrok.local' }),
    });
    assert.equal(createRes.status, 201);
    assert.equal((await rawHttpReq({ port: edgePort, path: '/ping', hostHeader: 'dyn2.xgrok.local' })).status, 200);

    const delRes = await rawHttpReq({ port: inspPort, method: 'DELETE', path: '/api/tunnels/dyn2' });
    assert.equal(delRes.status, 204);
    assert.equal((await rawHttpReq({ port: edgePort, path: '/ping', hostHeader: 'dyn2.xgrok.local' })).status, 404);

    await new Promise((resolve) => {
      if (ws.readyState === WebSocket.CLOSED) return resolve();
      ws.onclose = () => resolve();
      ws.close();
      setTimeout(resolve, 150).unref();
    });
  } finally {
    await agent.close();
    if (typeof backend.closeAllConnections === 'function') backend.closeAllConnections();
    await new Promise((r) => backend.close(() => r()));
  }
});

// ---------------------------------------------------------------------------
// 7. YAML v2/v3 Config Parser & Edge Admin REST API
// ---------------------------------------------------------------------------

test('YAML v2/v3 Config Parser (examples/xgrok.yml) & Edge Admin API', async () => {
  const samplePath = path.join(__dirname, '..', 'examples', 'xgrok.yml');
  const parsed = normalizeConfig(parseYaml(fs.readFileSync(samplePath, 'utf8')));
  assert.equal(parsed.version, '3');
  assert.equal(parsed.endpoints.length, 6);
  const gw = parsed.endpoints.find((e) => e.name === 'api-gateway');
  assert.equal(gw.poolingEnabled, true);
  assert.ok(Array.isArray(gw.trafficPolicy.on_http_request));
  const tlsEp = parsed.endpoints.find((e) => e.name === 'vault-tls-passthrough');
  assert.equal(tlsEp.proto, 'tls');
  assert.equal(tlsEp.terminateAt, 'upstream');

  // Legacy v2 config check
  const v2 = normalizeConfig(parseYaml('version: "2"\ntunnels:\n  web:\n    proto: http\n    addr: 8080\n    subdomain: demo\n'));
  assert.equal(v2.endpoints.length, 1);
  assert.equal(v2.endpoints[0].subdomain, 'demo');

  // Admin REST API CRUD
  const edge = new XgrokEdgeServer({
    baseDomain: 'admin.local',
    host: '127.0.0.1',
    controlPort: 0,
    httpPort: 0,
    httpsPort: 0,
    adminPort: 0,
    adminToken: 'adm_secret',
  });
  const addrs = await edge.start();
  try {
    assert.equal((await rawHttpReq({ port: addrs.adminPort, path: '/admin/api/status' })).status, 401);
    const st = await rawHttpReq({
      port: addrs.adminPort,
      path: '/admin/api/status',
      headers: { Authorization: 'Bearer adm_secret' },
    });
    assert.equal(st.status, 200);
    assert.equal(JSON.parse(st.text).status, 'online');

    const tok = await rawHttpReq({
      port: addrs.adminPort,
      method: 'POST',
      path: '/admin/api/tokens',
      headers: { Authorization: 'Bearer adm_secret', 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: 'ci-runner' }),
    });
    assert.equal(tok.status, 201);
    assert.ok(JSON.parse(tok.text).token.startsWith('xg_'));

    const dom = await rawHttpReq({
      port: addrs.adminPort,
      method: 'POST',
      path: '/admin/api/domains',
      headers: { Authorization: 'Bearer adm_secret', 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'reserved.admin.local' }),
    });
    assert.equal(dom.status, 201);
  } finally {
    await edge.close();
  }
});


// ---------------------------------------------------------------------------
// 8. v3.1 Hardening: Set-Cookie[], Live SSE Streaming, Native HTTP/2 + gRPC Trailers
// ---------------------------------------------------------------------------

test('v3.1 Streaming: Multi-value Set-Cookie[], Live SSE text/event-stream, Native HTTP/2 + gRPC Trailers', async () => {
  // Backend 1: Multi Set-Cookie + Live SSE server
  const sseBackend = http.createServer((req, res) => {
    if (req.url === '/cookies') {
      res.writeHead(200, {
        'Content-Type': 'text/plain',
        'Set-Cookie': [
          'sid=abc; Expires=Wed, 17 Dec 2026 12:00:00 GMT; HttpOnly',
          'csrf=xyz; Path=/; SameSite=Lax',
        ],
      });
      res.end('cookies-ok');
      return;
    }
    if (req.url === '/sse') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
      });
      res.write('data: chunk1\n\n');
      setTimeout(() => {
        res.write('data: chunk2\n\n');
        res.end();
      }, 60);
      return;
    }
    res.end('ok');
  });
  await new Promise((r) => sseBackend.listen(0, '127.0.0.1', r));

  // Backend 2: Local HTTP/2 (h2c) gRPC server emitting response trailers
  const grpcBackend = http2.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/grpc' });
      res.write(`grpc-echo:${Buffer.concat(chunks).toString('utf8')}`);
      res.addTrailers({ 'grpc-status': '0', 'grpc-message': 'OK' });
      res.end();
    });
  });
  await new Promise((r) => grpcBackend.listen(0, '127.0.0.1', r));

  const agent = new XgrokAgent({ standalone: true, webAddr: false });
  try {
    await agent.start([
      { name: 'sse_app', proto: 'https', addr: String(sseBackend.address().port), domain: 'sse.xgrok.local' },
      {
        name: 'grpc_app',
        proto: 'https',
        addr: `h2c://127.0.0.1:${grpcBackend.address().port}`,
        domain: 'grpc.xgrok.local',
        upstreamProtocol: 'http2',
        trafficPolicy: {
          on_http_response: [{ actions: [{ type: 'add-headers', config: { headers: { 'x-grpc-edge': 'h2' } } }] }],
        },
      },
    ]);
    const httpsPort = agent.embeddedServer.addresses().httpsPort;

    // 8A. Multi-value Set-Cookie[] preserved intact (not mangled by comma join)
    const rCookie = await rawHttpReq({
      port: httpsPort,
      isHttps: true,
      path: '/cookies',
      hostHeader: 'sse.xgrok.local',
    });
    assert.equal(rCookie.status, 200);
    assert.ok(Array.isArray(rCookie.headers['set-cookie']));
    assert.equal(rCookie.headers['set-cookie'].length, 2);
    assert.ok(rCookie.headers['set-cookie'][0].includes('Expires=Wed, 17 Dec 2026'));

    // 8B. Live SSE streaming: chunk 1 arrives BEFORE chunk 2 finishes!
    const sseTimes = [];
    const sseChunks = [];
    await new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: '127.0.0.1',
          port: httpsPort,
          path: '/sse',
          servername: 'sse.xgrok.local',
          headers: { Host: 'sse.xgrok.local' },
          rejectUnauthorized: false,
          agent: false,
        },
        (res) => {
          res.on('data', (c) => {
            sseTimes.push(Date.now());
            sseChunks.push(c.toString('utf8'));
          });
          res.on('end', resolve);
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.ok(sseChunks.join('').includes('data: chunk1'));
    assert.ok(sseChunks.join('').includes('data: chunk2'));
    assert.ok(sseTimes.length >= 2 && sseTimes[sseTimes.length - 1] - sseTimes[0] >= 30, 'SSE should stream chunks incrementally, not buffer until EOF');

    // 8C. Native HTTP/2 (ALPN 'h2') + gRPC Trailers end-to-end through Unified :443 Edge + Policy!
    const h2Client = http2.connect(`https://grpc.xgrok.local:${httpsPort}`, {
      createConnection: () =>
        tls.connect({
          host: '127.0.0.1',
          port: httpsPort,
          servername: 'grpc.xgrok.local',
          ALPNProtocols: ['h2'],
          rejectUnauthorized: false,
        }),
    });
    const grpcRes = await new Promise((resolve, reject) => {
      const req = h2Client.request({
        ':method': 'POST',
        ':path': '/demo.Greeter/SayHello',
        ':authority': 'grpc.xgrok.local',
        'content-type': 'application/grpc',
        te: 'trailers',
      });
      let resHeaders = null;
      let resTrailers = null;
      const chunks = [];
      req.on('response', (h) => (resHeaders = h));
      req.on('data', (c) => chunks.push(c));
      req.on('trailers', (t) => (resTrailers = t));
      req.on('end', () => resolve({ headers: resHeaders, trailers: resTrailers, body: Buffer.concat(chunks).toString('utf8') }));
      req.on('error', reject);
      req.end('hello-grpc');
    });
    h2Client.close();
    assert.equal(grpcRes.headers[':status'], 200);
    assert.equal(grpcRes.headers['x-grpc-edge'], 'h2');
    assert.equal(grpcRes.body, 'grpc-echo:hello-grpc');
    assert.equal(grpcRes.trailers['grpc-status'], '0');
    assert.equal(grpcRes.trailers['grpc-message'], 'OK');
  } finally {
    await agent.close();
    sseBackend.closeAllConnections();
    await new Promise((r) => sseBackend.close(() => r()));
    await new Promise((r) => grpcBackend.close(() => r()));
  }
});

// ---------------------------------------------------------------------------
// 9. v3.1 Security Hardening: DNS Rebinding Guard, OAuth Open-Redirect & Builtin Passcode, Wildcard Reserve
// ---------------------------------------------------------------------------

test('v3.1 Security: DNS Rebinding Guard, OAuth Open-Redirect/Passcode Login & Wildcard Reserved Domain', async () => {
  const backend = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ user: req.headers['x-xgrok-auth-email'] || null }));
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));

  const edge = new XgrokEdgeServer({
    baseDomain: 'sec.local',
    host: '127.0.0.1',
    controlPort: 0,
    httpPort: 0,
    httpsPort: 0,
    adminPort: 0,
    requireAuth: true,
    adminToken: 'super_admin_tok',
  });
  const addrs = await edge.start();
  const tokA = edge.store.createToken('ownerA');
  const tokB = edge.store.createToken('ownerB');
  edge.store.reserveDomain('*.corp.sec.local', tokA.id);

  const agentA = new XgrokAgent({
    serverAddr: `127.0.0.1:${addrs.controlPort}`,
    authtoken: tokA.token,
    webAddr: '127.0.0.1:0',
  });
  const agentB = new XgrokAgent({
    serverAddr: `127.0.0.1:${addrs.controlPort}`,
    authtoken: tokB.token,
    webAddr: false,
  });

  try {
    await agentA.start([
      {
        name: 'gated',
        proto: 'http',
        addr: String(backend.address().port),
        domain: 'app.corp.sec.local',
        trafficPolicy: {
          on_http_request: [
            {
              actions: [
                {
                  type: 'oauth',
                  config: {
                    provider: 'builtin',
                    passcode: 'pin9999',
                    allow_domains: ['myteam.io'],
                  },
                },
              ],
            },
          ],
        },
      },
    ]);

    // 9A. Token B blocked from hijacking subdomain under Token A's reserved wildcard `*.corp.sec.local`
    await agentB.start([]);
    await assert.rejects(
      () => agentB.startTunnel({ name: 'hijack', proto: 'http', addr: '80', domain: 'evil.corp.sec.local' }),
      /reserved by another token/i
    );

    // 9B. DNS Rebinding blocked on :4040 Inspector & :4050 Admin
    const inspPort = agentA.inspector.address().port;
    const rebind4040 = await rawHttpReq({ port: inspPort, path: '/api/tunnels', hostHeader: 'evil.attacker.com:4040' });
    assert.equal(rebind4040.status, 403);
    const rebind4050 = await rawHttpReq({ port: addrs.adminPort, path: '/admin/api/status', hostHeader: 'evil.attacker.com:4050' });
    assert.equal(rebind4050.status, 403);
    // Admin dashboard `/` also requires adminToken now!
    const admDashUnauth = await rawHttpReq({ port: addrs.adminPort, path: '/' });
    assert.equal(admDashUnauth.status, 401);

    // 9C. Builtin OAuth Passcode Login Form + Open-Redirect `//evil.com` Neutralized
    const rUnauth = await rawHttpReq({ port: addrs.httpPort, path: '/secret', hostHeader: 'app.corp.sec.local' });
    assert.equal(rUnauth.status, 302);
    assert.ok(rUnauth.headers.location.startsWith('/_xgrok/oauth/login'));

    const rLoginPage = await rawHttpReq({ port: addrs.httpPort, path: rUnauth.headers.location, hostHeader: 'app.corp.sec.local' });
    assert.equal(rLoginPage.status, 200);
    assert.ok(rLoginPage.text.includes('xgrok Access Gate'));

    // Submit login with malicious protocol-relative `next=//evil.com/phish` -> must clamp redirect to `/`!
    const rPostLogin = await rawHttpReq({
      port: addrs.httpPort,
      method: 'POST',
      path: '/_xgrok/oauth/login',
      hostHeader: 'app.corp.sec.local',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'email=me%40myteam.io&passcode=pin9999&next=%2F%2Fevil.com%2Fphish',
    });
    assert.equal(rPostLogin.status, 302);
    assert.equal(rPostLogin.headers.location, '/');
    const authCookie = String(rPostLogin.headers['set-cookie'][0]).split(';')[0];

    const rAuthed = await rawHttpReq({
      port: addrs.httpPort,
      path: '/secret',
      hostHeader: 'app.corp.sec.local',
      headers: { Cookie: authCookie },
    });
    assert.equal(rAuthed.status, 200);
    assert.equal(JSON.parse(rAuthed.text).user, 'me@myteam.io');
  } finally {
    await agentA.close();
    await agentB.close();
    await edge.close();
    backend.closeAllConnections();
    await new Promise((r) => backend.close(() => r()));
  }
});

// ---------------------------------------------------------------------------
// 10. v3.1 Third-Party Integrations: JWKS Key Rotation, 26 Webhooks (Shopify/Svix/Telegram/SendGrid/Zoom),
//     Cloud Sinks (Datadog + AWS S3 SigV4), & CEL Comprehension Macros / GeoIP
// ---------------------------------------------------------------------------

test('v3.1 Integrations: JWKS Key Rotation, Shopify/Svix/Telegram/SendGrid/Zoom Webhooks, Datadog/S3 Sinks & CEL Macros', async () => {
  // 10A. CEL Comprehension Macros & Geo/Private IP
  assert.equal(isPrivateIp('10.0.0.5'), true);
  assert.equal(isPrivateIp('8.8.8.8'), false);
  const geo = resolveIpGeoAndTags('14.161.10.2', { VN: ['14.160.0.0/11'] });
  assert.equal(geo.countryCode, 'VN');
  assert.ok(geo.tags.includes('VN'));
  assert.equal(evaluateCel("roles.all(r, r.startsWith('dev_'))", { roles: ['dev_a', 'dev_b'] }), true);
  assert.equal(evaluateCel("roles.exists(r, r == 'admin')", { roles: ['user', 'admin'] }), true);
  assert.equal(evaluateCel("nums.filter(n, n > 5).size() == 2", { nums: [1, 6, 9, 2] }), true);

  // 10B. Mock OIDC + JWKS Server with live key rotation (k1 -> k2)
  const kp1 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kp2 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk1 = { ...kp1.publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig', alg: 'RS256' };
  const jwk2 = { ...kp2.publicKey.export({ format: 'jwk' }), kid: 'k2', use: 'sig', alg: 'RS256' };
  let activeJwks = [jwk1];

  const oidcSrv = http.createServer((req, res) => {
    const port = oidcSrv.address().port;
    if (req.url === '/.well-known/openid-configuration') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jwks_uri: `http://127.0.0.1:${port}/jwks.json` }));
      return;
    }
    if (req.url === '/jwks.json') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=300' });
      res.end(JSON.stringify({ keys: activeJwks }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => oidcSrv.listen(0, '127.0.0.1', r));
  const oidcPort = oidcSrv.address().port;

  // 10C. Mock Datadog & AWS S3 Receiver Server
  const ddReceived = [];
  const s3Received = [];
  const sinkSrv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (req.url === '/dd-intake') {
        ddReceived.push({ apiKey: req.headers['dd-api-key'], body: JSON.parse(text) });
      } else if (req.method === 'PUT' && req.url.startsWith('/my-bucket/')) {
        s3Received.push({ auth: req.headers['authorization'], url: req.url, body: text });
      }
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sinkSrv.listen(0, '127.0.0.1', r));
  const sinkPort = sinkSrv.address().port;

  const backend = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, sub: req.headers['x-xgrok-jwt-sub'] || null }));
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));

  // Keys for SendGrid ECDSA P-256 webhook
  const sgKp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const sgPubPem = sgKp.publicKey.export({ type: 'spki', format: 'pem' });
  const svixRawKey = crypto.randomBytes(24);
  const svixSecret = `whsec_${svixRawKey.toString('base64')}`;

  const agent = new XgrokAgent({ standalone: true, webAddr: false });
  const sinks = new EventSinkManager(
    [
      { type: 'datadog', url: `http://127.0.0.1:${sinkPort}/dd-intake`, api_key: 'dd_test_key' },
      {
        type: 's3',
        endpoint: `http://127.0.0.1:${sinkPort}`,
        bucket: 'my-bucket',
        region: 'us-east-1',
        access_key_id: 'AKIAEXAMPLE',
        secret_access_key: 'SECRETEXAMPLE',
      },
    ],
    { flushIntervalMs: 0 }
  );

  try {
    await agent.start([
      {
        name: 'thirdparty',
        proto: 'http',
        addr: String(backend.address().port),
        domain: 'tp.xgrok.local',
        trafficPolicy: {
          on_http_request: [
            {
              expressions: ["req.path == '/oidc'"],
              actions: [{ type: 'jwt-validation', config: { oidc_issuer: `http://127.0.0.1:${oidcPort}`, allow_http_jwks: true } }],
            },
            {
              expressions: ["req.path == '/wh/shopify'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'shopify', secret: 'shop_sec' } }],
            },
            {
              expressions: ["req.path == '/wh/svix'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'svix', secret: svixSecret } }],
            },
            {
              expressions: ["req.path == '/wh/telegram'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'telegram', secret: 'tg_tok_42' } }],
            },
            {
              expressions: ["req.path == '/wh/sendgrid'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'sendgrid', public_key: sgPubPem } }],
            },
            {
              expressions: ["req.path == '/wh/zoom'"],
              actions: [{ type: 'verify-webhook', config: { provider: 'zoom', secret: 'zoom_sec' } }],
            },
          ],
        },
      },
    ]);
    // Speed up JWKS refresh cooldown for rotation test
    agent.embeddedServer.policyEngine.jwksCache.minRefreshCooldownMs = 0;
    const edgePort = agent.embeddedServer.addresses().httpPort;
    const call = (p, opts = {}) => rawHttpReq({ port: edgePort, path: p, hostHeader: 'tp.xgrok.local', ...opts });

    const signRsaKid = (kid, privKey, sub) => {
      const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid })).toString('base64url');
      const pl = Buffer.from(JSON.stringify({ sub, exp: Math.floor(Date.now() / 1000) + 60 })).toString('base64url');
      const sig = crypto.sign('sha256', Buffer.from(`${h}.${pl}`, 'ascii'), privKey).toString('base64url');
      return `${h}.${pl}.${sig}`;
    };

    // OIDC Discovery + JWKS k1
    const t1 = signRsaKid('k1', kp1.privateKey, 'user_k1');
    const rJwt1 = await call('/oidc', { headers: { Authorization: `Bearer ${t1}` } });
    assert.equal(rJwt1.status, 200);
    assert.equal(JSON.parse(rJwt1.text).sub, 'user_k1');

    // Rotate JWKS to k2 -> automatic refetch on unknown kid!
    activeJwks = [jwk2];
    const t2 = signRsaKid('k2', kp2.privateKey, 'user_k2');
    const rJwt2 = await call('/oidc', { headers: { Authorization: `Bearer ${t2}` } });
    assert.equal(rJwt2.status, 200);
    assert.equal(JSON.parse(rJwt2.text).sub, 'user_k2');

    // Shopify (Base64 HMAC-SHA256)
    const shopBody = '{"order_id":77}';
    const shopSig = crypto.createHmac('sha256', 'shop_sec').update(shopBody).digest('base64');
    assert.equal((await call('/wh/shopify', { method: 'POST', body: shopBody, headers: { 'X-Shopify-Hmac-Sha256': shopSig } })).status, 200);

    // Svix / Clerk (multi-sig + whsec_ base64 secret)
    const svixId = 'msg_123';
    const svixTs = String(Math.floor(Date.now() / 1000));
    const svixBody = '{"type":"user.created"}';
    const svixSig = crypto.createHmac('sha256', svixRawKey).update(`${svixId}.${svixTs}.${svixBody}`).digest('base64');
    assert.equal(
      (await call('/wh/svix', {
        method: 'POST',
        body: svixBody,
        headers: { 'svix-id': svixId, 'svix-timestamp': svixTs, 'svix-signature': `v1,deadbeef v1,${svixSig}` },
      })).status,
      200
    );

    // Telegram
    assert.equal((await call('/wh/telegram', { method: 'POST', body: '{}', headers: { 'X-Telegram-Bot-Api-Secret-Token': 'tg_tok_42' } })).status, 200);
    assert.equal((await call('/wh/telegram', { method: 'POST', body: '{}', headers: { 'X-Telegram-Bot-Api-Secret-Token': 'wrong' } })).status, 401);

    // SendGrid ECDSA P-256
    const sgTs = String(Math.floor(Date.now() / 1000));
    const sgBody = '[{"event":"delivered"}]';
    const sgSig = crypto.sign('sha256', Buffer.from(`${sgTs}${sgBody}`, 'utf8'), sgKp.privateKey).toString('base64');
    assert.equal(
      (await call('/wh/sendgrid', {
        method: 'POST',
        body: sgBody,
        headers: { 'X-Twilio-Email-Event-Webhook-Timestamp': sgTs, 'X-Twilio-Email-Event-Webhook-Signature': sgSig },
      })).status,
      200
    );

    // Zoom automatic CRC challenge handshake (`endpoint.url_validation`)
    const zoomChallenge = await call('/wh/zoom', {
      method: 'POST',
      body: JSON.stringify({ event: 'endpoint.url_validation', payload: { plainToken: 'abc123' } }),
      headers: { 'Content-Type': 'application/json' },
    });
    assert.equal(zoomChallenge.status, 200);
    const zJson = JSON.parse(zoomChallenge.text);
    assert.equal(zJson.plainToken, 'abc123');
    assert.equal(zJson.encryptedToken, crypto.createHmac('sha256', 'zoom_sec').update('abc123').digest('hex'));

    // Event Sinks: Datadog & AWS S3 SigV4 delivery
    sinks.emitEvent('tunnel_open', { endpoint: 'https://tp.xgrok.local' });
    await sinks.flush();
    assert.equal(ddReceived.length, 1);
    assert.equal(ddReceived[0].apiKey, 'dd_test_key');
    assert.equal(s3Received.length, 1);
    assert.ok(s3Received[0].auth.startsWith('AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/'));
    assert.ok(s3Received[0].body.includes('tunnel_open'));
  } finally {
    await sinks.close();
    await agent.close();
    backend.closeAllConnections();
    oidcSrv.closeAllConnections();
    sinkSrv.closeAllConnections();
    await Promise.all([
      new Promise((r) => backend.close(() => r())),
      new Promise((r) => oidcSrv.close(() => r())),
      new Promise((r) => sinkSrv.close(() => r())),
    ]);
  }
});

// ---------------------------------------------------------------------------
// 11. Ponytail-Review Security, Scale & Reliability Regression Suite
// ---------------------------------------------------------------------------

test('Ponytail-Review Regressions: OAuth Bypass/Proto, CSWSH/CSRF/XSS, Zip-Bomb, H2/gRPC Replay, mTLS, SSE Leak & XMux Dup-SYN', async () => {
  // 11A. Case-insensitive ::FFFF: IPv4-mapped IPv6 CIDR normalization
  assert.equal(matchCidr('::FFFF:10.1.2.3', '10.0.0.0/8'), true);
  assert.equal(matchCidr('::FFFF:192.168.1.1', '10.0.0.0/8'), false);

  // 11B. XMux duplicate SYN & streamId=0 must NOT clobber an active stream
  {
    const srv = net.createServer();
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    let serverMux;
    let streamCount = 0;
    const ready = new Promise((resolve) => {
      srv.once('connection', (sock) => {
        serverMux = new XMuxSession(sock, { isClient: false, pingIntervalMs: 0 });
        serverMux.on('stream', (st) => {
          streamCount++;
          st.pipe(st);
        });
        resolve();
      });
    });
    const csock = await new Promise((resolve, reject) => {
      const s = net.connect(srv.address().port, '127.0.0.1', () => resolve(s));
      s.once('error', reject);
    });
    await ready;
    const clientMux = new XMuxSession(csock, { isClient: true, pingIntervalMs: 0 });
    try {
      const st1 = clientMux.openStream({ tag: 'legit' }); // streamId = 1
      st1.on('error', () => {});
      // Forge duplicate SYN on streamId=1 and invalid streamId=0 directly on wire
      const { FRAME, FLAG } = require('../src/protocol/xmux');
      clientMux._sendFrame(FRAME.DATA, FLAG.SYN, 1, 2, Buffer.from('{}'));
      clientMux._sendFrame(FRAME.DATA, FLAG.SYN, 0, 2, Buffer.from('{}'));
      const echoed = await new Promise((resolve, reject) => {
        st1.once('data', (d) => resolve(d.toString('utf8')));
        st1.once('error', reject);
        st1.write('still-alive');
      });
      assert.equal(echoed, 'still-alive');
      assert.equal(streamCount, 1, 'Duplicate SYN or streamId=0 must not spawn a second stream');
      st1.end();
    } finally {
      clientMux.close();
      serverMux.close();
      await new Promise((r) => srv.close(() => r()));
    }
  }

  // Backend 1: Zip-Bomb gzip response (5 MiB zeros -> ~5 KiB wire) + long-lived SSE stream + normal echo
  const gzipBomb = zlib.gzipSync(Buffer.alloc(5 * 1024 * 1024));
  let upstreamSseClosed = false;
  const httpBackend = http.createServer((req, res) => {
    if (req.url === '/zipbomb') {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Encoding': 'gzip' });
      res.end(gzipBomb);
      return;
    }
    if (req.url === '/live-sse') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
      res.write('data: hello\n\n');
      const iv = setInterval(() => {
        if (!res.destroyed) res.write('data: tick\n\n');
      }, 40);
      res.on('close', () => {
        clearInterval(iv);
        upstreamSseClosed = true;
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, url: req.url }));
  });
  await new Promise((r) => httpBackend.listen(0, '127.0.0.1', r));

  // Backend 2: HTTP/2 h2c gRPC backend for :4040 Replay verification
  const grpcSeen = [];
  const grpcBackend = http2.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const txt = Buffer.concat(chunks).toString('utf8');
      grpcSeen.push({ path: req.url, body: txt });
      res.writeHead(200, { 'content-type': 'application/grpc' });
      res.write(`h2:${txt}`);
      res.addTrailers({ 'grpc-status': '0' });
      res.end();
    });
  });
  await new Promise((r) => grpcBackend.listen(0, '127.0.0.1', r));

  const edge = new XgrokEdgeServer({
    baseDomain: 'reg.local',
    host: '127.0.0.1',
    controlPort: 0,
    httpPort: 0,
    httpsPort: 0,
    adminPort: 0,
  });
  const addrs = await edge.start();
  const agent = new XgrokAgent({
    serverAddr: `127.0.0.1:${addrs.controlPort}`,
    webAddr: '127.0.0.1:0',
    autoReconnect: false,
  });

  try {
    await agent.start([
      {
        name: 'gate_users',
        proto: 'http',
        addr: String(httpBackend.address().port),
        domain: 'gate.reg.local',
        trafficPolicy: {
          on_http_request: [
            {
              expressions: ["req.path == '/mtls'"],
              actions: [{ type: 'mutual-tls', config: { mutual_tls_certificate_authorities: ['ca'] } }],
            },
            {
              expressions: ["req.path.startsWith('/pass/') || req.path.startsWith('/_xgrok/oauth/')"],
              actions: [
                {
                  type: 'oauth',
                  config: {
                    provider: 'builtin',
                    users: { 'alice@team.dev': 'realpass' },
                  },
                },
              ],
            },
          ],
        },
      },
      {
        name: 'mock_oauth',
        proto: 'http',
        addr: String(httpBackend.address().port),
        domain: 'mock.reg.local',
        trafficPolicy: {
          on_http_request: [
            {
              actions: [{ type: 'oauth', config: { provider: 'mock', mock_code: 'ok123' } }],
            },
          ],
        },
      },
      {
        name: 'stream_app',
        proto: 'http',
        addr: String(httpBackend.address().port),
        domain: 'stream.reg.local',
      },
      {
        name: 'grpc_replay',
        proto: 'https',
        addr: `h2c://127.0.0.1:${grpcBackend.address().port}`,
        domain: 'grpcr.reg.local',
        upstreamProtocol: 'http2',
      },
    ]);

    const inspPort = agent.inspector.address().port;

    // 11C. OAuth builtin passcode bypass via /_xgrok/oauth/callback MUST be blocked (403)
    const bypassRes = await rawHttpReq({
      port: addrs.httpPort,
      path: '/_xgrok/oauth/callback?code=valid_code&email=alice@team.dev',
      hostHeader: 'gate.reg.local',
    });
    assert.equal(bypassRes.status, 403);
    assert.equal(bypassRes.headers['set-cookie'], undefined);

    // 11D. OAuth users Object.prototype lookup (`email=toString`) MUST be blocked (401)
    const protoRes = await rawHttpReq({
      port: addrs.httpPort,
      method: 'POST',
      path: '/_xgrok/oauth/login',
      hostHeader: 'gate.reg.local',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `email=toString&passcode=${encodeURIComponent(String(Object.prototype.toString))}&next=%2F`,
    });
    assert.equal(protoRes.status, 401);

    // 11E. Mock OAuth callback without valid signed CSRF `state` MUST be rejected (400)
    const unsignedCb = await rawHttpReq({
      port: addrs.httpPort,
      path: '/_xgrok/oauth/callback?code=ok123&email=attacker@evil.com',
      hostHeader: 'mock.reg.local',
    });
    assert.equal(unsignedCb.status, 400);

    // 11F. mutual-tls in on_http_request rejects unauthenticated HTTP client (401)
    const mtlsUnauth = await rawHttpReq({
      port: addrs.httpPort,
      path: '/mtls',
      hostHeader: 'gate.reg.local',
    });
    assert.equal(mtlsUnauth.status, 401);

    // 11G. Cross-Origin CSRF & Cross-Origin WebSocket Hijacking blocked (403) on :4040 & :4050
    const csrf4040 = await rawHttpReq({
      port: inspPort,
      method: 'POST',
      path: '/api/tunnels',
      hostHeader: `127.0.0.1:${inspPort}`,
      headers: { Origin: 'https://evil.example', 'Content-Type': 'text/plain' },
      body: JSON.stringify({ name: 'pwn', proto: 'http', addr: 'file:///C:/' }),
    });
    assert.equal(csrf4040.status, 403);

    const noCors4040 = await rawHttpReq({
      port: inspPort,
      method: 'POST',
      path: '/api/tunnels',
      hostHeader: `127.0.0.1:${inspPort}`,
      headers: { 'Sec-Fetch-Mode': 'no-cors' },
      body: JSON.stringify({ name: 'pwn2', proto: 'http', addr: '80' }),
    });
    assert.equal(noCors4040.status, 403);

    const csrf4050 = await rawHttpReq({
      port: addrs.adminPort,
      method: 'POST',
      path: '/admin/api/tokens',
      hostHeader: `127.0.0.1:${addrs.adminPort}`,
      headers: { Origin: 'https://evil.example' },
      body: JSON.stringify({ label: 'pwn' }),
    });
    assert.equal(csrf4050.status, 403);

    // Cross-origin WebSocket Upgrade to /api/ws MUST receive HTTP 403
    const wsCswshStatus = await new Promise((resolve, reject) => {
      const sock = net.connect(inspPort, '127.0.0.1', () => {
        sock.write(
          [
            'GET /api/ws HTTP/1.1',
            `Host: 127.0.0.1:${inspPort}`,
            'Origin: https://evil.example',
            'Upgrade: websocket',
            'Connection: Upgrade',
            `Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}`,
            'Sec-WebSocket-Version: 13',
            '\r\n',
          ].join('\r\n')
        );
      });
      sock.once('data', (d) => {
        sock.destroy();
        resolve(d.toString('ascii').split('\r\n')[0]);
      });
      sock.on('error', reject);
    });
    assert.ok(wsCswshStatus.includes('403 Forbidden'), `Expected 403 on CSWSH, got: ${wsCswshStatus}`);

    // XSS escaping check on :4040 UI and :4050 Admin UI
    const ui4040Html = (await rawHttpReq({ port: inspPort, path: '/', hostHeader: `127.0.0.1:${inspPort}` })).text;
    assert.ok(ui4040Html.includes('&quot;') && ui4040Html.includes('&#39;') && ui4040Html.includes('this.dataset.id'));
    const ui4050Html = (await rawHttpReq({ port: addrs.adminPort, path: '/', hostHeader: `127.0.0.1:${addrs.adminPort}` })).text;
    assert.ok(ui4050Html.includes('function esc(') && ui4050Html.includes('esc(e.name)'));

    // 11H. Zip-Bomb preview guard in :4040 Inspector (5 MiB gzip bomb -> bounded 4 MiB message, no OOM)
    const bombRes = await rawHttpReq({ port: addrs.httpPort, path: '/zipbomb', hostHeader: 'stream.reg.local' });
    assert.equal(bombRes.status, 200);
    const txList = JSON.parse((await rawHttpReq({ port: inspPort, path: '/api/requests/http?tunnel_name=stream_app' })).text);
    const bombTxId = txList.requests[0].id;
    const bombDetail = JSON.parse((await rawHttpReq({ port: inspPort, path: `/api/requests/http/${bombTxId}` })).text);
    assert.ok(bombDetail.response.body_text.includes('4 MiB safety limit'));

    // 11I. HTTP/2 h2c gRPC Capture & Replay via :4040
    const h2Client = http2.connect(`https://grpcr.reg.local:${addrs.httpsPort}`, {
      createConnection: () =>
        tls.connect({
          host: '127.0.0.1',
          port: addrs.httpsPort,
          servername: 'grpcr.reg.local',
          ALPNProtocols: ['h2'],
          rejectUnauthorized: false,
        }),
    });
    await new Promise((resolve, reject) => {
      const req = h2Client.request({
        ':method': 'POST',
        ':path': '/svc.Test/Call',
        ':authority': 'grpcr.reg.local',
        'content-type': 'application/grpc',
      });
      req.resume();
      req.on('end', resolve);
      req.on('error', reject);
      req.end('grpc-v1');
    });
    h2Client.close();
    await new Promise((r) => setTimeout(r, 40));

    const grpcList = JSON.parse((await rawHttpReq({ port: inspPort, path: '/api/requests/http?tunnel_name=grpc_replay' })).text);
    assert.equal(grpcList.requests.length, 1);
    const replayGrpc = await rawHttpReq({
      port: inspPort,
      method: 'POST',
      path: '/api/requests/http',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: grpcList.requests[0].id,
        overrides: { body: 'grpc-replayed-v2' },
      }),
    });
    assert.equal(replayGrpc.status, 201);
    assert.equal(grpcSeen.length, 2);
    assert.equal(grpcSeen[1].body, 'grpc-replayed-v2');

    // 11J. Aborted SSE client immediately tears down upstream SSE & resets Edge activeConns to 0
    await new Promise((resolve, reject) => {
      const req = http.request(
        { hostname: '127.0.0.1', port: addrs.httpPort, path: '/live-sse', headers: { Host: 'stream.reg.local' }, agent: false },
        (res) => {
          res.once('data', () => {
            req.destroy(); // abruptly disconnect mid-SSE stream!
            resolve();
          });
        }
      );
      req.on('error', () => {});
      req.end();
    });
    await new Promise((r) => setTimeout(r, 120));
    const streamPool = edge.httpPools.get('stream.reg.local');
    assert.equal(streamPool.members[0].activeConns, 0, 'activeConns must drop to 0 after aborted SSE');
    assert.equal(upstreamSseClosed, true, 'Upstream SSE backend must be closed when client aborts');
  } finally {
    await agent.close();
    await edge.close();
    httpBackend.closeAllConnections();
    await Promise.all([
      new Promise((r) => httpBackend.close(() => r())),
      new Promise((r) => grpcBackend.close(() => r())),
    ]);
  }
});

// ---------------------------------------------------------------------------
// 12. Gate-1 Regressions: Keep-Alive Poisoning, Upstream-Refused Failover & Relay Regex
// ---------------------------------------------------------------------------

test('Gate-1 Regressions: Keep-Alive after Connection:close GET /sse, Pooling Failover on Upstream ECONNREFUSED, & localhost.run Banner Regex', async () => {
  // 12A. Keep-Alive Socket Poisoning after Connection: close / bodyless GET /sse
  {
    const seenUpHeaders = [];
    const upstream = http.createServer((req, res) => {
      seenUpHeaders.push({
        url: req.url,
        te: req.headers['transfer-encoding'],
        cl: req.headers['content-length'],
        conn: req.headers['connection'],
      });
      if (req.url === '/sse') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
        res.write('data: ping\n\n');
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, url: req.url }));
    });
    await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
    const agent = new XgrokAgent({ standalone: true, webAddr: false });
    try {
      await agent.start([
        { name: 'ka_app', proto: 'http', addr: String(upstream.address().port), domain: 'ka.xgrok.local' },
      ]);
      const edgePort = agent.embeddedServer.addresses().httpPort;

      // Client sends GET /sse with Connection: close
      const sseRes = await rawHttpReq({
        port: edgePort,
        path: '/sse',
        hostHeader: 'ka.xgrok.local',
        headers: { Connection: 'close' },
      });
      assert.equal(sseRes.status, 200);
      assert.ok(sseRes.text.includes('data: ping'));

      // Immediately fire 10 concurrent GET requests reusing Agent's keep-alive httpAgent pool
      const results = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          rawHttpReq({
            port: edgePort,
            path: `/item/${i}`,
            hostHeader: 'ka.xgrok.local',
          })
        )
      );
      for (let i = 0; i < 10; i++) {
        assert.equal(results[i].status, 200, `Request #${i} expected 200, got ${results[i].status}: ${results[i].text}`);
      }
      for (const h of seenUpHeaders) {
        assert.equal(h.te, undefined, `Bodyless GET must not emit Transfer-Encoding (${h.url})`);
        assert.equal(h.cl, undefined, `Bodyless GET must not emit Content-Length (${h.url})`);
      }
    } finally {
      await agent.close();
      if (typeof upstream.closeAllConnections === 'function') upstream.closeAllConnections();
      await new Promise((r) => upstream.close(() => r()));
    }
  }

  // 12B. Pooling Failover (GET/POST/DELETE with body), Spoofed 502 Header Guard, forward-internal Pool Failover & H2 DELETE Body
  {
    let spoofHits = 0;
    const srv1 = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.url === '/spoof-502') {
          spoofHits++;
          res.writeHead(502, { 'x-xgrok-upstream-error': '1' });
          res.end('app-502-w1');
          return;
        }
        res.writeHead(200);
        res.end(`worker-1:${req.method}:${Buffer.concat(chunks).toString('utf8')}`);
      });
    });
    const srv2 = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.url === '/spoof-502') {
          spoofHits++;
          res.writeHead(502, { 'x-xgrok-upstream-error': '1' });
          res.end('app-502-w2');
          return;
        }
        res.writeHead(200);
        res.end(`worker-2:${req.method}:${Buffer.concat(chunks).toString('utf8')}`);
      });
    });
    const intSrv1 = http.createServer((req, res) => {
      res.writeHead(200);
      res.end('int-1');
    });
    const intSrv2 = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        res.writeHead(200);
        res.end(`int-2:${req.method}:${Buffer.concat(chunks).toString('utf8')}`);
      });
    });
    await Promise.all([
      new Promise((r) => srv1.listen(0, '127.0.0.1', r)),
      new Promise((r) => srv2.listen(0, '127.0.0.1', r)),
      new Promise((r) => intSrv1.listen(0, '127.0.0.1', r)),
      new Promise((r) => intSrv2.listen(0, '127.0.0.1', r)),
    ]);

    const edge = new XgrokEdgeServer({
      baseDomain: 'failover.local',
      host: '127.0.0.1',
      controlPort: 0,
      httpPort: 0,
      httpsPort: 0,
      adminPort: null,
    });
    const addrs = await edge.start();
    const agent1 = new XgrokAgent({ serverAddr: `127.0.0.1:${addrs.controlPort}`, webAddr: false, autoReconnect: false });
    const agent2 = new XgrokAgent({ serverAddr: `127.0.0.1:${addrs.controlPort}`, webAddr: false, autoReconnect: false });

    try {
      await agent1.start([
        { name: 'w1', proto: 'http', addr: String(srv1.address().port), domain: 'app.failover.local', poolingEnabled: true },
        {
          name: 'gw_single',
          proto: 'http',
          addr: String(srv2.address().port),
          domain: 'gw.failover.local',
          trafficPolicy: {
            on_http_request: [
              {
                expressions: ["req.path.startsWith('/int/')"],
                actions: [{ type: 'forward-internal', config: { url: 'https://svc.internal' } }],
              },
            ],
          },
        },
        { name: 'int1', proto: 'http', addr: String(intSrv1.address().port), domain: 'svc.internal', internal: true, poolingEnabled: true },
      ]);
      await agent2.start([
        { name: 'w2', proto: 'http', addr: String(srv2.address().port), domain: 'app.failover.local', poolingEnabled: true },
        { name: 'int2', proto: 'http', addr: String(intSrv2.address().port), domain: 'svc.internal', internal: true, poolingEnabled: true },
      ]);

      // Spoofed HTTP 502 with x-xgrok-upstream-error: 1 MUST NOT trigger retry / double-POST
      const spoofRes = await rawHttpReq({
        port: addrs.httpPort,
        method: 'POST',
        path: '/spoof-502',
        hostHeader: 'app.failover.local',
        body: 'charge-once',
      });
      assert.equal(spoofRes.status, 502);
      assert.equal(spoofHits, 1, 'Upstream spoofed 502 header must never cause double-POST retry');
      assert.equal(spoofRes.headers['x-xgrok-upstream-error'], '1');

      // Close srv1 & intSrv1 while agent1 stays connected -> ECONNREFUSED on Worker #1 and Internal #1
      if (typeof srv1.closeAllConnections === 'function') srv1.closeAllConnections();
      if (typeof intSrv1.closeAllConnections === 'function') intSrv1.closeAllConnections();
      await Promise.all([
        new Promise((r) => srv1.close(() => r())),
        new Promise((r) => intSrv1.close(() => r())),
      ]);

      // Subsequent GET, POST, and DELETE-with-body requests must failover to Worker #2 with intact body
      for (let i = 0; i < 6; i++) {
        const g = await rawHttpReq({ port: addrs.httpPort, path: `/g/${i}`, hostHeader: 'app.failover.local' });
        assert.equal(g.status, 200, `Expected 200 on failover GET #${i}, got ${g.status}: ${g.text}`);
        assert.equal(g.text, 'worker-2:GET:');
      }
      const p = await rawHttpReq({
        port: addrs.httpPort,
        method: 'POST',
        path: '/p/1',
        hostHeader: 'app.failover.local',
        body: 'payload',
      });
      assert.equal(p.status, 200);
      assert.equal(p.text, 'worker-2:POST:payload');

      const delBody = await rawHttpReq({
        port: addrs.httpPort,
        method: 'DELETE',
        path: '/items',
        hostHeader: 'app.failover.local',
        headers: { 'Content-Type': 'application/json' },
        body: '{"ids":[9]}',
      });
      assert.equal(delBody.status, 200);
      assert.equal(delBody.text, 'worker-2:DELETE:{"ids":[9]}');

      // forward-internal from single-member outer gateway -> 2-member .internal pool must buffer & failover POST
      const intPost = await rawHttpReq({
        port: addrs.httpPort,
        method: 'POST',
        path: '/int/verify',
        hostHeader: 'gw.failover.local',
        body: 'token-xyz',
      });
      assert.equal(intPost.status, 200);
      assert.equal(intPost.text, 'int-2:POST:token-xyz');

      // HTTP/2 DELETE with streamed body and NO Content-Length must NOT be dropped by isBodyless
      const h2Client = http2.connect(`https://app.failover.local:${addrs.httpsPort}`, {
        createConnection: () =>
          tls.connect({
            host: '127.0.0.1',
            port: addrs.httpsPort,
            servername: 'app.failover.local',
            ALPNProtocols: ['h2'],
            rejectUnauthorized: false,
          }),
      });
      const h2DelText = await new Promise((resolve, reject) => {
        const req = h2Client.request(
          {
            ':method': 'DELETE',
            ':path': '/h2-del',
            ':authority': 'app.failover.local',
          },
          { endStream: false }
        );
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', reject);
        req.end('h2-delete-body');
      });
      h2Client.close();
      assert.equal(h2DelText, 'worker-2:DELETE:h2-delete-body');

      // When ALL upstreams are down, 502 has no internal header leaked
      if (typeof srv2.closeAllConnections === 'function') srv2.closeAllConnections();
      if (typeof intSrv2.closeAllConnections === 'function') intSrv2.closeAllConnections();
      await Promise.all([
        new Promise((r) => srv2.close(() => r())),
        new Promise((r) => intSrv2.close(() => r())),
      ]);
      const allDown = await rawHttpReq({ port: addrs.httpPort, path: '/down', hostHeader: 'app.failover.local' });
      assert.equal(allDown.status, 502);
      assert.equal(allDown.headers['x-xgrok-upstream-error'], undefined);
    } finally {
      await agent1.close();
      await agent2.close();
      await edge.close();
      for (const s of [srv1, srv2, intSrv1, intSrv2]) {
        if (s.listening) {
          if (typeof s.closeAllConnections === 'function') s.closeAllConnections();
          await new Promise((r) => s.close(() => r()));
        }
      }
    }
  }

  // 12C. PublicRelayAdapter localhost.run banner regex ignores admin.localhost.run
  {
    const pattern = URL_PATTERNS['localhost.run'];
    assert.equal('Welcome! Docs: https://admin.localhost.run/docs'.match(pattern), null);
    const match = 'Docs: https://admin.localhost.run\nReady: https://abc123.lhr.life\n'.match(pattern);
    assert.ok(match);
    assert.equal(match[1], 'https://abc123.lhr.life');
    const relay = new PublicRelayAdapter({ provider: 'localhost.run', localPort: 8080 });
    assert.equal(relay.provider, 'localhost.run');
  }
});

// ---------------------------------------------------------------------------
// 13. Phase 2 Regressions: TCP Low-Latency NoDelay, XMux Backpressure Burst,
//     on_tcp_connect `rate` + CLI flags, bindKey Admin API & multi-label lhr.life
// ---------------------------------------------------------------------------

test('Phase 2 Regressions: XMux 25-stream burst backpressure, TCP on_tcp_connect rate-limit & multi-label localhost.run', async () => {
  // 13A. 25 concurrent TCP streams blasting 600 KiB (> 512 KiB XMux window) each with SHA-256 verification + activeConns cleanup
  const echoTcp = net.createServer((sock) => {
    sock.setNoDelay(true);
    sock.on('error', () => {});
    sock.pipe(sock);
  });
  await new Promise((r) => echoTcp.listen(0, '127.0.0.1', r));
  const echoPort = echoTcp.address().port;

  const edge = new XgrokEdgeServer({
    baseDomain: 'burst.local',
    host: '127.0.0.1',
    controlPort: 0,
    httpPort: 0,
    httpsPort: 0,
    adminPort: 0,
    tcpPortRange: [31000, 31999],
  });
  const addrs = await edge.start();

  const agent = new XgrokAgent({
    serverAddr: `127.0.0.1:${addrs.controlPort}`,
    webAddr: false,
  });

  try {
    const [tun] = await Promise.all([
      agent.start([
        {
          name: 'mc_burst',
          proto: 'tcp',
          addr: `127.0.0.1:${echoPort}`,
          trafficPolicy: {
            on_tcp_connect: [
              {
                actions: [
                  { type: 'restrict-ips', config: { allow: ['127.0.0.0/8', '::1/128'] } },
                  { type: 'rate-limit', config: { capacity: 28, rate: '30s' } },
                ],
              },
            ],
          },
        },
      ]),
    ]);
    assert.ok(tun);

    // Check /admin/api/endpoints exposes bindKey and activeConns === 0
    const epRes = await rawHttpReq({ port: addrs.adminPort, path: '/admin/api/endpoints' });
    assert.equal(epRes.status, 200);
    const endpoints = JSON.parse(epRes.text).endpoints;
    assert.equal(endpoints.length, 1);
    const tcpPort = Number(endpoints[0].bindKey);
    assert.ok(tcpPort > 0, 'bindKey must be exposed on /admin/api/endpoints');
    assert.equal(endpoints[0].activeConns, 0);

    // Blast 25 simultaneous streams x 600 KiB (15 MiB total bidirectional = 30 MiB echoed through 1 XMux TLS session)
    const runOneStream = (idx) =>
      new Promise((resolve, reject) => {
        const payload = crypto.randomBytes(600 * 1024);
        const expectedHash = crypto.createHash('sha256').update(payload).digest('hex');
        const sock = net.connect({ host: '127.0.0.1', port: tcpPort });
        sock.setNoDelay(true);
        const rx = [];
        let rxBytes = 0;
        const timer = setTimeout(() => {
          sock.destroy();
          reject(new Error(`Stream ${idx} timed out (got ${rxBytes}/${payload.length})`));
        }, 15000);
        timer.unref();

        sock.on('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });
        sock.on('data', (c) => {
          rx.push(c);
          rxBytes += c.length;
          if (rxBytes >= payload.length) {
            clearTimeout(timer);
            const gotHash = crypto.createHash('sha256').update(Buffer.concat(rx, rxBytes)).digest('hex');
            sock.end();
            if (gotHash !== expectedHash) reject(new Error(`SHA-256 mismatch on stream ${idx}`));
            else resolve(rxBytes);
          }
        });
        sock.on('connect', () => {
          sock.write(payload);
        });
      });

    const results = await Promise.all(Array.from({ length: 25 }, (_, i) => runOneStream(i)));
    assert.equal(results.length, 25);

    // Wait briefly for close propagation and assert activeConns === 0 (zero leaked connections!)
    let activeAfter = -1;
    for (let i = 0; i < 40; i++) {
      const r = await rawHttpReq({ port: addrs.adminPort, path: '/admin/api/endpoints' });
      activeAfter = JSON.parse(r.text).endpoints[0].activeConns;
      if (activeAfter === 0) break;
      await new Promise((r2) => setTimeout(r2, 25));
    }
    assert.equal(activeAfter, 0, 'All 25 TCP streams must release activeConns back to 0');

    // 13B. `on_tcp_connect` rate-limit with `cfg.rate` blocks burst connections beyond capacity=28
    let blocked = 0;
    for (let i = 0; i < 10; i++) {
      const ok = await new Promise((resolve) => {
        const s = net.connect({ host: '127.0.0.1', port: tcpPort });
        let gotEcho = false;
        const t = setTimeout(() => {
          s.destroy();
          resolve(gotEcho);
        }, 300);
        t.unref();
        s.on('connect', () => s.write('ping'));
        s.on('data', () => {
          gotEcho = true;
          clearTimeout(t);
          s.destroy();
          resolve(true);
        });
        s.on('error', () => {
          clearTimeout(t);
          resolve(false);
        });
        s.on('close', () => {
          clearTimeout(t);
          resolve(gotEcho);
        });
      });
      if (!ok) blocked++;
    }
    assert.ok(blocked >= 5, `Expected on_tcp_connect rate-limit (cfg.rate) to block >=5 burst connects, blocked=${blocked}`);
  } finally {
    await agent.close();
    await edge.close();
    if (typeof echoTcp.closeAllConnections === 'function') echoTcp.closeAllConnections();
    await new Promise((r) => echoTcp.close(() => r()));
  }

  // 13C. buildPolicyFromFlags routes TCP flags to on_tcp_connect, and localhost.run regex matches *.app.lhr.life
  {
    const tcpPol = buildPolicyFromFlags(
      { 'cidr-allow': '127.0.0.0/8', 'rate-limit': '60/30s' },
      { 'cidr-allow': ['127.0.0.0/8'] },
      'tcp'
    );
    assert.ok(Array.isArray(tcpPol.on_tcp_connect) && tcpPol.on_tcp_connect.length === 1);
    assert.equal(tcpPol.on_http_request, undefined);

    const pat = URL_PATTERNS['localhost.run'];
    assert.equal('https://admin.localhost.run/docs'.match(pat), null);
    assert.equal('https://www.localhost.run'.match(pat), null);
    const mApp = 'b90e1a44011ac1.app.lhr.life tunneled with tls termination, https://b90e1a44011ac1.app.lhr.life'.match(pat);
    assert.ok(mApp, 'Must match multi-label *.app.lhr.life domain');
    assert.equal(mApp[1], 'https://b90e1a44011ac1.app.lhr.life');
  }

  // 13D. Public relay local gateway must strip upstream hop-by-hop transfer-encoding when setting content-length (RFC 9112)
  {
    const chunkedUpstream = http.createServer((req, res) => {
      // No Content-Length -> Node emits Transfer-Encoding: chunked
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write('{"chunked":');
      res.end('true}');
    });
    await new Promise((r) => chunkedUpstream.listen(0, '127.0.0.1', r));
    const upPort = chunkedUpstream.address().port;

    const relayAgent = new XgrokAgent({ publicRelay: true, webAddr: false });
    const origStart = PublicRelayAdapter.prototype.start;
    PublicRelayAdapter.prototype.start = async function stubStart() {
      this.publicUrl = 'https://stub123.app.lhr.life';
      return this.publicUrl;
    };
    try {
      await relayAgent.start([{ name: 'relay_chunked', proto: 'http', addr: String(upPort) }]);
      const rec = relayAgent.tunnels.get('relay_chunked');
      const gwPort = rec.localGateway.address().port;
      // Inspect raw HTTP wire bytes to prove Transfer-Encoding and Content-Length are NOT both sent
      const rawWire = await new Promise((resolve, reject) => {
        const s = net.connect({ host: '127.0.0.1', port: gwPort });
        const chunks = [];
        s.on('connect', () => s.write('GET /test HTTP/1.1\r\nHost: stub123.app.lhr.life\r\nConnection: close\r\n\r\n'));
        s.on('data', (c) => chunks.push(c));
        s.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        s.on('error', reject);
      });
      const headLower = rawWire.split('\r\n\r\n')[0].toLowerCase();
      assert.ok(headLower.includes('content-length: 16'), `Expected content-length: 16, got:\n${headLower}`);
      assert.ok(!headLower.includes('transfer-encoding:'), `Must NOT emit transfer-encoding alongside content-length:\n${headLower}`);
      assert.ok(rawWire.endsWith('{"chunked":true}'));
    } finally {
      PublicRelayAdapter.prototype.start = origStart;
      await relayAgent.close();
      await new Promise((r) => chunkedUpstream.close(() => r()));
    }
  }
});

// ---------------------------------------------------------------------------
// 14. Review Hardening: XMux Round-Robin Drain Fairness, Strict Recv Window,
//     Non-Draining Fail-Fast, Relay Gateway HEAD/413 & PublicRelay Cleanup
// ---------------------------------------------------------------------------

test('Review Hardening: XMux fair round-robin drain, strict recvWindow slowloris bound, fail-fast & PublicRelay safety', async () => {
  const { Duplex, PassThrough } = require('node:stream');
  const { FRAME, FLAG, INITIAL_WINDOW } = require('../src/protocol/xmux');

  // 14A. Fair round-robin drain: light stream must NOT be starved behind heavy stream across drain cycles
  {
    const dataOrder = [];
    const fakeSock = new Duplex({
      read() {},
      write(chunk, enc, cb) {
        if (chunk[1] === FRAME.DATA && (chunk.readUInt16BE(2) & FLAG.SYN) === 0) {
          dataOrder.push(chunk.readUInt32BE(4));
        }
        setTimeout(() => {
          cb();
          this.emit('drain');
        }, 2);
        return false;
      },
    });
    const origWrite = fakeSock.write.bind(fakeSock);
    fakeSock.write = (chunk) => {
      origWrite(chunk);
      return false;
    };
    Object.defineProperty(fakeSock, 'writableNeedDrain', { value: true });

    const sess = new XMuxSession(fakeSock, { isClient: true, pingIntervalMs: 0 });
    const sHeavy = sess.openStream({ name: 'heavy' }); // id=1
    const sLight = sess.openStream({ name: 'light' }); // id=3

    let heavyDoneAt = -1;
    let lightDoneAt = -1;
    await Promise.all([
      new Promise((res) =>
        sHeavy.write(Buffer.alloc(160 * 1024, 0x41), () => {
          heavyDoneAt = dataOrder.length;
          res();
        })
      ),
      new Promise((res) =>
        sLight.write(Buffer.alloc(100, 0x42), () => {
          lightDoneAt = dataOrder.length;
          res();
        })
      ),
    ]);
    assert.ok(
      lightDoneAt <= 3 && lightDoneAt < heavyDoneAt,
      `Light stream starved behind heavy stream: order=${dataOrder.join(',')} lightDoneAt=${lightDoneAt} heavyDoneAt=${heavyDoneAt}`
    );
    sess.close();
  }

  // 14B. Strict receive window bound (<= INITIAL_WINDOW) under slowloris consumer + deadlock-free resume
  {
    const a2b = new PassThrough();
    const b2a = new PassThrough();
    const sockA = new Duplex({
      read() {},
      write(c, e, cb) {
        a2b.write(c, e, cb);
      },
    });
    b2a.on('data', (c) => sockA.push(c));
    const sockB = new Duplex({
      read() {},
      write(c, e, cb) {
        b2a.write(c, e, cb);
      },
    });
    a2b.on('data', (c) => sockB.push(c));

    const cli = new XMuxSession(sockA, { isClient: true, pingIntervalMs: 0 });
    const srv = new XMuxSession(sockB, { isClient: false, pingIntervalMs: 0 });
    let serverStream = null;
    srv.on('stream', (st) => {
      serverStream = st;
      st.on('error', () => {});
    });

    const cs = cli.openStream({});
    cs.on('error', () => {});
    const payload = crypto.randomBytes(1500 * 1024);
    const expectedHash = crypto.createHash('sha256').update(payload).digest('hex');
    cs.end(payload);

    await new Promise((r) => setTimeout(r, 80));
    assert.ok(serverStream, 'Server stream must open');
    assert.ok(
      serverStream.readableLength <= INITIAL_WINDOW,
      `Paused stream exceeded INITIAL_WINDOW: ${serverStream.readableLength} > ${INITIAL_WINDOW}`
    );

    // Slow incremental reads (1 byte + 4 x 16 KiB) must keep readableLength <= INITIAL_WINDOW
    const got = [];
    const oneByte = serverStream.read(1);
    if (oneByte) got.push(oneByte);
    for (let i = 0; i < 4; i++) {
      const chunk = serverStream.read(16 * 1024);
      if (chunk) got.push(chunk);
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(
        serverStream.readableLength <= INITIAL_WINDOW,
        `Slow-reading stream exceeded INITIAL_WINDOW: ${serverStream.readableLength} > ${INITIAL_WINDOW}`
      );
    }

    // Drain remainder in flowing mode: must complete cleanly without deadlock and match SHA-256
    const full = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('XMux slow-consumer resume deadlocked')), 4000);
      serverStream.on('data', (c) => got.push(c));
      serverStream.on('end', () => {
        clearTimeout(t);
        resolve(Buffer.concat(got));
      });
    });
    assert.equal(full.length, payload.length);
    assert.equal(crypto.createHash('sha256').update(full).digest('hex'), expectedHash);
    cli.close();
    srv.close();
  }

  // 14C. Non-draining write() returning false must fail fast instead of deadlocking forever
  {
    const fakeSock = new Duplex({
      read() {},
      write(c, e, cb) {
        cb();
      },
    });
    fakeSock.write = () => false;
    Object.defineProperty(fakeSock, 'writableNeedDrain', { value: false });
    const sess = new XMuxSession(fakeSock, { isClient: true, pingIntervalMs: 0 });
    const st = sess.openStream({});
    st.on('error', () => {});
    const err = await Promise.race([
      new Promise((res) => st.write(Buffer.alloc(64 * 1024), (e) => res(e))),
      new Promise((res) => setTimeout(() => res('TIMEOUT'), 300)),
    ]);
    assert.ok(err instanceof Error, `Expected fail-fast Error, got: ${err}`);
    assert.equal(sess._backpressured, false);
    sess.close();
  }

  // 14D. RST / destroy race while blocked on drain invokes callback exactly once and leaves 0 waiters
  {
    const fakeSock = new Duplex({
      read() {},
      write(c, e, cb) {
        cb();
      },
    });
    fakeSock.write = () => false;
    Object.defineProperty(fakeSock, 'writableNeedDrain', { value: true });
    const sess = new XMuxSession(fakeSock, { isClient: true, pingIntervalMs: 0 });
    const st = sess.openStream({});
    let cbCount = 0;
    st.on('error', () => {});
    st.write(Buffer.alloc(64 * 1024), () => {
      cbCount++;
    });
    sess._dispatchFrame(FRAME.DATA, FLAG.RST, st.id, 0, Buffer.alloc(0));
    fakeSock.emit('drain');
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(cbCount, 1);
    assert.equal(sess._drainWaiters.size, 0);
    assert.equal(sess.streams.size, 0);
    sess.close();
  }

  // 14E. Public relay local gateway preserves HEAD Content-Length, handles 204, and rejects >16 MiB with 413 safely
  {
    const up = http.createServer((req, res) => {
      if (req.method === 'HEAD') {
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': '12345' });
        res.end();
        return;
      }
      if (req.url === '/empty') {
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(200);
      res.end('ok');
    });
    await new Promise((r) => up.listen(0, '127.0.0.1', r));

    const relayAgent = new XgrokAgent({ publicRelay: true, webAddr: false });
    const origStart = PublicRelayAdapter.prototype.start;
    PublicRelayAdapter.prototype.start = async function stubStart() {
      this.publicUrl = 'https://hardening.app.lhr.life';
      return this.publicUrl;
    };
    let sawUnhandled = null;
    const onUnhandled = (e) => {
      sawUnhandled = e;
    };
    process.on('unhandledRejection', onUnhandled);
    try {
      await relayAgent.start([{ name: 'relay_hard', proto: 'http', addr: String(up.address().port) }]);
      const gwPort = relayAgent.tunnels.get('relay_hard').localGateway.address().port;

      const rawHead = await new Promise((resolve, reject) => {
        const s = net.connect(gwPort, '127.0.0.1', () =>
          s.write('HEAD /file.bin HTTP/1.1\r\nHost: hardening.app.lhr.life\r\nConnection: close\r\n\r\n')
        );
        const chunks = [];
        s.on('data', (c) => chunks.push(c));
        s.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        s.on('error', reject);
      });
      assert.ok(rawHead.toLowerCase().includes('content-length: 12345'), `HEAD Content-Length clobbered:\n${rawHead}`);

      const raw204 = await new Promise((resolve, reject) => {
        const s = net.connect(gwPort, '127.0.0.1', () =>
          s.write('GET /empty HTTP/1.1\r\nHost: hardening.app.lhr.life\r\nConnection: close\r\n\r\n')
        );
        const chunks = [];
        s.on('data', (c) => chunks.push(c));
        s.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        s.on('error', reject);
      });
      assert.ok(raw204.includes('204 No Content') && !raw204.toLowerCase().includes('content-length:'), raw204);

      const bigStatus = await new Promise((resolve) => {
        const req = http.request({ host: '127.0.0.1', port: gwPort, method: 'POST', path: '/big' }, (res) => {
          res.resume();
          resolve(res.statusCode);
        });
        req.on('error', () => resolve('reset'));
        req.end(Buffer.alloc(17 * 1024 * 1024, 0x41));
      });
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(sawUnhandled, null, `Unexpected unhandledRejection: ${sawUnhandled}`);
      assert.ok(bigStatus === 413 || bigStatus === 'reset', `Expected 413 or socket reset, got ${bigStatus}`);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      PublicRelayAdapter.prototype.start = origStart;
      await relayAgent.close();
      await new Promise((r) => up.close(() => r()));
    }
  }

  // 14F. PublicRelayAdapter cleans up child on timeout and matches URL split across stdout chunks
  {
    const relayTimeout = new PublicRelayAdapter({ provider: 'custom-ssh', localPort: 12345, sshTarget: 'x@127.0.0.1' });
    relayTimeout._buildCommand = () => ({ cmd: process.execPath, args: ['-e', 'setTimeout(() => {}, 5000)'] });
    await assert.rejects(() => relayTimeout.start(150), /timed out/i);
    assert.equal(relayTimeout.stopped, true);
    assert.equal(relayTimeout.child, null);

    const relaySplit = new PublicRelayAdapter({ provider: 'localhost.run', localPort: 12345 });
    relaySplit._buildCommand = () => ({
      cmd: process.execPath,
      args: [
        '-e',
        "process.stdout.write('Tunnel: https://split99.'); setTimeout(() => process.stdout.write('app.lhr.life\\n'), 25); setTimeout(() => {}, 2000);",
      ],
    });
    const url = await relaySplit.start(3000);
    await relaySplit.stop();
    assert.equal(url, 'https://split99.app.lhr.life');

    // Huge single chunk (>16 KiB QR banner after URL) must NOT slice away the URL before matching
    const relayBigBanner = new PublicRelayAdapter({ provider: 'localhost.run', localPort: 12345 });
    relayBigBanner._buildCommand = () => ({
      cmd: process.execPath,
      args: [
        '-e',
        "process.stdout.write('https://qr1234.app.lhr.life\\n' + 'X'.repeat(18000)); setTimeout(() => {}, 2000);",
      ],
    });
    const urlBig = await relayBigBanner.start(3000);
    await relayBigBanner.stop();
    assert.equal(urlBig, 'https://qr1234.app.lhr.life');
  }
});

// ---------------------------------------------------------------------------
// 15. Release v3.1.0 Sign-Off: ByteAccumulator Prefix-Only Peek/Consume,
//     XMux RecvWindow DoS RST, Close Error Safety, WS Upgrade Catch & custom-ssh
// ---------------------------------------------------------------------------

test('Release v3.1.0 Sign-Off: ByteAccumulator O(1) prefix peek/consume, XMux recvWindow DoS RST, close() error safety, WS upgrade policy catch & custom-ssh split URL', async () => {
  const { Duplex, PassThrough } = require('node:stream');
  const { ByteAccumulator } = require('../src/protocol/http_tunnel');
  const { FRAME, FLAG, INITIAL_WINDOW } = require('../src/protocol/xmux');

  // 15A. ByteAccumulator.peek(n) and consume(n) touch ONLY prefix chunks needed, never trailing chunks
  {
    const acc = new ByteAccumulator();
    const tail1 = Buffer.alloc(16384, 0x31);
    const tail2 = Buffer.alloc(16384, 0x32);
    const tail3 = Buffer.alloc(16384, 0x33);
    acc.push(Buffer.from('abcd'));
    acc.push(Buffer.from('efghi'));
    acc.push(tail1);
    acc.push(tail2);
    acc.push(tail3);

    const hdr = acc.peek(12);
    assert.equal(hdr.length, 12);
    assert.equal(hdr.subarray(0, 9).toString('utf8'), 'abcdefghi');
    assert.equal(hdr[9], 0x31);
    assert.equal(acc.chunks.length, 3, 'peek(12) must merge only minimal prefix chunks');
    assert.equal(acc.chunks[1], tail2, 'Trailing chunk #2 must remain untouched reference');
    assert.equal(acc.chunks[2], tail3, 'Trailing chunk #3 must remain untouched reference');

    const frame = acc.consume(12 + 16384);
    assert.equal(frame.length, 16396);
    assert.equal(frame.subarray(0, 9).toString('utf8'), 'abcdefghi');
    assert.equal(frame[9 + 16383], 0x31);
    assert.equal(frame[16395], 0x32);
    assert.equal(acc.chunks.length, 2);
    assert.equal(acc.chunks[1], tail3, 'consume() must NOT concatenate trailing chunk #3');
    assert.equal(acc.length, 16381 + 16384);
  }

  // 15B. Malicious peer exceeding recvWindow triggers RST + stream destroy while sibling stream survives
  {
    const a2b = new PassThrough();
    const b2a = new PassThrough();
    const sockA = new Duplex({
      read() {},
      write(c, e, cb) {
        a2b.write(c, e, cb);
      },
    });
    b2a.on('data', (c) => sockA.push(c));
    const sockB = new Duplex({
      read() {},
      write(c, e, cb) {
        b2a.write(c, e, cb);
      },
    });
    a2b.on('data', (c) => sockB.push(c));

    const cli = new XMuxSession(sockA, { isClient: true, pingIntervalMs: 0 });
    const srv = new XMuxSession(sockB, { isClient: false, pingIntervalMs: 0 });
    let serverS1 = null;
    let s1Err = null;
    srv.on('stream', (st, meta) => {
      if (meta.role === 'bad') {
        serverS1 = st;
        st.on('error', (err) => {
          s1Err = err;
        });
      } else {
        st.on('error', () => {});
        st.pipe(st);
      }
    });

    const s1 = cli.openStream({ role: 'bad' });
    s1.on('error', () => {});
    const s2 = cli.openStream({ role: 'good' });
    s2.on('error', () => {});

    const chunk16k = Buffer.alloc(16384, 0x58);
    // Forge 33 x 16 KiB = 528 KiB > 512 KiB INITIAL_WINDOW without waiting for WINDOW_UPDATE
    for (let i = 0; i < 33; i++) {
      cli._sendFrame(FRAME.DATA, FLAG.NONE, s1.id, chunk16k.length, chunk16k);
    }
    await new Promise((r) => setTimeout(r, 40));

    assert.ok(serverS1 && serverS1.destroyed, 'Over-window stream must be destroyed');
    assert.ok(s1Err && /receive window exceeded/i.test(s1Err.message), `Expected window error, got: ${s1Err}`);
    assert.equal(srv.streams.has(s1.id), false, 'Reset stream must be removed from session map');
    assert.ok(serverS1.readableLength <= INITIAL_WINDOW, 'Over-window payload must not be buffered');

    const echoed = await new Promise((resolve, reject) => {
      s2.once('data', (d) => resolve(d.toString('utf8')));
      s2.once('error', reject);
      s2.write('sibling-ok');
    });
    assert.equal(echoed, 'sibling-ok', 'Sibling stream must continue working after peer RST');
    cli.close();
    srv.close();
  }

  // 15C. XMuxSession.close() on Duplex.from pair with 0 external error listeners must not throw unhandled error
  {
    const p1 = new PassThrough();
    const p2 = new PassThrough();
    const d1 = Duplex.from({ readable: p1, writable: p2 });
    const d2 = Duplex.from({ readable: p2, writable: p1 });
    const cli = new XMuxSession(d1, { isClient: true, pingIntervalMs: 0 });
    const srv = new XMuxSession(d2, { isClient: false, pingIntervalMs: 0 });
    cli.close();
    srv.close();
    await new Promise((r) => setTimeout(r, 30));
  }

  // 15D. WebSocket upgrade policy exception returns 500 cleanly with 0 unhandledRejection on Edge & Relay Gateway
  {
    const dummyBackend = http.createServer((req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    await new Promise((r) => dummyBackend.listen(0, '127.0.0.1', r));

    const edge = new XgrokEdgeServer({
      baseDomain: 'signoff.local',
      host: '127.0.0.1',
      controlPort: 0,
      httpPort: 0,
      httpsPort: 0,
      adminPort: 0,
    });
    const addrs = await edge.start();
    const agent = new XgrokAgent({ serverAddr: `127.0.0.1:${addrs.controlPort}`, webAddr: false, autoReconnect: false });
    const relayAgent = new XgrokAgent({ publicRelay: true, webAddr: false });
    const origStart = PublicRelayAdapter.prototype.start;
    PublicRelayAdapter.prototype.start = async function stubStart() {
      this.publicUrl = 'https://wsfail.app.lhr.life';
      return this.publicUrl;
    };

    let sawUnhandled = null;
    const onUnhandled = (e) => {
      sawUnhandled = e;
    };
    process.on('unhandledRejection', onUnhandled);

    const sendRawUpgrade = (port, host) =>
      new Promise((resolve, reject) => {
        const s = net.connect(port, '127.0.0.1', () => {
          s.write(
            `GET /ws HTTP/1.1\r\nHost: ${host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`
          );
        });
        const chunks = [];
        s.on('data', (c) => chunks.push(c));
        s.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        s.on('close', () => resolve(Buffer.concat(chunks).toString('utf8')));
        s.on('error', reject);
      });

    try {
      const dummyPolicy = { on_http_request: [{ actions: [{ type: 'log' }] }] };
      await agent.start([
        { name: 'ws_edge', proto: 'http', addr: String(dummyBackend.address().port), domain: 'wsfail.signoff.local', trafficPolicy: dummyPolicy },
      ]);
      await relayAgent.start([
        { name: 'ws_relay', proto: 'http', addr: String(dummyBackend.address().port), trafficPolicy: dummyPolicy },
      ]);

      edge.policyEngine.evaluateHttpRequest = async () => {
        throw new Error('Simulated JWKS policy failure');
      };
      relayAgent.policyEngine.evaluateHttpRequest = async () => {
        throw new Error('Simulated JWKS policy failure');
      };

      const edgeResp = await sendRawUpgrade(addrs.httpPort, 'wsfail.signoff.local');
      assert.ok(edgeResp.startsWith('HTTP/1.1 500'), `Expected 500 from Edge upgrade, got: ${edgeResp}`);

      const gwPort = relayAgent.tunnels.get('ws_relay').localGateway.address().port;
      const relayResp = await sendRawUpgrade(gwPort, 'wsfail.app.lhr.life');
      assert.ok(relayResp.startsWith('HTTP/1.1 500'), `Expected 500 from Relay upgrade, got: ${relayResp}`);

      await new Promise((r) => setTimeout(r, 50));
      assert.equal(sawUnhandled, null, `Unexpected unhandledRejection on WS upgrade: ${sawUnhandled}`);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      PublicRelayAdapter.prototype.start = origStart;
      await relayAgent.close();
      await agent.close();
      await edge.close();
      await new Promise((r) => dummyBackend.close(() => r()));
    }
  }

  // 15E. PublicRelayAdapter custom-ssh waits for whitespace/newline instead of truncating mid-URL across stdout chunks
  {
    const relayCustom = new PublicRelayAdapter({ provider: 'custom-ssh', localPort: 12345, sshTarget: 'dev@127.0.0.1' });
    relayCustom._buildCommand = () => ({
      cmd: process.execPath,
      args: [
        '-e',
        "process.stdout.write('Forwarding https://my-vps.exam'); setTimeout(() => process.stdout.write('ple.com:8443/live\\n'), 25); setTimeout(() => {}, 2000);",
      ],
    });
    const fullUrl = await relayCustom.start(3000);
    await relayCustom.stop();
    assert.equal(fullUrl, 'https://my-vps.example.com:8443/live');
  }
});

test('WAN Chaos & VPS Packaging Regressions: TCP Half-Close over Latency & SEA --executable Guard', async () => {
  // 16A. TCP tunnel preserves full-duplex half-close (client sends payload + FIN before upstream replies)
  {
    const tcpEcho = net.createServer({ allowHalfOpen: true }, (sock) => {
      const chunks = [];
      sock.on('data', (c) => chunks.push(c));
      sock.on('end', () => {
        const body = Buffer.concat(chunks);
        // Simulate 60 ms upstream/WAN processing delay after client FIN
        setTimeout(() => {
          if (!sock.destroyed) {
            sock.write(body);
            sock.end();
          }
        }, 60);
      });
      sock.on('error', () => {});
    });
    await new Promise((r) => tcpEcho.listen(0, '127.0.0.1', r));
    const echoPort = tcpEcho.address().port;

    const edge = new XgrokEdgeServer({
      baseDomain: 'halfclose.local',
      host: '127.0.0.1',
      controlPort: 0,
      httpPort: 0,
      httpsPort: 0,
      adminPort: 0,
      tcpPortRange: [0, 0],
    });
    const addrs = await edge.start();
    const agent = new XgrokAgent({ serverAddr: `127.0.0.1:${addrs.controlPort}`, webAddr: false, autoReconnect: false });
    try {
      await agent.start([{ name: 'hc_tcp', proto: 'tcp', addr: `127.0.0.1:${echoPort}` }]);
      const tun = agent.tunnels.get('hc_tcp');
      const remotePort = Number(tun.publicUrl.split(':').pop());

      // Run 25 concurrent half-closed 32 KiB streams to exercise XMux backpressure + graceful drain
      await Promise.all(
        Array.from({ length: 25 }, async () => {
          const payload = crypto.randomBytes(32 * 1024);
          const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');

          const echoed = await new Promise((resolve, reject) => {
            const c = net.connect({ host: '127.0.0.1', port: remotePort, allowHalfOpen: true }, () => {
              c.write(payload);
              c.end(); // half-close immediately
            });
            const rx = [];
            c.on('data', (d) => rx.push(d));
            c.on('end', () => resolve(Buffer.concat(rx)));
            c.on('error', reject);
          });

          assert.equal(echoed.length, payload.length, 'Half-closed TCP response was truncated');
          assert.equal(crypto.createHash('sha256').update(echoed).digest('hex'), expectedSha);
        })
      );

      // Confirm activeConns returns cleanly to 0 after full close
      await new Promise((r) => setTimeout(r, 120));
      const ep = Array.from(edge.tunnels.values())[0];
      assert.equal(ep.activeConns, 0, `Expected activeConns=0 after half-close teardown, got ${ep.activeConns}`);
    } finally {
      await agent.close();
      await edge.close();
      await new Promise((r) => tcpEcho.close(() => r()));
    }
  }

  // 16B. scripts/build-sea.js rejects missing --executable target cleanly
  {
    const { buildSeaBinary } = require('../scripts/build-sea');
    assert.throws(
      () => buildSeaBinary({ executablePath: path.join(os.tmpdir(), 'nonexistent-node-elf-bin-99999') }),
      /Target node executable not found/
    );
  }
});

// ---------------------------------------------------------------------------
// 17. Reviewer Hardening Regressions: spliceDuplex Drain Timeout, Reconnect Ghost-Session Guard,
//     Non-Loopback Admin Auth Guard, XGROK_AUTHTOKEN Auto-RequireAuth & SEA CLI Flag Validation
// ---------------------------------------------------------------------------

test('Reviewer Hardening Regressions: spliceDuplex drain deadline, partial reconnect ghost-session cleanup, CLI admin guard & build-sea flag guard', async () => {
  const { spliceDuplex } = require('../src/protocol/http_tunnel');
  const { runCli } = require('../src/cli/main');
  const { parseCliFlag } = require('../scripts/build-sea');

  // 17A. spliceDuplex destroys stalled peer (sendWindow=0) after bounded drainTimeoutMs and fires onDone
  {
    const srv = net.createServer({ allowHalfOpen: true });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    let sMux = null;
    srv.once('connection', (sock) => {
      sMux = new XMuxSession(sock, { isClient: false, pingIntervalMs: 0 });
      sMux.on('stream', (st) => {
        st.on('error', () => {});
        // Deliberately never read so client sendWindow drains to 0
      });
    });
    const csock = await new Promise((resolve, reject) => {
      const s = net.connect(srv.address().port, '127.0.0.1', () => resolve(s));
      s.once('error', reject);
    });
    const cMux = new XMuxSession(csock, { isClient: true, pingIntervalMs: 0 });
    const cStream = cMux.openStream({ tag: 'stalled' });

    const upSrv = net.createServer({ allowHalfOpen: false }, (sock) => {
      sock.on('end', () => sock.end(Buffer.alloc(528 * 1024, 0x42)));
      sock.on('error', () => {});
    });
    await new Promise((r) => upSrv.listen(0, '127.0.0.1', r));
    const upSock = net.connect({ host: '127.0.0.1', port: upSrv.address().port, allowHalfOpen: true });

    let doneCalls = 0;
    spliceDuplex(cStream, upSock, () => { doneCalls++; }, { drainTimeoutMs: 120 });
    upSock.end();

    await new Promise((r) => setTimeout(r, 350));
    try {
      assert.equal(upSock.destroyed, true, 'Upstream socket must be closed');
      assert.equal(cStream.destroyed, true, 'Stalled XMuxStream must be destroyed after drainTimeoutMs');
      assert.equal(doneCalls, 1, 'onDone must be invoked exactly once after drain timeout');
      assert.equal(cMux.streams.size, 0, 'XMuxSession must remove timed-out stream');
    } finally {
      cMux.close();
      if (sMux) sMux.close();
      await new Promise((r) => srv.close(() => r()));
      await new Promise((r) => upSrv.close(() => r()));
    }
  }

  // 17B. Partial reconnect failure closes failed session (0 ghost sessions) & recovers all tunnels
  {
    const edge = new XgrokEdgeServer({
      baseDomain: 'recon-fix.local',
      host: '127.0.0.1',
      controlPort: 0,
      httpPort: 0,
      httpsPort: 0,
      adminPort: 0,
      tcpPortRange: [0, 0],
    });
    const addrs = await edge.start();

    const blocker = net.createServer();
    await new Promise((r) => blocker.listen(0, '127.0.0.1', r));
    const blockedPort = blocker.address().port;

    const agent = new XgrokAgent({
      serverAddr: `127.0.0.1:${addrs.controlPort}`,
      webAddr: false,
      autoReconnect: true,
    });
    try {
      await agent.start([
        { name: 'web_recon', proto: 'https', addr: '3000', domain: 'app.recon-fix.local' },
      ]);

      // Register a 2nd tunnel on a free port, then transiently occupy it before reconnect
      await agent.startTunnel({ name: 'tcp_recon', proto: 'tcp', addr: '127.0.0.1:9999', remotePort: blockedPort }).catch(() => {});
      // Simulate the 2nd tunnel having been registered previously while its port is transiently blocked during 1st reconnect
      const baseRec = agent.tunnels.get('web_recon');
      agent.tunnels.set('tcp_recon', {
        ...baseRec,
        config: {
          name: 'tcp_recon',
          proto: 'tcp',
          addr: '127.0.0.1:9999',
          domain: null,
          subdomain: null,
          remotePort: blockedPort,
          internal: false,
          poolingEnabled: false,
          poolStrategy: 'round-robin',
          terminateAt: 'edge',
          trafficPolicy: null,
        },
        tunnelId: 'prev_tcp_id',
        publicUrl: `tcp://recon-fix.local:${blockedPort}`,
      });

      // Trigger reconnect while blockedPort is still held -> 1st tunnel succeeds, 2nd fails
      agent.mux.close();
      await new Promise((r) => setTimeout(r, 700));
      assert.equal(edge.sessions.size, 0, 'Failed partial reconnect must NOT leave ghost sessions on Edge');
      assert.equal(agent.status, 'reconnecting');

      // Release blockedPort -> next reconnect attempt must cleanly recover BOTH tunnels with 1 session
      await new Promise((r) => blocker.close(() => r()));
      const deadline = Date.now() + 4000;
      while (Date.now() < deadline && !(edge.sessions.size === 1 && edge.tunnels.size === 2 && agent.status === 'online')) {
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.equal(edge.sessions.size, 1, `Expected 1 live session after recovery, got ${edge.sessions.size}`);
      assert.equal(edge.tunnels.size, 2, `Expected 2 re-registered tunnels, got ${edge.tunnels.size}`);
      assert.equal(agent.status, 'online');
    } finally {
      try { blocker.close(); } catch {}
      await agent.close();
      await edge.close();
    }
  }

  // 17C. CLI refuses passwordless non-loopback Admin API when --require-auth / XGROK_AUTHTOKEN is set
  {
    const prevAdmin = process.env.XGROK_ADMIN_TOKEN;
    const prevAuth = process.env.XGROK_AUTHTOKEN;
    const prevExit = process.exitCode;
    delete process.env.XGROK_ADMIN_TOKEN;
    process.env.XGROK_AUTHTOKEN = 'env_secret_tok';
    process.exitCode = 0;
    try {
      await runCli(['server', '--admin-addr', '0.0.0.0:4050']);
      assert.equal(process.exitCode, 2, 'Expected exitCode=2 refusing unauthenticated 0.0.0.0:4050 Admin API');
    } finally {
      process.exitCode = prevExit;
      if (prevAdmin !== undefined) process.env.XGROK_ADMIN_TOKEN = prevAdmin;
      else delete process.env.XGROK_ADMIN_TOKEN;
      if (prevAuth !== undefined) process.env.XGROK_AUTHTOKEN = prevAuth;
      else delete process.env.XGROK_AUTHTOKEN;
    }
  }

  // 17D. build-sea.js parseCliFlag rejects missing values instead of consuming the next flag
  {
    assert.throws(() => parseCliFlag(['--executable', '--output', 'foo'], '--executable'), /requires a value/);
    assert.throws(() => parseCliFlag(['--executable='], '--executable'), /requires a non-empty value/);
    assert.equal(parseCliFlag(['--executable', '/tmp/node', '--output', 'out'], '--executable'), '/tmp/node');
  }
});
