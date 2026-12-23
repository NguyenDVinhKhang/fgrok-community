'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');

const { parseYaml, toYaml, normalizeConfig } = require('../config/yaml');
const { XGROK_VERSION, requestHttpUrl } = require('../protocol/http_tunnel');
const { XgrokEdgeServer } = require('../server/edge');
const { XgrokAgent } = require('../agent/agent');
const { TerminalUI } = require('../agent/tui');

const DEFAULT_CONFIG_DIR = path.join(os.homedir(), '.xgrok');
const DEFAULT_CONFIG_FILE = path.join(DEFAULT_CONFIG_DIR, 'xgrok.yml');

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  const multiFlags = {};

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      let key;
      let val;
      if (eq > 0) {
        key = a.slice(2, eq);
        val = a.slice(eq + 1);
      } else {
        key = a.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          val = next;
          i++;
        } else {
          val = true;
        }
      }
      flags[key] = val;
      if (!multiFlags[key]) multiFlags[key] = [];
      multiFlags[key].push(val);
    } else if (a === '-h') {
      flags.help = true;
    } else if (a === '-v') {
      flags.version = true;
    } else {
      positionals.push(a);
    }
  }
  return { positionals, flags, multiFlags };
}

function loadUserConfig(configPath) {
  const file = configPath || DEFAULT_CONFIG_FILE;
  if (!fs.existsSync(file)) {
    return normalizeConfig({});
  }
  const raw = parseYaml(fs.readFileSync(file, 'utf8'));
  return normalizeConfig(raw);
}

function buildPolicyFromFlags(flags, multiFlags, proto = 'http') {
  let policy = null;
  if (flags['traffic-policy-file']) {
    const content = fs.readFileSync(String(flags['traffic-policy-file']), 'utf8');
    policy = parseYaml(content);
  }
  const reqActions = [];
  const resActions = [];

  if (flags['cidr-allow'] || flags['cidr-deny']) {
    reqActions.push({
      type: 'restrict-ips',
      config: {
        allow: multiFlags['cidr-allow'] || [],
        deny: multiFlags['cidr-deny'] || [],
      },
    });
  }
  if (flags['basic-auth']) {
    reqActions.push({
      type: 'basic-auth',
      config: { credentials: multiFlags['basic-auth'] },
    });
  }
  if (flags['oauth']) {
    reqActions.push({
      type: 'oauth',
      config: {
        provider: String(flags['oauth']),
        allow_emails: multiFlags['oauth-allow-email'] || [],
        allow_domains: multiFlags['oauth-allow-domain'] || [],
        client_id: flags['oauth-client-id'] || process.env.XGROK_OAUTH_CLIENT_ID,
        client_secret: flags['oauth-client-secret'] || process.env.XGROK_OAUTH_CLIENT_SECRET,
      },
    });
  }
  if (flags['verify-webhook']) {
    reqActions.push({
      type: 'verify-webhook',
      config: {
        provider: String(flags['verify-webhook']),
        secret: String(flags['verify-webhook-secret'] || ''),
      },
    });
  }
  if (flags['rate-limit']) {
    const parts = String(flags['rate-limit']).split('/');
    reqActions.push({
      type: 'rate-limit',
      config: {
        capacity: Number.parseInt(parts[0], 10) || 60,
        rate: parts[1] || '60s',
      },
    });
  }
  if (flags['circuit-breaker']) {
    reqActions.push({
      type: 'circuit-breaker',
      config: {
        error_threshold: Number(flags['circuit-breaker']) || 0.5,
      },
    });
  }
  if (multiFlags['request-header-add']) {
    const headers = {};
    for (const h of multiFlags['request-header-add']) {
      const idx = String(h).indexOf(':');
      if (idx > 0) headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
    }
    reqActions.push({ type: 'add-headers', config: { headers } });
  }
  if (multiFlags['request-header-remove']) {
    reqActions.push({ type: 'remove-headers', config: { headers: multiFlags['request-header-remove'] } });
  }
  if (multiFlags['response-header-add']) {
    const headers = {};
    for (const h of multiFlags['response-header-add']) {
      const idx = String(h).indexOf(':');
      if (idx > 0) headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
    }
    resActions.push({ type: 'add-headers', config: { headers } });
  }
  if (multiFlags['response-header-remove']) {
    resActions.push({ type: 'remove-headers', config: { headers: multiFlags['response-header-remove'] } });
  }
  if (flags['compression']) {
    resActions.push({ type: 'compress-response', config: { algorithms: ['br', 'gzip'] } });
  }

  if (reqActions.length > 0 || resActions.length > 0) {
    policy = policy || {};
    if (proto === 'tcp' || proto === 'tls') {
      const tcpActions = reqActions.filter((a) => a.type === 'restrict-ips' || a.type === 'rate-limit');
      if (tcpActions.length > 0) {
        policy.on_tcp_connect = [...(policy.on_tcp_connect || []), { actions: tcpActions }];
      }
    } else {
      policy.on_http_request = [...(policy.on_http_request || []), ...(reqActions.length ? [{ actions: reqActions }] : [])];
      policy.on_http_response = [...(policy.on_http_response || []), ...(resActions.length ? [{ actions: resActions }] : [])];
    }
  }
  return policy;
}

async function adminApiRequest(adminAddr, method, apiPath, bodyObj = null, adminToken = null) {
  const base = adminAddr.startsWith('http') ? adminAddr : `http://${adminAddr}`;
  const u = new URL(apiPath, base);
  const payload = bodyObj ? JSON.stringify(bodyObj) : null;
  const headers = { Accept: 'application/json' };
  if (payload) headers['Content-Type'] = 'application/json';
  if (adminToken) headers['Authorization'] = `Bearer ${adminToken}`;
  const res = await requestHttpUrl(u.toString(), { method, headers, body: payload, timeoutMs: 10000 });
  const text = res.body.toString('utf8');
  try {
    return { status: res.status, data: JSON.parse(text) };
  } catch {
    return { status: res.status, data: text };
  }
}

function printHelp() {
  console.log(`FGrok Community v3.1.1 - self-hosted developer tunnels (HTTP/2 + gRPC + SSE + TLS SNI)

Usage:
  fgrok http <port|url|file://dir> [flags]    Expose HTTP/HTTPS, HTTP/2/gRPC, WebSocket, SSE, or static files
  fgrok tcp <port|host:port> [flags]          Expose raw TCP port (SSH, DB, game server)
  fgrok tls <port|host:port> [flags]          Expose TLS passthrough via SNI (zero-termination)
  fgrok start [<names...>] [--all]            Start endpoints from xgrok.yml (v2/v3 schema)
  fgrok server [flags]                        Start self-hosted Cloud Edge Server (xgrokd)
  fgrok build-binary [--output <path>] [--executable <node-bin>]
                                              Compile standalone executable from source (requires Node.js build toolchain)
  fgrok config <init|check|add-authtoken|add-server>
  fgrok token <create|list|revoke>            Manage Edge auth tokens via Admin API
  fgrok domain <reserve|list>                 Manage reserved custom domains
  fgrok tcp-addr <reserve|list>               Manage reserved fixed TCP ports
  fgrok diag                                  Run end-to-end self-diagnostic suite

Key Agent Flags:
  --standalone                   Run embedded Edge Server + Agent in 1 process (instant local)
  --public                       Optional public HTTPS URL via third-party SSH/cloudflared relay
  --provider <name>              localhost.run (default) | pinggy | serveo | cloudflared | custom-ssh
  --server-addr <host:port>      Self-hosted xgrokd control endpoint (default 127.0.0.1:4443)
  --authtoken <token>            Auth token for xgrokd
  --domain <host>                Custom or reserved domain (or *.internal for internal mesh)
  --host-header <rewrite|val>    Rewrite Host header sent to local upstream
  --upstream-protocol <http2>    Use HTTP/2 / gRPC (h2c/h2) when talking to local upstream
  --pooling-enabled              Join load-balanced Endpoint Pool on same domain/port
  --traffic-policy-file <path>   YAML/JSON Traffic Policy (16 actions + CEL + JWKS + 26 Webhooks)
  --basic-auth <user:pass>       Enforce HTTP Basic Auth
  --oauth <provider>             Enforce Edge OAuth (builtin|github|google|microsoft|custom)
  --verify-webhook <provider>    Verify webhooks (26 providers: github|stripe|slack|discord|shopify|svix|clerk|telegram|sendgrid|zoom|...)
  --verify-webhook-secret <sec>  Secret or public key
  --cidr-allow / --cidr-deny     IPv4/IPv6 CIDR access lists
  --rate-limit <cap/window>      Token-bucket limit, e.g. 60/60s
  --circuit-breaker <ratio>      Trip breaker at error ratio (e.g. 0.5)
  --compression                  Enable automatic Brotli/Gzip response compression
  --web-addr <host:port|false>   Local Inspector & API (default 127.0.0.1:4040)
  --log=stdout                   Headless structured logging instead of ANSI TUI

Key Server (xgrokd) Flags:
  --domain <baseDomain>          Wildcard base domain (e.g. tunnel.example.com or <ip>.sslip.io)
  --control-port <port>          Agent TLS+XMux control port (default 4443)
  --http-port <port>             Public HTTP port (default 8080)
  --https-port <port>            Unified HTTPS (HTTP/2+gRPC+HTTP/1.1+WS) + TLS SNI port (default 8443)
  --tcp-port-range <start-end>   Dynamic TCP port pool (default 20000-20999)
  --admin-addr <host:port>       Admin API & Cloud Dashboard (default 127.0.0.1:4050)
  --db <sqlite-path>             SQLite WAL DB path (default ~/.xgrok/edge.db)
  --cert-dir <dir>               Cert CA & ACME cache dir (default ~/.xgrok/certs)
  --acme-email <email>           Enable Let's Encrypt ACME HTTP-01 automatic certs
  --require-auth                 Enforce authtoken validation on Edge control plane`);
}

async function runDiagnostics() {
  const checks = [];
  const record = (name, ok, detail) => {
    checks.push({ name, ok, detail });
    console.log(`[${ok ? 'PASS' : 'FAIL'}] ${name} — ${detail}`);
  };

  let backend = null;
  let edge = null;
  let agent = null;
  try {
    backend = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, path: req.url, host: req.headers.host }));
    });
    await new Promise((r) => backend.listen(0, '127.0.0.1', r));
    const backendPort = backend.address().port;

    edge = new XgrokEdgeServer({
      baseDomain: 'diag.xgrok.local',
      host: '127.0.0.1',
      controlPort: 0,
      httpPort: 0,
      httpsPort: 0,
      adminPort: 0,
      authtoken: 'diag_secret_token',
      requireAuth: true,
    });
    const addrs = await edge.start();
    record('Edge X.509 & Listeners', true, `control:${addrs.controlPort} https:${addrs.httpsPort}`);

    agent = new XgrokAgent({
      serverAddr: `127.0.0.1:${addrs.controlPort}`,
      authtoken: 'diag_secret_token',
      webAddr: '127.0.0.1:0',
    });
    await agent.start([
      {
        name: 'diag_https',
        proto: 'https',
        addr: String(backendPort),
        domain: 'app.diag.xgrok.local',
        hostHeader: 'rewrite',
        trafficPolicy: {
          on_http_response: [
            { actions: [{ type: 'add-headers', config: { headers: { 'x-diag': 'verified' } } }] },
          ],
        },
      },
    ]);
    record('XMux TLS Control & Auth', true, `session=${agent.sessionId} rtt=${agent.getStatus().rtt_ms}ms`);

    const resp = await new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: '127.0.0.1',
          port: addrs.httpsPort,
          path: '/healthcheck',
          method: 'GET',
          servername: 'app.diag.xgrok.local',
          headers: { Host: 'app.diag.xgrok.local' },
          rejectUnauthorized: false,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () =>
            resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') })
          );
        }
      );
      req.on('error', reject);
      req.end();
    });

    const parsed = JSON.parse(resp.body);
    const httpOk = resp.status === 200 && parsed.ok === true && resp.headers['x-diag'] === 'verified';
    record('HTTPS Edge -> XMux -> Agent -> Policy', httpOk, `HTTP ${resp.status} x-diag=${resp.headers['x-diag']}`);

    const inspAddr = agent.inspector.address();
    const inspRes = await adminApiRequest(`${inspAddr.host}:${inspAddr.port}`, 'GET', '/api/requests/http');
    const inspOk = inspRes.status === 200 && Array.isArray(inspRes.data.requests) && inspRes.data.requests.length >= 1;
    record('Local :4040 Inspector & SQLite Capture', inspOk, `captured=${inspRes.data.requests ? inspRes.data.requests.length : 0}`);
  } finally {
    if (agent) await agent.close();
    if (edge) await edge.close();
    if (backend) await new Promise((r) => backend.close(() => r()));
  }

  const failed = checks.filter((c) => !c.ok);
  if (failed.length > 0) {
    process.exitCode = 1;
  } else {
    console.log(`[xgrok] diag complete: ${checks.length}/${checks.length} checks PASSED.`);
  }
}

async function runCli(argv) {
  const { positionals, flags, multiFlags } = parseArgs(argv);
  const cmd = positionals[0];

  if (flags.version || cmd === 'version') {
    console.log(`xgrok version ${XGROK_VERSION}`);
    return;
  }
  if (!cmd || flags.help || cmd === 'help') {
    printHelp();
    return;
  }
  if (cmd === 'diag') {
    await runDiagnostics();
    return;
  }
  if (cmd === 'build-binary') {
    const scriptPath = path.resolve(__dirname, '..', '..', 'scripts', 'build-sea.js');
    if (!fs.existsSync(scriptPath)) {
      console.error('build-binary must be run from source tree (not inside compiled SEA binary).');
      process.exitCode = 1;
      return;
    }
    const { buildSeaBinary } = require(scriptPath);
    const res = buildSeaBinary({
      outputPath: flags.output ? String(flags.output) : null,
      executablePath: flags.executable ? String(flags.executable) : null,
    });
    console.log(`[xgrok] standalone binary built (${res.modulesCount} modules): ${res.output}`);
    return;
  }

  // Config subcommands
  if (cmd === 'config') {
    const sub = positionals[1];
    const cfgFile = flags.config ? path.resolve(String(flags.config)) : DEFAULT_CONFIG_FILE;

    if (sub === 'init') {
      fs.mkdirSync(path.dirname(cfgFile), { recursive: true });
      const starter = {
        version: '3',
        server_addr: '127.0.0.1:4443',
        web_addr: '127.0.0.1:4040',
        endpoints: [
          {
            name: 'web',
            url: 'https://app.xgrok.local',
            upstream: { url: '3000' },
          },
        ],
      };
      fs.writeFileSync(cfgFile, `${toYaml(starter)}\n`, 'utf8');
      console.log(`Initialized config at ${cfgFile}`);
      return;
    }

    if (sub === 'check') {
      if (!fs.existsSync(cfgFile)) {
        console.error(`Config file not found: ${cfgFile}`);
        process.exitCode = 1;
        return;
      }
      const parsed = normalizeConfig(parseYaml(fs.readFileSync(cfgFile, 'utf8')));
      console.log(`Valid xgrok config (${cfgFile}): version=${parsed.version}, endpoints=${parsed.endpoints.length}`);
      for (const ep of parsed.endpoints) {
        console.log(`  - ${ep.name}: proto=${ep.proto} addr=${ep.addr} domain=${ep.domain || '(auto)'} pooling=${ep.poolingEnabled}`);
      }
      return;
    }

    if (sub === 'add-authtoken' || sub === 'add-server') {
      const val = positionals[2];
      if (!val) {
        console.error(`Usage: xgrok config ${sub} <value>`);
        process.exitCode = 2;
        return;
      }
      fs.mkdirSync(path.dirname(cfgFile), { recursive: true });
      const raw = fs.existsSync(cfgFile) ? parseYaml(fs.readFileSync(cfgFile, 'utf8')) : { version: '3' };
      if (sub === 'add-authtoken') raw.authtoken = val;
      if (sub === 'add-server') raw.server_addr = val;
      fs.writeFileSync(cfgFile, `${toYaml(raw)}\n`, 'utf8');
      console.log(`Saved ${sub === 'add-authtoken' ? 'authtoken' : 'server_addr'} to ${cfgFile}`);
      return;
    }

    console.error(`Unknown config subcommand: ${sub}`);
    process.exitCode = 2;
    return;
  }

  // Edge Admin CLI helpers (token, domain, tcp-addr)
  if (cmd === 'token' || cmd === 'domain' || cmd === 'tcp-addr') {
    const sub = positionals[1];
    const adminAddr = String(flags['admin-addr'] || '127.0.0.1:4050');
    const adminToken = flags['admin-token'] || process.env.XGROK_ADMIN_TOKEN || null;

    if (cmd === 'token') {
      if (sub === 'create') {
        const res = await adminApiRequest(adminAddr, 'POST', '/admin/api/tokens', { label: positionals[2] || 'agent' }, adminToken);
        console.log(JSON.stringify(res.data, null, 2));
        return;
      }
      if (sub === 'list') {
        const res = await adminApiRequest(adminAddr, 'GET', '/admin/api/tokens', null, adminToken);
        console.log(JSON.stringify(res.data, null, 2));
        return;
      }
      if (sub === 'revoke' && positionals[2]) {
        const res = await adminApiRequest(adminAddr, 'DELETE', `/admin/api/tokens/${encodeURIComponent(positionals[2])}`, null, adminToken);
        console.log(JSON.stringify(res.data, null, 2));
        return;
      }
    }
    if (cmd === 'domain') {
      if (sub === 'reserve' && positionals[2]) {
        const res = await adminApiRequest(adminAddr, 'POST', '/admin/api/domains', { domain: positionals[2] }, adminToken);
        console.log(JSON.stringify(res.data, null, 2));
        return;
      }
      if (sub === 'list') {
        const res = await adminApiRequest(adminAddr, 'GET', '/admin/api/domains', null, adminToken);
        console.log(JSON.stringify(res.data, null, 2));
        return;
      }
    }
    if (cmd === 'tcp-addr') {
      if (sub === 'reserve' && positionals[2]) {
        const res = await adminApiRequest(adminAddr, 'POST', '/admin/api/tcp-addresses', { port: Number(positionals[2]) }, adminToken);
        console.log(JSON.stringify(res.data, null, 2));
        return;
      }
      if (sub === 'list') {
        const res = await adminApiRequest(adminAddr, 'GET', '/admin/api/tcp-addresses', null, adminToken);
        console.log(JSON.stringify(res.data, null, 2));
        return;
      }
    }
    console.error(`Invalid ${cmd} command`);
    process.exitCode = 2;
    return;
  }

  // Self-Hosted Cloud Edge Server (`xgrok server` / `xgrokd`)
  if (cmd === 'server') {
    if (flags.workers && String(flags.workers) !== '1') {
      console.error('[xgrokd] Note: XMux control sessions are stateful in-memory; running single-process event loop.');
    }

    let tcpRange = [20000, 20999];
    if (flags['tcp-port-range']) {
      const [s, e] = String(flags['tcp-port-range']).split('-').map((n) => Number.parseInt(n, 10));
      if (s > 0 && e >= s) tcpRange = [s, e];
    }
    const adminStr = flags['admin-addr'] !== undefined ? String(flags['admin-addr']) : '127.0.0.1:4050';
    let adminHost = '127.0.0.1';
    let adminPort = 4050;
    if (adminStr === 'false' || adminStr === 'none') {
      adminPort = null;
    } else {
      const idx = adminStr.lastIndexOf(':');
      if (idx > 0) {
        adminHost = adminStr.slice(0, idx);
        adminPort = Number.parseInt(adminStr.slice(idx + 1), 10);
      }
    }

    const adminToken = flags['admin-token'] || process.env.XGROK_ADMIN_TOKEN || null;
    const authtoken = flags.authtoken || process.env.XGROK_AUTHTOKEN || null;
    const requireAuth = Boolean(flags['require-auth'] || authtoken);
    const isLoopbackAdmin = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(adminHost.toLowerCase());
    if (adminPort !== null && !isLoopbackAdmin && !adminToken) {
      console.error(
        `[xgrokd] Refusing to bind Admin API on non-loopback "${adminHost}:${adminPort}" without XGROK_ADMIN_TOKEN / --admin-token.`
      );
      process.exitCode = 2;
      return;
    }

    const acmeEmailRaw = flags['acme-email'] || process.env.XGROK_ACME_EMAIL || null;
    const acmeEmail = acmeEmailRaw && String(acmeEmailRaw).trim() ? String(acmeEmailRaw).trim() : null;
    const acmeStaging = Boolean(
      flags['acme-staging'] ||
        process.env.XGROK_ACME_STAGING === '1' ||
        process.env.XGROK_ACME_STAGING === 'true'
    );

    const edge = new XgrokEdgeServer({
      baseDomain: String(flags.domain || 'xgrok.local'),
      host: String(flags.host || '127.0.0.1'),
      publicHost: flags['public-host'] ? String(flags['public-host']) : null,
      controlPort: Number.parseInt(flags['control-port'] || '4443', 10),
      httpPort: Number.parseInt(flags['http-port'] || '8080', 10),
      httpsPort: Number.parseInt(flags['https-port'] || '8443', 10),
      tcpPortRange: tcpRange,
      adminHost,
      adminPort,
      adminToken,
      authtoken,
      requireAuth,
      dbPath: flags.db ? String(flags.db) : path.join(DEFAULT_CONFIG_DIR, 'edge.db'),
      certDir: flags['cert-dir'] ? String(flags['cert-dir']) : path.join(DEFAULT_CONFIG_DIR, 'certs'),
      tlsCert: flags['tls-cert'] ? String(flags['tls-cert']) : null,
      tlsKey: flags['tls-key'] ? String(flags['tls-key']) : null,
      clientCa: flags['client-ca'] ? String(flags['client-ca']) : null,
      acmeEmail,
      acmeStaging,
    });

    const addrs = await edge.start();
    console.log(`[xgrokd] Self-Hosted Edge Server online (v${XGROK_VERSION}, pid=${process.pid})`);
    console.log(`  Base Domain     : *.${addrs.baseDomain}`);
    console.log(`  Control (TLS)   : ${edge.host}:${addrs.controlPort}`);
    console.log(`  HTTP Ingress    : ${edge.host}:${addrs.httpPort}`);
    console.log(`  HTTPS/H2 + SNI  : ${edge.host}:${addrs.httpsPort}`);
    console.log(`  TCP Pool Range  : ${tcpRange[0]}-${tcpRange[1]}`);
    if (addrs.adminPort) {
      console.log(`  Admin Dashboard : http://${adminHost}:${addrs.adminPort}`);
    }

    const shutdown = async () => {
      console.log('\n[xgrokd] Shutting down cleanly...');
      await edge.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  // Agent Tunnel Commands: `http`, `tcp`, `tls`, `start`
  if (['http', 'tcp', 'tls', 'start'].includes(cmd)) {
    const userCfg = loadUserConfig(flags.config ? path.resolve(String(flags.config)) : null);
    let endpoints = [];

    if (cmd === 'start') {
      const requestedNames = positionals.slice(1);
      if (flags.all || requestedNames.length === 0) {
        endpoints = userCfg.endpoints;
      } else {
        endpoints = userCfg.endpoints.filter((e) => requestedNames.includes(e.name));
      }
      if (endpoints.length === 0) {
        console.error('No endpoints matched in config file. Use `xgrok config init` or pass --config <file>.');
        process.exitCode = 1;
        return;
      }
    } else {
      const target = positionals[1];
      if (!target) {
        console.error(`Usage: xgrok ${cmd} <port|url|file://dir>`);
        process.exitCode = 2;
        return;
      }
      let remotePort = null;
      if (flags['remote-addr']) {
        const idx = String(flags['remote-addr']).lastIndexOf(':');
        if (idx >= 0) remotePort = Number.parseInt(String(flags['remote-addr']).slice(idx + 1), 10);
      } else if (flags['remote-port']) {
        remotePort = Number.parseInt(String(flags['remote-port']), 10);
      }

      endpoints = [
        {
          name: flags.name ? String(flags.name) : 'command_line',
          proto: cmd === 'http' ? (flags.scheme === 'http' ? 'http' : 'https') : cmd,
          addr: target,
          domain: flags.domain ? String(flags.domain) : flags.url ? String(flags.url).replace(/^https?:\/\//i, '') : null,
          subdomain: flags.subdomain ? String(flags.subdomain) : null,
          remotePort,
          poolingEnabled: Boolean(flags['pooling-enabled']),
          poolStrategy: flags['pool-strategy'] ? String(flags['pool-strategy']) : 'round-robin',
          hostHeader: flags['host-header'] ? String(flags['host-header']) : null,
          upstreamProtocol: flags['upstream-protocol'] ? String(flags['upstream-protocol']) : null,
          terminateAt: flags['terminate-at'] ? String(flags['terminate-at']) : cmd === 'tls' ? 'upstream' : 'edge',
          inspect: flags.inspect !== 'false',
          trafficPolicy: buildPolicyFromFlags(flags, multiFlags, cmd),
        },
      ];
    }

    const agent = new XgrokAgent({
      serverAddr: String(flags['server-addr'] || userCfg.serverAddr || '127.0.0.1:4443'),
      authtoken: String(flags.authtoken || userCfg.authtoken || ''),
      webAddr: flags['web-addr'] !== undefined ? String(flags['web-addr']) : userCfg.webAddr,
      standalone: Boolean(flags.standalone),
      standaloneOpts: {
        baseDomain: String(flags['base-domain'] || 'xgrok.local'),
        httpPort: flags['edge-http-port'] ? Number(flags['edge-http-port']) : 8080,
        httpsPort: flags['edge-https-port'] ? Number(flags['edge-https-port']) : 8443,
        adminPort: flags['edge-admin-port'] ? Number(flags['edge-admin-port']) : null,
      },
      publicRelay: Boolean(flags.public || flags.provider),
      relayProvider: String(flags.provider || 'localhost.run'),
      sshTarget: flags['ssh-target'] ? String(flags['ssh-target']) : null,
      sshRemotePort: flags['ssh-remote-port'] ? Number(flags['ssh-remote-port']) : 80,
      eventDestinations: userCfg.eventDestinations || [],
      geoCidrMap: userCfg.geoCidrMap || null,
      inspectorDbPath: flags['inspector-db'] ? String(flags['inspector-db']) : path.join(DEFAULT_CONFIG_DIR, 'inspector.db'),
    });

    await agent.start(endpoints);

    const tui = new TerminalUI(agent, {
      enabled: flags.log !== 'stdout' && userCfg.consoleUi,
      structuredLog: flags.log === 'stdout',
    });
    tui.start();

    const shutdown = async () => {
      tui.stop();
      await agent.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  console.error(`Unknown command: ${cmd}. Run \`xgrok --help\`.`);
  process.exitCode = 2;
}

module.exports = { runCli, parseArgs, buildPolicyFromFlags };
