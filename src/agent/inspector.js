'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const { acceptWebSocketUpgrade } = require('../protocol/ws_frame');
const { readBoundedJson, isAllowedLocalRequest } = require('../protocol/http_tunnel');
const { renderInspectorHtml } = require('./ui_4040');

const MAX_PREVIEW_DECOMPRESS_BYTES = 4 * 1024 * 1024;

function decodeBodyForPreview(buf, contentEncoding) {
  if (!buf || buf.length === 0) return '';
  let decoded = buf;
  const enc = String(contentEncoding || '').toLowerCase();
  const zOpts = { maxOutputLength: MAX_PREVIEW_DECOMPRESS_BYTES };
  try {
    if (enc.includes('br')) decoded = zlib.brotliDecompressSync(buf, zOpts);
    else if (enc.includes('gzip')) decoded = zlib.gunzipSync(buf, zOpts);
    else if (enc.includes('deflate')) decoded = zlib.inflateSync(buf, zOpts);
  } catch (err) {
    if (err && err.code === 'ERR_BUFFER_TOO_LARGE') {
      return '[Decompressed preview truncated: exceeds 4 MiB safety limit]';
    }
    decoded = buf;
  }
  return decoded.toString('utf8');
}

function buildRawHttpRequest(method, reqPath, headers, bodyText) {
  const lines = [`${method} ${reqPath} HTTP/1.1`];
  for (const [k, v] of Object.entries(headers || {})) {
    lines.push(`${k}: ${v}`);
  }
  lines.push('', bodyText || '');
  return lines.join('\r\n');
}

function buildRawHttpResponse(statusCode, statusMessage, headers, bodyText) {
  const lines = [`HTTP/1.1 ${statusCode} ${statusMessage || 'OK'}`];
  for (const [k, v] of Object.entries(headers || {})) {
    lines.push(`${k}: ${v}`);
  }
  lines.push('', bodyText || '');
  return lines.join('\r\n');
}

function buildCurlCommand(publicUrl, method, reqPath, headers, bodyText) {
  const base = (publicUrl || 'http://127.0.0.1').replace(/\/+$/, '');
  const parts = [`curl -X ${method} '${base}${reqPath}'`];
  for (const [k, v] of Object.entries(headers || {})) {
    if (['host', 'content-length'].includes(k.toLowerCase())) continue;
    const valStr = Array.isArray(v) ? v.join('; ') : String(v);
    parts.push(`-H '${k}: ${valStr.replace(/'/g, "'\\''")}'`);
  }
  if (bodyText && bodyText.length > 0) {
    parts.push(`--data-raw '${bodyText.replace(/'/g, "'\\''")}'`);
  }
  return parts.join(' \\\n  ');
}

class LocalInspectorServer {
  constructor(agent, options = {}) {
    this.agent = agent;
    this.host = options.host || '127.0.0.1';
    if (!['127.0.0.1', 'localhost', '::1', '[::1]'].includes(this.host.toLowerCase())) throw new Error('Inspector is local-only');
    this.port = options.port !== undefined ? options.port : 4040;
    this.maxCaptureBytes = options.maxCaptureBytes || 2 * 1024 * 1024;
    this.maxStoredRows = options.maxStoredRows || 1000;
    this.dbPath = options.dbPath || ':memory:';

    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;');
    }
    this._initSchema();
    this._writesSincePrune = 0;
    this._stmtInsertTx = this.db.prepare(
      `INSERT INTO http_requests (
        id, ts, tunnel_name, public_url, client_ip, method, path,
        status_code, status_message, duration_ms,
        req_headers_json, req_body_b64, res_headers_json, res_body_b64,
        matched_actions_json, replayed_from
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    this._stmtPruneTx = this.db.prepare(
      'DELETE FROM http_requests WHERE rowid <= (SELECT MAX(rowid) - ? FROM http_requests)'
    );
    this._stmtGetTx = this.db.prepare('SELECT * FROM http_requests WHERE id = ?');
    this._stmtListAll = this.db.prepare(
      'SELECT id, ts, tunnel_name, public_url, client_ip, method, path, status_code, duration_ms, matched_actions_json, replayed_from FROM http_requests ORDER BY rowid DESC LIMIT ?'
    );
    this._stmtListByTunnel = this.db.prepare(
      'SELECT id, ts, tunnel_name, public_url, client_ip, method, path, status_code, duration_ms, matched_actions_json, replayed_from FROM http_requests WHERE tunnel_name = ? ORDER BY rowid DESC LIMIT ?'
    );

    this.server = null;
    this.wsClients = new Set();
    this.activeSockets = new Set();
  }

  _initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS http_requests (
        id TEXT PRIMARY KEY,
        ts TEXT NOT NULL,
        tunnel_name TEXT NOT NULL,
        public_url TEXT,
        client_ip TEXT,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status_code INTEGER,
        status_message TEXT,
        duration_ms REAL,
        req_headers_json TEXT,
        req_body_b64 TEXT,
        res_headers_json TEXT,
        res_body_b64 TEXT,
        matched_actions_json TEXT,
        replayed_from TEXT
      );
    `);
  }

  async start() {
    this.server = http.createServer((req, res) => this._handleHttp(req, res));
    this.server.on('connection', (sock) => {
      this.activeSockets.add(sock);
      sock.on('close', () => this.activeSockets.delete(sock));
    });
    this.server.on('upgrade', (req, socket) => {
      if (!isAllowedLocalRequest(req, this.host)) {
        socket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
        socket.destroy();
        return;
      }
      const u = new URL(req.url || '/', 'http://localhost');
      if (u.pathname === '/api/ws') {
        const ws = acceptWebSocketUpgrade(req, socket);
        if (ws) {
          this.wsClients.add(ws);
          ws.on('close', () => this.wsClients.delete(ws));
        }
        return;
      }
      socket.destroy();
    });

    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.port, this.host, () => {
        this.server.off('error', reject);
        resolve();
      });
    });

    return { host: this.host, port: this.server.address().port };
  }

  address() {
    if (!this.server || !this.server.address()) return null;
    return { host: this.host, port: this.server.address().port };
  }

  recordHttpTransaction(tx) {
    const id = tx.id || `req_${crypto.randomBytes(6).toString('hex')}`;
    const ts = tx.ts || new Date().toISOString();
    const reqBuf = Buffer.isBuffer(tx.reqBody) ? tx.reqBody : Buffer.from(tx.reqBody || '');
    const resBuf = Buffer.isBuffer(tx.resBody) ? tx.resBody : Buffer.from(tx.resBody || '');
    const reqSlice = reqBuf.length > this.maxCaptureBytes ? reqBuf.subarray(0, this.maxCaptureBytes) : reqBuf;
    const resSlice = resBuf.length > this.maxCaptureBytes ? resBuf.subarray(0, this.maxCaptureBytes) : resBuf;

    this._stmtInsertTx.run(
      id,
      ts,
      tx.tunnelName || 'default',
      tx.publicUrl || '',
      tx.clientIp || '',
      tx.method || 'GET',
      tx.path || '/',
      tx.statusCode || 0,
      tx.statusMessage || '',
      Number((tx.durationMs || 0).toFixed(3)),
      JSON.stringify(tx.reqHeaders || {}),
      reqSlice.toString('base64'),
      JSON.stringify(tx.resHeaders || {}),
      resSlice.toString('base64'),
      JSON.stringify(tx.matchedActions || []),
      tx.replayedFrom || null
    );

    // Prune older entries periodically using O(log N) rowid bound
    this._writesSincePrune++;
    if (this._writesSincePrune >= 50) {
      this._writesSincePrune = 0;
      this._stmtPruneTx.run(this.maxStoredRows);
    }

    const summary = {
      id,
      ts,
      tunnel_name: tx.tunnelName || 'default',
      public_url: tx.publicUrl || '',
      client_ip: tx.clientIp || '',
      method: tx.method || 'GET',
      path: tx.path || '/',
      status_code: tx.statusCode || 0,
      duration_ms: Number((tx.durationMs || 0).toFixed(3)),
      matched_actions: tx.matchedActions || [],
      replayed_from: tx.replayedFrom || null,
    };

    this.broadcast({ type: 'http_request', data: summary });
    return summary;
  }

  broadcast(msg) {
    for (const ws of this.wsClients) {
      try {
        ws.sendJson(msg);
      } catch {
        this.wsClients.delete(ws);
      }
    }
  }

  getTransactionById(id) {
    const row = this._stmtGetTx.get(id);
    if (!row) return null;
    const reqHeaders = JSON.parse(row.req_headers_json || '{}');
    const resHeaders = JSON.parse(row.res_headers_json || '{}');
    const reqBuf = Buffer.from(row.req_body_b64 || '', 'base64');
    const resBuf = Buffer.from(row.res_body_b64 || '', 'base64');
    const reqText = decodeBodyForPreview(reqBuf, reqHeaders['content-encoding']);
    const resText = decodeBodyForPreview(resBuf, resHeaders['content-encoding']);

    return {
      id: row.id,
      uri: `/api/requests/http/${row.id}`,
      ts: row.ts,
      tunnel_name: row.tunnel_name,
      public_url: row.public_url,
      client_ip: row.client_ip,
      method: row.method,
      path: row.path,
      status_code: row.status_code,
      status_message: row.status_message,
      duration_ms: row.duration_ms,
      matched_actions: JSON.parse(row.matched_actions_json || '[]'),
      replayed_from: row.replayed_from,
      request: {
        headers: reqHeaders,
        body_b64: row.req_body_b64,
        body_text: reqText,
        raw: buildRawHttpRequest(row.method, row.path, reqHeaders, reqText),
      },
      response: {
        headers: resHeaders,
        body_b64: row.res_body_b64,
        body_text: resText,
        raw: buildRawHttpResponse(row.status_code, row.status_message, resHeaders, resText),
      },
      curl: buildCurlCommand(row.public_url, row.method, row.path, reqHeaders, reqText),
    };
  }

  listTransactions({ limit = 100, tunnelName = null } = {}) {
    const cap = Math.min(500, Math.max(1, Number(limit) || 100));
    const rows = tunnelName ? this._stmtListByTunnel.all(tunnelName, cap) : this._stmtListAll.all(cap);

    return rows.map((r) => ({
      id: r.id,
      uri: `/api/requests/http/${r.id}`,
      ts: r.ts,
      tunnel_name: r.tunnel_name,
      public_url: r.public_url,
      client_ip: r.client_ip,
      method: r.method,
      path: r.path,
      status_code: r.status_code,
      duration_ms: r.duration_ms,
      matched_actions: JSON.parse(r.matched_actions_json || '[]'),
      replayed_from: r.replayed_from,
    }));
  }

  clearTransactions() {
    this.db.exec('DELETE FROM http_requests');
  }

  async _handleHttp(req, res) {
    const sendJson = (code, obj) => {
      const buf = Buffer.from(JSON.stringify(obj, null, 2), 'utf8');
      res.writeHead(code, {
        'Content-Type': 'application/json',
        'Content-Length': String(buf.length),
      });
      res.end(buf);
    };

    // Block cross-origin CSRF & DNS Rebinding attacks targeting 127.0.0.1:4040
    if (!isAllowedLocalRequest(req, this.host)) {
      sendJson(403, { error: 'Forbidden', detail: 'Cross-origin or DNS Rebinding request rejected on local inspector' });
      return;
    }

    const u = new URL(req.url || '/', 'http://localhost');

    try {
      if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/inspect/http')) {
        const html = renderInspectorHtml();
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && u.pathname === '/api/status') {
        sendJson(200, this.agent.getStatus());
        return;
      }

      if (u.pathname === '/api/tunnels') {
        if (req.method === 'GET') {
          sendJson(200, { tunnels: this.agent.getTunnelsApiList(), uri: '/api/tunnels' });
          return;
        }
        if (req.method === 'POST') {
          const body = await readBoundedJson(req);
          const created = await this.agent.startTunnel(body);
          sendJson(201, created);
          return;
        }
      }

      if (u.pathname.startsWith('/api/tunnels/')) {
        const name = decodeURIComponent(u.pathname.slice('/api/tunnels/'.length));
        if (req.method === 'GET') {
          const found = this.agent.getTunnelsApiList().find((t) => t.name === name);
          if (!found) {
            sendJson(404, { error: `Tunnel "${name}" not found` });
            return;
          }
          sendJson(200, found);
          return;
        }
        if (req.method === 'DELETE') {
          const stopped = await this.agent.stopTunnel(name);
          if (!stopped) {
            sendJson(404, { error: `Tunnel "${name}" not found` });
            return;
          }
          res.writeHead(204);
          res.end();
          return;
        }
      }

      if (u.pathname === '/api/requests/http') {
        if (req.method === 'GET') {
          const limit = u.searchParams.get('limit') || '100';
          const tunnelName = u.searchParams.get('tunnel_name') || null;
          sendJson(200, {
            requests: this.listTransactions({ limit, tunnelName }),
            uri: '/api/requests/http',
          });
          return;
        }
        if (req.method === 'DELETE') {
          this.clearTransactions();
          res.writeHead(204);
          res.end();
          return;
        }
        if (req.method === 'POST') {
          const body = await readBoundedJson(req);
          const orig = this.getTransactionById(body.id);
          if (!orig) {
            sendJson(404, { error: `Captured request "${body.id}" not found` });
            return;
          }
          const replayed = await this.agent.replayRequest(orig, body.tunnel_name || orig.tunnel_name, body.overrides || null);
          sendJson(201, replayed);
          return;
        }
      }

      if (req.method === 'GET' && u.pathname.startsWith('/api/requests/http/')) {
        const id = decodeURIComponent(u.pathname.slice('/api/requests/http/'.length));
        const item = this.getTransactionById(id);
        if (!item) {
          sendJson(404, { error: `Request "${id}" not found` });
          return;
        }
        sendJson(200, item);
        return;
      }

      if (u.pathname === '/api/policy') {
        const tunnelName = u.searchParams.get('tunnel');
        if (req.method === 'GET') {
          const pol = this.agent.getTunnelPolicy(tunnelName);
          sendJson(200, { tunnel: tunnelName, policy: pol });
          return;
        }
        if (req.method === 'PUT') {
          const body = await readBoundedJson(req);
          const updated = await this.agent.updateTunnelPolicy(tunnelName || body.tunnel, body.policy);
          sendJson(200, { updated, tunnel: tunnelName || body.tunnel, policy: body.policy });
          return;
        }
      }

      sendJson(404, { error: 'Not Found' });
    } catch (err) {
      sendJson(500, { error: err.message });
    }
  }

  async close() {
    for (const ws of this.wsClients) {
      try {
        ws.close();
      } catch {
        // ignore
      }
    }
    this.wsClients.clear();
    for (const s of this.activeSockets) {
      if (!s.destroyed) s.destroy();
    }
    this.activeSockets.clear();
    if (this.server) {
      if (typeof this.server.closeAllConnections === 'function') {
        this.server.closeAllConnections();
      }
      await new Promise((r) => this.server.close(() => r()));
      this.server = null;
    }
    if (this.db) {
      try {
        this.db.close();
      } catch {
        // ignore
      }
      this.db = null;
    }
  }
}

module.exports = { LocalInspectorServer };
