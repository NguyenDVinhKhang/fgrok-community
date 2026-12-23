'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

class EdgeStore {
  constructor(dbPath = ':memory:') {
    if (dbPath && dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.dbPath = dbPath;
    this.maxAuditRows = 5000;
    this._auditWrites = 0;
    this.db = new DatabaseSync(dbPath);
    if (dbPath && dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;');
    }
    this._initSchema();
    this._stmtInsertAudit = this.db.prepare(
      'INSERT INTO audit_logs (ts, event, endpoint, client_ip, detail_json) VALUES (?, ?, ?, ?, ?)'
    );
    this._stmtPruneAudit = this.db.prepare(
      'DELETE FROM audit_logs WHERE id <= (SELECT MAX(id) - ? FROM audit_logs)'
    );
    this._stmtVerifyToken = this.db.prepare(
      'SELECT id, label, created_at FROM api_tokens WHERE token_hash = ? AND active = 1'
    );
    this._stmtReservedDomain = this.db.prepare(
      'SELECT domain, owner_token_id, created_at FROM reserved_domains WHERE domain = ?'
    );
  }

  _initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS api_tokens (
        id TEXT PRIMARY KEY,
        token_hash TEXT UNIQUE NOT NULL,
        label TEXT NOT NULL,
        created_at TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
      );
      CREATE TABLE IF NOT EXISTS reserved_domains (
        domain TEXT PRIMARY KEY,
        owner_token_id TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS reserved_tcp_ports (
        port INTEGER PRIMARY KEY,
        owner_token_id TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        event TEXT NOT NULL,
        endpoint TEXT,
        client_ip TEXT,
        detail_json TEXT
      );
    `);
  }

  createToken(label = 'default', explicitToken = null) {
    const rawToken = explicitToken || `xg_${crypto.randomBytes(24).toString('hex')}`;
    const id = `tok_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    this.db
      .prepare('INSERT INTO api_tokens (id, token_hash, label, created_at, active) VALUES (?, ?, ?, ?, 1)')
      .run(id, hashToken(rawToken), label, now);
    return { id, label, token: rawToken, created_at: now };
  }

  ensureToken(rawToken, label = 'master') {
    const h = hashToken(rawToken);
    const row = this.db.prepare('SELECT id, label, active FROM api_tokens WHERE token_hash = ?').get(h);
    if (row) return row;
    return this.createToken(label, rawToken);
  }

  verifyToken(rawToken) {
    if (!rawToken) return null;
    const h = hashToken(rawToken);
    return this._stmtVerifyToken.get(h) || null;
  }

  listTokens() {
    return this.db
      .prepare('SELECT id, label, created_at, active FROM api_tokens ORDER BY created_at DESC')
      .all();
  }

  revokeToken(id) {
    const info = this.db.prepare('UPDATE api_tokens SET active = 0 WHERE id = ?').run(id);
    return info.changes > 0;
  }

  reserveDomain(domain, ownerTokenId = null) {
    const clean = String(domain).toLowerCase().trim();
    const now = new Date().toISOString();
    this.db
      .prepare('INSERT OR REPLACE INTO reserved_domains (domain, owner_token_id, created_at) VALUES (?, ?, ?)')
      .run(clean, ownerTokenId, now);
    return { domain: clean, owner_token_id: ownerTokenId, created_at: now };
  }

  /**
   * Look up exact domain reservation OR parent wildcard reservation (e.g., `*.corp.local` covers `api.corp.local`).
   */
  getReservedDomain(domain) {
    const clean = String(domain || '').toLowerCase().trim();
    if (!clean) return null;
    const exact = this._stmtReservedDomain.get(clean);
    if (exact) return exact;

    const dotIdx = clean.indexOf('.');
    if (dotIdx > 0 && !clean.startsWith('*.')) {
      const wild = `*${clean.slice(dotIdx)}`;
      const parent = this._stmtReservedDomain.get(wild);
      if (parent) return parent;
    }
    return null;
  }

  listReservedDomains() {
    return this.db.prepare('SELECT domain, owner_token_id, created_at FROM reserved_domains ORDER BY domain').all();
  }

  deleteReservedDomain(domain) {
    return this.db.prepare('DELETE FROM reserved_domains WHERE domain = ?').run(String(domain).toLowerCase()).changes > 0;
  }

  reserveTcpPort(port, ownerTokenId = null) {
    const p = Number.parseInt(port, 10);
    const now = new Date().toISOString();
    this.db
      .prepare('INSERT OR REPLACE INTO reserved_tcp_ports (port, owner_token_id, created_at) VALUES (?, ?, ?)')
      .run(p, ownerTokenId, now);
    return { port: p, owner_token_id: ownerTokenId, created_at: now };
  }

  getReservedTcpPort(port) {
    return (
      this.db
        .prepare('SELECT port, owner_token_id, created_at FROM reserved_tcp_ports WHERE port = ?')
        .get(Number.parseInt(port, 10)) || null
    );
  }

  listReservedTcpPorts() {
    return this.db.prepare('SELECT port, owner_token_id, created_at FROM reserved_tcp_ports ORDER BY port').all();
  }

  deleteReservedTcpPort(port) {
    return this.db.prepare('DELETE FROM reserved_tcp_ports WHERE port = ?').run(Number.parseInt(port, 10)).changes > 0;
  }

  appendAudit(event, endpoint = null, clientIp = null, detail = {}) {
    const ts = new Date().toISOString();
    this._stmtInsertAudit.run(ts, String(event), endpoint, clientIp, JSON.stringify(detail || {}));
    this._auditWrites++;
    if (this._auditWrites >= 100) {
      this._auditWrites = 0;
      this._stmtPruneAudit.run(this.maxAuditRows);
    }
  }

  listAudit(limit = 100) {
    return this.db
      .prepare('SELECT id, ts, event, endpoint, client_ip, detail_json FROM audit_logs ORDER BY id DESC LIMIT ?')
      .all(Math.min(500, Math.max(1, Number(limit) || 100)))
      .map((r) => ({ ...r, detail: JSON.parse(r.detail_json || '{}') }));
  }

  close() {
    if (this.db) {
      try {
        this.db.close();
      } catch {
        // ignore double close
      }
      this.db = null;
    }
  }
}

module.exports = { EdgeStore };
