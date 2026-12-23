'use strict';

const { spawn } = require('node:child_process');
const { EventEmitter } = require('node:events');

// ---------------------------------------------------------------------------
// Zero-VPS Free Public Ingress Relay Adapter
// Bridges a local xgrok HTTP/Policy/Inspector gateway to a public HTTPS URL
// via system OpenSSH (localhost.run / pinggy / serveo / custom-ssh) or cloudflared.
// ---------------------------------------------------------------------------

const URL_PATTERNS = {
  'localhost.run': /(https:\/\/(?!admin\.|www\.|docs\.)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:lhr\.life|localhost\.run))/i,
  pinggy: /(https:\/\/[a-z0-9-]+\.a\.free\.pinggy\.link|https:\/\/[a-z0-9-]+\.pinggy\.link)/i,
  serveo: /(https:\/\/[a-z0-9-]+\.serveo\.net|https:\/\/[a-z0-9-]+\.serveousercontent\.com)/i,
  cloudflared: /(https:\/\/[a-z0-9-]+\.trycloudflare\.com)/i,
  'custom-ssh': /(https?:\/\/[^\s]+)(?=\s)/i,
};

class PublicRelayAdapter extends EventEmitter {
  constructor(options = {}) {
    super();
    this.provider = String(options.provider || 'localhost.run').toLowerCase();
    this.localPort = options.localPort;
    this.localHost = options.localHost || '127.0.0.1';
    this.customSshTarget = options.sshTarget || null; // e.g., user@vps.example.com
    this.customRemotePort = options.sshRemotePort || 80;
    this.subdomain = options.subdomain || null;
    this.autoReconnect = options.autoReconnect !== false;

    this.child = null;
    this.publicUrl = null;
    this.stopped = false;
    this._reconnectTimer = null;
    this._backoffMs = 1000;
  }

  _buildCommand() {
    const target = `${this.localHost}:${this.localPort}`;
    if (this.provider === 'cloudflared') {
      return {
        cmd: 'cloudflared',
        args: ['tunnel', '--no-autoupdate', '--url', `http://${target}`],
      };
    }

    const commonSsh = [
      '-o',
      'StrictHostKeyChecking=yes',
      '-o',
      'BatchMode=yes',
      '-o',
      'ServerAliveInterval=30',
      '-o',
      'ServerAliveCountMax=3',
      '-o',
      'ExitOnForwardFailure=yes',
      '-T',
    ];

    if (this.provider === 'pinggy') {
      return {
        cmd: 'ssh',
        args: ['-p', '443', ...commonSsh, `-R0:${target}`, 'a.pinggy.io'],
      };
    }
    if (this.provider === 'serveo') {
      const bind = this.subdomain ? `${this.subdomain}:80:${target}` : `80:${target}`;
      return {
        cmd: 'ssh',
        args: [...commonSsh, '-R', bind, 'serveo.net'],
      };
    }
    if (this.provider === 'custom-ssh' && this.customSshTarget) {
      return {
        cmd: 'ssh',
        args: [...commonSsh, '-N', '-R', `${this.customRemotePort}:${target}`, this.customSshTarget],
      };
    }
    // Default: localhost.run
    return {
      cmd: 'ssh',
      args: [...commonSsh, '-R', `80:${target}`, 'nokey@localhost.run'],
    };
  }

  start(timeoutMs = 20000) {
    this.stopped = false;
    return new Promise((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
        this.off('url', onUrl);
        this.off('fatal', onErr);
      };
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          cleanup();
          this.stop().catch(() => {});
          reject(new Error(`Public relay (${this.provider}) timed out waiting for public URL`));
        }
      }, timeoutMs);
      timer.unref();

      const onUrl = (url) => {
        if (!settled) {
          settled = true;
          cleanup();
          resolve(url);
        }
      };

      const onErr = (err) => {
        if (!settled) {
          settled = true;
          cleanup();
          this.stop().catch(() => {});
          reject(err);
        }
      };

      this.once('url', onUrl);
      this.once('fatal', onErr);
      this._spawnChild();
    });
  }

  _spawnChild() {
    if (this.stopped) return;
    const { cmd, args } = this._buildCommand();
    const pattern = URL_PATTERNS[this.provider] || URL_PATTERNS['localhost.run'];

    let child;
    try {
      child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    } catch (err) {
      this.emit('fatal', err);
      return;
    }
    this.child = child;

    let scanBuf = '';
    const inspectChunk = (chunk) => {
      const text = chunk.toString('utf8');
      this.emit('output', text);
      if (!this.publicUrl) {
        scanBuf += text;
        const m = scanBuf.match(pattern);
        if (m && m[1]) {
          this.publicUrl = m[1];
          this._backoffMs = 1000;
          this.emit('url', this.publicUrl);
        } else if (scanBuf.length > 4096) {
          scanBuf = scanBuf.slice(-4096);
        }
      }
    };

    child.stdout.on('data', inspectChunk);
    child.stderr.on('data', inspectChunk);

    child.on('error', (err) => {
      this.emit('fatal', new Error(`Failed to spawn "${cmd}": ${err.message}`));
    });

    child.on('close', (code) => {
      this.child = null;
      if (this.stopped) return;
      this.emit('disconnect', code);
      if (this.autoReconnect) {
        this.publicUrl = null;
        const delay = this._backoffMs;
        this._backoffMs = Math.min(15000, this._backoffMs * 2);
        this._reconnectTimer = setTimeout(() => this._spawnChild(), delay);
        this._reconnectTimer.unref();
      }
    });
  }

  async stop() {
    this.stopped = true;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    if (this.child) {
      const c = this.child;
      this.child = null;
      try {
        c.kill('SIGTERM');
      } catch {
        // already dead
      }
    }
  }
}

module.exports = { PublicRelayAdapter, URL_PATTERNS };
