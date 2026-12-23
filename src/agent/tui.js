'use strict';

const { XGROK_VERSION } = require('../protocol/http_tunnel');

// ---------------------------------------------------------------------------
// Classic ngrok-style ANSI Terminal UI & Structured Stdout Logger
// ---------------------------------------------------------------------------

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  magenta: '\x1b[35m',
  clear: '\x1b[2J\x1b[H',
};

function colorStatus(code) {
  if (code >= 500) return `${ANSI.red}${code}${ANSI.reset}`;
  if (code >= 400) return `${ANSI.yellow}${code}${ANSI.reset}`;
  if (code >= 300) return `${ANSI.cyan}${code}${ANSI.reset}`;
  return `${ANSI.green}${code}${ANSI.reset}`;
}

class TerminalUI {
  constructor(agent, options = {}) {
    this.agent = agent;
    this.enabled = Boolean(options.enabled && process.stdout.isTTY);
    this.structuredLog = Boolean(options.structuredLog || !this.enabled);
    this.recentLogs = [];
    this.maxLogs = 12;
    this._timer = null;

    this._onHttp = (tx) => {
      if (this.structuredLog) {
        const line = `[xgrok] ${tx.method} ${tx.path} -> ${tx.status_code} (${tx.duration_ms.toFixed(1)}ms) [${tx.tunnel_name}]`;
        console.log(line);
      } else {
        this.recentLogs.unshift(tx);
        if (this.recentLogs.length > this.maxLogs) this.recentLogs.pop();
        this.render();
      }
    };
  }

  start() {
    this.agent.on('http_transaction', this._onHttp);
    if (this.enabled) {
      this.render();
      this._timer = setInterval(() => this.render(), 1000);
      this._timer.unref();
    } else {
      const st = this.agent.getStatus();
      console.log(`[xgrok] status=${st.status} mode=${st.mode} inspector=${st.web_interface || 'disabled'}`);
      for (const t of this.agent.getTunnelsApiList()) {
        console.log(`[xgrok] forwarding ${t.public_url} -> ${t.config.addr} (${t.name})`);
      }
    }
  }

  render() {
    if (!this.enabled) return;
    const st = this.agent.getStatus();
    const tunnels = this.agent.getTunnelsApiList();

    // Aggregate metrics across tunnels
    let ttl = 0;
    let opn = 0;
    let rt1 = 0;
    let rt5 = 0;
    let p50 = 0;
    let p90 = 0;
    for (const t of tunnels) {
      ttl += t.metrics.conns.count + t.metrics.http.count;
      opn += t.metrics.conns.gauge;
      rt1 += t.metrics.http.rate1;
      rt5 += t.metrics.http.rate5;
      p50 = Math.max(p50, t.metrics.http.p50);
      p90 = Math.max(p90, t.metrics.http.p90);
    }

    const statusColor = st.status === 'online' ? ANSI.green : ANSI.yellow;
    const lines = [
      `${ANSI.cyan}${ANSI.bold}xgrok${ANSI.reset} ${ANSI.dim}(v${XGROK_VERSION} — Self-Hosted Free Enterprise Edition, Ctrl+C to quit)${ANSI.reset}`,
      '',
      `Session Status                ${statusColor}${st.status}${ANSI.reset}`,
      `Mode                          ${st.mode}`,
      `Latency                       ${st.rtt_ms.toFixed(1)}ms`,
      `Web Interface                 ${ANSI.cyan}${st.web_interface || 'disabled'}${ANSI.reset}`,
    ];

    for (const t of tunnels) {
      lines.push(
        `Forwarding                    ${ANSI.green}${t.public_url}${ANSI.reset} -> ${t.config.addr} ${ANSI.dim}[${t.name}]${ANSI.reset}`
      );
    }

    lines.push('');
    lines.push(
      `Connections                   ttl     opn     rt1     rt5     p50(ms) p90(ms)`
    );
    lines.push(
      `                              ${String(ttl).padEnd(8)}${String(opn).padEnd(8)}${rt1.toFixed(2).padEnd(8)}${rt5.toFixed(2).padEnd(8)}${p50.toFixed(1).padEnd(8)}${p90.toFixed(1)}`
    );
    lines.push('');
    lines.push(`${ANSI.bold}HTTP Requests${ANSI.reset}`);
    lines.push(`${ANSI.dim}-------------${ANSI.reset}`);

    if (this.recentLogs.length === 0) {
      lines.push(`${ANSI.dim}(waiting for incoming traffic...)${ANSI.reset}`);
    } else {
      for (const tx of this.recentLogs) {
        const timeStr = (tx.ts || '').slice(11, 19);
        lines.push(
          `${ANSI.dim}${timeStr}${ANSI.reset}  ${tx.method.padEnd(6)} ${String(tx.path).slice(0, 44).padEnd(45)} ${colorStatus(tx.status_code)} ${ANSI.dim}${tx.duration_ms.toFixed(1)}ms${ANSI.reset}`
        );
      }
    }

    process.stdout.write(ANSI.clear + lines.join('\n') + '\n');
  }

  stop() {
    this.agent.off('http_transaction', this._onHttp);
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}

module.exports = { TerminalUI };
