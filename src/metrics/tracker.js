'use strict';

// ---------------------------------------------------------------------------
// Real-Time EWMA Rate (1m/5m/15m) & Sliding Percentile (p50/p90/p95/p99)
// Compatible with ngrok's /api/tunnels metrics schema and TUI display.
// ---------------------------------------------------------------------------

const TICK_SEC = 5;
const ALPHA_1 = 1 - Math.exp(-TICK_SEC / 60);
const ALPHA_5 = 1 - Math.exp(-TICK_SEC / 300);
const ALPHA_15 = 1 - Math.exp(-TICK_SEC / 900);
const MAX_SAMPLES = 2048;

class EwmaRate {
  constructor() {
    this.uncounted = 0;
    this.rate1 = 0;
    this.rate5 = 0;
    this.rate15 = 0;
    this.initialized = false;
  }

  mark(n = 1) {
    this.uncounted += n;
  }

  tick() {
    const instant = this.uncounted / TICK_SEC;
    this.uncounted = 0;
    if (!this.initialized) {
      this.rate1 = instant;
      this.rate5 = instant;
      this.rate15 = instant;
      this.initialized = true;
      return;
    }
    this.rate1 += ALPHA_1 * (instant - this.rate1);
    this.rate5 += ALPHA_5 * (instant - this.rate5);
    this.rate15 += ALPHA_15 * (instant - this.rate15);
  }
}

class LatencyReservoir {
  constructor(capacity = MAX_SAMPLES) {
    this.capacity = capacity;
    this.samples = [];
    this.cursor = 0;
  }

  record(ms) {
    if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return;
    if (this.samples.length < this.capacity) {
      this.samples.push(ms);
    } else {
      this.samples[this.cursor] = ms;
      this.cursor = (this.cursor + 1) % this.capacity;
    }
  }

  percentiles() {
    if (this.samples.length === 0) {
      return { p50: 0, p90: 0, p95: 0, p99: 0 };
    }
    const sorted = this.samples.slice().sort((a, b) => a - b);
    const pick = (q) => {
      const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1));
      return Number(sorted[idx].toFixed(3));
    };
    return {
      p50: pick(0.5),
      p90: pick(0.9),
      p95: pick(0.95),
      p99: pick(0.99),
    };
  }
}

class MetricsTracker {
  constructor() {
    this.connsCount = 0;
    this.connsGauge = 0;
    this.connsEwma = new EwmaRate();
    this.connsLatency = new LatencyReservoir();

    this.httpCount = 0;
    this.httpEwma = new EwmaRate();
    this.httpLatency = new LatencyReservoir();

    this._timer = setInterval(() => {
      this.connsEwma.tick();
      this.httpEwma.tick();
    }, TICK_SEC * 1000);
    this._timer.unref();
  }

  connOpen() {
    this.connsCount++;
    this.connsGauge++;
    this.connsEwma.mark(1);
  }

  connClose(durationMs = 0) {
    this.connsGauge = Math.max(0, this.connsGauge - 1);
    if (durationMs > 0) this.connsLatency.record(durationMs);
  }

  httpRequest(durationMs = 0) {
    this.httpCount++;
    this.httpEwma.mark(1);
    this.httpLatency.record(durationMs);
  }

  snapshot() {
    const cPct = this.connsLatency.percentiles();
    const hPct = this.httpLatency.percentiles();
    return {
      conns: {
        count: this.connsCount,
        gauge: this.connsGauge,
        rate1: Number(this.connsEwma.rate1.toFixed(4)),
        rate5: Number(this.connsEwma.rate5.toFixed(4)),
        rate15: Number(this.connsEwma.rate15.toFixed(4)),
        ...cPct,
      },
      http: {
        count: this.httpCount,
        rate1: Number(this.httpEwma.rate1.toFixed(4)),
        rate5: Number(this.httpEwma.rate5.toFixed(4)),
        rate15: Number(this.httpEwma.rate15.toFixed(4)),
        ...hPct,
      },
    };
  }

  close() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}

module.exports = {
  MetricsTracker,
  EwmaRate,
  LatencyReservoir,
};
