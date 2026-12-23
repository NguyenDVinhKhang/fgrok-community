'use strict';

const { EventEmitter } = require('node:events');
const { Duplex } = require('node:stream');
const { performance } = require('node:perf_hooks');
const { ByteAccumulator } = require('./http_tunnel');

// ---------------------------------------------------------------------------
// XMux: Yamux-inspired 12-Byte Big-Endian Binary Stream Multiplexer
// Frame Header (12 bytes):
//   [0]     Version (0x01)
//   [1]     Type    (0=DATA, 1=WINDOW_UPDATE, 2=PING, 3=GOAWAY, 4=CONTROL)
//   [2..3]  Flags   (uint16 BE: SYN=1, ACK=2, FIN=4, RST=8)
//   [4..7]  StreamID(uint32 BE: 0=session, odd=client, even=server)
//   [8..11] Length  (uint32 BE: payload bytes / window delta / ping seq / goaway code)
// ---------------------------------------------------------------------------

const VERSION = 0x01;
const HEADER_SIZE = 12;

const FRAME = Object.freeze({
  DATA: 0x00,
  WINDOW_UPDATE: 0x01,
  PING: 0x02,
  GOAWAY: 0x03,
  CONTROL: 0x04,
});

const FLAG = Object.freeze({
  NONE: 0x0000,
  SYN: 0x0001,
  ACK: 0x0002,
  FIN: 0x0004,
  RST: 0x0008,
});

const INITIAL_WINDOW = 512 * 1024; // 512 KiB per stream (absorbs multi-stream bursts without stalling)
const MAX_CHUNK_SIZE = 16 * 1024;  // 16 KiB max payload per DATA frame (matches TLS record size, cuts HoL latency)
const WINDOW_RETURN_THRESHOLD = 128 * 1024; // Return credit every 128 KiB consumed

function encodeFrame(type, flags, streamId, lengthOrVal, payload = null) {
  const payloadLen = payload ? payload.length : 0;
  const frame = Buffer.allocUnsafe(HEADER_SIZE + payloadLen);
  frame[0] = VERSION;
  frame[1] = type;
  frame.writeUInt16BE(flags, 2);
  frame.writeUInt32BE(streamId >>> 0, 4);
  frame.writeUInt32BE((payloadLen > 0 ? payloadLen : lengthOrVal) >>> 0, 8);
  if (payloadLen > 0) {
    payload.copy(frame, HEADER_SIZE);
  }
  return frame;
}

class XMuxStream extends Duplex {
  constructor(session, id, metadata = {}) {
    super({ allowHalfOpen: true, highWaterMark: INITIAL_WINDOW });
    this.session = session;
    this.id = id;
    this.metadata = metadata;
    this.sendWindow = INITIAL_WINDOW;
    this.recvWindow = INITIAL_WINDOW;
    this.remoteFin = false;
    this.localFin = false;
    this.resetFlag = false;
    this._blockedWrite = null; // { buf, offset, cb, reason }
  }

  read(n) {
    const chunk = super.read(n);
    if (chunk !== null) {
      this._maybeReturnWindow(true);
    }
    return chunk;
  }

  _read() {
    this._maybeReturnWindow(true);
  }

  _maybeReturnWindow(fromRead = false) {
    if (this.remoteFin || this.resetFlag || this.session.closed) return;
    const available = INITIAL_WINDOW - this.readableLength;
    const delta = available - this.recvWindow;
    if (
      delta >= WINDOW_RETURN_THRESHOLD ||
      (fromRead && this.recvWindow < WINDOW_RETURN_THRESHOLD && delta > 0 && (this.readableLength === 0 || delta >= MAX_CHUNK_SIZE))
    ) {
      this.recvWindow += delta;
      this.session._sendFrame(FRAME.WINDOW_UPDATE, FLAG.NONE, this.id, delta);
    }
  }

  _onData(payload, flags) {
    if (this.resetFlag) return;
    if (payload && payload.length > 0) {
      if (payload.length > this.recvWindow) {
        this.resetFlag = true;
        this.remoteFin = true;
        this.localFin = true;
        this.session._sendFrame(FRAME.DATA, FLAG.RST, this.id, 0);
        if (this._blockedWrite) {
          const cb = this._blockedWrite.cb;
          this._blockedWrite = null;
          cb(new Error('XMux receive window exceeded'));
        }
        this.session._removeStream(this.id);
        this.destroy(new Error('XMux receive window exceeded'));
        return;
      }
      this.recvWindow -= payload.length;
      this.push(payload);
      this._maybeReturnWindow(false);
    }
    if (flags & FLAG.FIN) {
      this.remoteFin = true;
      this.push(null);
      this._checkCleanup();
    }
  }

  _onWindowUpdate(delta) {
    if (this.resetFlag) return;
    this.sendWindow += delta;
    if (this._blockedWrite && this._blockedWrite.reason === 'window') {
      const pending = this._blockedWrite;
      this._blockedWrite = null;
      this._flushWrite(pending.buf, pending.offset, pending.cb);
    }
  }

  _onReset() {
    if (this.resetFlag) return;
    this.resetFlag = true;
    this.remoteFin = true;
    this.localFin = true;
    if (this._blockedWrite) {
      const cb = this._blockedWrite.cb;
      this._blockedWrite = null;
      cb(new Error('XMux stream reset by peer'));
    }
    this.destroy(new Error('XMux stream reset by peer'));
    this.session._removeStream(this.id);
  }

  _write(chunk, encoding, cb) {
    if (this.resetFlag || this.session.closed || this.session.socket.destroyed || this.session.socket.writableEnded) {
      cb(new Error('XMux stream is closed'));
      return;
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    if (buf.length === 0) {
      cb();
      return;
    }
    if (this.session._drainingStream === this) {
      // Already used its fair round-robin quantum this turn; yield to peer waiters
      this._blockedWrite = { buf, offset: 0, cb, reason: 'drain' };
      if (this.session._backpressured) {
        this.session._enqueueDrainWaiter(this);
      }
      return;
    }
    this._flushWrite(buf, 0, cb);
  }

  _flushWrite(buf, offset, cb, maxChunks = Infinity) {
    if (this.resetFlag || this.session.closed || this.session.socket.destroyed || this.session.socket.writableEnded) {
      cb(new Error('XMux stream is closed'));
      return;
    }
    let chunksSent = 0;
    while (offset < buf.length) {
      if (this.sendWindow <= 0) {
        this._blockedWrite = { buf, offset, cb, reason: 'window' };
        return;
      }
      if (this.session._backpressured) {
        this._blockedWrite = { buf, offset, cb, reason: 'drain' };
        this.session._enqueueDrainWaiter(this);
        return;
      }
      if (chunksSent >= maxChunks) {
        this._blockedWrite = { buf, offset, cb, reason: 'drain' };
        return;
      }
      const chunkLen = Math.min(buf.length - offset, MAX_CHUNK_SIZE, this.sendWindow);
      const slice = buf.subarray(offset, offset + chunkLen);
      this.sendWindow -= chunkLen;
      offset += chunkLen;
      chunksSent++;
      const ok = this.session._sendFrame(FRAME.DATA, FLAG.NONE, this.id, slice.length, slice);
      if (!ok) {
        if (this.session.closed || this.session.socket.destroyed || this.session.socket.writableEnded) {
          cb(new Error('XMux stream is closed'));
          return;
        }
        if (this.session.socket.writableNeedDrain === false) {
          cb(new Error('XMux underlying socket write failed'));
          return;
        }
        this.session._markBackpressured();
        if (offset < buf.length) {
          this._blockedWrite = { buf, offset, cb, reason: 'drain' };
          this.session._enqueueDrainWaiter(this);
          return;
        }
      }
    }
    cb();
  }

  _final(cb) {
    if (!this.localFin && !this.resetFlag && !this.session.closed) {
      this.localFin = true;
      this.session._sendFrame(FRAME.DATA, FLAG.FIN, this.id, 0);
      this._checkCleanup();
    }
    cb();
  }

  _destroy(err, cb) {
    if (!this.resetFlag && !(this.localFin && this.remoteFin) && !this.session.closed) {
      this.resetFlag = true;
      this.session._sendFrame(FRAME.DATA, FLAG.RST, this.id, 0);
    }
    if (this._blockedWrite) {
      const wcb = this._blockedWrite.cb;
      this._blockedWrite = null;
      wcb(err || new Error('XMux stream destroyed'));
    }
    this.session._removeStream(this.id);
    cb(err);
  }

  _checkCleanup() {
    if (this.localFin && this.remoteFin) {
      this.session._removeStream(this.id);
    }
  }
}

class XMuxSession extends EventEmitter {
  constructor(socket, { isClient = true, pingIntervalMs = 15000, controlTimeoutMs = 15000 } = {}) {
    super();
    this.socket = socket;
    if (typeof this.socket.setNoDelay === 'function') {
      try {
        this.socket.setNoDelay(true);
      } catch {
        // ignore non-TCP sockets
      }
    }
    this.isClient = isClient;
    this.nextStreamId = isClient ? 1 : 2;
    this.streams = new Map();
    this.closed = false;
    this.rttMs = 0;
    this._backpressured = false;
    this._drainWaiters = new Set();
    this._drainingStream = null;

    this._acc = new ByteAccumulator();
    this._pingSeq = 1;
    this._pendingPings = new Map(); // seq -> { sentAt, resolve, reject, timer }
    this._rpcSeq = 1;
    this._pendingRpcs = new Map(); // reqId -> { resolve, reject, timer }
    this._controlTimeoutMs = controlTimeoutMs;

    this._onSocketData = (chunk) => this._handleData(chunk);
    this._onSocketDrain = () => this._handleDrain();
    this._onSocketClose = () => this._handleClose();
    this._onSocketError = (err) => {
      if (!this.closed) this.emit('error', err);
      this._handleClose(err);
    };

    this.socket.on('data', this._onSocketData);
    this.socket.on('drain', this._onSocketDrain);
    this.socket.on('close', this._onSocketClose);
    this.socket.on('error', this._onSocketError);

    this._pingTimer = null;
    if (pingIntervalMs > 0) {
      this._pingTimer = setInterval(() => {
        if (!this.closed) {
          this.ping().catch(() => {});
        }
      }, pingIntervalMs);
      this._pingTimer.unref();
    }
  }

  _sendFrame(type, flags, streamId, lengthOrVal, payload = null) {
    if (this.closed || this.socket.destroyed || this.socket.writableEnded) return false;
    try {
      const frame = encodeFrame(type, flags, streamId, lengthOrVal, payload);
      return this.socket.write(frame);
    } catch {
      return false;
    }
  }

  openStream(metadata = {}) {
    if (this.closed) throw new Error('XMuxSession is closed');
    const id = this.nextStreamId;
    this.nextStreamId += 2;
    if (this.nextStreamId > 0x7fffffff) this.nextStreamId = this.isClient ? 1 : 2;
    const stream = new XMuxStream(this, id, metadata);
    this.streams.set(id, stream);
    const metaBuf = Buffer.from(JSON.stringify(metadata), 'utf8');
    this._sendFrame(FRAME.DATA, FLAG.SYN, id, metaBuf.length, metaBuf);
    return stream;
  }

  sendControl(msg) {
    if (this.closed) throw new Error('XMuxSession is closed');
    const payload = Buffer.from(JSON.stringify(msg), 'utf8');
    this._sendFrame(FRAME.CONTROL, FLAG.NONE, 0, payload.length, payload);
  }

  requestControl(op, params = {}, timeoutMs = this._controlTimeoutMs) {
    if (this.closed) return Promise.reject(new Error('XMuxSession is closed'));
    const reqId = `${this.isClient ? 'c' : 's'}_${this._rpcSeq++}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingRpcs.delete(reqId);
        reject(new Error(`Control RPC timeout (${op})`));
      }, timeoutMs);
      timer.unref();
      this._pendingRpcs.set(reqId, { resolve, reject, timer });
      this.sendControl({ kind: 'req', reqId, op, ...params });
    });
  }

  replyControl(reqId, ok, data = {}) {
    if (this.closed) return;
    this.sendControl({ kind: 'res', reqId, ok, ...data });
  }

  ping(timeoutMs = 5000) {
    if (this.closed) return Promise.reject(new Error('XMuxSession is closed'));
    const seq = this._pingSeq++;
    const sentAt = performance.now();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingPings.delete(seq);
        reject(new Error('XMux ping timeout'));
      }, timeoutMs);
      timer.unref();
      this._pendingPings.set(seq, { sentAt, resolve, reject, timer });
      this._sendFrame(FRAME.PING, FLAG.SYN, 0, seq);
    });
  }

  _markBackpressured() {
    this._backpressured = true;
  }

  _enqueueDrainWaiter(stream) {
    this._drainWaiters.add(stream);
  }

  _handleDrain() {
    this._backpressured = false;
    if (this.closed || this._drainWaiters.size === 0) return;

    const queue = Array.from(this._drainWaiters);
    this._drainWaiters.clear();

    let idx = 0;
    while (idx < queue.length && !this.closed && !this._backpressured) {
      const stream = queue[idx++];
      if (stream.resetFlag || !stream._blockedWrite || stream._blockedWrite.reason !== 'drain') {
        continue;
      }
      const hasPeers = idx < queue.length || this._drainWaiters.size > 0;
      const pending = stream._blockedWrite;
      stream._blockedWrite = null;
      this._drainingStream = hasPeers ? stream : null;
      try {
        stream._flushWrite(pending.buf, pending.offset, pending.cb, hasPeers ? 1 : Infinity);
      } finally {
        this._drainingStream = null;
      }
      if (!stream.resetFlag && stream._blockedWrite && stream._blockedWrite.reason === 'drain') {
        if (this._backpressured) {
          this._drainWaiters.add(stream);
        } else {
          queue.push(stream);
        }
      }
    }

    if (!this.closed) {
      // Preserve fair round-robin order: unserved streams go BEFORE streams that just took a turn
      const newlyQueued = Array.from(this._drainWaiters);
      this._drainWaiters.clear();
      for (let j = idx; j < queue.length; j++) {
        const rem = queue[j];
        if (!rem.resetFlag && rem._blockedWrite && rem._blockedWrite.reason === 'drain') {
          this._drainWaiters.add(rem);
        }
      }
      for (const s of newlyQueued) {
        if (!s.resetFlag && s._blockedWrite && s._blockedWrite.reason === 'drain') {
          this._drainWaiters.add(s);
        }
      }
    }
  }

  _removeStream(id) {
    const s = this.streams.get(id);
    if (s) this._drainWaiters.delete(s);
    this.streams.delete(id);
  }

  _handleData(chunk) {
    if (this.closed) return;
    this._acc.push(chunk);

    while (this._acc.length >= HEADER_SIZE) {
      const hdr = this._acc.peek(HEADER_SIZE);
      const version = hdr[0];
      if (version !== VERSION) {
        this._sendFrame(FRAME.GOAWAY, FLAG.NONE, 0, 1);
        this.close(new Error(`Invalid XMux protocol version: ${version}`));
        return;
      }
      const type = hdr[1];
      const flags = hdr.readUInt16BE(2);
      const streamId = hdr.readUInt32BE(4);
      const length = hdr.readUInt32BE(8);

      const hasPayload = type === FRAME.DATA || type === FRAME.CONTROL;
      const payloadLen = hasPayload ? length : 0;

      // Guard against oversized single frames (max 4 MiB for control/data sanity)
      if (payloadLen > 4 * 1024 * 1024) {
        this._sendFrame(FRAME.GOAWAY, FLAG.NONE, 0, 1);
        this.close(new Error(`XMux frame payload exceeds limit: ${payloadLen}`));
        return;
      }

      if (this._acc.length < HEADER_SIZE + payloadLen) {
        return; // wait for rest of frame
      }

      const frame = this._acc.consume(HEADER_SIZE + payloadLen);
      const payload = payloadLen > 0 ? frame.subarray(HEADER_SIZE) : Buffer.alloc(0);

      this._dispatchFrame(type, flags, streamId, length, payload);
    }
  }

  _dispatchFrame(type, flags, streamId, lengthVal, payload) {
    if (type === FRAME.PING) {
      if (flags & FLAG.SYN) {
        this._sendFrame(FRAME.PING, FLAG.ACK, 0, lengthVal);
      } else if (flags & FLAG.ACK) {
        const pending = this._pendingPings.get(lengthVal);
        if (pending) {
          clearTimeout(pending.timer);
          this._pendingPings.delete(lengthVal);
          this.rttMs = Math.max(0.01, performance.now() - pending.sentAt);
          pending.resolve(this.rttMs);
        }
      }
      return;
    }

    if (type === FRAME.GOAWAY) {
      this.close();
      return;
    }

    if (type === FRAME.CONTROL) {
      let msg;
      try {
        msg = JSON.parse(payload.toString('utf8'));
      } catch {
        return;
      }
      if (msg.kind === 'res' && msg.reqId) {
        const pending = this._pendingRpcs.get(msg.reqId);
        if (pending) {
          clearTimeout(pending.timer);
          this._pendingRpcs.delete(msg.reqId);
          if (msg.ok) pending.resolve(msg);
          else pending.reject(new Error(msg.error || 'Control request failed'));
        }
      } else {
        this.emit('control', msg);
      }
      return;
    }

    if (type === FRAME.WINDOW_UPDATE) {
      const stream = this.streams.get(streamId);
      if (stream) stream._onWindowUpdate(lengthVal);
      return;
    }

    if (type === FRAME.DATA) {
      if (flags & FLAG.SYN) {
        // Reject streamId 0, invalid peer parity, or duplicate active streamId (prevents socket leaks)
        const expectedPeerParity = this.isClient ? 0 : 1;
        if (this.streams.has(streamId)) {
          return; // Ignore duplicate SYN without clobbering or resetting the active stream
        }
        if (streamId === 0 || (streamId & 1) !== expectedPeerParity) {
          this._sendFrame(FRAME.DATA, FLAG.RST, streamId, 0);
          return;
        }
        let meta = {};
        if (payload.length > 0) {
          try {
            meta = JSON.parse(payload.toString('utf8'));
          } catch {
            meta = {};
          }
        }
        const stream = new XMuxStream(this, streamId, meta);
        this.streams.set(streamId, stream);
        this.emit('stream', stream, meta);
        return;
      }

      const stream = this.streams.get(streamId);
      if (!stream) {
        if (!(flags & (FLAG.RST | FLAG.FIN))) {
          this._sendFrame(FRAME.DATA, FLAG.RST, streamId, 0);
        }
        return;
      }
      if (flags & FLAG.RST) {
        stream._onReset();
        return;
      }
      stream._onData(payload, flags);
    }
  }

  close(err = null) {
    if (this.closed) return;
    if (!this.socket.destroyed) {
      this._sendFrame(FRAME.GOAWAY, FLAG.NONE, 0, err ? 1 : 0);
    }
    this._handleClose(err);
    if (!this.socket.destroyed) {
      this.socket.end();
      this.socket.destroy();
    }
  }

  _handleClose(err = null) {
    if (this.closed) return;
    this.closed = true;
    if (this._pingTimer) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
    this.socket.off('data', this._onSocketData);
    this.socket.off('drain', this._onSocketDrain);
    this.socket.off('close', this._onSocketClose);
    this.socket.off('error', this._onSocketError);
    if (this.socket.listenerCount('error') === 0) {
      this.socket.on('error', () => {});
    }
    this._backpressured = false;
    this._drainWaiters.clear();

    const reason = err || new Error('XMux session closed');
    for (const [, p] of this._pendingPings) {
      clearTimeout(p.timer);
      p.reject(reason);
    }
    this._pendingPings.clear();

    for (const [, r] of this._pendingRpcs) {
      clearTimeout(r.timer);
      r.reject(reason);
    }
    this._pendingRpcs.clear();

    for (const [, stream] of this.streams) {
      stream.resetFlag = true;
      if (stream._blockedWrite) {
        const wcb = stream._blockedWrite.cb;
        stream._blockedWrite = null;
        wcb(reason);
      }
      stream.destroy();
    }
    this.streams.clear();
    this.emit('close');
  }
}

module.exports = {
  XMuxSession,
  XMuxStream,
  FRAME,
  FLAG,
  INITIAL_WINDOW,
  MAX_CHUNK_SIZE,
};
