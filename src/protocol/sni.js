'use strict';

const { Duplex } = require('node:stream');

const MAX_CLIENT_HELLO_BYTES = 16 * 1024;

/**
 * Parse raw TLS ClientHello bytes to extract SNI (Extension 0x0000) and ALPN (0x0010)
 * without terminating TLS. Strict bounds checking at every offset (fail-closed).
 */
function parseTlsClientHello(buf) {
  if (!buf || buf.length < 5) {
    return { complete: false, isTls: true, serverName: null, alpn: [] };
  }
  // ContentType 0x16 = TLS Handshake
  if (buf[0] !== 0x16) {
    return { complete: true, isTls: false, serverName: null, alpn: [] };
  }
  const major = buf[1];
  if (major !== 0x03) {
    return { complete: true, isTls: false, serverName: null, alpn: [] };
  }

  const recordLen = buf.readUInt16BE(3);
  if (recordLen > MAX_CLIENT_HELLO_BYTES) {
    return { complete: true, isTls: false, serverName: null, alpn: [] };
  }
  if (buf.length < 5 + recordLen) {
    return { complete: false, isTls: true, serverName: null, alpn: [] };
  }

  let offset = 5;
  const end = 5 + recordLen;

  // HandshakeType 0x01 = ClientHello
  if (offset + 4 > end || buf[offset] !== 0x01) {
    return { complete: true, isTls: true, serverName: null, alpn: [] };
  }
  offset += 4; // handshake type (1) + length (3)

  // ClientVersion (2) + Random (32)
  if (offset + 34 > end) {
    return { complete: true, isTls: true, serverName: null, alpn: [] };
  }
  offset += 34;

  // SessionID
  if (offset + 1 > end) return { complete: true, isTls: true, serverName: null, alpn: [] };
  const sidLen = buf[offset];
  offset += 1 + sidLen;

  // CipherSuites
  if (offset + 2 > end) return { complete: true, isTls: true, serverName: null, alpn: [] };
  const csLen = buf.readUInt16BE(offset);
  offset += 2 + csLen;

  // CompressionMethods
  if (offset + 1 > end) return { complete: true, isTls: true, serverName: null, alpn: [] };
  const compLen = buf[offset];
  offset += 1 + compLen;

  // Extensions
  if (offset + 2 > end) return { complete: true, isTls: true, serverName: null, alpn: [] };
  const extTotalLen = buf.readUInt16BE(offset);
  offset += 2;
  const extEnd = Math.min(end, offset + extTotalLen);

  let serverName = null;
  const alpn = [];

  while (offset + 4 <= extEnd) {
    const extType = buf.readUInt16BE(offset);
    const extLen = buf.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + extLen > extEnd) break;

    if (extType === 0x0000 && extLen >= 5) {
      // server_name extension
      const listLen = buf.readUInt16BE(offset);
      let sOff = offset + 2;
      const listEnd = Math.min(offset + extLen, sOff + listLen);
      while (sOff + 3 <= listEnd) {
        const nameType = buf[sOff];
        const nameLen = buf.readUInt16BE(sOff + 1);
        sOff += 3;
        if (sOff + nameLen > listEnd) break;
        if (nameType === 0x00) {
          serverName = buf.subarray(sOff, sOff + nameLen).toString('ascii').toLowerCase();
          break;
        }
        sOff += nameLen;
      }
    } else if (extType === 0x0010 && extLen >= 2) {
      // ALPN extension
      const listLen = buf.readUInt16BE(offset);
      let aOff = offset + 2;
      const listEnd = Math.min(offset + extLen, aOff + listLen);
      while (aOff + 1 <= listEnd) {
        const pLen = buf[aOff];
        aOff += 1;
        if (aOff + pLen > listEnd) break;
        alpn.push(buf.subarray(aOff, aOff + pLen).toString('ascii'));
        aOff += pLen;
      }
    }

    offset += extLen;
  }

  return { complete: true, isTls: true, serverName, alpn };
}

/**
 * Peek initial bytes from a raw net.Socket until ClientHello SNI is parsed or non-TLS detected.
 */
function peekSocketClientHello(socket, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
      socket.off('close', onClose);
    };

    const done = (parsed) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.pause();
      resolve({ parsed, buffer: Buffer.concat(chunks) });
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const timer = setTimeout(() => {
      done({ complete: false, isTls: false, serverName: null, alpn: [] });
    }, timeoutMs);
    timer.unref();

    const onData = (chunk) => {
      chunks.push(chunk);
      total += chunk.length;
      const merged = Buffer.concat(chunks);
      const parsed = parseTlsClientHello(merged);
      if (parsed.complete || total >= MAX_CLIENT_HELLO_BYTES) {
        done(parsed);
      }
    };

    const onError = (err) => fail(err);
    const onEnd = () => done({ complete: false, isTls: false, serverName: null, alpn: [] });
    const onClose = () => done({ complete: false, isTls: false, serverName: null, alpn: [] });

    socket.on('data', onData);
    socket.on('error', onError);
    socket.on('end', onEnd);
    socket.on('close', onClose);
  });
}

/**
 * Wrap a paused net.Socket with already-peeked prefix bytes into a Duplex stream
 * suitable for passing directly into `new tls.TLSSocket(duplex, { isServer: true, ... })`
 * without dropping a single byte of the TLS ClientHello.
 */
class PrefixedSocket extends Duplex {
  constructor(socket, prefixBuf) {
    super({ allowHalfOpen: true });
    this.socket = socket;
    this.remoteAddress = socket.remoteAddress;
    this.remoteFamily = socket.remoteFamily;
    this.remotePort = socket.remotePort;
    this._prefix = prefixBuf && prefixBuf.length > 0 ? prefixBuf : null;
    this._wired = false;

    socket.on('error', (err) => this.destroy(err));
    socket.on('close', () => {
      if (!this.destroyed) this.destroy();
    });
  }

  _wireUnderlying() {
    if (this._wired) return;
    this._wired = true;
    this.socket.on('data', (chunk) => {
      if (!this.push(chunk)) {
        this.socket.pause();
      }
    });
    this.socket.on('end', () => {
      this.push(null);
    });
    this.socket.resume();
  }

  _read() {
    if (this._prefix) {
      const p = this._prefix;
      this._prefix = null;
      const ok = this.push(p);
      if (ok) this._wireUnderlying();
      return;
    }
    if (!this._wired) {
      this._wireUnderlying();
    } else {
      this.socket.resume();
    }
  }

  _write(chunk, encoding, cb) {
    if (this.socket.destroyed) {
      cb(new Error('Underlying socket destroyed'));
      return;
    }
    this.socket.write(chunk, encoding, cb);
  }

  _final(cb) {
    if (!this.socket.destroyed) {
      this.socket.end(cb);
    } else {
      cb();
    }
  }

  _destroy(err, cb) {
    if (!this.socket.destroyed) {
      this.socket.destroy(err || undefined);
    }
    cb(err);
  }
}

module.exports = {
  parseTlsClientHello,
  peekSocketClientHello,
  PrefixedSocket,
};
