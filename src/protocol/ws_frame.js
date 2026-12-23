'use strict';

const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { ByteAccumulator } = require('./http_tunnel');

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function computeAcceptKey(secKey) {
  return crypto.createHash('sha1').update(`${secKey}${WS_GUID}`).digest('base64');
}

function encodeWsFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

/**
 * Minimal RFC 6455 Server WebSocket Connection (zero external deps).
 */
class WsServerConnection extends EventEmitter {
  constructor(socket) {
    super();
    this.socket = socket;
    this.closed = false;
    this._acc = new ByteAccumulator();

    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('end', () => {
      if (!this.closed) {
        this.closed = true;
        if (!this.socket.destroyed) this.socket.end();
        this.emit('close');
      }
    });
    socket.on('close', () => this._cleanup());
    socket.on('error', () => this._cleanup());
  }

  sendText(text) {
    if (this.closed || this.socket.destroyed) return;
    this.socket.write(encodeWsFrame(0x1, Buffer.from(String(text), 'utf8')));
  }

  sendJson(obj) {
    this.sendText(JSON.stringify(obj));
  }

  close(code = 1000) {
    if (this.closed) return;
    this.closed = true;
    if (!this.socket.destroyed) {
      const payload = Buffer.allocUnsafe(2);
      payload.writeUInt16BE(code, 0);
      this.socket.write(encodeWsFrame(0x8, payload));
      this.socket.end();
    }
    this.emit('close');
  }

  _cleanup() {
    if (this.closed) return;
    this.closed = true;
    this.emit('close');
  }

  _onData(chunk) {
    this._acc.push(chunk);
    while (this._acc.length >= 2) {
      const hdrPeek = this._acc.peek(Math.min(this._acc.length, 10));
      const opcode = hdrPeek[0] & 0x0f;
      const masked = Boolean(hdrPeek[1] & 0x80);
      let payloadLen = hdrPeek[1] & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (this._acc.length < 4) return;
        payloadLen = hdrPeek.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this._acc.length < 10) return;
        payloadLen = Number(hdrPeek.readBigUInt64BE(2));
        offset = 10;
      }

      const maskLen = masked ? 4 : 0;
      if (payloadLen > 8 * 1024 * 1024) {
        this.close(1009);
        return;
      }
      const totalFrame = offset + maskLen + payloadLen;
      if (this._acc.length < totalFrame) return;

      const frame = this._acc.consume(totalFrame);
      const maskKey = masked ? frame.subarray(offset, offset + 4) : null;
      const data = frame.subarray(offset + maskLen);

      if (masked && maskKey) {
        for (let i = 0; i < data.length; i++) {
          data[i] ^= maskKey[i & 3];
        }
      }

      if (opcode === 0x8) {
        this.close(1000);
        return;
      }
      if (opcode === 0x9) {
        if (!this.socket.destroyed) {
          this.socket.write(encodeWsFrame(0xA, data));
        }
        continue;
      }
      if (opcode === 0x1) {
        this.emit('message', data.toString('utf8'));
      } else if (opcode === 0x2) {
        this.emit('binary', data);
      }
    }
  }
}

function acceptWebSocketUpgrade(req, socket) {
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
    socket.destroy();
    return null;
  }
  const accept = computeAcceptKey(key);
  socket.write(
    [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      '\r\n',
    ].join('\r\n')
  );
  return new WsServerConnection(socket);
}

module.exports = {
  WsServerConnection,
  acceptWebSocketUpgrade,
  computeAcceptKey,
  encodeWsFrame,
};
