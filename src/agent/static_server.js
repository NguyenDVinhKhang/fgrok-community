'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { fileURLToPath } = require('node:url');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.pdf': 'application/pdf',
  '.wasm': 'application/wasm',
  '.mp4': 'video/mp4',
  '.mp3': 'audio/mpeg',
  '.zip': 'application/zip',
  '.gz': 'application/gzip',
  '.woff2': 'font/woff2',
};

function resolveFileRoot(fileUrlOrPath) {
  let raw = String(fileUrlOrPath || '');
  if (raw.startsWith('file://')) {
    try {
      raw = fileURLToPath(raw);
    } catch {
      raw = raw.replace(/^file:\/{2,3}/, '');
      if (process.platform === 'win32' && /^\/[a-zA-Z]:/.test(raw)) {
        raw = raw.slice(1);
      }
    }
  }
  return path.resolve(raw);
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function isPathInsideRoot(rootReal, candidateReal) {
  const rel = path.relative(rootReal, candidateReal);
  return !(rel.startsWith('..') || path.isAbsolute(rel));
}

function handleStaticRequest(fileRootUri, method, rawUrl, reqHeaders = {}) {
  if (method !== 'GET' && method !== 'HEAD') {
    return {
      statusCode: 405,
      statusMessage: 'Method Not Allowed',
      headers: { allow: 'GET, HEAD', 'content-type': 'text/plain' },
      body: Buffer.from('Method Not Allowed'),
    };
  }

  const rootDir = resolveFileRoot(fileRootUri);
  let rootReal;
  try {
    rootReal = fs.realpathSync(rootDir);
  } catch {
    return {
      statusCode: 404,
      statusMessage: 'Not Found',
      headers: { 'content-type': 'text/plain' },
      body: Buffer.from('Static root directory not found'),
    };
  }

  let pathname = String(rawUrl || '/').split('?')[0];
  try {
    pathname = decodeURIComponent(pathname);
  } catch {
    return {
      statusCode: 400,
      statusMessage: 'Bad Request',
      headers: { 'content-type': 'text/plain' },
      body: Buffer.from('Malformed URL encoding'),
    };
  }

  // Strict lexical path traversal check (fail-closed)
  const rawSegments = pathname.split(/[\\/]+/);
  if (rawSegments.includes('..') || pathname.includes('\0')) {
    return {
      statusCode: 403,
      statusMessage: 'Forbidden',
      headers: { 'content-type': 'text/plain' },
      body: Buffer.from('Path traversal forbidden'),
    };
  }

  const relPath = pathname.replace(/^\/+/, '');
  const resolved = path.resolve(rootReal, relPath);
  if (!isPathInsideRoot(rootReal, resolved)) {
    return {
      statusCode: 403,
      statusMessage: 'Forbidden',
      headers: { 'content-type': 'text/plain' },
      body: Buffer.from('Forbidden'),
    };
  }

  let targetReal;
  let stat;
  try {
    targetReal = fs.realpathSync(resolved);
    // Realpath symlink containment guard: block symlinks pointing outside rootReal
    if (!isPathInsideRoot(rootReal, targetReal)) {
      return {
        statusCode: 403,
        statusMessage: 'Forbidden',
        headers: { 'content-type': 'text/plain' },
        body: Buffer.from('Symlink traversal forbidden'),
      };
    }
    stat = fs.statSync(targetReal);
  } catch {
    return {
      statusCode: 404,
      statusMessage: 'Not Found',
      headers: { 'content-type': 'text/plain' },
      body: Buffer.from('Not Found'),
    };
  }

  if (stat.isDirectory()) {
    const idxFile = path.join(targetReal, 'index.html');
    try {
      if (fs.existsSync(idxFile)) {
        const idxReal = fs.realpathSync(idxFile);
        const idxStat = fs.statSync(idxReal);
        if (isPathInsideRoot(rootReal, idxReal) && idxStat.isFile()) {
          targetReal = idxReal;
          stat = idxStat;
        }
      }
    } catch {
      // ignore dangling or unreadable index.html symlink and fall back to listing
    }
    if (stat.isDirectory()) {
      const entries = fs.readdirSync(targetReal, { withFileTypes: true }).sort((a, b) => {
        if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
        return a.name.localeCompare(b.name);
      });
      const baseHref = pathname.endsWith('/') ? pathname : `${pathname}/`;
      const rows = entries
        .map((e) => {
          const suffix = e.isDirectory() ? '/' : '';
          const href = `${baseHref}${encodeURIComponent(e.name)}${suffix}`;
          const icon = e.isDirectory() ? '[DIR]' : '[FILE]';
          return `<li><span class="t">${icon}</span> <a href="${href}">${escapeHtml(e.name)}${suffix}</a></li>`;
        })
        .join('\n');
      const html = `<!doctype html><html><head><meta charset="utf-8"><title>Index of ${escapeHtml(pathname)}</title>
<style>body{background:#0d1117;color:#e6edf3;font-family:ui-monospace,monospace;padding:24px}a{color:#58a6ff;text-decoration:none}li{padding:4px 0;list-style:none}.t{color:#8b949e;margin-right:8px}</style>
</head><body><h2>Index of ${escapeHtml(pathname)}</h2><ul>${pathname !== '/' ? '<li><span class="t">[UP]</span> <a href="../">../</a></li>' : ''}${rows}</ul></body></html>`;
      const body = Buffer.from(html, 'utf8');
      return {
        statusCode: 200,
        statusMessage: 'OK',
        headers: { 'content-type': 'text/html; charset=utf-8', 'content-length': String(body.length) },
        body: method === 'HEAD' ? Buffer.alloc(0) : body,
      };
    }
  }

  const ext = path.extname(targetReal).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const etag = `"${crypto.createHash('md5').update(`${stat.size}-${stat.mtimeMs}`).digest('hex')}"`;

  if (reqHeaders['if-none-match'] === etag) {
    return {
      statusCode: 304,
      statusMessage: 'Not Modified',
      headers: { etag },
      body: Buffer.alloc(0),
    };
  }

  const size = stat.size;
  const rangeHdr = reqHeaders['range'];
  if (rangeHdr && typeof rangeHdr === 'string' && rangeHdr.startsWith('bytes=')) {
    const m = rangeHdr.match(/^bytes=(\d*)-(\d*)$/);
    if (m) {
      let start = m[1] === '' ? 0 : Number.parseInt(m[1], 10);
      let end = m[2] === '' ? size - 1 : Number.parseInt(m[2], 10);
      if (m[1] === '' && m[2] !== '') {
        start = Math.max(0, size - end);
        end = size - 1;
      }
      if (start < 0 || end >= size || start > end) {
        return {
          statusCode: 416,
          statusMessage: 'Range Not Satisfiable',
          headers: { 'content-range': `bytes */${size}` },
          body: Buffer.alloc(0),
        };
      }
      const length = end - start + 1;
      return {
        statusCode: 206,
        statusMessage: 'Partial Content',
        headers: {
          'content-type': contentType,
          'content-range': `bytes ${start}-${end}/${size}`,
          'accept-ranges': 'bytes',
          'content-length': String(length),
          etag,
        },
        body: method === 'HEAD' ? Buffer.alloc(0) : null,
        bodyStream: method === 'HEAD' ? null : fs.createReadStream(targetReal, { start, end }),
      };
    }
  }

  // Stream file directly from disk with O(1) memory instead of fs.readFileSync
  return {
    statusCode: 200,
    statusMessage: 'OK',
    headers: {
      'content-type': contentType,
      'accept-ranges': 'bytes',
      'content-length': String(size),
      etag,
    },
    body: method === 'HEAD' || size === 0 ? Buffer.alloc(0) : null,
    bodyStream: method === 'HEAD' || size === 0 ? null : fs.createReadStream(targetReal),
  };
}

module.exports = {
  handleStaticRequest,
  resolveFileRoot,
};
