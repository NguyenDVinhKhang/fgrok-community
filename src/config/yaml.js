'use strict';

// ---------------------------------------------------------------------------
// Zero-Dependency YAML / JSON Config Parser & ngrok v2/v3 Normalizer
// ---------------------------------------------------------------------------

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line.trimEnd();
}

function parseScalar(raw) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    if (s.startsWith('"')) {
      try {
        return JSON.parse(s);
      } catch {
        return s.slice(1, -1);
      }
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if ((s.startsWith('{') && s.endsWith('}')) || (s.startsWith('[') && s.endsWith(']'))) {
    try {
      return JSON.parse(s);
    } catch {
      // Fall through to simple inline list/map parsing
      if (s.startsWith('[') && s.endsWith(']')) {
        const inner = s.slice(1, -1).trim();
        if (!inner) return [];
        return splitTopLevel(inner, ',').map((part) => parseScalar(part));
      }
      if (s.startsWith('{') && s.endsWith('}')) {
        const inner = s.slice(1, -1).trim();
        if (!inner) return {};
        const obj = {};
        for (const pair of splitTopLevel(inner, ',')) {
          const idx = findKeyColon(pair);
          if (idx > 0) {
            const k = parseScalar(pair.slice(0, idx));
            const v = parseScalar(pair.slice(idx + 1));
            obj[String(k)] = v;
          }
        }
        return obj;
      }
    }
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) {
    return Number(s);
  }
  return s;
}

function splitTopLevel(str, delim) {
  const parts = [];
  let cur = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '[' || ch === '{') depth++;
      else if (ch === ']' || ch === '}') depth--;
      else if (ch === delim && depth === 0) {
        parts.push(cur);
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim().length > 0) parts.push(cur);
  return parts;
}

/**
 * Find index of YAML mapping colon (`:` followed by space or EOL, outside quotes).
 */
function findKeyColon(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      if (i === text.length - 1 || /\s/.test(text[i + 1])) {
        return i;
      }
    }
  }
  return -1;
}

function parseYaml(input) {
  if (typeof input !== 'string') throw new TypeError('YAML input must be a string');
  const trimmed = input.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return JSON.parse(trimmed);
  }

  const rawLines = input.replace(/\r\n/g, '\n').split('\n');
  const lines = [];
  for (let i = 0; i < rawLines.length; i++) {
    const cleaned = stripInlineComment(rawLines[i]);
    if (!cleaned.trim() || cleaned.trim() === '---' || cleaned.trim() === '...') continue;
    const indent = cleaned.length - cleaned.trimStart().length;
    lines.push({ indent, text: cleaned.trimStart(), raw: rawLines[i], lineNo: i + 1 });
  }

  let pos = 0;

  function parseBlock(minIndent) {
    if (pos >= lines.length) return null;
    if (lines[pos].text.startsWith('- ') || lines[pos].text === '-') {
      return parseSequence(lines[pos].indent);
    }
    return parseMapping(minIndent);
  }

  function parseMultilineBlock(parentIndent, folded) {
    const collected = [];
    let blockIndent = null;
    while (pos < lines.length && lines[pos].indent > parentIndent) {
      if (blockIndent === null) blockIndent = lines[pos].indent;
      const lineStr = lines[pos].raw.slice(Math.min(blockIndent, lines[pos].raw.length));
      collected.push(lineStr);
      pos++;
    }
    return folded ? collected.join(' ').trim() : collected.join('\n');
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (pos < lines.length && lines[pos].indent === seqIndent) {
      const line = lines[pos];
      if (!(line.text.startsWith('- ') || line.text === '-')) break;
      const rest = line.text === '-' ? '' : line.text.slice(2).trimStart();
      pos++;

      if (!rest) {
        if (pos < lines.length && lines[pos].indent > seqIndent) {
          arr.push(parseBlock(lines[pos].indent));
        } else {
          arr.push(null);
        }
        continue;
      }

      const colonIdx = findKeyColon(rest);
      if (colonIdx > 0 && !rest.startsWith('"') && !rest.startsWith("'")) {
        // Inline mapping item starting on the same line as `- `
        const obj = {};
        const key = String(parseScalar(rest.slice(0, colonIdx)));
        const valRaw = rest.slice(colonIdx + 1).trim();
        const itemIndent = seqIndent + 2;

        if (valRaw === '|' || valRaw === '>') {
          obj[key] = parseMultilineBlock(itemIndent, valRaw === '>');
        } else if (valRaw === '') {
          if (pos < lines.length && lines[pos].indent > itemIndent) {
            obj[key] = parseBlock(lines[pos].indent);
          } else {
            obj[key] = null;
          }
        } else {
          obj[key] = parseScalar(valRaw);
        }

        // Read sibling keys indented at >= itemIndent
        while (pos < lines.length && lines[pos].indent >= itemIndent) {
          if (lines[pos].indent === seqIndent && lines[pos].text.startsWith('-')) break;
          const subLine = lines[pos];
          const subColon = findKeyColon(subLine.text);
          if (subColon <= 0) break;
          const subKey = String(parseScalar(subLine.text.slice(0, subColon)));
          const subValRaw = subLine.text.slice(subColon + 1).trim();
          const subIndent = subLine.indent;
          pos++;
          if (subValRaw === '|' || subValRaw === '>') {
            obj[subKey] = parseMultilineBlock(subIndent, subValRaw === '>');
          } else if (subValRaw === '') {
            if (pos < lines.length && lines[pos].indent > subIndent) {
              obj[subKey] = parseBlock(lines[pos].indent);
            } else {
              obj[subKey] = null;
            }
          } else {
            obj[subKey] = parseScalar(subValRaw);
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseScalar(rest));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (pos < lines.length && lines[pos].indent === mapIndent) {
      const line = lines[pos];
      if (line.text.startsWith('- ') || line.text === '-') break;
      const colonIdx = findKeyColon(line.text);
      if (colonIdx <= 0) {
        throw new Error(`YAML syntax error at line ${line.lineNo}: "${line.text}"`);
      }
      const key = String(parseScalar(line.text.slice(0, colonIdx)));
      const valRaw = line.text.slice(colonIdx + 1).trim();
      pos++;

      if (valRaw === '|' || valRaw === '>') {
        obj[key] = parseMultilineBlock(mapIndent, valRaw === '>');
      } else if (valRaw === '') {
        if (pos < lines.length && lines[pos].indent > mapIndent) {
          obj[key] = parseBlock(lines[pos].indent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = parseScalar(valRaw);
      }
    }
    return obj;
  }

  if (lines.length === 0) return {};
  return parseBlock(lines[0].indent);
}

function toYaml(value, indent = 0) {
  const pad = ' '.repeat(indent);
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean' || typeof value === 'number') return String(value);
  if (typeof value === 'string') {
    if (value === '' || /[:#\n"'{}[\],&*?|>!%@`]/.test(value) || /^\s|\s$/.test(value)) {
      return JSON.stringify(value);
    }
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]';
    return value
      .map((item) => {
        if (item !== null && typeof item === 'object') {
          const rendered = toYaml(item, indent + 2);
          const firstLine = rendered.split('\n')[0].trimStart();
          const rest = rendered.split('\n').slice(1).join('\n');
          return `${pad}- ${firstLine}${rest ? `\n${rest}` : ''}`;
        }
        return `${pad}- ${toYaml(item, indent + 2)}`;
      })
      .join('\n');
  }
  const entries = Object.entries(value).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return '{}';
  return entries
    .map(([k, v]) => {
      const keyStr = /[:\s#]/.test(k) ? JSON.stringify(k) : k;
      if (v !== null && typeof v === 'object' && (!Array.isArray(v) || v.length > 0) && Object.keys(v).length > 0) {
        return `${pad}${keyStr}:\n${toYaml(v, indent + 2)}`;
      }
      return `${pad}${keyStr}: ${toYaml(v, indent + 2)}`;
    })
    .join('\n');
}

function parseTargetAddr(raw) {
  if (typeof raw === 'number') {
    return { scheme: 'http', host: '127.0.0.1', port: raw, raw: `http://127.0.0.1:${raw}` };
  }
  const str = String(raw || '80').trim();
  if (/^\d+$/.test(str)) {
    const port = Number.parseInt(str, 10);
    return { scheme: 'http', host: '127.0.0.1', port, raw: `http://127.0.0.1:${port}` };
  }
  if (str.startsWith('file://')) {
    return { scheme: 'file', filePath: str, raw: str };
  }
  if (/^(?:https?|h2c?):\/\//i.test(str)) {
    const scheme = str.split('://')[0].toLowerCase();
    const u = new URL(str.replace(/^h2c?:\/\//i, scheme === 'h2' ? 'https://' : 'http://'));
    return {
      scheme,
      host: u.hostname,
      port: u.port ? Number.parseInt(u.port, 10) : scheme === 'https' || scheme === 'h2' ? 443 : 80,
      raw: str,
    };
  }
  // host:port
  const lastColon = str.lastIndexOf(':');
  if (lastColon > 0) {
    const host = str.slice(0, lastColon).replace(/^\[|\]$/g, '');
    const port = Number.parseInt(str.slice(lastColon + 1), 10);
    return { scheme: 'tcp', host, port, raw: `${host}:${port}` };
  }
  return { scheme: 'http', host: str, port: 80, raw: `http://${str}:80` };
}

/**
 * Normalize both ngrok v2 (`tunnels:`) and v3 (`endpoints:`) config objects
 * into a unified xgrok configuration structure.
 */
function normalizeConfig(raw) {
  const cfg = raw && typeof raw === 'object' ? raw : {};
  const endpoints = [];

  // v3 endpoints array
  if (Array.isArray(cfg.endpoints)) {
    for (const ep of cfg.endpoints) {
      if (!ep || typeof ep !== 'object') continue;
      let proto = 'https';
      let domain = ep.domain || null;
      let remotePort = null;
      let internal = false;

      if (ep.url) {
        const uStr = String(ep.url);
        if (uStr.startsWith('tcp://')) {
          proto = 'tcp';
          const m = uStr.match(/^tcp:\/\/([^:]*):(\d+)$/);
          if (m) remotePort = Number.parseInt(m[2], 10);
        } else if (uStr.startsWith('tls://')) {
          proto = 'tls';
          domain = uStr.slice('tls://'.length).replace(/:\d+$/, '');
        } else if (uStr.startsWith('http://')) {
          proto = 'http';
          domain = uStr.slice('http://'.length).replace(/:\d+$/, '').replace(/\/.*$/, '');
        } else if (uStr.startsWith('https://')) {
          proto = 'https';
          domain = uStr.slice('https://'.length).replace(/:\d+$/, '').replace(/\/.*$/, '');
        } else {
          domain = uStr;
        }
      }
      if (domain && domain.endsWith('.internal')) {
        internal = true;
      }

      const upstreamRaw = ep.upstream && typeof ep.upstream === 'object' ? ep.upstream.url : ep.upstream || ep.addr;
      endpoints.push({
        name: ep.name || `endpoint_${endpoints.length + 1}`,
        proto: ep.proto || proto,
        addr: String(upstreamRaw || '80'),
        domain,
        subdomain: ep.subdomain || null,
        remotePort: ep.remote_port || remotePort,
        internal: Boolean(ep.internal || internal),
        poolingEnabled: Boolean(ep.pooling_enabled || ep.poolingEnabled),
        poolStrategy: ep.pool_strategy || 'round-robin',
        hostHeader: ep.host_header || null,
        upstreamProtocol: ep.upstream_protocol || (ep.upstream && ep.upstream.protocol) || null,
        terminateAt: ep.terminate_at || (proto === 'tls' ? 'upstream' : 'edge'),
        inspect: ep.inspect !== false,
        metadata: ep.metadata || null,
        description: ep.description || null,
        trafficPolicy: ep.traffic_policy || null,
      });
    }
  }

  // v2 tunnels map (backwards compatible)
  if (cfg.tunnels && typeof cfg.tunnels === 'object') {
    for (const [name, t] of Object.entries(cfg.tunnels)) {
      if (!t || typeof t !== 'object') continue;
      const proto = t.proto || 'http';
      const domain = t.domain || t.hostname || null;
      let remotePort = t.remote_port || null;
      if (!remotePort && t.remote_addr) {
        const idx = String(t.remote_addr).lastIndexOf(':');
        if (idx >= 0) remotePort = Number.parseInt(String(t.remote_addr).slice(idx + 1), 10);
      }
      endpoints.push({
        name,
        proto,
        addr: String(t.addr || '80'),
        domain,
        subdomain: t.subdomain || null,
        remotePort,
        internal: Boolean(t.internal || (domain && domain.endsWith('.internal'))),
        poolingEnabled: Boolean(t.pooling_enabled),
        poolStrategy: t.pool_strategy || 'round-robin',
        hostHeader: t.host_header || null,
        terminateAt: t.terminate_at || (proto === 'tls' ? 'upstream' : 'edge'),
        inspect: t.inspect !== false,
        metadata: t.metadata || null,
        description: t.description || null,
        trafficPolicy: t.traffic_policy || null,
      });
    }
  }

  return {
    version: String(cfg.version || '3'),
    authtoken: cfg.authtoken || process.env.XGROK_AUTHTOKEN || null,
    serverAddr: cfg.server_addr || process.env.XGROK_SERVER_ADDR || '127.0.0.1:4443',
    webAddr: cfg.web_addr !== undefined ? cfg.web_addr : '127.0.0.1:4040',
    logLevel: cfg.log_level || 'info',
    consoleUi: cfg.console_ui !== false,
    eventDestinations: Array.isArray(cfg.event_destinations) ? cfg.event_destinations : [],
    geoCidrMap: cfg.geo_cidr_map || null,
    endpoints,
  };
}

module.exports = {
  parseYaml,
  toYaml,
  parseTargetAddr,
  normalizeConfig,
};
