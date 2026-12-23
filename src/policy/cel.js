'use strict';

const net = require('node:net');

// ---------------------------------------------------------------------------
// IP / CIDR Matching & Private/Geo Tagging Helper (IPv4 & IPv6)
// ---------------------------------------------------------------------------

function normalizeIp(ip) {
  if (!ip) return '';
  let s = String(ip).trim();
  const zoneIdx = s.indexOf('%');
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);
  if (s.toLowerCase().startsWith('::ffff:')) {
    const candidate = s.slice(7);
    if (net.isIPv4(candidate)) return candidate;
  }
  return s;
}

function ipv4ToBigInt(ip) {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

function ipv6ToBigInt(ip) {
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return val;
}

function matchCidr(rawIp, rawCidr) {
  const ip = normalizeIp(rawIp);
  if (!ip || !rawCidr) return false;
  const cidrStr = String(rawCidr).trim();
  const slashIdx = cidrStr.indexOf('/');
  const netAddr = normalizeIp(slashIdx >= 0 ? cidrStr.slice(0, slashIdx) : cidrStr);
  const ipVer = net.isIP(ip);
  const netVer = net.isIP(netAddr);
  if (ipVer === 0 || netVer === 0 || ipVer !== netVer) return false;

  const bits = ipVer === 4 ? 32n : 128n;
  const prefix = slashIdx >= 0 ? BigInt(Number.parseInt(cidrStr.slice(slashIdx + 1), 10)) : bits;
  if (prefix < 0n || prefix > bits) return false;
  if (prefix === 0n) return true;

  const ipInt = ipVer === 4 ? ipv4ToBigInt(ip) : ipv6ToBigInt(ip);
  const netInt = netVer === 4 ? ipv4ToBigInt(netAddr) : ipv6ToBigInt(netAddr);
  if (ipInt === null || netInt === null) return false;

  const shift = bits - prefix;
  return (ipInt >> shift) === (netInt >> shift);
}

const PRIVATE_CIDRS = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'];

function isPrivateIp(rawIp) {
  const ip = normalizeIp(rawIp);
  if (!ip) return false;
  return PRIVATE_CIDRS.some((cidr) => matchCidr(ip, cidr));
}

function resolveIpGeoAndTags(rawIp, geoCidrMap = null) {
  const ip = normalizeIp(rawIp);
  const priv = isPrivateIp(ip);
  const tags = priv ? ['private'] : ['public'];
  let countryCode = priv ? 'LOCAL' : 'UNKNOWN';

  if (geoCidrMap && typeof geoCidrMap === 'object') {
    for (const [label, cidrs] of Object.entries(geoCidrMap)) {
      if (!Array.isArray(cidrs)) continue;
      if (cidrs.some((c) => matchCidr(ip, c))) {
        tags.push(label);
        if (/^[A-Z]{2}$/.test(label)) countryCode = label;
      }
    }
  }
  return { isPrivate: priv, countryCode, tags };
}

// ---------------------------------------------------------------------------
// Safe Compiled RegExp Cache (prevents per-request recompilation & invalid crash)
// ---------------------------------------------------------------------------

const regexCache = new Map();

function getSafeRegExp(pattern) {
  const key = String(pattern || '');
  if (regexCache.has(key)) return regexCache.get(key);
  try {
    const re = new RegExp(key);
    if (regexCache.size >= 512) {
      regexCache.delete(regexCache.keys().next().value);
    }
    regexCache.set(key, re);
    return re;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Safe Zero-eval CEL (Common Expression Language) Tokenizer, AST & Evaluator
// Supports Google CEL comprehension macros: .all(x, e), .exists(x, e), .filter(x, e), .map(x, e)
// ---------------------------------------------------------------------------

function tokenize(expr) {
  const tokens = [];
  let i = 0;
  const len = expr.length;

  while (i < len) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    const two = expr.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '==' || two === '!=' || two === '<=' || two === '>=') {
      tokens.push({ type: 'OP', value: two });
      i += 2;
      continue;
    }

    if ('!<>.(),[]{}'.includes(ch) || ch === ':') {
      tokens.push({ type: ch === '!' || ch === '<' || ch === '>' ? 'OP' : 'PUNC', value: ch });
      i++;
      continue;
    }

    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      let str = '';
      while (i < len && expr[i] !== quote) {
        if (expr[i] === '\\' && i + 1 < len) {
          i++;
          const esc = expr[i];
          if (esc === 'n') str += '\n';
          else if (esc === 't') str += '\t';
          else if (esc === 'r') str += '\r';
          else str += esc;
        } else {
          str += expr[i];
        }
        i++;
      }
      if (i >= len || expr[i] !== quote) {
        throw new Error(`Unterminated string literal in CEL expression: ${expr}`);
      }
      i++;
      tokens.push({ type: 'STRING', value: str });
      continue;
    }

    if (/\d/.test(ch) || (ch === '-' && /\d/.test(expr[i + 1] || ''))) {
      const start = i;
      if (ch === '-') i++;
      while (i < len && /[\d.]/.test(expr[i])) i++;
      tokens.push({ type: 'NUMBER', value: Number(expr.slice(start, i)) });
      continue;
    }

    if (/[a-zA-Z_]/.test(ch)) {
      const start = i;
      while (i < len && /[a-zA-Z0-9_]/.test(expr[i])) i++;
      const word = expr.slice(start, i);
      if (word === 'true') tokens.push({ type: 'BOOL', value: true });
      else if (word === 'false') tokens.push({ type: 'BOOL', value: false });
      else if (word === 'null') tokens.push({ type: 'NULL', value: null });
      else if (word === 'in') tokens.push({ type: 'OP', value: 'in' });
      else tokens.push({ type: 'IDENT', value: word });
      continue;
    }

    throw new Error(`Unexpected token "${ch}" at index ${i} in CEL expression`);
  }

  tokens.push({ type: 'EOF', value: null });
  return tokens;
}

class CelParser {
  constructor(tokens) {
    this.tokens = tokens;
    this.pos = 0;
  }

  peek() {
    return this.tokens[this.pos];
  }

  consume(expectedType, expectedValue) {
    const t = this.tokens[this.pos];
    if (expectedType && t.type !== expectedType) {
      throw new Error(`Expected ${expectedType}, got ${t.type} (${t.value})`);
    }
    if (expectedValue !== undefined && t.value !== expectedValue) {
      throw new Error(`Expected "${expectedValue}", got "${t.value}"`);
    }
    this.pos++;
    return t;
  }

  parse() {
    const ast = this.parseOr();
    if (this.peek().type !== 'EOF') {
      throw new Error(`Unexpected trailing token: ${this.peek().value}`);
    }
    return ast;
  }

  parseOr() {
    let left = this.parseAnd();
    while (this.peek().type === 'OP' && this.peek().value === '||') {
      this.consume();
      const right = this.parseAnd();
      left = { type: 'Logical', op: '||', left, right };
    }
    return left;
  }

  parseAnd() {
    let left = this.parseEquality();
    while (this.peek().type === 'OP' && this.peek().value === '&&') {
      this.consume();
      const right = this.parseEquality();
      left = { type: 'Logical', op: '&&', left, right };
    }
    return left;
  }

  parseEquality() {
    let left = this.parseComparison();
    while (this.peek().type === 'OP' && (this.peek().value === '==' || this.peek().value === '!=')) {
      const op = this.consume().value;
      const right = this.parseComparison();
      left = { type: 'Binary', op, left, right };
    }
    return left;
  }

  parseComparison() {
    let left = this.parseUnary();
    while (this.peek().type === 'OP' && ['<', '<=', '>', '>=', 'in'].includes(this.peek().value)) {
      const op = this.consume().value;
      const right = this.parseUnary();
      left = { type: 'Binary', op, left, right };
    }
    return left;
  }

  parseUnary() {
    if (this.peek().type === 'OP' && this.peek().value === '!') {
      this.consume();
      return { type: 'Unary', op: '!', arg: this.parseUnary() };
    }
    return this.parsePostfix();
  }

  parsePostfix() {
    let node = this.parsePrimary();
    while (true) {
      if (this.peek().type === 'PUNC' && this.peek().value === '.') {
        this.consume();
        const prop = this.consume('IDENT').value;
        if (this.peek().type === 'PUNC' && this.peek().value === '(') {
          const args = this.parseArgList();
          node = { type: 'MethodCall', target: node, method: prop, args };
        } else {
          node = { type: 'Member', target: node, prop };
        }
      } else if (this.peek().type === 'PUNC' && this.peek().value === '[') {
        this.consume();
        const index = this.parseOr();
        this.consume('PUNC', ']');
        node = { type: 'Index', target: node, index };
      } else if (this.peek().type === 'PUNC' && this.peek().value === '(' && node.type === 'Ident') {
        const args = this.parseArgList();
        node = { type: 'FuncCall', name: node.name, args };
      } else {
        break;
      }
    }
    return node;
  }

  parseArgList() {
    this.consume('PUNC', '(');
    const args = [];
    if (!(this.peek().type === 'PUNC' && this.peek().value === ')')) {
      args.push(this.parseOr());
      while (this.peek().type === 'PUNC' && this.peek().value === ',') {
        this.consume();
        args.push(this.parseOr());
      }
    }
    this.consume('PUNC', ')');
    return args;
  }

  parsePrimary() {
    const t = this.peek();
    if (t.type === 'STRING' || t.type === 'NUMBER' || t.type === 'BOOL' || t.type === 'NULL') {
      this.consume();
      return { type: 'Literal', value: t.value };
    }
    if (t.type === 'IDENT') {
      this.consume();
      return { type: 'Ident', name: t.value };
    }
    if (t.type === 'PUNC' && t.value === '(') {
      this.consume();
      const expr = this.parseOr();
      this.consume('PUNC', ')');
      return expr;
    }
    if (t.type === 'PUNC' && t.value === '[') {
      this.consume();
      const elements = [];
      if (!(this.peek().type === 'PUNC' && this.peek().value === ']')) {
        elements.push(this.parseOr());
        while (this.peek().type === 'PUNC' && this.peek().value === ',') {
          this.consume();
          elements.push(this.parseOr());
        }
      }
      this.consume('PUNC', ']');
      return { type: 'List', elements };
    }
    throw new Error(`Unexpected token in CEL primary: ${t.type} (${t.value})`);
  }
}

function getPropertyCaseAware(obj, key) {
  if (obj === null || obj === undefined || typeof obj !== 'object') return undefined;
  if (Object.prototype.hasOwnProperty.call(obj, key)) return obj[key];
  const lower = String(key).toLowerCase();
  if (Object.prototype.hasOwnProperty.call(obj, lower)) return obj[lower];
  for (const k of Object.keys(obj)) {
    if (k.toLowerCase() === lower) return obj[k];
  }
  return undefined;
}

function evalNode(node, ctx) {
  switch (node.type) {
    case 'Literal':
      return node.value;
    case 'Ident':
      return Object.prototype.hasOwnProperty.call(ctx, node.name) ? ctx[node.name] : undefined;
    case 'List':
      return node.elements.map((el) => evalNode(el, ctx));
    case 'Unary':
      return !evalNode(node.arg, ctx);
    case 'Logical': {
      const left = Boolean(evalNode(node.left, ctx));
      if (node.op === '&&') return left && Boolean(evalNode(node.right, ctx));
      return left || Boolean(evalNode(node.right, ctx));
    }
    case 'Binary': {
      const l = evalNode(node.left, ctx);
      const r = evalNode(node.right, ctx);
      switch (node.op) {
        case '==':
          return l === r;
        case '!=':
          return l !== r;
        case '<':
          return l < r;
        case '<=':
          return l <= r;
        case '>':
          return l > r;
        case '>=':
          return l >= r;
        case 'in':
          if (Array.isArray(r)) return r.includes(l);
          if (typeof r === 'string') return r.includes(String(l));
          if (r && typeof r === 'object') return getPropertyCaseAware(r, l) !== undefined;
          return false;
        default:
          return false;
      }
    }
    case 'Member': {
      const target = evalNode(node.target, ctx);
      return getPropertyCaseAware(target, node.prop);
    }
    case 'Index': {
      const target = evalNode(node.target, ctx);
      const key = evalNode(node.index, ctx);
      if (Array.isArray(target)) return target[key];
      return getPropertyCaseAware(target, key);
    }
    case 'FuncCall': {
      const args = node.args.map((a) => evalNode(a, ctx));
      if (node.name === 'inCidr') return matchCidr(args[0], args[1]);
      if (node.name === 'isPrivateIp') return isPrivateIp(args[0]);
      if (node.name === 'nowUnix') return Math.floor(Date.now() / 1000);
      if (node.name === 'size') {
        const v = args[0];
        if (typeof v === 'string' || Array.isArray(v)) return v.length;
        if (v && typeof v === 'object') return Object.keys(v).length;
        return 0;
      }
      if (node.name === 'lower') return String(args[0] || '').toLowerCase();
      if (node.name === 'upper') return String(args[0] || '').toUpperCase();
      throw new Error(`Unknown CEL function: ${node.name}`);
    }
    case 'MethodCall': {
      const target = evalNode(node.target, ctx);

      // Google CEL list comprehension macros: list.all(x, pred), list.exists(x, pred), list.filter(x, pred), list.map(x, expr)
      if (
        ['all', 'exists', 'filter', 'map'].includes(node.method) &&
        node.args.length === 2 &&
        node.args[0].type === 'Ident'
      ) {
        const varName = node.args[0].name;
        const bodyAst = node.args[1];
        const items = Array.isArray(target) ? target : target && typeof target === 'object' ? Object.keys(target) : [];
        const runFor = (item) => evalNode(bodyAst, { ...ctx, [varName]: item });
        if (node.method === 'all') return items.every((it) => Boolean(runFor(it)));
        if (node.method === 'exists') return items.some((it) => Boolean(runFor(it)));
        if (node.method === 'filter') return items.filter((it) => Boolean(runFor(it)));
        if (node.method === 'map') return items.map((it) => runFor(it));
      }

      const args = node.args.map((a) => evalNode(a, ctx));
      switch (node.method) {
        case 'startsWith':
          return String(target || '').startsWith(String(args[0] || ''));
        case 'endsWith':
          return String(target || '').endsWith(String(args[0] || ''));
        case 'contains':
          if (Array.isArray(target)) return target.includes(args[0]);
          return String(target || '').includes(String(args[0] || ''));
        case 'matches': {
          const re = getSafeRegExp(args[0]);
          return re ? re.test(String(target || '')) : false;
        }
        case 'split':
          return String(target || '').split(String(args[0] !== undefined ? args[0] : ','));
        case 'trim':
          return String(target || '').trim();
        case 'toLowerCase':
        case 'lowerAscii':
          return String(target || '').toLowerCase();
        case 'toUpperCase':
        case 'upperAscii':
          return String(target || '').toUpperCase();
        case 'size':
          if (typeof target === 'string' || Array.isArray(target)) return target.length;
          if (target && typeof target === 'object') return Object.keys(target).length;
          return 0;
        case 'exists':
          if (target && typeof target === 'object') {
            return getPropertyCaseAware(target, args[0]) !== undefined;
          }
          return false;
        default:
          throw new Error(`Unknown CEL method: .${node.method}()`);
      }
    }
    default:
      return undefined;
  }
}

const astCache = new Map();

function evaluateCel(expression, ctx) {
  if (!expression || typeof expression !== 'string') return true;
  let ast = astCache.get(expression);
  if (!ast) {
    const tokens = tokenize(expression);
    ast = new CelParser(tokens).parse();
    if (astCache.size > 1000) astCache.clear();
    astCache.set(expression, ast);
  }
  return Boolean(evalNode(ast, ctx));
}

module.exports = {
  evaluateCel,
  matchCidr,
  normalizeIp,
  isPrivateIp,
  resolveIpGeoAndTags,
  getSafeRegExp,
};
