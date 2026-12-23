#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

// ---------------------------------------------------------------------------
// Zero-Dependency Single Executable Application (SEA) Bundler for xgrok
// Inlines all src/**/*.js modules into one virtual CommonJS bundle and compiles
// a standalone native executable via Node v26 `--build-sea`.
// Supports cross-target embedding via `--executable <target-node-binary>`.
// ---------------------------------------------------------------------------

function collectJsFiles(dir, baseDir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectJsFiles(full, baseDir, out);
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      const rel = path.relative(baseDir, full).split(path.sep).join('/');
      out.push({ rel, full });
    }
  }
  return out;
}

function buildSeaBinary({ rootDir = path.resolve(__dirname, '..'), outputPath = null, executablePath = null } = {}) {
  const defaultOut = path.resolve(
    rootDir,
    process.platform === 'win32' ? 'xgrok.exe' : path.join('dist', 'xgrok-bin')
  );
  const outBinary = path.resolve(outputPath || defaultOut);
  const distDir = path.join(rootDir, 'dist');
  fs.mkdirSync(distDir, { recursive: true });
  fs.mkdirSync(path.dirname(outBinary), { recursive: true });

  const resolvedExecutable = executablePath ? path.resolve(executablePath) : null;
  if (resolvedExecutable && !fs.existsSync(resolvedExecutable)) {
    throw new Error(`Target node executable not found: ${resolvedExecutable}`);
  }

  const files = collectJsFiles(path.join(rootDir, 'src'), rootDir);
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  const modulesCode = files
    .map(({ rel, full }) => {
      let code = fs.readFileSync(full, 'utf8');
      if (code.startsWith('#!')) code = code.replace(/^#![^\n]*\n/, '');
      return `  ${JSON.stringify(rel)}: function(module, exports, require, __filename, __dirname) {\n${code}\n  }`;
    })
    .join(',\n');

  const bundle = `'use strict';
const __path = require('node:path');
const __nativeRequire = require;
const __MODULES = {\n${modulesCode}\n};
const __CACHE = Object.create(null);

function __resolveModule(fromId, req) {
  if (!req.startsWith('.')) return null;
  const dir = __path.posix.dirname(fromId);
  const joined = __path.posix.normalize(__path.posix.join(dir, req));
  if (__MODULES[joined]) return joined;
  if (__MODULES[joined + '.js']) return joined + '.js';
  if (__MODULES[joined + '/index.js']) return joined + '/index.js';
  return null;
}

function __require(id) {
  if (__CACHE[id]) return __CACHE[id].exports;
  const factory = __MODULES[id];
  if (!factory) throw new Error('Bundled module not found: ' + id);
  const mod = { exports: {} };
  __CACHE[id] = mod;
  const localReq = (spec) => {
    const resolved = __resolveModule(id, spec);
    if (resolved) return __require(resolved);
    return __nativeRequire(spec);
  };
  factory(mod, mod.exports, localReq, id, __path.posix.dirname(id));
  return mod.exports;
}

const { runCli } = __require('src/cli/main.js');
runCli(process.argv.slice(2)).catch((err) => {
  console.error('[xgrok] fatal:', err && err.stack ? err.stack : err);
  process.exit(1);
});
`;

  const bundlePath = path.join(distDir, 'xgrok-sea-bundle.js');
  const seaConfigPath = path.join(distDir, 'sea-config.json');
  const seaConfig = {
    main: bundlePath,
    output: outBinary,
    disableExperimentalSEAWarning: true,
    useCodeCache: false,
  };
  if (resolvedExecutable) {
    seaConfig.executable = resolvedExecutable;
  }

  fs.writeFileSync(bundlePath, bundle, 'utf8');
  fs.writeFileSync(seaConfigPath, JSON.stringify(seaConfig, null, 2), 'utf8');

  execFileSync(process.execPath, [`--build-sea=${seaConfigPath}`], { stdio: 'inherit' });

  // Ensure POSIX execute bit when building on Unix/Linux
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(outBinary, 0o755);
    } catch {
      // ignore chmod errors on foreign filesystems
    }
  }

  return {
    output: outBinary,
    executable: resolvedExecutable || process.execPath,
    modulesCount: files.length,
    bundlePath,
  };
}

function parseCliFlag(argv, name) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === name) {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error(`Flag ${name} requires a value`);
      }
      return next;
    }
    if (argv[i].startsWith(`${name}=`)) {
      const val = argv[i].slice(name.length + 1);
      if (!val) throw new Error(`Flag ${name} requires a non-empty value`);
      return val;
    }
  }
  return null;
}

if (require.main === module) {
  const argv = process.argv.slice(2);
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log('Usage: node scripts/build-sea.js [--output <path>] [--executable <target-node-binary>]');
    process.exit(0);
  }
  const out = parseCliFlag(argv, '--output');
  const execBin = parseCliFlag(argv, '--executable');
  const res = buildSeaBinary({ outputPath: out, executablePath: execBin });
  console.log(
    `[xgrok] standalone binary built (${res.modulesCount} modules, base=${path.basename(res.executable)}): ${res.output}`
  );
}

module.exports = { buildSeaBinary, parseCliFlag };
