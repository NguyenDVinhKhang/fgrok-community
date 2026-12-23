#!/usr/bin/env node
'use strict';

const { runCli } = require('../src/cli/main');

runCli(process.argv.slice(2)).catch((err) => {
  console.error(`[xgrok] fatal: ${err && err.stack ? err.stack : err}`);
  process.exit(1);
});
