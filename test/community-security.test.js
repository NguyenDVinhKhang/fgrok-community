'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { XgrokEdgeServer } = require('../src/server/edge');
const { LocalInspectorServer } = require('../src/agent/inspector');
const { PublicRelayAdapter } = require('../src/agent/public_relay');
test('Community defaults prevent unauthenticated external listeners', () => {
  assert.throws(() => new XgrokEdgeServer({host:'0.0.0.0'}), /authentication/);
  assert.throws(() => new XgrokEdgeServer({adminHost:'0.0.0.0'}), /admin token/);
  assert.throws(() => new LocalInspectorServer({}, {host:'0.0.0.0'}), /local-only/);
});
test('SSH relays require pre-verified host keys', () => {
  const args = new PublicRelayAdapter({localPort:3000})._buildCommand().args;
  assert.ok(args.includes('StrictHostKeyChecking=yes'));
  assert.ok(!args.some(a => a.includes('UserKnownHostsFile=')));
});
