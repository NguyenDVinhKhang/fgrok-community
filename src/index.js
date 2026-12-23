'use strict';

const { XgrokEdgeServer } = require('./server/edge');
const { XgrokAgent } = require('./agent/agent');
const { XMuxSession } = require('./protocol/xmux');
const { parseTlsClientHello } = require('./protocol/sni');
const { isAllowedLocalHostHeader, isAllowedLocalRequest, normalizeHeaders, spliceDuplex } = require('./protocol/http_tunnel');
const { TrafficPolicyEngine, verifyWebhook, verifyJwt, JwksCache } = require('./policy/engine');
const { evaluateCel, matchCidr, normalizeIp, isPrivateIp, resolveIpGeoAndTags } = require('./policy/cel');
const { EventSinkManager, buildS3SigV4Request } = require('./telemetry/sinks');
const { CertManager, AcmeManager } = require('./crypto/certs');
const { parseYaml, toYaml, normalizeConfig } = require('./config/yaml');
const { MetricsTracker } = require('./metrics/tracker');

module.exports = {
  XgrokEdgeServer,
  XgrokAgent,
  XMuxSession,
  parseTlsClientHello,
  isAllowedLocalHostHeader,
  isAllowedLocalRequest,
  normalizeHeaders,
  spliceDuplex,
  TrafficPolicyEngine,
  verifyWebhook,
  verifyJwt,
  JwksCache,
  evaluateCel,
  matchCidr,
  normalizeIp,
  isPrivateIp,
  resolveIpGeoAndTags,
  EventSinkManager,
  buildS3SigV4Request,
  CertManager,
  AcmeManager,
  parseYaml,
  toYaml,
  normalizeConfig,
  MetricsTracker,
};
