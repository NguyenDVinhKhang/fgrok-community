# FGrok Community: small, free MVP roadmap

**Scope:** independent MIT-licensed developer tunnel, not an ngrok clone or a hosted service. Prefer an easy, secure, local development workflow and keep the community edition small. "Free" describes the software license, not unlimited infrastructure or a guaranteed public relay.

## What already works in v3.1.1

| MVP capability | Evidence and scope |
|---|---|
| Local HTTP/HTTPS, WebSocket and TCP forwarding | Local regression suite exercises routes, multiplexing, upgrades and streaming. |
| Local request inspection and replay | Inspector tests check capture, request listing, replay/edit-replay, metrics and local API controls. |
| Basic traffic controls | Edge authentication, Basic Auth/JWT paths, rate limits, DNS-rebinding defenses and SSH host-key requirements are covered by regression tests. |
| Local health diagnostic | `node bin/xgrok.js diag` returned **4/4 PASS**: loopback TLS listeners, authenticated control tunnel, HTTPS forwarding/policy, and inspector capture. |
| Real application smoke test | [AgroScan integration](INTEGRATION-TEST.md): actual isolated application HTTP handlers, 30 forwarded requests, six matching direct/routed checks. |

The local regression suite has **19/19 passing tests**. Existing source entrypoints remain `xgrok.js` / `xgrokd.js`; `fgrok` / `fgrokd` are package aliases. Runtime uses Node.js standard libraries without npm runtime dependencies. More advanced implementation exists but is not required for the MVP.

Optional third-party public relay integrations are present; a live relay has **not** been reverified for this community release. No public endpoint, production deployment, or hosted cloud service is implied.

## ngrok Free vs FGrok self-hosted

Checked against official ngrok sources on 2026-12-23. Limits below are for ngrok's managed Free plan, not limitations imposed by the FGrok license.

| Resource | ngrok Free | FGrok Community |
|---|---|---|
| Online endpoints / concurrent agents | Up to 3 / 3 | Self-hosted; no ngrok account-plan quota. Practical resource and configuration limits apply. |
| Monthly outbound data | 1 GB | Host/network bandwidth and provider policies apply. |
| Monthly HTTP requests / TCP connections | 20,000 / 5,000 | No ngrok account-plan meter; configured rate limits and capacity still apply. |
| Monthly logs/events | 10,000 | Local capture/storage is controlled by disk capacity, retention and configuration. |
| Monthly webhook verification / OAuth identities | 500 / 3 | Self-hosting does not import ngrok's plan limits; equivalent feature/provider compatibility is not promised. |
| Traffic policy rules per policy | 15 | Supported policy implementation and runtime capacity determine practical limits; not a promise of unlimited rules. |
| Public domains / HTTPS | One assigned development domain with automatic HTTPS certificates; public endpoints have no fixed timeout | No managed domain/certificate/service is included. Local development works without a purchased public domain; remote deployment needs appropriate infrastructure. |
| TCP and raw TLS | Free TCP requires credit-card verification; raw TLS endpoints require a paid plan (ordinary HTTPS is included) | Local TCP and TLS-routing implementation is tested; public access still requires a reachable, authorized host or provider. |

FGrok is self-hosted MIT software: it does not bill users by ngrok's managed Free plan quotas. That does **not** mean unlimited traffic, uptime, bandwidth, free domains, free VPS, automatic public certificates, or a free managed global network. Host resources, DNS/certificates, networking, the operator's bandwidth, third-party relay terms, availability, usage limits, and possibly cost all still apply. Never expose private/local services by default.

Sources: [ngrok Free Plan Limits](https://ngrok.com/docs/pricing-limits/free-plan-limits) and [ngrok official pricing and protocol comparison](https://ngrok.com/pricing). See [FGrok README](README.md), [local regression tests](test/), and [integration evidence](INTEGRATION-TEST.md) for FGrok-specific scope. Plan limits may change.

## Recommended priorities (no delivery or spending commitments)

1. **A five-minute localhost quickstart:** one example backend; start, inspect, replay, and stop; clearly identify endpoint, Host header and cleanup.
2. **Safe defaults and explicit remote sharing:** loopback by default, keep the inspector private, require authentication and verified SSH keys for applicable remote use. Explain certificate/hostname configuration without turning off certificate validation for general use.
3. **Local inspector and simple controls:** make HTTP/WS/TCP development, request inspection, replay, basic auth and rate limiting easy to discover; preserve the existing tested core.
4. **Optional provider path:** opt in to remote/third-party relays only when needed; document provider-specific prerequisites and limitations. Keep local-only operation useful without any provider account.
5. **Repeatable verification:** document commands (`npm test`, `node bin/xgrok.js diag`), CI for supported Node versions, and isolated application smoke tests. Record failures and verified results instead of claiming production capacity.

**Defer:** building a vendor-sized enterprise suite, central hosted identity/analytics/billing, a public managed cloud, paid VPS/domain provisioning, production SLAs, and broad enterprise integrations. Keep advanced existing modules outside the MVP's required setup; revisit only with concrete community demand and a verified maintenance/security plan.
