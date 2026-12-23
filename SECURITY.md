# Security policy

FGrok Community is an experimental developer tool, not a managed or audited production service. The v3.1.1 portable preview is unsigned. Download only from this repository and verify SHA-256 before running it.

Use the loopback defaults for local development. Never expose the local inspector or an unauthenticated administration endpoint. For remote access, configure authentication, verified TLS certificates, and trusted SSH host keys. Third-party relay operators have their own limits, terms and privacy practices; no relay is bundled or guaranteed. Replay can repeat an application's side effects; use it only against your own non-production service.

Report potential vulnerabilities through GitHub's private vulnerability reporting feature if available. Otherwise open a public issue requesting a private reporting channel **without** credentials, private logs, exploit details or user data. Include affected version, impact and safe reproduction using local synthetic data. Please do not test against third-party infrastructure without permission.
