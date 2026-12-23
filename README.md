# FGrok Community

A self-hosted developer tunnel for securely testing localhost services. An independent project inspired by ngrok, not affiliated with ngrok or xAI. Formerly XGrok Community, this is an experimental community edition extracted from the XGrok 3.1.0 codebase, with tightened network defaults.

## Features
- Node.js standard-library implementation (zero npm runtime dependencies).
- Multiplexed tunnels, HTTP/1.1, HTTP/2, gRPC, TCP and WebSocket forwarding.
- Local inspector and traffic policies; self-hosted edge and optional third-party relays.
- MIT-licensed source and regression tests.

## Windows Portable (x64)

Download the ZIP from GitHub Releases, extract, then run in PowerShell:
    .\fgrok.exe --help
    .\fgrok.exe diag

No Node.js install is needed. The executable contains Node.js 26.15.0 and is unsigned after embedding. Verify SHA-256 before use. For public endpoints, review the security section and separately configure your own relay; no unlimited free hosted infrastructure is included.

## Try locally
Requires Node.js 22.5+ (Node 26 recommended).
    node bin/xgrok.js --help
    npm test
For local-only development start a test service on port 3000, then:
    node bin/xgrok.js http 3000 --standalone --domain app.xgrok.local
Use the displayed endpoint and Host header; keep the inspector local.

The public brand is FGrok Community. The existing source entrypoints `xgrok.js` and `xgrokd.js`, legacy protocol output, the `*.xgrok.local` development domain, and internal protocol identifiers remain unchanged for compatibility. If the package is installed locally or linked via npm, `fgrok` and `fgrokd` are aliases of the existing commands `xgrok` and `xgrokd` respectively. No npm registry release is implied.

For a complete five-minute local start, inspection, replay and cleanup, see [QUICKSTART.md](QUICKSTART.md).

## Security
The edge and administration listeners default to loopback. Non-loopback edge listeners require authentication; non-loopback admin listeners require an explicit token. SSH relays require pre-verified host keys in the user's known_hosts; no automatic acceptance. Remote TLS certificate verification is enabled; localhost development may use self-signed certificates. Do not expose an inspector, private files, or production systems without a separate security review and strong policies. A public relay is a separate third-party service: review its terms and never share secrets through it. The source repository contains no real deployment certificates, logs, configuration or executables. The optional Windows Portable release bundles the Node.js runtime and includes its license notices. The community edition is not a security audit or production certification.

See [SECURITY.md](SECURITY.md) for reporting security issues and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution instructions.

## License
MIT (see LICENSE).

## Development integration evidence
See [the isolated AgroScan integration smoke test](INTEGRATION-TEST.md) for 30 forwarded requests and six paired API checks. This is an internal test, not external adoption.

See [the focused local-first MVP roadmap](MVP-ROADMAP.md) and comparison with ngrok Free.
