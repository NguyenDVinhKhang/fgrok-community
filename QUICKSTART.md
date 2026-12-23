# Five-minute local demo

This demo does not expose your PC to the internet, change firewall settings, or require a third-party relay. Use only a throwaway local backend and inspector DB.

## 1. Start the example backend

From a checkout, in terminal A (Node.js needed for the example backend only):

    node examples/local-http.js

It binds to 127.0.0.1:3000 and responds with a small JSON object. If you already have a local test backend on port 3000, use that instead.

## 2. Start FGrok locally

From the repository root, in terminal B:

    node bin/xgrok.js http 3000 --scheme http --standalone --domain demo.xgrok.local --config examples/local-demo.yml --web-addr 127.0.0.1:4040 --inspector-db ./fgrok-demo-inspector.db --log=stdout

Windows Portable users can replace "node bin/xgrok.js" with the full path to the extracted fgrok.exe. The demo config is part of the source checkout. An HTTP endpoint binds to 127.0.0.1:8080; HTTPS uses 8443 and the inspector uses 4040. If a port is occupied, stop the conflicting **test** process or choose unused values with --edge-http-port, --edge-https-port and --web-addr. Do not change your real global configuration.

## 3. Request, inspect and replay

In PowerShell terminal C:

    curl.exe -fsS -H "Host: demo.xgrok.local" http://127.0.0.1:8080/hello
    $capture = Invoke-RestMethod http://127.0.0.1:4040/api/requests/http
    $id = $capture.requests[0].id
    Invoke-RestMethod -Method Post -Uri http://127.0.0.1:4040/api/requests/http -ContentType application/json -Body (@{id=$id} | ConvertTo-Json)

Expected initial response: JSON with ok=true and path="/hello". The inspector should show the captured request; replay is expected to return the captured source ID as replayed_from. Replay is safe for this example because the backend only returns synthetic data. Do not replay payment requests or other mutating production requests.

Open http://127.0.0.1:4040 in your browser to see the local inspector.

## 4. Stop

Press Ctrl+C in terminal B, then A. The demo's local inspector DB may remain; retain it or remove only that demo file if no longer needed. The demo does not create a public URL. For remote sharing, see SECURITY.md and review the infrastructure costs and provider terms in MVP-ROADMAP.md.

## Validation
23 Dec 2026: the extracted v3.1.1 Windows x64 executable was exercised with this example config and backend using isolated temporary configuration and random loopback ports. HTTP 200 returned the expected JSON, the inspector listed the capture, and replay returned HTTP 201 with the original capture ID. Only test processes were closed. No public relay was used.
