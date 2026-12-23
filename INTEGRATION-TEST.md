# Local integration test: FGrok Community × AgroScan

**Result:** PASS (v3.1.1, tested under the former XGrok Community brand; 2026-12-23; Windows; Node.js 26.15.0 / Python 3.14.4).

This is a reproducible **isolated API integration smoke test** against the actual AgroScan Qwen-VL HTTP handlers. It demonstrates local development interoperability, not production deployment, independent community adoption, a public Internet tunnel, or AI inference performance.

## Test setup

- Start the AgroScan Qwen-VL test server from its actual `server/qwen_service.py` entrypoint (`create_server`) using a dynamically allocated loopback port.
- Keep the real HTTP routing, request validation and JSON response/error schema. To avoid reading real deployment configuration or contacting backends, substitute test-only configuration/storage adapters; disable model calls and use a synthetic model identifier. Do not read a real `.env`, database, MinIO or AI model.
- Start an XGrok edge bound to `127.0.0.1`, with dynamic control/HTTP/HTTPS ports, random disposable tunnel authentication and no admin listener. Connect its agent over the loopback control port, with inspector disabled. Create an HTTP tunnel to the isolated AgroScan server, with domain `agroscan.xgrok.test` and upstream Host rewrite.
- Send direct requests to the test server and routed requests to the XGrok loopback HTTP listener using the tunnel's Host header. Compare status and JSON after excluding timestamp/latency fields.
- No public relay, LAN listener, real user data, credential, image or production service is involved. Close all test-created services afterward.

## Observed results

| Case | Direct HTTP | Via XGrok | Normalized JSON |
|---|---:|---:|---|
| GET `/health` (real application health route) | 200 | 200 | Match |
| GET `/api/v1/health?scope=test` | 200 | 200 | Match |
| GET `/missing` (unknown route) | 404 | 404 | Match |
| POST malformed JSON to `/api/v1/vlm/analyze` | 400 | 400 | Match |
| POST missing image to `/api/v1/vlm/analyze` | 200 | 200 | Match; `IMAGE_UNUSABLE` |
| POST explicit simulated model error to `/api/v1/vlm/analyze` | 200 | 200 | Match; `MODEL_ERROR` |

All six paired status and normalized body comparisons passed. The six forwarded comparison requests plus 24 additional forwarded requests (four repeat passes across the six cases) yielded **30/30 successful checks**; expected application error codes are counted as a pass only when correctly forwarded. Six direct requests were used as the comparison baseline. Mean observed request times for those six pairs were 2.96 ms direct and 6.39 ms tunneled; this is a small, single-machine observation, **not a controlled performance benchmark**.

## Reproduce (pseudocode)

The harness requires a separate local checkout of AgroScan and the XGrok Community source. It does not require access to any secret or private deployment. The application source is not duplicated here.

```text
AgroScan: load config/storage test doubles and block any model call.
          create_server(host=127.0.0.1, port=0,
                        lm_studio_url=http://127.0.0.1:1/v1/chat/completions,
                        model_name=isolated-test-model)
          serve_forever()

XGrok: edge = XgrokEdgeServer(host=127.0.0.1, baseDomain=xgrok.test,
                            controlPort=0, httpPort=0, httpsPort=0,
                            adminPort=null, authtoken=random test token,
                            requireAuth=true)
       agent = XgrokAgent(serverAddr=127.0.0.1:<edge control port>,
                         authtoken=same random test token, webAddr=false)
       agent.start([{name:agroscan_bridge, proto:http,
                      addr:127.0.0.1:<AgroScan port>,
                      domain:agroscan.xgrok.test, hostHeader:rewrite}])

For each test case:
  direct = HTTP request to 127.0.0.1:<AgroScan port>
  routed = HTTP request to 127.0.0.1:<edge HTTP port>,
           Host: agroscan.xgrok.test
  assert direct.status == routed.status == expected
  assert normalize(direct.JSON) == normalize(routed.JSON)

Repeat routed cases four more times and assert expected status/schema.
Finally, close agent, edge and AgroScan test server.
```

For POST cases use malformed JSON such as `{bad`, a JSON object containing only a synthetic `request_id`, or a JSON object with a synthetic `request_id` and `force_error: "MODEL_ERROR"`. No image is supplied. Normalize JSON by omitting `latency_ms`, `analyzed_at`, and `checked_at`.

## Limitations

The full AgroScan desktop/infrastructure environment was unavailable on the test machine. Local configuration and storage dependencies were replaced in memory, and the model calls were blocked deliberately. The actual Qwen-VL HTTP handler ran, but database access, object storage, inference, desktop workflows, successful image analysis, remote TLS/SSH relays and production load were **not tested**. The results are development integration evidence only.
