# Upgrade Header Smuggling (H2C & WebSocket Smuggling)

`pentesting-web/h2c-smuggling.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/h2c-smuggling.md)

> Abusing HTTP Upgrade handling so a reverse proxy stops managing individual requests and blindly tunnels bytes to the backend, bypassing proxy-enforced path routing, auth, and WAF rules.

## Fire when you see (fingerprints)
- Reverse proxy / CDN fronting a backend (proxy_pass, load balancer, edge gateway)
- Proxy forwards Upgrade and Connection headers to backend
- Backend speaks HTTP/2 cleartext (h2c) or exposes WebSocket endpoints
- Proxy software seen: HAProxy, Traefik, Nuster (forward relevant headers by default in tested configs)
- Public WebSocket API alongside internal/admin REST paths gated only at the frontend
- Proxy enforces path-based routing, auth, or WAF only during initial request processing


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a reverse proxy/CDN fronts a backend and that `Upgrade`/`Connection` look forwarded — fingerprint the proxy (HAProxy/Traefik/Nuster forward both by default; NGINX/Envoy/ALB/Apache only if misconfigured — test anyway), and look for an h2c-capable backend or a public WebSocket endpoint sitting beside gated internal/admin REST paths · *expect:* a fronting proxy + an Upgrade-capable backend · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] controlled session; proxy on; baseline-capture a normal request to a proxy-gated path (record the 401/403/404 the front door returns) and to the public WS/health endpoint.

**P1 · Surface mapping**
- [P1.1] list proxy-shielded paths — internal/admin REST routes that return 401/403/404 at the front door but plausibly exist on the backend authority (`http://backend:9999/...`). One line per candidate; confirm each is in scope.
- [P1.2] list the Upgrade vectors present: h2c-capable endpoint; public WebSocket endpoint (Scenario 1); health-check/SSRF-capable POST whose upstream response is relayed (Scenario 2).

**P2 · Detection probes**
- [P2.1] *do:* send the compliant H2C upgrade (`Upgrade: h2c` / `HTTP2-Settings` / `Connection: Upgrade, HTTP2-Settings` — see Payloads) · *expect:* proxy answers `101` and tunnels subsequent HTTP/2 streams (vs stripping the upgrade) · *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* noncompliant variant — `Connection: Upgrade` WITHOUT the `HTTP2-Settings` token · *expect:* proxy/backend processes the upgrade where the compliant form was blocked · *→* pass: P3 · fail: P2.3.
- [P2.3] *do:* WebSocket Scenario 1 — Upgrade with an invalid `Sec-WebSocket-Version` · *expect:* backend returns `426` but the proxy still holds the TCP/TLS tunnel open · *→* pass: P3 · fail: P2.4.
- [P2.4] *do:* WebSocket Scenario 2 — `POST` the health-check endpoint with `Upgrade: websocket`; backend fetches an attacker resource returning `101` · *expect:* proxy mis-reads the upstream `101` as upgrade confirmation and opens the tunnel · *→* pass: P3 · fail: no smuggle vector. floor: S2 rides an SSRF-like relay — benign callback only, stay in scope.

**P3 · Confirmation**
- [P3.1] *do:* run `h2csmuggler` (BishopFox/assetnote) through the proxy and request ONE proxy-shielded path from P1.1 that the front door blocked · *expect:* that exact path returns backend `200` content — baseline (front-door 403/404) vs smuggled (200), only the tunnel changed · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* through the established tunnel issue ONE benign read (e.g. a read-only status/version route) on an internal/admin REST endpoint · *expect:* internal-only response returned without front-door auth, proving `proxy_pass` subpath does not constrain the authority · floor: single benign GET to prove reach — no writes, no admin actions, no bulk, in-scope backends only; stop at the one proof.

**P5 · Escalation & chaining**
- [P5.1] ceiling = frontend-only auth + path/WAF restrictions bypassed → internal/admin REST reachable. Pivot: tunnel established + an internal endpoint with real capability. Chain → HTTP Request Smuggling (backend desync), SSRF (Scenario 2's relay endpoint is itself an SSRF primitive); NGINX specifics → `nginx.md#proxy_set_header-upgrade-and-connection`.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the upgrade request + proxy `101` + the smuggled HTTP/2 stream raw req/resp; baseline front-door response (403/404) vs smuggled (200) for the SAME path; `h2csmuggler` transcript; HAR/screenshot. Severity = demonstrated reach (what the single benign internal response proves), not an imagined internal blast radius. Run the 8-gate.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control to this card's `## Live results` and engagement memory — note which proxy, which variant (compliant / noncompliant / WS S1 / WS S2) worked, and which paths were reached; proxies that stripped the upgrade are first-class refutations.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a backend path the front door blocks (baseline `401`/`403`/`404`) returns backend `200` content THROUGH the established H2C/WebSocket tunnel — only the tunnel changed. The CONTROL is mandatory: the SAME path requested WITHOUT the tunnel (ordinary front-door request) stays blocked; a path reachable without the tunnel is not a smuggle. Reproduce the baseline-vs-smuggled diff (e.g. via `h2csmuggler`).
- **Success shapes:** compliant H2C (`Upgrade: h2c` + `HTTP2-Settings` + `Connection: Upgrade, HTTP2-Settings` → `101` + tunnelled HTTP/2 streams); noncompliant (`Connection: Upgrade` WITHOUT the `HTTP2-Settings` token); WebSocket S1 (invalid `Sec-WebSocket-Version` → backend `426` but the proxy holds the TCP/TLS tunnel open); WebSocket S2 (`POST` a health-check with `Upgrade: websocket`; backend fetches an attacker resource returning `101` which the proxy mis-reads as upgrade confirmation). `proxy_pass` subpath does not constrain — the tunnel defaults to the backend authority, so any internal path is reachable. HAProxy/Traefik/Nuster forward both headers by default; AWS ALB/CLB, NGINX, Apache, Squid, Varnish, Kong, Envoy, ATS only under unsafe config (test anyway). A proxy that strips the upgrade is a true negative (→ refute), not a missing shape.
- **Benign proof (floor):** one benign read-only GET (status/version route) on ONE in-scope internal/admin endpoint through the tunnel, front-door-blocked vs smuggled-`200`; S2's SSRF-like relay → a benign in-scope callback only; no writes, no admin actions, no bulk; your own socket as the sole client; stop at the one proof.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — frontend-only auth + path/WAF bypassed, an internal/admin REST endpoint reached with a meaningful response; rises to Critical if the reached surface is an admin API returning privileged data. Severity = what the single benign internal response proves, not an imagined blast radius. Precondition (fronting proxy forwards `Upgrade`/`Connection` + an Upgrade-capable backend) recorded separately.
- **Fallback:** clean deterministic oracle (smuggled `200` on a front-door-blocked path, with the no-tunnel control still denied).

**Dedup:** per-input · key = host + proxy + the upgrade vector (compliant H2C · noncompliant · WS-Scenario-1 · WS-Scenario-2) and the shielded route reached — each proxy/vector desync is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send compliant H2C upgrade (Upgrade: h2c / HTTP2-Settings / Connection: Upgrade, HTTP2-Settings) and check if proxy tunnels subsequent HTTP/2 streams
- Also test noncompliant variant: Connection: Upgrade alone (omit HTTP2-Settings from Connection header) — some proxy/backend combos process it differently
- Run h2csmuggler against the proxy to confirm access to proxy-shielded paths
- WebSocket Scenario 1: send Upgrade with an invalid Sec-WebSocket-Version; if backend returns 426 but proxy still tunnels, connection is smuggleable
- WebSocket Scenario 2: POST to a health-check/SSRF-capable endpoint with Upgrade: websocket; if an upstream 101 response makes proxy treat client connection as upgraded, tunnel is open


## Exploitation
- H2C: negotiate HTTP/2-over-cleartext tunnel through the proxy, then issue HTTP/2 streams that reach backend paths directly, circumventing proxy path routing/auth/WAF
- proxy_pass path does NOT constrain access: connection defaults to the authority (http://backend:9999) regardless of configured subpath, so any internal path is reachable
- WebSocket Scenario 1: bad Sec-WebSocket-Version not validated by proxy -> proxy keeps TCP/TLS open after backend 426 -> client reaches internal REST API
- WebSocket Scenario 2: proxy upgrades on Upgrade header alone; backend fetches attacker resource returning 101, which NGINX mis-reads as upgrade confirmation -> tunnel to internal REST API


## Escalation
- Bypass frontend-only authentication and path restrictions -> reach internal/admin REST APIs
- Chain with internal service access once the tunnel is established


## Bypasses
- Circumvents proxy path-based routing, authentication, and WAF processing once H2C/WebSocket tunnel is established


## Payloads
```
Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\nConnection: Upgrade, HTTP2-Settings
Noncompliant: Connection: Upgrade (without HTTP2-Settings token)
WebSocket S1: Upgrade request with incorrect Sec-WebSocket-Version
WebSocket S2: POST health-check + header Upgrade: websocket, backend upstream returns 101
```


## Tools
- h2csmuggler by BishopFox
- h2csmuggler by assetnote
- 0ang3el/websocket-smuggle labs (test both WebSocket scenarios)


## Notes
- AWS ALB/CLB, NGINX, Apache, Squid, Varnish, Kong, Envoy, Apache Traffic Server did NOT forward both headers by default in tested configs — but unsafe config can still pass them through, so test anyway
- WebSocket Scenario 1 reproduced with Varnish and Envoy 1.8.0; later Envoy changed upgrade mechanism — test each proxy rather than assuming
- WebSocket Scenario 2 additionally requires an SSRF-like endpoint whose upstream 101 response is relayed to the proxy
- NGINX-specific proxy_set_header Upgrade/Connection notes referenced in nginx.md


## Related
- network-services-pentesting/pentesting-web/nginx.md#proxy_set_header-upgrade-and-connection
- HTTP Request Smuggling
- SSRF

