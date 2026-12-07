# HTTP/2 Downgrade Request Smuggling

`pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md)

> When an HTTP/2 edge proxy rewrites requests to HTTP/1.1 for the origin, parser disagreement at the downgrade boundary re-enables request smuggling (H2.TE/H2.CL/H2.0) plus HTTP/2-only CRLF, header-name and pseudo-header injection gadgets.

## Fire when you see (fingerprints)
- Edge speaks HTTP/2 (ALPN h2; 'Using HTTP2' in curl -v --http2) but origin infra is HTTP/1.1 (CDN/WAF/load-balancer fronting)
- Hidden HTTP/2 support despite no ALPN advertisement (reachable via Burp ALPN override)
- HTTP/1.1-style parse error (e.g. '400 Bad chunk') returned when a malformed CL/TE request is sent over HTTP/2
- Front-end adds its own Content-Length on downgrade
- Known vulnerable stacks: Apache mod_proxy (CVE-2023-25690), HAProxy 2.6/2.7 (CVE-2023-25950), Go MaxBytesHandler (CVE-2022-41721)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* edge speaks H2, origin is HTTP/1.1. *do:* `openssl s_client -alpn h2 -connect <target>:443` and `curl -v --http2` → look for "Using HTTP2"; confirm the origin is HTTP/1.1 (e.g. nginx) behind a CDN/WAF (fingerprint: a CDN such as Cloudflare fronts the apex → one or more HTTP/1.1 origins). *expect:* H2 at edge + H1 origin = live downgrade boundary. *→* pass: P1 · fail: H2 end-to-end or no downgrade, stop. floor: **No-DoS + no-automated-abuse** — run SmuggleFuzz / Burp Request Smuggler single-shot / `--confirm` only, and **never poison another real user's queue** on the shared CDN edge — stay on your own connection.
- [P0.2] proxy on (Burp HTTP/2 enabled + "Allow HTTP/2 ALPN override", Protocol:HTTP/2 in Inspector); controlled account for authed routes; capture a baseline follow-up response for desync diffing.

**P1 · Surface mapping**
- [P1.1] each CDN-fronted host (e.g. the main Vue app, a Nuxt SSR site, a staff/admin portal, a sibling corporate host) — a distinct edge→origin downgrade path.
- [P1.2] body-reading POST verbs on the app's request/action dispatcher (e.g. `login`, `pay`, `contact`) — H2.TE / H2.CL body-split candidates.
- [P1.3] body-ignoring endpoints (static asset, early 301/redirect) — H2.0 candidates.
- [P1.4] hidden-H2 probe where ALPN looks H1-only — Burp ALPN override + Protocol:HTTP/2 (`curl --http2-prior-knowledge` is NOT an ALPN bypass over HTTPS).

**P2 · Detection probes**
- [P2.1] *trigger:* downgrade confirmed. *do:* send a deliberately malformed CL/TE request over H2 (Burp force-H2). *expect:* HTTP/1.1-style parse error ("400 Bad chunk" / backend parse failure) = edge converted for an H1 parser. *→* pass: P3 · fail: clean H2 reject = compliant edge, try P2.2.
- [P2.2] *trigger:* edge strips literal TE. *do:* CRLF-in-value injection (`foo: bar\r\ntransfer-encoding: chunked`) then header-NAME injection to re-introduce TE on downgrade (see Payloads). *expect:* back-end parses body as chunked = synthesized header landed. *→* pass: P3.
- [P2.3] *trigger:* pseudo-header mapper. *do:* inject via `:path`/`:authority` a prefix that alters routing / cache-key / SSRF target (see Payloads). *expect:* response reflects altered routing or host = pseudo-header injection. *→* pass: P3.
- [P2.4] *trigger:* body-ignoring endpoint. *do:* H2.0 probe — POST to a static/redirect handler with DATA = one complete `GET /probe HTTP/1.1...` (see Payloads), then a clean follow-up. *expect:* follow-up differs from baseline. *→* pass: P3 (signal only — not yet proof).

**P3 · Confirmation**
- [P3.1] *do:* **request tunnelling on your OWN connection** — nest a complete `GET /probe` after the split point in one H2 request; inspect that single H2 response body for a nested second HTTP/1.1 status line + headers. *expect:* nested status line = back-end parsed the inner request = real smuggling (not client-side pipelining). *→* pass: P4. floor: self-contained confirm, no second real user involved.
- [P3.2] *do:* if only the first response shows, use an outer `HEAD` to a resource with nonzero `Content-Length` to leak part of the tunneled response. *expect:* tunneled bytes appear = confirmed. *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] internal-header injection on your own connection: smuggle `X-Forwarded-*` / internal override into a request to a trust-gated path. *expect:* back-end honors the injected header (auth/trust delta). floor: only on a route you're authorized for; stop at the trust-delta signal.
- [P4.2] pseudo-header SSRF / internal-path: ride a `:authority`/`:path` prefix to reach an internal-only path or SSRF target. *expect:* internal response surfaces on your own connection. floor: benign probe path only; one proof, no data pull.

**P5 · Escalation & chaining**
- [P5.1] name the ceiling honestly: cross-user queue poisoning (credential/cookie capture, response-queue desync) is the theoretical max but is DISRUPTION of real users on a shared CDN edge → **floor-barred**; demonstrate only self-tunnel/self-poison and describe cross-user impact as inferred-not-demonstrated. Cache poisoning via smuggle: note web-cache-deception may already be remediated — low odds. Pivots: → `h2c-smuggling.md` (test `Upgrade: h2c` forwarding), → `http-connection-request-smuggling.md` / CL.0 for reuse-locked cases.

**P6 · Validation (8-gate) & evidence**
- [P6.1] evidence: raw H2 frames (http2smugl / Burp HTTP/2 Inspector — curl/openssl cannot replay frames), the malformed request, baseline vs smuggled follow-up, the nested HTTP/1.1 status line, before/after, HAR + video. Run 8-gate. Discipline: "a changed follow-up is a signal, not proof" — severity = demonstrated self-tunnel ceiling, NOT an imagined cross-user ATO. Rule out client-side pipelining explicitly.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "CF edge rejects malformed CL/TE cleanly — H2.TE refuted on www") + evidence ref to this card's `## Live results` and memory. Refutations first-class — a clean-edge refutation saves the next session a full H2 rig.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the stored smuggle on ITS OWN single H2 connection and observes the back-end parse the inner request — a second, nested HTTP/1.1 status line + headers appear inside ONE H2 response body (request tunnelling), OR an HTTP/1.1-style parse error (`400 Bad chunk` / back-end parse failure) returns to a malformed CL/TE request sent over H2 (downgrade-conversion signal) — AND the effect is ABSENT when the identical bytes go end-to-end H2 or without the downgrade (rules out client-side pipelining). Reproduced 2–3× on the validator's own connection; a changed clean follow-up ALONE is a signal, never the proof.
- **Success shapes:** H2.TE (`transfer-encoding: chunked` passed through, body split at `0\r\n\r\n`) · H2.CL (too-small forwarded `Content-Length`) · H2.0 (body-ignoring handler — static file/early redirect — treats DATA as a second request, no forbidden field needed) · CRLF/LF-in-value injection (`foo: bar\r\ntransfer-encoding: chunked`) synthesising a back-end-only header on downgrade · header-NAME injection re-introducing TE after a value-only hotfix · pseudo-header/request-line injection via `:method`/`:path`/`:authority`/`:scheme` altering routing/cache-key/SSRF target · HEAD-with-nonzero-`Content-Length` leaking tunneled bytes when only the first response is exposed. A compliant edge that cleanly rejects malformed CL/TE per RFC 9113 is a true negative → refute (blocked-by-control). curl/openssl confirm ALPN only (cannot replay raw H2 frames), so a null result from them is NOT a negative.
- **Benign proof (floor):** the validator's OWN connection is the sole victim; one nested `GET /probe` to a benign path; single-shot (`http2smugl`/SmuggleFuzz `--confirm`/Burp Request Smuggler one-shot), never a fuzz flood; NEVER poison another real user's queue on the shared Cloudflare edge; No-DoS.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — a proven self-tunnel landing a front-end-blocked path/method on the back-end, or an internal/`X-Forwarded-*` trust-header injection honored on your own connection; cross-user queue poisoning (credential/cookie capture, response-queue desync) is the theoretical max but is DISRUPTION of real users on a shared edge → floor-barred, described as inferred-not-demonstrated, never scored as achieved. Precondition = H2 edge + HTTP/1.1 origin downgrade boundary (+ shared upstream reuse for queue impact), recorded separately.
- **Fallback:** clean deterministic oracle (nested HTTP/1.1 status line inside one H2 response / downgrade parse-error, with the end-to-end-H2 / no-downgrade negative control) — no judge.

**Dedup:** per-input · key = host + the downgrade path (edge→origin) + the smuggle gadget {H2.TE | H2.CL | H2.0 | CRLF-value | header-name | pseudo-header} — each parser-discrepancy gadget is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm H2 at edge: openssl s_client -alpn h2 -connect host:443, or curl -v --http2 https://target
- Probe hidden H2: Burp Repeater 'Allow HTTP/2 ALPN override' + set Protocol HTTP/2 in Inspector (curl --http2-prior-knowledge is NOT an ALPN bypass over HTTPS)
- Send malformed CL/TE over HTTP/2; an HTTP/1.1 back-end parse error signals downgrade conversion
- H2.0 probe: POST to a body-ignoring endpoint (static file / early redirect) with DATA starting a complete HTTP/1.1 request to a unique path, then send clean follow-up and compare to baseline
- Distinguish real smuggling from client-side pipelining before claiming cross-user impact


## Exploitation
- H2.TE: send HTTP/2 POST with transfer-encoding: chunked passed through on downgrade; terminate body early with 0\r\n\r\n then append smuggled HTTP/1.1 request prefix
- H2.CL: front-end forwards a too-small Content-Length; back-end treats remaining DATA as next request
- H2.0: valid POST whose body the HTTP/1.1 back-end ignores becomes a second request (no forbidden field/false length needed)
- CRLF/LF injection in HTTP/2 header VALUE (foo: bar\r\ntransfer-encoding: chunked) synthesizes a back-end-only header on downgrade
- Header-NAME injection (spaces/colons in name) re-introduces transfer-encoding after a value-only hotfix
- Pseudo-header / request-line injection via unvalidated :method/:path/:authority/:scheme to inject a secondary request line or change routing/cache/SSRF target
- Request tunnelling when upstream connection not reused: nest complete GET /probe after the split point; a second HTTP/1.1 status line inside one H2 response body confirms; HEAD-with-nonzero-CL trick leaks tunneled response


## Escalation
- Cross-user queue poisoning (credential/cookie capture, response queue desync)
- Cache poisoning via smuggled request
- Front-end control / auth bypass by smuggling internal-path or header-override requests (X-Forwarded-* injection)
- Internal-header leak and SSRF via pseudo-header prefix manipulation
- Reuse-locked cases pivot to HTTP Connection Request Smuggling


## Bypasses
- Manufacture dangerous HTTP/1.1 bytes during downgrade instead of sending literal TE header (defeats edges that strip transfer-encoding)
- Header-name injection to bypass value-only newline fixes
- Pseudo-header injection when literal TE is blocked but pseudo-headers aren't normalized
- ALPN override to reach hidden H2 endpoints


## Payloads
```
:method: POST / :path: /login / transfer-encoding: chunked  then DATA  0\r\n\r\nGET /probe HTTP/1.1\r\nHost: example.com\r\nX: x
foo: bar\r\ntransfer-encoding: chunked  (CRLF value injection) then  0\r\n\r\nGET /admin HTTP/1.1...
http2smugl detect https://target
smugglefuzz scan -u https://target --confirm
python3 h2csmuggler.py -u https://target -x 'GET /admin HTTP/1.1\r\nHost: target\r\n\r\n'
```


## Tools
- Burp Request Smuggler v3.0+ (parser-discrepancy detection, H2 tunnelling/header-injection probes, enable HTTP/2 probing + ALPN override)
- http2smugl (H2->H1 detector/raw requester; request subcommand accepts \r \n \x3a)
- SmuggleFuzz (downgrade scanner, customizable gadgets, --confirm)
- h2cSmuggler (Bishop Fox, clear-text h2c upgrade tunnelling)
- openssl s_client / curl (ALPN checks only - cannot replay raw H2 frames)


## Notes
- HTTP/2 end-to-end is immune; the H2->H1 downgrade boundary is the attack surface
- RFC 9113: connection-specific headers (transfer-encoding/upgrade/keep-alive/proxy-connection) make an H2 message malformed; te only valid as 'te: trailers'; CL must equal sum of DATA frame lengths
- A changed follow-up response is a signal, not proof of cross-user impact
- h2c upgrade smuggling (Upgrade: h2c forwarded to back-end) is related but distinct from CL/TE downgrade


## Related
- h2c-smuggling.md / Upgrade Header Smuggling
- http-connection-request-smuggling.md
- http2-protocol-dos.md
- request tunnelling (advanced request smuggling)
- CL.0 request smuggling
