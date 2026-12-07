# Special HTTP Headers

`pentesting-web/special-http-headers.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/special-http-headers.md)

> Reference of request/response headers abusable for IP/location spoofing, auth and filter bypass (header-casing), cache poisoning/deception, request-smuggling desync, content oracles, and request-body Content-Encoding patch oracles.

## Fire when you see (fingerprints)
- App behind reverse proxy / CDN (Cloudflare, Akamai) with X-Cache / Cf-Cache-Status / Age / Server-Timing headers
- Access control or routing that trusts client IP headers (X-Forwarded-For etc.)
- Admin/debug or auth decisions keyed on header NAME (reverse-proxy pseudo-headers, management endpoints)
- Server: / X-Powered-By: banners disclosing product & version
- 401/403-protected resources that still answer HEAD/Range
- Endpoints accepting POST bodies with Content-Encoding (gzip/deflate/br)
- WWW framework weak ETags like W/"37-eL2g8..."


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm ≥1 fingerprint — CDN/proxy headers (`X-Cache`/`Cf-Cache-Status`/`Age`/`Server-Timing`), a `Server:`/`X-Powered-By:` banner, access control keyed on client-IP headers, a 401/403 resource that still answers HEAD/Range, an endpoint accepting `Content-Encoding` bodies, or a weak `W/"…"` ETag. *expect:* at least one present; point at the exact header. *→* pass: P1 · fail: no special-header surface, stop.
- [P0.2] controlled accounts; proxy on; baseline each candidate request (headers + timing + cache status).

**P1 · Surface mapping**
- [P1.1] map the CDN/proxy layer: headers added (`X-Cache`, `Cf-Cache-Status`, `Age`, `Via`, `Server-Timing`), cache-key shape, `Vary` (unkeyed→keyed).
- [P1.2] map access-control/routing that trusts client-IP or path-rewrite headers (admin/internal/rate-limited paths).
- [P1.3] map content-oracle candidates (401/403 answering HEAD+Range), `Content-Encoding`-accepting POST endpoints, and management/exec endpoints; note the `Server` version for CVE matching (Camel CVE-2025-27636, Serv-U deflate crash).

**P2 · Detection probes**
- [P2.1] *do:* inject `X-Forwarded-For`/`X-Real-IP`/`True-Client-IP`/`X-Originating-IP: 127.0.0.1` (see Payloads) on a gated/rate-limited path; also try `X-Original-URL`/`X-Rewrite-URL: /admin/console`. *expect:* internal body served / rate-limit reset / gated path returned. *→* pass: P3 · fail: next.
- [P2.2] *do:* resend a stripped/filtered header with mixed case (e.g. `CAmelExecCommandExecutable`, see Payloads) at a management/exec endpoint. *expect:* header honored where lowercase was stripped (case-sensitive filter + case-insensitive consumer). *→* pass: P3.
- [P2.3] *do:* send an extra unkeyed header + a unique marker; read `X-Cache`/`Cf-Cache-Status`/`Age`. *expect:* miss→hit reflecting your unkeyed input (Vary gap). *→* pass: P3 · *floor:* unique benign marker only.
- [P2.4] *do:* on a 401/403, HEAD with `Range: bytes=20-20`, drop `Accept-Encoding` to stabilize offsets, read `ETag W/"1-…"`. *expect:* ETag varies per byte offset (per-byte hash leak). *→* pass: P3.
- [P2.5] *do:* POST a non-empty body with `Content-Encoding: identity` (benign patch-oracle), then ONE low-volume `deflate`/`gzip` probe. *expect:* clean 415/200 vs 500/reset/allocator-abort = decompressor reachable. *→* pass: P3 · *floor:* DoS-adjacent — the identity body is the safe detector; send one crash probe MAX, STOP at the 500/reset signal, never repeat at volume (Serv-U deflate crash is a real DoS).
- [P2.6] *do:* HEAD+body with `Expect: 100-continue`, then obfuscated `Expect: y 100-continue`. *expect:* front/back disagree on body consumption (timing / leftover-body signal). *→* pass: P3 · *floor:* desync is destructive-adjacent — one controlled request, harmless canary only, STOP at the trend; never poison a shared queue.

**P3 · Confirmation**
- [P3.1] *do:* for the angle that passed, run baseline vs one-changed-variable (header present↔absent, mixed-case↔lowercase, Range offset A↔B). *expect:* deterministic delta attributable solely to that header. *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* reach-and-read — use IP/location/casing to fetch ONE gated/internal response; if a management exec endpoint + casing bypass is confirmed, escalate to ONE benign command (Camel mixed-case headers → `id`/`hostname`, see Payloads). *expect:* gated body / command output. *floor:* benign command only, operator fires, no destructive cmd, stop at one proof.
- [P4.2] *do:* oracle-and-poison — Range+ETag HEAD to reconstruct ONE short protected value byte-by-byte; `X-Forwarded-Host`/`Host` to rewrite YOUR OWN password-reset link or cache a benign canary. *expect:* value reconstructed / link rewritten to attacker host / canary cached. *floor:* controlled flow, benign canary, STOP at one-record proof (stop-on-third-party-PII).

**P5 · Escalation & chaining**
- [P5.1] casing-bypass → RCE on the management/exec endpoint (ceiling: RCE); `Expect` desync → response-queue poisoning (one user's response to another) — chain to http-request-smuggling card. *floor:* harmless canary ONLY; never serve real cross-user data; stop at the trend.
- [P5.2] cache oracle → Web Cache Deception/poisoning (cache-deception card) and XS-Search (xs-search card); `X-Forwarded-Host` reset-link poison → ATO. *pivot:* an unkeyed header influences a cached/stored response.

**P6 · Validation (8-gate) & evidence**
- [P6.1] per angle capture baseline vs modified raw req/resp, the changed header, and the oracle artifact (cache miss→hit, ETag-per-offset table, timing delta) + before/after of any gated resource. Run the 8-gate; severity = demonstrated ceiling (RCE if a command landed; info-disclosure if only an oracle; cache/desync scoped to the canary) — do not inflate a trend into unproven cross-user impact.

**P7 · Write-back**
- per-angle confirmed / refuted / blocked-by-control + evidence ref to this card's results and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** per angle, a one-changed-variable replay vs baseline — IP/location spoof: a gated/internal body served only when the injected `X-Forwarded-For`/`True-Client-IP`/`X-Original-URL`-class header is present, vs a fresh baseline without it DENIED + logged-out control; casing→RCE (Camel CVE-2025-27636): a unique-token OOB callback or benign per-OS output from a mixed-case header the lowercase filter stripped; cache poison/deception: a unique benign marker via an unkeyed header served from cache to a SECOND request, confirmed against a fresh-connection / isolated-cache-key control; Range+ETag oracle: the weak `ETag W/"1-…"` varies deterministically per `Range: bytes=n-n` offset; Content-Encoding patch-oracle: an `identity` body processed normally while a patched host returns 415 for any body + non-empty CE; Expect desync: `Expect: 100-continue` (and `Expect: y 100-continue`) makes front/back disagree on body consumption and splits the response, confirmed with a harmless canary on a fresh connection.
- **Success shapes:** mixed-case header honored where lowercase was stripped (RFC 9110 case-insensitive consumer → `uid=`/`gid=` Linux · `NT AUTHORITY\SYSTEM` Windows / OOB token); `X-Original-URL`/`X-Rewrite-URL` reaching a gated path; `Vary`-gap unkeyed header reflected on cache HIT; per-offset ETag delta reconstructing a known benign byte; 415-vs-app-code (200/302/401/404) identity oracle; `0.CL`/`CL.0` leftover-body desync.
- **Benign proof (floor):** unique benign marker / canary only; one gated response read; ONE Range offset; ONE Content-Encoding crash probe MAX then STOP (Serv-U CVE-2026-28318 deflate crash is a real DoS); desync with a harmless canary on a controlled connection — never serve real cross-user data, never poison a shared cache/queue.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: casing-bypass command exec = Critical; Range+ETag reconstruction of 401/403-protected content, or cache-poison→stored-XSS / reset-link→ATO = High; IP/location reach of a gated body = Medium–High by what responded; cache/desync scoped to the canary = Medium; fingerprint/version-only leak = Low/Info. Band each angle from its own demonstrated reach.
- **Fallback:** clean deterministic oracle per angle (OOB/per-OS for RCE; cache HIT vs clean control; ETag-per-offset table; identity-vs-crash 415; desync canary); where an angle gates an authz boundary (IP/location reach), ground the verdict in the per-role access map (`COVERAGE-MODEL.md`).

**Dedup:** mixed — collapse-by-root-cause for the header-trust / security-header / cache-key misconfigs (one proxy/origin fix; count the paths each reaches) · per-input for the casing→RCE exec endpoint and the Expect-desync route (each its own finding) · key = {trusted-header × gated route-template} for the former, {exec-or-desync route-template × the header} for the latter (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- IP spoof: inject X-Forwarded-For/X-Originating-IP/True-Client-IP/X-Real-IP:127.0.0.1 to reach internal-only or rate-limit-bypassed paths
- Location rewrite: X-Original-URL / X-Rewrite-URL: /admin/console to reach gated paths
- Header-casing bypass: resend a filtered header with mixed case (CAmelExecCommandExecutable) - case-sensitive filter + case-insensitive consumer
- Cache oracle: inspect X-Cache miss/hit, Cf-Cache-Status, Age, Server-Timing cdn-cache;desc=HIT; test unkeyed headers via Vary
- Content oracle on 401/403: HEAD with Range: bytes=20-20 + read ETag (per-byte SHA1 leak); drop Accept-Encoding to stabilize byte offsets
- Content-Encoding probe: POST non-empty body varying gzip/deflate/br/compress/identity; look for 500/reset/allocator abort vs clean 415
- Expect: 100-continue desync testing with HEAD+body and obfuscated values (Expect: y 100-continue)


## Exploitation
- Apache Camel exec RCE (CVE-2025-27636): mixed-case CAmelExecCommandExecutable/Args headers bypass equals()-based strip -> command execution
- Content-Encoding request-body abuse reaches decompressor behind a mis-gated feature flag (SolarWinds Serv-U <=15.5.4.108 deflate crash)
- Expect: 100-continue 0.CL/CL.0 desync: backend errors before consuming body while frontend forwards it -> leftover body treated as next request
- Range header injection isolates reflected JS bytes harmless in full representation
- X-Forwarded-Host / Host used to poison password-reset links, cache keys, canonical URLs


## Escalation
- Header-casing filter bypass -> RCE on management/exec endpoints
- Request-body Content-Encoding -> reach unreachable code path -> crash/DoS or deeper bug
- Expect desync -> response queue poisoning (one user's response served to another) -> validate with harmless canaries only
- Range+ETag HEAD oracle -> byte-by-byte exfiltration of 401/403-protected content


## Bypasses
- Mixed-case header names defeat case-sensitive allow/deny lists (RFC 9110 field names case-insensitive)
- Hop-by-hop header abuse: Connection: close, X-Forwarded-For to strip headers at proxy
- Content-Encoding: identity benign body = safe patched/vulnerable detector without sending the crashing encoding
- Underscore/hyphen header-name aliasing behind proxies (see Django ASGI)


## Payloads
```
X-Forwarded-For: 127.0.0.1
X-Original-URL: /admin/console
curl -H 'CAmelExecCommandExecutable: ls' -H 'CAmelExecCommandArgs: /' http://IP/command-center
POST / with Content-Encoding: deflate + body (crash probe); Content-Encoding: identity (patch oracle)
Range: bytes=20-20 + read ETag W/"1-..." on 401/403 HEAD
Expect: 100-continue / Expect: y 100-continue
```


## Tools
- SecLists http-request-headers wordlist
- humble (rfc-st/humble) security-header analyzer
- BishopFox/CVE-2026-28318-check


## Notes
- Security-header reference included: CSP, Trusted Types, X-Content-Type-Options nosniff, X-Frame-Options, CORP/CORS, COEP/COOP, HSTS, Permissions-Policy (directives + syntax () /(self)/*)
- Cache headers: Cache-Control, Vary (unkeyed->keyed), Age, Clear-Site-Data; Pragma/Warning deprecated
- Conditionals If-Modified-Since/If-None-Match/If-Match return 304 vs 412


## Related
- abusing-hop-by-hop-headers.md
- http-request-smuggling/
- cache-deception/
- content-security-policy-csp-bypass/
- referer-header-and-referrer-policy.md
- xs-search/README.md
- application-layer-dos.md

