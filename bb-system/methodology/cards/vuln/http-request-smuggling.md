# HTTP Request Smuggling / HTTP Desync

`pentesting-web/http-request-smuggling/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-request-smuggling/README.md)

> A front-end proxy and back-end server disagree on where one HTTP/1 request ends, letting an attacker inject bytes that are parsed as a second request and poison the next user's traffic.

## Fire when you see (fingerprints)
- Architecture with a front-end reverse proxy/load balancer/CDN in front of a distinct back-end origin (CL vs TE parsing can diverge)
- HTTP/1.1 with persistent connections (Connection: keep-alive) and connection reuse
- Timeout / long delay on crafted TE.CL or CL.TE timing probes vs fast baseline
- 400 Bad Request from back-end on ambiguous CL/TE requests, sometimes leaking server banner
- Server-header divergence on malformed Host (e.g. `Host: foo/bar` -> awselb/2.0 vs `Host : foo/bar` -> Microsoft-HTTPAPI/2.0) = hidden/visible discrepancy
- HTTP/2 front-end that downgrades to HTTP/1.1 upstream (H2.CL / H2.TE)
- Nginx proxy_pass using normalized vars like `http://backend$uri` (CRLF-powered desync sink)
- Reverse proxy that enters tunnel mode on any Upgrade header, or Pingora-class TE-normalization fallback
- 505 HTTP Version Not Supported appearing on a later victim request after a probe
- Front-end ACL that blocks /admin externally but back-end trusts proxied requests


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* multi-tier arch (CDN/LB/reverse-proxy fronting a distinct origin). *do:* diff `Server`/`Via`/`X-Cache` edge vs origin paths; send malformed `Host: foo/bar` vs `Host : foo/bar` and watch banner divergence (card: awselb/2.0 vs Microsoft-HTTPAPI/2.0). *expect:* two distinct parsers observable (banner divergence or FE-rewrite evidence). *→* pass: P1 · fail: single-tier, no desync surface, stop.
- [P0.2] two controlled sessions on SEPARATE sockets (attack socket + your own victim socket); Burp proxy on with `Update Content-Length` and `Normalize HTTP/1 line endings` DISABLED (card Bypasses); stage requests for operator to fire; capture clean single-request baseline + round-trip time.

**P1 · Surface mapping**
- [P1.1] keep-alive/HTTP1.1 reuse endpoints + any HTTP/2 front-end that downgrades to H1 upstream (H2.CL/H2.TE surface).
- [P1.2] FE-only ACL paths (e.g. /admin blocked at edge but trusted when proxied) — control-bypass targets.
- [P1.3] Nginx `proxy_pass http://backend$uri`-style normalized sinks + any path/regex/query/cookie/header value copied raw upstream (CRLF-desync sink); flag reflecting endpoints + cacheable /static/*.js for P4–P5.

**P2 · Detection probes** (clean-probe discipline — RFC-compliant single boundary so a 2nd response isn't mere pipelining)
- [P2.1] *do:* timing probes — TE.CL (chunked body FE forwards, CL back-end waits for more) then CL.TE (back-end waits for CL bytes that never arrive). *expect:* delayed response vs fast baseline on one shape. *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* classification trick — embed `GET / HTTP/777` (expect 505) or a TRACE in the apparent body. *expect:* 505 / downstream-parse artifact reveals which hop parses the body without pre-guessing class. *→* pass: P3 · fail: P2.3.
- [P2.3] *do:* obfuscation sweep — TE variants + funky-chunks + Vert.x + hop-by-hop (use the list in Bypasses/Payloads: `xchunked`, trailing-space/tab TE, duplicate TE, `Content-Xength: 50`, `Connection: Content-Length`). *expect:* differential (one hop honors, other ignores) → 400/delay/delta. *→* pass: P3 · fail: run Burp HTTP Request Smuggler + smuggler.py/smugglefuzz; else class refuted here.

**P3 · Confirmation** (separate real desync from pipelining — card Detection + Notes)
- [P3.1] *do:* cross-request contamination — record victim baseline, fire trigger on the ATTACK socket, immediately re-fetch victim on ITS OWN socket; then RE-TEST with HTTP/1 reuse disabled (requestsPerConnection=1, pipeline=False). *expect:* reproducible victim-response change that SURVIVES reuse-disabled = server-side desync, not client pipelining. *→* pass: P4. floor: victim = your own second session only.
- [P3.2] *do:* HTTP/2 downgrade nested-response check. *expect:* a nested HTTP/1 response inside one response = real parser discrepancy. *→* pass: P4.

**P4 · Exploitation ladder** (stop each rung at benign proof)
- [P4.1] *do:* FE-ACL bypass — smuggle `GET /admin HTTP/1.1` past the edge filter (CL.TE/TE.CL payload per Payloads); alt blind-tunnel via `Expect: 100-continue` (Nginx relays tunneled response) to reach an FE-only ACL. *expect:* admin-only route/200 reachable that the edge blocks directly. floor: read one page as proof, no privileged writes.
- [P4.2] *do:* reveal FE rewriting — echo smuggled `X-Forwarded-For`/auth/trust headers into a reflecting POST param. *expect:* injected trust headers reflected back = FE-added headers disclosed. floor: benign.
- [P4.3] *do:* OOB confirm — TE.0 `OPTIONS /` → `GET http://collaborator/` (per Payloads). *expect:* Collaborator hit from the server = egress/desync confirmed. floor: your Collaborator only.

**P5 · Escalation & chaining** (ride to ceiling — each rung floor-bounded)
- [P5.1] *do:* capture-other-users rung — append a smuggled POST with reflected last-param + large CL so the NEXT request on that socket is reflected. *expect:* YOUR victim session's smuggled request reflected back. floor: fire ONLY against your controlled victim socket; a single uncontrolled request landing = third-party PII capture → abort immediately, do not repeat.
- [P5.2] *do:* cache-poison primitive — poison a cache entry keyed to a benign cache-buster only YOU fetch (chain open-redirect if the card's Related path exists). *expect:* your marker served from cache on your key. floor: never replace a real shared /static/*.js served to users (= mass-XSS/destructive); prove on an attacker-only key then STOP.
- [P5.3] *do:* pivot to http-response-smuggling-desync.md (pivot: HEAD CL + reflecting endpoint present) for response-queue/TRACE splitting; name chains to crlf-0d-0a.md (the P1.3 CRLF sink), web-cache-deception, request-smuggling-in-http-2-downgrades.md. *expect:* nested attacker response framed. floor: DoS / cache-DoS is REFERENCE-ONLY — demonstrate the missing response-isolation via the single P3.1 desync trend and stop; never distribute wrong content or degrade availability.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: clean baseline req/resp + the ONE changed framing variable (CL/TE bytes) + delayed-vs-fast timing + the reuse-disabled re-test (kills the pipelining-artifact rejection) + HTTP/2 nested-response screenshot + victim before/after on its own socket + raw sockets/HAR. Run the 8-gate; severity = demonstrated ceiling only (control-bypass ≠ ATO unless shown). If blocked, note AWS mitigations (routing.http.drop_invalid_header_fields + desync_mitigation_mode=strictest).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence path to this card's `## Live results` and engagement memory; log which parser pair (CL.TE/TE.CL/TE.0/CL.0/0.CL) and which obfuscation survived — refutations first-class (dead parser pairs stop the next session re-firing).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on SEPARATE connections (attack socket + your own victim socket), the one changed framing variable (the CL/TE bytes) reproducibly contaminates the next request — the victim response on its OWN socket changes, or a smuggled `GET /404`/`GET /admin` lands — AND the effect SURVIVES re-testing with HTTP/1 reuse disabled (`requestsPerConnection=1`, `pipeline=False`), separating real server-side desync from an HTTP/1.1 pipelining artifact. "Two responses came back" is not proof by itself.
- **Success shapes:** per parser-pair — CL.TE, TE.CL, TE.TE (obfuscation reduces it to one of the first two), CL.0, TE.0 (OOB via `OPTIONS /`→`GET http://collaborator/`), 0.CL (needs an early-response endpoint), funky-chunk terminator variants (TERM.EXT/EXT.TERM/SPILL), Vert.x `Content-Xength` (typo ALONE, no real CL), CRLF-powered `%0d%0a` sinks, dual-matching duplicate `Content-Length` (a later victim gets `505` on a `HTTP/5.1` probe), hop-by-hop `Connection: Content-Length`. Confirm via timing delay vs fast baseline, the classification probe (`GET / HTTP/777`→`505`, or a smuggled `TRACE` reflecting bytes), and the HTTP/2 nested-response check (a complete nested HTTP/1 response inside one response = backend desync). A blocked single attempt is NOT a refutation; a load-balancer may need many attempts (identical URL/params increases same-backend routing).
- **Benign proof (floor):** the victim is your OWN second session/socket only; a single uncontrolled request landing = third-party PII capture → abort immediately, do not repeat; FE-ACL bypass = read one page as proof, no privileged writes; cache-poison = an attacker-only cache-buster key + benign marker, STOP at the trend — never replace a real shared `/static/*.js` (= mass-XSS/destructive) and never cache-DoS (No-DoS, reference-only).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — smuggling that captures another user's request/credentials or poisons a shared cache serving third parties (on controlled scope), or reaches RCE; High — FE-security-control/ACL bypass to a restricted path, or disclosure of FE-injected trust headers pivoting to auth bypass. Control-bypass ≠ ATO unless the cross-user impact is shown. Precondition = multi-tier FE/BE with divergent CL/TE parsing + HTTP/1.1 connection reuse, recorded separately.
- **Fallback:** clean deterministic oracle (cross-request contamination surviving the reuse-disabled re-test, or HTTP/2 nested-response).

**Dedup:** per-input · key = host + the FE↔BE parser-pair and the specific desync gadget (CL.TE/TE.CL/TE.0/CL.0/0.CL/funky-chunk/CRLF-sink) — each parser discrepancy is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Timing technique for CL.TE: send TE.CL-shaped probe whose back-end waits for CL bytes that never arrive -> delayed response
- Timing technique for TE.CL: send chunked body front-end forwards but back-end (CL) waits for more data -> delay
- Differential response analysis: send slightly varied CL/TE values, observe unexpected response deltas
- Burp HTTP Request Smuggler extension auto-tests ambiguous requests; connection-state probe spots first-request routing
- Generic cross-request contamination: record control/victim response, send trigger on SEPARATE connection, immediately re-send victim; reproducible change = broken request isolation
- Classification trick: embed `GET / HTTP/777` (expect 505) or a TRACE in the apparent body to reveal downstream parsing without pre-guessing class
- Clean-probe discipline: prefer RFC-compliant single-boundary requests so a second response is not just pipelining
- Protocol-ruler: use back-end max-header-length as a black-box ruler to detect FE rewriting/normalization even with no reflection
- Litmus tests to separate pipelining artifacts from real desync: disable HTTP/1 reuse (requestsPerConnection=1, pipeline=False) and re-test; HTTP/2 nested-response check; partial-requests probe; state probes
- smugchunks scanner for funky-chunk probes; HTTP Garden to diff chunk parsers; smuggler.py / smugglefuzz / t-reqs fuzzer


## Exploitation
- CL.TE: front-end honors Content-Length, back-end honors Transfer-Encoding; bytes after back-end's terminating chunk start next request
- TE.CL: front-end honors TE (chunked), back-end honors CL; remaining bytes left queued as next request
- TE.TE: both support TE but one is tricked by obfuscation (xchunked, space/tab prefixes, duplicate TE, embedded newline) reducing to CL.TE/TE.CL
- CL.0: back-end ignores Content-Length (treats as 0) while front-end parses it
- TE.0: like CL.0 but using Transfer-Encoding (Google Cloud TE.0 mass vuln)
- 0.CL: front-end ignores CL, back-end waits for body; needs an early-response endpoint (e.g. IIS reserved names /con) to avoid deadlock; convert 0.CL -> CL.0 via double desync
- CL.CL alignment = normally no smuggling
- Funky chunks (chunk-line terminator ambiguities): TERM.EXT, EXT.TERM, TERM.SPILL/SPILL.TERM, overreads, TRAIL.TERM/TERM.TRAIL using bare \n, \rX, oversized-chunk spill, chunk extensions `e;foo=bar`
- CRLF-powered desync: URL-decoded %0d%0a copied into upstream HTTP/1 request (path, regex capture, query, cookie, custom header) becomes request splitting
- Werkzeug/Twisty-Python: break server mid-parse with Unicode while keep-alive keeps connection open, body becomes next request
- Hop-by-hop abuse: `Connection: Content-Length` to make proxy drop CL/TE
- Premature Upgrade passthrough (proxy tunnels before back-end 101) smuggles second request from trusted proxy IP
- Dangling-byte response-queue poisoning: smuggle inner request missing exactly one body byte so victim's first byte completes it, shifting response queue without the race


## Escalation
- Bypass front-end security controls / WAF: smuggle GET /admin past proxy that only inspects outer request
- Capture other users' requests by appending a smuggled POST whose last (reflected) parameter stores the victim's subsequent request (stops at first & delimiter)
- Reveal front-end request rewriting: reflect injected headers (X-Forwarded-For, auth/trust headers) via an echoed POST param
- Reflected XSS via normally-unreachable headers (e.g. User-Agent), no victim interaction needed; HTTP/0.9 trick to bypass text/plain content-type
- On-site redirect abuse: smuggle Host: attacker.com so victim's JS fetch is redirected to attacker, serving malicious JS
- Web cache poisoning: replace cached /static/include.js with attacker content (chain with open redirect) = mass XSS; or DoS by caching wrong content
- Web cache deception: smuggle request fetching victim's /private/messages into a static cache entry attacker retrieves
- TRACE desync: smuggle HEAD then TRACE to reflect arbitrary bytes into HEAD body; extend to HTTP response splitting by crafting a valid nested HTTP response past the HEAD Content-Length -> cache poisoning
- Blind request-tunnelling disclosure with Expect: 100-continue (Nginx relays tunneled response), bypass FE-only ACLs
- Connection-locked smuggling: prove server-side bug via HTTP/2 nested response, then pivot to cache poison / header leak / control bypass for cross-user impact
- Path-only cache key (Pingora): Host-less key lets evil.com poison victim.com cache entry if Host reflected in redirect/CORS/HTML


## Bypasses
- Transfer-Encoding obfuscation: `xchunked`, trailing space `Transfer-Encoding : chunked`, tab `Transfer-Encoding:[tab]chunked`, leading space, `X: X\nTransfer-Encoding: chunked`, split header name
- Comma-separated TE list `identity, chunked` or duplicate TE headers not merged by proxy
- HTTP/1.0 + Transfer-Encoding (even value != chunked, e.g. `Transfer-Encoding: gzip`) forcing close-delimited fallback
- Content-Type: multipart/byteranges as CL.0 trigger (shared response-parser confusion); also test Location/Set-Cookie/Range/CONNECT in requests
- Dual-matching duplicate Content-Length (identical valid values) treated as no-body by one hop
- Vert.x partial header-name bug: `Content-Xength: 50` interpreted as Content-Length (use the typo ALONE, no real CL, or Netty 400s on duplicate)
- Single-header CRLF fallback -> add Transfer-Encoding: chunked while FE still honors CL for a CRLF-powered CL.TE
- In Burp Repeater disable `Update Content-Length` and `Normalize HTTP/1 line endings` so newline/CL gadgets survive


## Payloads
```
CL.TE: `Content-Length: 30` + `Transfer-Encoding: chunked` then `0\r\n\r\nGET /admin HTTP/1.1...`
TE.CL: `Content-Length: 4` + `Transfer-Encoding: chunked` then `2b\r\nGET /admin HTTP/1.1\r\nHost:..\r\n\r\na=x\r\n0\r\n\r\n`
TE.0 OOB: OPTIONS / with `Transfer-Encoding: chunked` and `50\r\nGET http://collaborator/ HTTP/1.1\r\nx: X\r\n0`
0.CL: `Content-Length:\n 7` with folded value + embedded `GET /404 HTTP/1.1`
Dual CL probe: two identical `Content-Length: 28` then `GET /x HTTP/5.1` (watch victim for 505)
Vert.x: `Content-Xength: 50` with no body
TERM.EXT: `2;\nxx\r\n45\r\n0\r\n\r\nGET /two...`
CRLF placement test: `GET /%0d%0a%0d%0a HTTP/1.1` vs `GET /%0d%0aHost:%20x%0d%0a%0d%0a HTTP/1.1`
Dangling-byte RQP: `Content-Type: multipart/byteranges;` + `Content-Length: 123` then inner `POST /smuggled` with `Content-Length: 1`
Upgrade passthrough: `Upgrade: anything` + `Content-Length: 0` then appended `GET /admin HTTP/1.1`
TRACE reflection: `TRACE / HTTP/1.1` with `XSS: <script>alert("TRACE")</script>`
```


## Tools
- Burp HTTP Request Smuggler (probes + connection-state probe)
- Burp AT CRLF-Powered Desync / Tunnelling skills
- HTTP Hacker (Burp BApp) for wire/framing visualization
- Turbo Intruder (requestsPerConnection / pipeline control)
- smuggler.py (gwen001 and defparam variants)
- smugglefuzz
- smugchunks (funky-chunk scanner)
- HTTP Garden (parser diffing)
- t-reqs-http-fuzzer (grammar-based)
- h2csmuggler
- SmugglingOrPipelining.bambda Repeater custom action


## Notes
- RFC 2616: if both Transfer-Encoding and Content-Length present, Content-Length MUST be ignored
- Attack and normal/victim requests MUST be on SEPARATE connections; same URL+params increases same-backend routing; load balancers may need many attempts
- Reuse-only effects are non-issues unless server-side desync is proven AND concrete impact attached (poisoned cache, leaked header, bypassed control)
- Visible-Hidden vs Hidden-Visible model (http1-must-die) detects differential parsing WAFs miss; AWS mitigations: routing.http.drop_invalid_header_fields.enabled + desync_mitigation_mode=strictest
- Emerging 2026 triggers: shared-parser confusion, CONNECT tunnel trailing-byte prefix, HTTP Terminator LLM-assisted trigger generation
- Pingora lesson: proxy that stops parsing early / normalizes TE differently / falls back to read-until-close = desync even without classic CL-TE
- Anomaly-driven discovery: log mixed text/binary, duplicated HTML, NUL-filled leaks, inline status lines, multiple responses to clean single requests


## Related
- pentesting-web/crlf-0d-0a.md (CRLF injection)
- abusing-hop-by-hop-headers.md
- special-http-headers.md (Expect: 100-continue)
- http-response-smuggling-desync.md
- http-connection-request-smuggling.md
- browser-http-request-smuggling.md
- request-smuggling-in-http-2-downgrades.md
- network-services-pentesting/8009-pentesting-apache-jserv-protocol-ajp.md (AJP smuggling)
- web cache poisoning / web cache deception
- AI/AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md

