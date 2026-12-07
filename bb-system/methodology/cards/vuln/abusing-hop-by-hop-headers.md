# Abusing Hop-by-Hop Headers

`pentesting-web/abusing-hop-by-hop-headers.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/abusing-hop-by-hop-headers.md)

> Nominating arbitrary fields in the HTTP/1.1 Connection header makes a compliant hop strip them before forwarding; when front-end and back-end disagree on who owns a control, this can drop an auth-relevant header (e.g. X-Forwarded-For) or feed cache poisoning.

## Fire when you see (fingerprints)
- Multi-proxy / CDN+origin HTTP/1.1 chains (front-end proxy + back-end server)
- Downstream code that trusts a proxy-added header (X-Forwarded-For, auth-relevant fields) or fails open when it is missing
- Endpoints echoing request headers, or access to origin logs on both sides of a proxy
- HTTP/1.1 in use (HTTP/2 and HTTP/3 prohibit connection-specific fields except TE: trailers)
- Known-vulnerable intermediaries: Fabio (GHSA-q7p4-7xjv-j3wf), Cloudflare Pingora forwarding client Connection to HTTP/1 upstreams (GHSA-vx4q-2c55-cvmg)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the HTTP/1.1 multi-proxy chain AND a downstream that TRUSTS a proxy-added field — Cloudflare fronts every apex with 6 origins behind; name the trusted field (CF-Connecting-IP / `X-Forwarded-For` feeding the IP-bound `PHPSESSID`, any IP allow/deny, rate-limit key, staff gating) · *expect:* evidence the origin/app consumes that provenance field · *→* pass: P1 · fail (nothing downstream trusts it): no impact ceiling, stop. (CF→HTTP/1 upstream = the Pingora GHSA-vx4q-2c55-cvmg fingerprint.)
- [P0.2] proxy on; obtain an echo/header-reflecting endpoint or origin-log visibility on BOTH sides of the CF hop; controlled account; force HTTP/1.1 (`curl --http1.1`).

**P1 · Surface mapping**
- [P1.1] the hops: client → Cloudflare edge → origin (HTTP/1.1); identify where each RFC 9110 hop-by-hop field (Connection, Keep-Alive, Proxy-Auth*, TE, Trailer, Transfer-Encoding, Upgrade) is consumed.
- [P1.2] the trusted sink: the exact header whose removal changes an authz/rate/cache decision downstream (XFF / CF-Connecting-IP), plus any cacheable response whose body varies on a non-keyed input — recall CF strips the query string from the `www` cache key, and WCD was remediated estate-wide 2026-07-14, so treat cache-poison as low-yield.

**P2 · Detection probes**
- [P2.1] *do:* the three-request probe at the echo endpoint (card Payloads) — (1) no probe field, (2) harmless `X-HBH-Probe`, (3) same field named in `Connection: close, X-HBH-Probe` — compare AT ORIGIN · *expect:* request 3's field is gone at origin = a hop consumed it · *→* pass: P2.2 · fail: chain doesn't honor client `Connection` nominations, stop.
- [P2.2] *do:* both-sides-of-proxy comparison — log the field just after CF and again at origin · *expect:* the nomination LEFT CF and was stripped at a later hop (not stripped by CF itself) = forwarded hop-by-hop control proven · *→* pass: P3. (A single-hop strip, or a mere response-code delta, does NOT prove the client list survived CF.)

**P3 · Confirmation**
- [P3.1] *do:* deterministic — send `Connection: X-Forwarded-For` (no spoofed value needed) and compare the origin's seen client-IP/provenance field with the clean baseline, AND observe the downstream decision that depends on it · *expect:* origin sees proxy-IP or no provenance field AND the dependent decision flips (allow/deny, rate-key, bound-session) = real bypass, not just a missing header.

**P4 · Exploitation ladder**
- [P4.1] *do:* strip `X-Forwarded-For` to defeat an IP allow/deny or force fail-open on exactly one controlled gated request · *expect:* access/behavior the clean request was denied · *floor: one benign proof; do not pivot to data exfiltration beyond the access proof.*
- [P4.2] *do:* strip an auth-relevant header between CF and origin where one exists (a header the origin uses as trust) · *expect:* authz state changes in your favor on a controlled request · *floor: controlled request only.*

**P5 · Escalation & chaining**
- [P5.1] *do:* name the two pivots — (a) cache interaction: a nominated field that changes a CACHEABLE response absent from the cache key → `cache-deception/` workflow, tested ONLY on an isolated cache key you alone fetch · *floor: cache-poison risks other users (availability/integrity) — prove the mechanism on a private key and STOP at the trend, never poison a shared/production entry; WCD is already remediated here, so expect low yield;* (b) `Connection`-based framing-header removal → `http-request-smuggling/` · *floor: non-destructive, scope-permitting only.*

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the three baseline echo requests, both-sides-of-proxy logs, the clean-vs-nominated origin view, before/after of the dependent decision, raw HTTP (forced 1.1), HAR. Run the 7-Question Gate. Severity = demonstrated ceiling: a bypassed IP control or fail-open authz — NOT a bare "header got stripped" (the card is explicit: a response-code difference alone is not a bypass; header-injection order + upstream HTTP version must be shown).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "CF does not forward the client `Connection` list to origin — refuted" or "origin ignores XFF, CF-IP-bound session — blocked-by-control") with evidence ref into this card's results + engagement memory.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator, forcing HTTP/1.1, replays the nomination (`Connection: X-Forwarded-For` / `Connection: <field>`) and, comparing logs on BOTH sides of the proxy-added field, observes that the client's `Connection` list LEFT the first proxy (CF) and the field was stripped at a LATER hop — AND the downstream decision that depends on it flips versus a clean baseline. A response-code delta alone is NOT the signal; header-injection order + upstream HTTP version must be shown. Cache branch: confirm on a fresh-connection / isolated-cache-key CONTROL.
- **Success shapes:** origin sees the proxy IP (replacement) instead of the client IP · origin sees NO provenance field and code fails open · a nominated auth-relevant header is absent at origin and authz state changes in your favour · cache: the nominated field changes a cacheable response absent from the cache key and a shared cache stores it for same-key requests. A single-hop strip, or a nomination CF itself consumes, is NOT a positive (does not prove the client list survived CF).
- **Benign proof (floor):** flip ONE controlled gated request; prove any cache effect on an isolated key you alone fetch and STOP — never poison a shared/production entry (availability/integrity risk to other users); no spoofed XFF value is required.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Low/Medium when the strip primitive is proven but no downstream sink is reached; High when it defeats an IP/authz control exposing another principal's data; cache-poison scored per `cache-deception/cache-poisoning-to-dos.md`.
- **Fallback:** clean deterministic oracle (both-sides-of-proxy log comparison + dependent-decision diff); where the dependent decision is an authz boundary, ground the verdict in the per-role access map (`COVERAGE-MODEL.md`).

**Dedup:** collapse-by-root-cause · key = the proxy-chain hop pair × the forwarded-`Connection` behaviour (one proxy/origin fix), with each affected downstream control counted (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- RFC 9110 hop-by-hop fields: Connection, Keep-Alive, Proxy-Authenticate, Proxy-Authorization, TE, Trailer, Transfer-Encoding, Upgrade
- Send three HTTP/1.1 requests to an echo/logged endpoint: (1) no probe field, (2) harmless probe field, (3) same field named in Connection — compare at the origin
- If request 3 resembles request 1 at origin, some hop removed the field — but this does NOT prove the client's Connection list survived the first proxy
- To prove forwarded hop-by-hop control, compare logs on BOTH sides of a proxy-added field: only a nomination that leaves the first proxy and is stripped at a later hop demonstrates it


## Exploitation
- Connection: close, X-HBH-Probe → recipient consumes and removes the named field before forwarding
- Connection: X-Forwarded-For → a later proxy strips the IP field an earlier proxy attached; origin then sees proxy IP or no provenance field
- Connection: <auth-header> to strip an authentication-relevant field between components
- Connection: Cookie requests Cookie removal before forwarding (but alone does NOT make a cache store a cookie-tailored response)


## Escalation
- Authorization bypass ONLY if downstream code trusts the proxy address or fails open when X-Forwarded-For is absent
- Cache poisoning: if a nominated field changes the origin response but is absent from the cache key and the response is cacheable, a shared cache stores the altered response for later same-key requests
- Connection-based framing-header removal pivots to HTTP Request Smuggling


## Bypasses
- X-Forwarded-For nomination to defeat IP-based allow/deny controls (no spoofed value required)
- Strip security-relevant headers a later hop relies on


## Payloads
```
curl --http1.1 -i -H 'X-HBH-Probe: marker' -H 'Connection: close, X-HBH-Probe' http://127.0.0.1:8080/echo
Connection: X-Forwarded-For
Connection: Cookie
```


## Notes
- A spoofed X-Forwarded-For value is not required to cause the missing/replaced-provenance outcomes
- A response-code difference alone does NOT establish a bypass — header-injection order and upstream HTTP version matter
- Cache-poisoning claim additionally requires a response-changing input omitted from the cache key AND a shared-cacheable response; verify on an isolated cache key
- Summary of Nathan Davison's research


## Related
- cache-deception/
- http-request-smuggling/

