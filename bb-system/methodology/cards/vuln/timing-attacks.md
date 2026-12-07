# Timing Attacks (Server-Side Web Timing Oracles)

`pentesting-web/timing-attacks.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/timing-attacks.md)

> Measuring consistent server-side response-time deltas between near-identical requests to reveal hidden parameters/headers/routes, blind injection parsing, and scoped SSRF/reverse-proxy mistakes — made practical by single-packet/synchronized-request techniques.

## Fire when you see (fingerprints)
- Two near-identical requests that differ in exactly one hypothesis (header present/absent, valid/invalid hostname, duplicated param, valid/invalid structured payload)
- Endpoints where errors/output are redacted but internal parsing may occur (blind JSON, blind server-side param pollution)
- Reverse proxy / URL-fetch feature that behaves identically externally but may do extra backend work for allowed destinations (scoped SSRF)
- Visible responses identical regardless of a hidden input
- Branches that trigger DNS lookup, cache miss, validation, logging, deserialization, or a backend fetch


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* a request pair differing in exactly one hypothesis returns identical VISIBLE responses but may do extra backend work. *do:* pick one candidate — hidden `process=` verb/param present-vs-absent; valid-vs-invalid username on `login`/`prelogin`; allowed-vs-disallowed host on a URL-fetch feature. *expect:* bodies/status identical, so only timing separates them. *→* pass: P1 · fail: the visible response already differs → use that direct oracle, not timing.
- [P0.2] owned accounts; proxy on; HTTP/2 available (single-packet). Baseline median latency. **CF strips the query string in the www cache key** (fingerprint) → use distinct locale paths per probe so requests don't collapse onto one cache entry. Floor: PHPSESSID dies ~2-3 min, keep bursts short. Floor (scope): no automated abuse/brute force — single-packet pairs + minimal repeats only, every request justified; operator fires.

**P1 · Surface mapping**
- [P1.1] Verb-dispatcher hidden surface — JS knows 47 verbs, server-only family is 7, overlap zero (fingerprint): time the existence of hidden `process=` verbs / hidden params (`$.param` never drops a key → delete it at the wire).
- [P1.2] Auth oracles — `login`/`prelogin`/`validate_password` (valid vs invalid username → hash-compare path); `newpassword`/`changeemail` (token valid vs invalid parse).
- [P1.3] Reverse-proxy / URL-fetch (avatar-from-URL, webhook/partner-invoice fetch) — allowed vs disallowed destination ⇒ scoped SSRF.
- [P1.4] Blind server-side parsing — form-encoded dispatcher fed valid-vs-invalid JSON / duplicated params / `%26`/`%23` delimiter confusion.

**P2 · Detection probes** _(single-packet pair, alternate order, paired medians — never a single measurement)_
- [P2.1] *do:* hidden param/verb — pair {present} vs {absent, key hand-deleted at wire}, HTTP/2 single-packet, alternate order, minimal repeats. *expect:* a stable ~5ms+ delta on the recognized branch (card: Param Miner ~5ms). *→* pass: P3 · fail: no stable delta → next. Floor: low volume, same connection — not a brute-force spray.
- [P2.2] *do:* auth user-enum — pair valid-username vs invalid-username at `login`, same wrong password. *expect:* valid username slower (hash compare runs). *→* pass: P3. Floor: use YOUR valid username as the "valid" arm; do not enumerate real users at scale (OOS user-enum/PII + volume) — prove the oracle, stop.
- [P2.3] *do:* scoped SSRF — pair allowed vs disallowed destination; also first-hit (DNS resolve, slow) vs second-hit (DNS cache, fast). *expect:* real-resolution branch slower; invalid labels rejected faster = validation baseline. *→* pass: P3.
- [P2.4] *do:* blind parsing — pair a payload that becomes valid-JSON vs invalid-JSON (or duplicated-param vs single). *expect:* a parse-branch timing delta ⇒ something parses it server-side. *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* rerun the winning pair with order alternated and cache-busting (`$randomplz` / distinct locale path), comparing paired deltas/medians over the minimum repeats that beat jitter (Turbo Intruder timing template / Burp "send group in parallel"). *expect:* delta stable, reproducible, sign consistent regardless of order. *→* pass: P4. Floor: single-packet makes few samples enough — no sustained hammering; stop once the trend is clear.

**P4 · Exploitation ladder**
- [P4.1] *do:* convert the oracle to ONE concrete fact — one hidden verb/param exists, OR your own username is valid vs a known-bad, OR one allowed internal destination resolves through the proxy. *expect:* one demonstrated hidden-surface / parse / proxy fact. *→* P5. Floor: existence proof only — do NOT iterate the oracle across a user list or wordlist (forbidden automated abuse + the volume/DoS-adjacent line); stop at the trend/one fact.

**P5 · Escalation & chaining**
- [P5.1] *do:* hidden verb/param confirmed → hand to router / parameter-pollution exploitation (Related parameter-pollution.md) and test that one verb directly, authed. *expect:* a named follow-up on the discovered surface. *→* P6.
- [P5.2] *do:* scoped proxy confirmed → document the internal-target / firewall-bypass / front-end-impersonation chain (forwarded `X-Forwarded-For`/`X-Real-IP`) via SSRF + request-smuggling methodology (Related ssrf / http-request-smuggling); operator-fires, one benign internal marker only. *expect:* a named chain + pivot condition. *→* ceiling = scoped SSRF / hidden-surface as demonstrated. Floor: no internal data exfil; one-probe proof; no DoS.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture both arms of the pair + the single changed variable + the paired-delta distribution/medians (Turbo Intruder / Repeater-parallel results screenshot, request body hidden per evidence hygiene) + the alternated-order run + HTTP/2 single-packet proof. Frame as a LOGIC/oracle finding — never attach brute-force-looking run logs (scope OOS pre-empt). 8-gate; severity = demonstrated ceiling (hidden surface / scoped SSRF); timing alone = Info unless it unlocks concrete impact.

**P7 · Write-back**
- Record confirmed / refuted (e.g. "no stable delta at single-packet — refuted") / blocked-by-control (constant-time compare; proxy rejects pre-resolution) + evidence ref to this card's `## Live results` + memory. Refutations first-class — saves re-firing a dead oracle.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a STABLE, reproducible PAIRED timing delta on the one-variable-apart request pair — single-packet (HTTP/2) / last-byte-sync, order ALTERNATED, paired medians over the minimum reps that beat jitter, SIGN-CONSISTENT regardless of order, vs a same-connection baseline — isolating one server-side branch (DNS / cache-miss / parse / validate / log / deserialize / backend-fetch). The delta IS the signal (PortSwigger: a ~5ms shift from the right hidden input). A single measurement, or a delta that flips with order, is NOT confirmation.
- **Success shapes:** hidden surface (hidden param/verb/header/route present-vs-absent, key hand-deleted at the wire → stable delta); auth user-enum (valid-vs-invalid username, same wrong password → hash-compare path runs slower); scoped SSRF (allowed-vs-disallowed destination; first-hit DNS-resolve slow vs second-hit DNS-cache fast; invalid label rejected faster = validation baseline); blind parse oracle (payload becoming valid-vs-invalid JSON / duplicated-param / `%26`·`%23` delimiter-confusion → parse-branch delta). When the oracle unlocks a scoped SSRF the ESCALATION proof is a unique-token OOB callback from the egress IP; when it unlocks blind injection, hand to that class's oracle. No stable delta at single-packet = TRUE NEGATIVE (refuted), not a missing shape.
- **Benign proof (floor):** low-volume single-packet pairs + minimal repeats, every request justified — a timing probe, NOT a brute-force spray; use YOUR OWN valid username as the "valid" arm (no real-user enumeration at scale); existence / one-fact proof then STOP; no internal data exfil; no DoS.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: a timing delta ALONE = Info/Low (a 1-bit oracle) unless it unlocks concrete reach — a confirmed hidden privileged surface, or a scoped SSRF reaching an internal service, bands at that escalation's demonstrated reach (up to High/Critical, scored on the OOB/internal response, not here). Precondition = single-packet capability + the one-variable pair isolating the branch — recorded separately.
- **Fallback:** clean deterministic oracle (the stable, order-alternated, sign-consistent paired delta over ≥ the reps that beat jitter); the SSRF / blind-injection escalations carry their own OOB / per-class oracle.

**Dedup:** per-input · key = {endpoint route-template × the single hypothesis variable (hidden param/verb · valid-vs-invalid identifier · allowed-vs-disallowed destination · valid-vs-invalid parse)} — each distinct oracle/surface is its own finding; the many probes within one oracle collapse into it (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Build a request pair differing in one hypothesis; send both on the SAME connection with the SAME release point to share the network path
- Alternate the order of the pair to avoid sticky-ordering/queue bias
- Repeat enough times; compare paired deltas / medians, not single measurements
- Tune the probe so one branch forces extra work (DNS, cache miss, parsing, validation, logging, deserialization, backend fetch)
- Hidden-surface: adding the right hidden input shifted timing ~5ms, enough to reveal invisible functionality (Param Miner)
- Create a slow path on demand rather than waiting for a naturally large delay
- SSRF: compare time for an allowed domain vs a disallowed domain; first request to a host slower (DNS resolution), second faster (DNS cache); invalid labels rejected faster = input-validation baseline vs real outbound resolution


## Exploitation
- Hidden attack surface discovery: detect existence of hidden parameters, headers, cookies, or routes even when the visible response is identical
- Server-side injection oracles: blind JSON injection (payload becoming valid/invalid JSON changes timing => something parses it); blind server-side parameter pollution via duplicated params, %26, %23, delimiter confusion => extra parsing/error-handling leaks via timing; injections without a direct sleep() primitive still take different code paths
- Reverse-proxy misconfig / scoped SSRF: allowed vs disallowed destination timing reveals an open proxy even when HTTP responses look identical


## Escalation
- Scoped open proxy -> find internal targets by replaying internal naming patterns; firewall bypass to restricted subdomains; hidden destination discovery for internal-only names; front-end rule bypass; front-end impersonation when proxy forwards X-Forwarded-For/X-Real-IP/deployment headers
- Combine proxy behavior with SSRF, HTTP Request Smuggling, and hidden-parameter discovery methodology
- Confirmed blind parsing -> move to parameter-pollution / specific injection exploitation


## Bypasses
- Front-end rule / firewall bypass by routing traffic to internal apps through a discovered scoped proxy
- Front-end impersonation via forwarded trusted headers (X-Forwarded-For, X-Real-IP)


## Payloads
```
Blind JSON: send a payload that becomes valid vs invalid JSON and compare response time
Blind server-side parameter pollution: duplicated parameters, %26, %23, delimiter-confusion payloads
Allowed-domain vs disallowed-domain request pair for scoped SSRF timing
Cache-busting token such as $randomplz in Turbo Intruder timing templates
```


## Tools
- Param Miner — timing-based hidden parameter/header discovery and proxy-oriented timing checks
- Turbo Intruder — timing templates that alternate order, repeat paired probes, support $randomplz cache-busting
- Burp Repeater 'Send group in parallel' — quick two-branch PoC
- PacketSprinter — UI around grouped parallel HTTP/2 requests, side-by-side synchronized response comparison


## Notes
- Single-packet (HTTP/2) / last-byte sync (HTTP/1.1) / HTTP/3 last-frame sync remove transport noise and isolate server-side deltas — see race-condition page
- Browser/proxy/DNS caches and rate limits can distort results — sometimes noise, sometimes the oracle itself
- You often detect the existence of extra server-side logic first and understand root cause afterwards
- This page is server-side oracles; for browser-side/cross-origin timing leaks see XS-Search/XS-Leaks


## Related
- race-condition.md#http-2-single-packet-attack-vs.-http-1.1-last-byte-synchronization
- xs-search/README.md
- parameter-pollution.md
- ssrf-server-side-request-forgery/README.md
- http-request-smuggling/README.md

