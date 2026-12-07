# HTTP Connection Contamination

`pentesting-web/http-connection-contamination.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-connection-contamination.md)

> James Kettle's technique where browser HTTP/2 (and HTTP/3) connection coalescing collides with reverse-proxy first-request routing, letting a request intended for one origin reach the wrong back end and inherit the other origin's security context.

## Fire when you see (fingerprints)
- Sibling origins sharing a reverse proxy, IP address, and a wildcard TLS cert (e.g. *.example.com)
- Reverse proxy that pins a connection to the back end chosen from its FIRST request (first-request routing)
- HTTP/2 enabled; HTTP/3 broadens applicability by dropping the same-IP requirement
- An exploitable behavior (e.g. reflected XSS) on one back end reachable when the connection is mis-routed


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* sibling origins sharing a reverse proxy + IP + wildcard cert, with first-request routing. *do:* confirm (a) ≥2 in-scope hostnames resolve to the same edge, (b) one TLS cert covers both (a wildcard SAN, e.g. `*.<target>`), (c) h2/h3 up. *expect:* shared edge/anycast IP set + wildcard/multi-SAN cert valid for both + `h2`/`h3`. *→* pass: P1 · fail: no shared-cert sibling pair, class not present, stop.
- [P0.2] controlled test session (your own cookies) in a real browser with proxy + DevTools/Wireshark; capture a clean baseline of the two candidate cross-origin requests on separate connections.

**P1 · Surface mapping**
- [P1.1] enumerate sibling pairs under the wildcard that differ in trust: a primary web app vs a secondary app (separate back end + separate session cookie) vs vendor subdomains — and check whether the presented cert SAN also spans separate apexes (a staff/admin host / a sibling corporate host) that would cross a bigger trust boundary.
- [P1.2] inventory the exploitable back-end behavior to smuggle into a sibling's context: an unauth client-side `eval()` sink on the primary app (e.g. a third-party analytics tag that reflects a request param into a JS sink with no CSP) is the prime reflected-exec primitive; note any reflected XSS on the secondary app.

**P2 · Detection probes**
- [P2.1] *trigger:* browser may coalesce the pair. *do:* issue the sequential credentialed `no-cors` fetches to the two subdomains (fetch snippet in Payloads); watch DevTools Network / Wireshark. *expect:* both requests ride ONE h2/h3 connection (same connection id, no new TLS). *→* pass: coalescing real, P2.2 · fail: browser opens a 2nd connection → attack dies, stop.
- [P2.2] *do:* test first-request pinning — send request A (origin 1) then request B (origin 2) on the coalesced connection; compare B's response to a fresh-connection control. *expect:* B served by origin 1's back end only on the reused connection (wrong `Server`/body/`Set-Cookie`); control is correct. *→* pass: first-request routing present, P3 · fail: per-request routing or `421` → not contaminable.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — same request B, reused-coalesced connection vs fresh connection, one variable (connection reuse) changed. *expect:* B inherits origin 1's back end + security context ONLY on the reused connection; `421 Misdirected Request` on the fresh/hardened path. *→* pass: contamination real, P4. Test H2 and H3 separately — H3 drops the same-IP requirement, may succeed where H2 failed.

**P4 · Exploitation ladder**
- [P4.1] *demonstrate cross-origin exec:* coalesce a request destined for the more-sensitive sibling onto the primary app's back end carrying the reflected `eval()` sink so the payload executes in the sensitive origin's context. *expect:* benign marker runs AS the sensitive origin — `console.log(document.domain)` prints the victim origin, or a unique-token OOB DNS callback fires from it. **Floor: benign marker only, in YOUR OWN session — no real-user cookie/PII read, stop at one proof.**
- [P4.2] *scope the inherited context:* from the executing origin read only a non-sensitive same-origin signal (your own session cookie/identifier presence / session marker) to prove context inheritance. **Floor: your own account only; one record; never touch other users.**

**P5 · Escalation & chaining**
- [P5.1] ride to ceiling = reflected-XSS-in-a-sensitive-origin (session/token theft scoped to your own account as the proof). Name chains: `http-request-smuggling/` (connection-state routing, sibling card) and `cache-deception/` (Related) — pivot condition: coalescing also lets a response cache under the wrong origin key. Note: if web-cache-deception is already remediated, or the edge strips the query string on the primary app, the cache pivot is likely dead — verify before spending.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: DevTools/Wireshark proof of single-connection coalescing, reused-vs-fresh connection responses (changed variable = connection reuse), the benign-marker exec screenshot/OOB log, before/after `document.domain`, HAR. Run the 8-gate. Severity = demonstrated ceiling (cross-origin exec proven vs merely coalescing observed) — coalescing alone is NOT a finding.

**P7 · Write-back**
- record confirmed / refuted (e.g. "the edge returns 421 on coalesced cross-authority — not contaminable") / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory; refutation is first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on a REUSED/coalesced browser connection a benign DOM marker EXECUTES in the sensitive sibling origin's context — `console.log(document.domain)` prints the victim origin, or a unique-token OOB DNS/HTTP callback fires FROM it — AND the effect VANISHES on a fresh-connection control (correct origin served, or `421 Misdirected Request`). Coalescing observed alone is NOT the signal; cross-origin execution is.
- **Success shapes:** test H2 and H3 separately — H3 drops the HTTP/2 same-IP requirement, so it may succeed where H2 fails; confirm single-connection coalescing in DevTools Network / Wireshark (same connection id, no new TLS); first-request pinning shown by request B served by origin-1's back end (wrong `Server`/body/`Set-Cookie`) only on the reused connection. The fresh-connection control is mandatory: the same effect persisting on a fresh connection = ordinary behaviour → refute; `421` only on the reused connection = blocked-by-control.
- **Benign proof (floor):** your OWN session as the sole victim; a benign marker (`console.log` / DOM sentinel, never `alert()`); read only your own non-sensitive same-origin signal to prove context inheritance; stop at one proof; no real-user cookie/PII.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — reflected exec (a reflected `eval()` sink / reflected XSS) running in a more-sensitive sibling origin's security context, demonstrated on a controlled account; Info — coalescing observed with no cross-origin execution (not a finding). Precondition = shared reverse proxy + IP + wildcard/multi-SAN cert + first-request routing + an exploitable behaviour on the mis-selected back end, recorded separately.
- **Fallback:** clean deterministic oracle (marker executes as the victim origin on the reused connection; vanishes on a fresh-connection control).

**Dedup:** per-input · key = the sibling-origin pair + the shared front-end + the exploitable reflected-exec sink that frames the cross-origin execution — each pair/sink is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Use browser network tools or Wireshark to observe whether the browser coalesces cross-origin requests onto one connection
- Issue sequential cross-origin credentialed no-cors fetches to two subdomains and watch whether they share a connection
- Confirm the proxy does first-request routing (later requests follow the first request's back-end selection)
- Test HTTP/2 and HTTP/3 paths separately — H3 reuse rules widen the vulnerable configs


## Exploitation
- Coalesce a request meant for secure.example.com onto a connection pinned to the wordpress.example.com back end, so a vuln there (e.g. reflected XSS) executes in the secure origin's context
- With HTTP/3, a compromised server holding a wildcard cert could attack sibling origins without an active MITM position


## Escalation
- Cross-origin back-end confusion -> reflected XSS / other back-end vuln executing in a more sensitive sibling origin's security context


## Payloads
```
fetch("//sub1.hackxor.net/", { mode: "no-cors", credentials: "include" }).then(() => { fetch("//sub2.hackxor.net/", { mode: "no-cors", credentials: "include" }) })
```


## Tools
- Browser DevTools network panel
- Wireshark


## Notes
- Requires all conditions to coincide: cross-origin connection reuse + first-request routing + exploitable behavior on the mis-selected back end; shared IP or wildcard cert alone is insufficient
- Mitigation: avoid first-request routing — select and validate the upstream independently per request; treat broad wildcard certs and shared front ends as impact multipliers
- Historically rare/complex under HTTP/2; HTTP/3's broader reuse rules are why the design mistake warrants continued testing


## Related
- pentesting-web/http-request-smuggling/
- pentesting-web/cache-deception/

