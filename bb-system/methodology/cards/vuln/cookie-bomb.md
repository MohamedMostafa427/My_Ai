# Cookie Bomb (Client-Side DoS)

`pentesting-web/hacking-with-cookies/cookie-bomb.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/cookie-bomb.md)

> Filling a victim's cookie jar for a target origin makes their subsequent requests carry an oversized Cookie header, which intermediaries/apps reject — locking out that one user while others are unaffected.

## Fire when you see (fingerprints)
- App or intermediary (CDN/proxy/server) that rejects requests with an oversized Cookie / request header (e.g. 400/431)
- Any mechanism letting an attacker set cookies in the victim's browser for the target origin
- Cookies scoped broadly (parent domain) so they apply across related subdomains
- Reflected/attacker-controllable cookie-setting via query param, path, or related-subdomain write


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm two fingerprints — (a) an intermediary/app that rejects oversized Cookie/request headers (force one big Cookie header on your own session, watch for 400/431), and (b) a mechanism to set cookies for the target origin (reflected Set-Cookie via query/path, or a related-subdomain write) · *expect:* oversized-header request returns 400/431 AND you can plant origin cookies · *→* pass: P1 · fail: no rejection or no cookie-set vector → class not present, stop.
- [P0.2] two controlled browsers YOU own — "attacker" planting + "victim" = your own second profile/account; proxy on; baseline a normal authed request's Cookie-header size.

**P1 · Surface mapping**
- [P1.1] cookie-set vectors: reflected Set-Cookie via query/path, locale/currency/affiliate preference writes, any related subdomain writing parent-domain-scoped cookies.
- [P1.2] rejection points: which hop returns 400/431 (CDN edge vs origin) and at roughly what header size — note the smallest-limit hop.

**P2 · Detection probes**
- [P2.1] *trigger:* cookie-set vector · *do:* on your own victim browser plant a modest batch of origin-scoped cookies, then issue one normal request · *expect:* Cookie header grows and, past a threshold, the request is rejected (400/431) — susceptibility = the limit exists and is reachable via plantable cookies · *→* pass: P3 · fail: cookies not persisted / header stripped, next vector. Floor: DoS card — low volume, STOP at the first rejection (the trend), do not keep piling on.
- [P2.2] *trigger:* broad-scope write · *do:* set one test cookie at the parent domain, load a related subdomain on your own browser · *expect:* the parent-scoped cookie rides to the subdomain (shared lockout surface) · *→* pass: note scope reach for P5.1 · fail: host-only scope → single-origin impact.

**P3 · Confirmation**
- [P3.1] *do:* on your own victim browser, baseline = jar cleared (request 200) vs one-variable = jar inflated by the planted cookies (same request) · *expect:* deterministic 200→400/431 flip caused solely by the planted cookies; clearing them restores 200 · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* inflate only your own victim browser's jar, confirm that session is locked out while a separate clean browser (still you) loads the site normally · *expect:* per-user lockout, other sessions unaffected · *→* P5. Floor: this proves the MISSING header-size guard at minimal volume on your OWN session and stops at the trend — never fire at a real user, never sustain or scale, no third-party impact.

**P5 · Escalation & chaining**
- [P5.1] parent-domain scope → lock the (own) user out of multiple subdomains at once (Escalation) — condition: P2.2 confirmed a parent-scoped write; demonstrate on one extra subdomain, then stop.
- [P5.2] only one branch of a cross-origin request fails (not a full lockout) → pivot to the cookie-bomb + onerror XS-Leak oracle (Related: cookie-bomb---onerror-xs-leak) — condition: a distinguishable hit/miss endpoint exists; that card carries the info-disclosure ladder.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline request (200 + header size) + planted-cookie list + inflated request (400/431 raw resp) + before/after clearing cookies + proof a separate session is unaffected. Run the 8-gate. Severity = demonstrated ceiling: self-inflicted per-user client-side DoS is typically Low/Informational unless a one-click attacker-delivered lockout is shown — do not inflate.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref (e.g. "edge strips oversized Cookie, no 431 — blocked-by-control") to this card's results and engagement memory.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on the operator's OWN second browser profile, a clean-context validator plants origin-scoped cookies then replays one ordinary authed request and observes a deterministic **200 → 400/431 flip caused solely by the planted cookies** — clearing them restores 200, and a separate clean session (still the operator) loads the site normally, proving a per-user lockout, not a global outage. The reversible, self-inflicted flip is the signal.
- **Success shapes:** 431 Request Header Fields Too Large (the canonical oversized-Cookie response) or a server/edge-specific 400; the rejection must be attributable to Cookie-header size (note the smallest-limit hop — CDN edge vs origin). A parent-domain cookie scope extending the lockout to related subdomains is a higher-reach shape. A request that still returns 200 at the plantable-cookie ceiling, or a rejection not driven by cookie size, is a true negative.
- **Benign proof (floor):** DoS class — low volume, STOP at the first rejection (the trend); inflate only your OWN victim profile's jar; never fire at a real user, never sustain or scale, no third-party impact.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: self-inflicted per-user client-side DoS = Low/Info; raise toward Medium only if a one-click attacker-delivered lockout (a victim-side cookie-set vector, no victim cooperation) is actually demonstrated.
- **Fallback:** clean deterministic oracle (reversible 200 → 400/431 flip attributable to the planted cookies); no LLM-judge needed.

**Dedup:** collapse-by-root-cause · key = the oversized-Cookie-header rejection (the hop returning 400/431) × origin — all cookie-set vectors that reach the same lockout collapse to one finding + a count (one fix at the header-handling layer) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Set many/large cookies for the origin, then issue a normal request and observe a rejection due to oversized Cookie header
- Confirm the lockout is user-specific — other users remain unaffected
- Test broad cookie scope to see if related subdomains are also affected


## Exploitation
- Induce the victim's browser to store enough cookie data that requests to the target origin exceed header-size limits
- Use broad (parent-domain) cookie scope to extend lockout across related subdomains
- Delivered so only the targeted user's requests fail (persistent per-user DoS until cookies cleared)


## Escalation
- Scope cookies to a parent domain to lock the user out of multiple subdomains at once
- If only one branch of a cross-origin request fails, pivot to the cookie-bomb + onerror XS-Leak oracle for information disclosure


## Payloads
```
Many oversized Set-Cookie / document.cookie writes scoped to the target (parent) domain to overflow the Cookie header
```


## Notes
- This page covers the denial-of-service outcome only; the XS-Leak page covers the information-disclosure oracle
- HackerOne report 57356 is a practical example
- Background: FileDescriptor, 'The Cookie Monster in Your Browsers'


## Related
- cookie-bomb + onerror XS-Leak oracle (xs-search/cookie-bomb-+-onerror-xs-leak.md)
- Cookie tossing / cookie injection
- Client-side DoS
