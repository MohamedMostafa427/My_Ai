# Cookie Tossing

`pentesting-web/hacking-with-cookies/cookie-tossing.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/cookie-tossing.md)

> An attacker who controls (or has XSS on) a subdomain sets a Domain-scoped cookie onto the parent domain, fixating the victim's session/CSRF state or forcing them into the attacker's account.

## Fire when you see (fingerprints)
- Session or CSRF cookie set without the __Host- prefix
- Cookies carrying an explicit Domain=.example.com attribute (shared across subdomains)
- Attacker-controllable subdomain, or XSS on any subdomain, under the same parent domain
- Session cookie value does NOT change after login (enables fixation)
- Server framework that silently selects one of two same-named duplicate cookies


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* inspect `Set-Cookie` on the login + authed responses for the session and CSRF cookies · *expect:* at least one security cookie carries `Domain=.example.com` (or is host-only without `Domain`) AND lacks the `__Host-` prefix · *→* pass: P1 · fail: every session/CSRF cookie is `__Host-` prefixed (Secure, Path=/, no Domain) → subdomain tossing blocked, class not present, stop.
- [P0.2] *trigger:* a write primitive onto the parent scope is required — stand up a controlled subdomain (dangling-CNAME/takeover) or a confirmed XSS/HTML-injection on any `*.example.com` host · establish attacker A + victim B accounts; proxy on; baseline the login flow and one authed state-bearing request (Cookie header captured).

**P1 · Surface mapping**
- [P1.1] enumerate every Domain-scoped cookie (session id, CSRF token, cart/affiliate/locale state) — record name, Domain, Path, Secure, SameSite, prefix.
- [P1.2] enumerate subdomain write vectors — attacker-controlled subdomain, stored/reflected XSS on a subdomain, any subdomain reflecting input into `Set-Cookie`.
- [P1.3] map the flows a fixated cookie subverts — login (session fixation), OAuth/social-login authorize+callback, CSRF-protected state changes, cart/payment-detail entry.

**P2 · Detection probes**
- [P2.1] *do:* from the controlled subdomain run the `document.cookie="session=…; domain=.example.com; path=/"` set in Payloads · *expect:* that cookie rides the next parent-app request (visible in the proxy Cookie header) · *→* pass: P3 · fail: UA rejects (prefix/host-only enforced) → next probe.
- [P2.2] *do:* send two same-name cookies with different values (`Cookie: SESS=malicious; SESS=legit`) · *expect:* determine first-wins vs last-wins from which value the stack honors · *→* feeds the ordering choice in P4.3.
- [P2.3] *trigger:* fixation needs a static session id · *do:* capture the session value pre-login, authenticate, compare · *expect:* value unchanged across the login boundary = fixation-capable · *→* pass: P4.2 · fail: rotates → fixation dead, pivot P2.4.
- [P2.4] *do:* harvest the server-generated unauth CSRF token, carry it into the authenticated session · *expect:* same token still honored post-login = CSRF-token fixation viable.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — baseline victim-B browser (no tossed cookie) vs one-changed-variable (tossed cookie present from the subdomain) · *expect:* the parent app binds B to the tossed value (B's actions land in A's account, or B's session == planted value) · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* toss A's session onto B, have B perform a benign action (add a catalog item / enter a dummy address) · *expect:* the action surfaces in A's account · floor: dummy data only, both accounts yours.
- [P4.2] *do:* plant a known session value, let B log in, reuse it from A's browser · *expect:* A's browser is now authenticated as B · floor: stop at one authenticated request proving control — no data harvest.
- [P4.3] *do:* set a known CSRF token, winning ordering per P2.2 (earlier / more-specific path, see Payloads), then forge one state-changing request as B · *expect:* request accepted · floor: one benign change, then stop.

**P5 · Escalation & chaining**
- [P5.1] *do:* scope the tossed cookie to the OAuth authorize path so B authorizes under A's session · *expect:* victim consent/link lands under attacker identity → ATO · pivot: an OAuth/social-login flow that reads a Domain-scoped cookie at authorize (Related: oauth, session-fixation).
- [P5.2] if the server rejects duplicate same-name cookies, chain `cookie-jar-overflow`/`cookie-bomb` (Related) to evict the legit cookie then set the malicious one alone; URL-encode the cookie NAME where a front-end name-compare is bypassable (see Bypasses); chain to csrf (Related) once the token is fixable.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline Cookie header (no toss) + the subdomain `Set-Cookie` + the parent request carrying the tossed value + before/after account-state screenshots + raw req/resp + HAR. Run the 8-gate. Severity = demonstrated ceiling: fixation→ATO proven = High/Critical; a cookie merely set with no session/state impact = Low — do not inflate.

**P7 · Write-back**
- record confirmed / refuted (`__Host-` everywhere, or session rotates on login) / blocked-by-control (duplicate-rejection — note the overflow-bypass result) + evidence ref to this card's `## Live results` and engagement memory; refutations are first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** with the tossed cookie as the single changed variable, a clean-context validator observes the parent app **bind the operator's own victim B to the attacker-planted value** — B's authed request carries/honors the tossed cookie and B's state-changing action surfaces in A's account (or B's session == the planted value) — diffed against a no-toss baseline. Grounded in the per-role access map (`COVERAGE-MODEL.md`): the result must break a documented session/identity boundary. Negative control: the same toss with the cookie `__Host-`-prefixed (or host-only) must NOT bind.
- **Success shapes:** the `Domain=.example.com` cookie set from a controlled subdomain / subdomain-XSS rides the next parent request (proxy Cookie header) · session value unchanged across the login boundary = fixation-capable · a server-generated unauth CSRF token still honored post-login = CSRF-token fixation · duplicate same-name resolution won per RFC 6265 ordering (longer Path first, then older creation time) or per the stack's first-/last-wins pick · an OAuth authorize-path-scoped toss → victim authorizes under A → ATO. True negatives: every session/CSRF cookie is `__Host-` prefixed, or the session rotates on login (fixation dead).
- **Benign proof (floor):** both accounts yours; dummy data only; stop at ONE authenticated request / one benign state change proving control — no data harvest.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: fixation → ATO or full OAuth authorization under attacker identity = High/Critical; CSRF-token fixation enabling a forged state change = Medium/High; a cookie merely set with no session/state impact = Low — do not inflate.
- **Fallback:** the core binding is a clean deterministic oracle (tossed value reaches the parent + server honors it + account-context flips vs a `__Host-`/rotation negative control); the fixation → ATO reach judgment is grounded in the per-role access map + threat model (three-way verdict).

**Dedup:** mixed · the tossable-cookie posture (a security cookie lacking `__Host-` / `Domain`-scoped / non-rotating) collapses by root cause to one hardening finding + a count of tossable cookies; each distinct flow actually subverted (session-fixation → ATO, CSRF-token fixation, OAuth authorize hijack) stays per-input, keyed by {cookie name × flow route-template} (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Set document.cookie="session=...; domain=.example.com; path=/" from a subdomain and observe it reaching the parent app
- Send two cookies of the same name with different values and observe which the server picks
- Check whether the session cookie rotates on login (if not -> fixation possible)
- Check whether a pre-login/unauthenticated cookie's CSRF token survives into the authenticated session


## Exploitation
- Fixate victim's cookie to the attacker's account so victim's actions (searches, payment details) land in attacker's account
- Session fixation: plant a known session cookie, wait for victim login, reuse it as the victim
- OAuth hijack: malicious cookie scoped to selected authorization endpoints makes the victim authorize under the attacker's session
- CSRF-token fixation: set a known CSRF token value (or harvest a server-generated unauth one) then forge requests with that known token
- Path-specific tossing: set the malicious cookie on a more specific Path so it is sent FIRST only on that path


## Escalation
- Cookie fixation -> account takeover of victim's submitted data / full OAuth authorization under attacker identity


## Bypasses
- Defeat 'reject duplicate same-name cookies' server protection via cookie-jar-overflow: force eviction of the legit cookie, then set the malicious one alone
- URL-encode the cookie NAME when a front-end protection compares raw names but the back end decodes them
- Order the duplicate to win: set it earlier (older creation time) or with a more specific path (RFC 6265 ordering: longer path first, then older first)


## Payloads
```
document.cookie="session=1234; Path=/app/login; domain=.example.com"
Cookie: iduser=MoreSpecificAndOldestCookie; iduser=LessSpecific;
```


## Notes
- A host may only set a Domain cookie for itself or a parent domain, never an unrelated domain
- RFC 6265: matching cookies ordered by descending path length then ascending creation time; servers should not rely on this order
- Defense: __Host- prefix forces Secure + Path=/ + no Domain = host-only, blocking subdomain tossing
- Original notes credited to @blueminimal


## Related
- cookie-jar-overflow.md
- cookie-bomb.md
- oauth
- csrf
- session-fixation
