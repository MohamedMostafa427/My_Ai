# Cookie Jar Overflow

`pentesting-web/hacking-with-cookies/cookie-jar-overflow.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/cookie-jar-overflow.md)

> With JS execution in an origin, flood the per-domain cookie jar past the browser cap to evict an existing (even HttpOnly) cookie, then recreate it with attacker-controlled, non-HttpOnly data.

## Fire when you see (fingerprints)
- Attacker already has JS execution in the victim origin (XSS)
- Target relies on an HttpOnly session cookie set via Set-Cookie
- Cookie scope observable in Burp/DevTools (Path, Domain, Priority, prefixes, Partitioned)
- Chromium target (~180-cookie per-domain limit per jar)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm fingerprints — (a) you already hold JS execution in the victim origin (an XSS primitive — this card presupposes it), (b) target relies on an HttpOnly session cookie set via Set-Cookie, (c) Chromium victim (~180-cookie per-domain cap), (d) cookie scope observable in DevTools/Burp · *expect:* XSS runs AND an HttpOnly session cookie is present · *→* pass: P1 · fail: no JS execution → card N/A until XSS lands (go hunt XSS first).
- [P0.2] two controlled accounts YOU own (A attacker value, B victim session); proxy + DevTools on; FIRST capture the original Set-Cookie and note name, Path, Domain, Priority, prefix (__Host-/__Secure-/__Http-), Partitioned flag.

**P1 · Surface mapping**
- [P1.1] the exact HttpOnly cookie(s) to target: name + scope (Path/Domain) + Priority + prefix + Partitioned — one line per session/auth cookie.
- [P1.2] XSS execution context: first-party top-level (jar you can overflow) or embedded/partitioned (CHIPS isolates the jar — likely out of reach)?

**P2 · Detection probes**
- [P2.1] *trigger:* JS in origin · *do:* loop junk `document.cookie` writes, reading `document.cookie.split(/; */).length` after each (loop in Payloads) · *expect:* visible count climbs then plateaus — plateau = eviction has begun · *→* pass: P3 · fail: writes rejected (Secure/prefix constraints) or count never plateaus, next scope.
- [P2.2] *trigger:* prefixed/partitioned target · *do:* check whether the session cookie is Partitioned or __Host-/__Http- prefixed · *expect:* Partitioned → separate jar (overflow won't reach it); __Host-/__Http- → JS may evict but cannot recreate a conforming same-named replacement · *→* pass: adjust plan / likely blocked-by-control · fail (neither) → full evict+recreate viable, P3.

**P3 · Confirmation**
- [P3.1] *do:* push slightly ABOVE the visible plateau (HttpOnly cookies are invisible to document.cookie, so overshoot), then on your own victim session issue a request and watch the Cookie header · *expect:* the HttpOnly session cookie stops being sent — proof it was evicted · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* evict-then-recreate — set a new cookie of the SAME name + exact original scope (Path + host/Domain) WITHOUT HttpOnly carrying an attacker-controlled value (recreate line in Payloads) · *expect:* document.cookie now shows the session cookie with your value; server receives the single attacker-set cookie · *→* P4.2. Floor: operate only on your own victim session B.
- [P4.2] *do:* verify scope match — reload an authed page, confirm the server honors the recreated cookie as THE session (not two siblings) · *expect:* one cookie accepted; account context reflects the injected value · *→* pass: P5 · fail: server sees two cookies → P5.2.

**P5 · Escalation & chaining**
- [P5.1] ceiling: session fixation / account-context control — demonstrate your recreated non-HttpOnly value drives account B's session (e.g. B runs under an attacker-fixed session set before login). Prove once on your own accounts; honest ceiling = session fixation via HttpOnly overwrite, gated on the originating XSS.
- [P5.2] sibling-only outcome → chain cookie tossing (Related: cookie-tossing) so Path/ordering/parsing rules make the attacker cookie win — condition: P4.2 showed two cookies.
- [P5.3] this whole card is an XSS escalator: name the source XSS (Related: XSS) as the entry — without it the ceiling is zero.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: original Set-Cookie profile, write-loop count plateau, Cookie header before (HttpOnly present) vs after overshoot (evicted), recreated non-HttpOnly cookie, server honoring it, session-fixation proof on your own account. Run the 8-gate. Severity = demonstrated ceiling: HttpOnly→session fixation chained to the real XSS — never claimed independently of it.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref (e.g. "session cookie is __Host- + Secure + high-Priority, resisted eviction — blocked-by-control") to this card's results and engagement memory.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on the operator's OWN victim session, a clean-context validator runs the overflow loop then observes, in the Cookie header, that (1) the target `HttpOnly` session cookie **stops being sent** (eviction proven — it is invisible to `document.cookie`, so overshoot the visible plateau), and (2) the recreated same-name **non-`HttpOnly`** cookie carrying an operator-chosen value **is sent and the server honors it as THE session** (one cookie, not two siblings) — a deterministic before/after cookie-state flip. Gated on the pre-existing XSS primitive; without it the ceiling is zero.
- **Success shapes:** visible `document.cookie.split(/; */).length` climbs then plateaus (eviction begun) → overshoot evicts the hidden `HttpOnly` entry; recreated cookie matches the original scope (name + Path + host/`Domain`) so the server sees ONE cookie. True negatives / blocked-by-control: `Partitioned`/CHIPS cookie (separate jar, overflow can't reach it) · `__Host-`/`__Http-`/`__Host-Http-` prefixed (JS may evict but cannot recreate a conforming same-named replacement) · `Secure`/high-`Priority`/recently-used session cookie resists LRU eviction. A scope mismatch yields only a sibling cookie → pivot to cookie-tossing, not a pass.
- **Benign proof (floor):** operate only on your own victim session B; prove eviction + recreation + server-honor once with a benign injected value, then STOP; no persistence.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: `HttpOnly` → session fixation / account-context control chained to the originating XSS = High, recorded with `precondition: {prerequisites:[XSS]}` — never claimed independently of that XSS.
- **Fallback:** clean deterministic oracle (Cookie-header eviction + server-honored recreated value); no LLM-judge needed.

**Dedup:** per-input · key = {originating XSS entry point × target `HttpOnly` cookie name+scope} — each overwritable security cookie reached from its own XSS is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Enumerate current visible cookie count via document.cookie.split(/; */).length after each write; watch for a plateau indicating eviction began
- Capture the original Set-Cookie first and note Path, Domain, Priority, prefix (__Host-/__Secure-), and Partitioned flag before overflowing


## Exploitation
- Loop document.cookie writes with junk cookies until the visible count stops growing (eviction), going slightly above the plateau to also force eviction of hidden HttpOnly cookies
- Evict-then-recreate: after eviction, set a new cookie of the same name/scope without HttpOnly carrying attacker-controlled value (e.g. session fixation / value injection)
- Must match original scope (name + Path + host/Domain behavior) or you only create a sibling cookie and the server receives both


## Escalation
- Overwriting HttpOnly session cookie value -> session fixation / account context control
- If only a sibling cookie is created, chain with cookie tossing so ordering/parsing rules make the attacker cookie win


## Bypasses
- Evicting an HttpOnly cookie that JS cannot read or modify in place — the primitive is evict + recreate, not direct modification
- Going above the visible plateau to evict hidden (HttpOnly) cookies not shown by document.cookie


## Payloads
```
for (let i=0;i<400;i++){document.cookie=`junk${i}=${"A".repeat(32)}; Path=/`; ...break when visible count stops changing}
for (let i=0;i<250;i++){document.cookie=`junk${i}=${crypto.randomUUID()}; Path=/app; Secure`;} then document.cookie=`session=attacker-controlled; Path=/app; Secure`;
```


## Tools
- Burp
- Chrome DevTools


## Notes
- Do NOT hardcode 700 cookies — threshold is browser-dependent; Chromium currently caps at 180 per domain per (un)partitioned jar
- Eviction is LRU-like, not strictly oldest-first; Secure/high-Priority and recently-used session cookies resist eviction
- Partitioned/CHIPS cookies isolate jars — overflowing one embedding context won't evict another's cookie
- __Host-/__Http-/__Host-Http- prefixed cookies: JS may evict but cannot recreate a conforming same-named replacement via document.cookie


## Related
- cookie-tossing.md
- XSS
- session fixation
