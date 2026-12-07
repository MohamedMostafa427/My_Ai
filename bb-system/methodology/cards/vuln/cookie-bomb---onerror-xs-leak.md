# Cookie Bomb + Onerror XS-Leak

`pentesting-web/xs-search/cookie-bomb-+-onerror-xs-leak.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xs-search/cookie-bomb-+-onerror-xs-leak.md)

> Stuff a victim's browser with many/large cookies for the target origin so that only the 'positive' (heavier/redirect) state of a cross-origin endpoint crosses server header/URL limits and returns an error, flipping a <script> onerror/onload boolean into a cross-site search oracle.

## Fire when you see (fingerprints)
- App feature that turns controlled input names/values into Set-Cookie (e.g. save-preference endpoints)
- Target endpoint whose two states (hit vs miss) differ in redirect chain length or URL length
- Cookies SameSite=None, or a first-party context obtainable via window.open popup
- Post-auth redirects that reflect attacker-controlled data into the URL (grows with guessed prefix)
- Server behind Cloudflare (128KB request headers / 16KB URL edge limits) or Apache (LimitRequestFieldSize ~8KB)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm fingerprints — (a) a Set-Cookie feature turning controlled input into cookies (save-preference), (b) a cross-origin endpoint with distinguishable hit/miss states differing in redirect-chain or URL length, (c) cookies SameSite=None OR a first-party context via window.open, (d) a known header/URL cap in the chain (Cloudflare 128KB hdr / 16KB URL, Apache ~8KB/line) · *expect:* all four observable · *→* pass: P1 · fail: missing (a)+(b) → oracle not buildable, stop.
- [P0.2] two controlled accounts YOU own: attacker page + a victim account holding a secret YOU planted (fake token/flag) as the leak target; attacker beacon endpoint (pipedream) ready; proxy on.

**P1 · Surface mapping**
- [P1.1] cookie-set sinks: save-preference/settings endpoints that reflect input names/values into Set-Cookie (value size driven by your input).
- [P1.2] oracle endpoints: product search (match vs no-match), post-auth redirects that reflect attacker-controlled data into the URL (grows with the guessed prefix) — one line each.
- [P1.3] context vector: reachable first-party (SameSite=None rides cross-site) or must the target be opened top-level via window.open popup?
- [P1.4] limit hop: the smallest header/URL cap in the chain (edge vs origin) — this sets bomb size.

**P2 · Detection probes**
- [P2.1] *trigger:* oracle endpoint · *do:* with no cookie bloat, load it as `<script>` (probeError in Payloads) for a known hit and a known miss · *expect:* both load (onload) — states not yet separable · *→* pass: P2.2 · fail: already separable without a bomb → simpler Error-Events XS-Leak, note it.
- [P2.2] *trigger:* Set-Cookie sink + first-party context · *do:* plant oversized cookies via window.open auto-submit (plantFirstPartyCookies in Payloads), re-probe the hit path · *expect:* only the heavy/redirecting branch now crosses the cap → 431/414/400 → onerror fires; miss path still onload · *→* pass: P3 · fail: neither branch errors → add cookies/size toward the limit hop, retry. Floor: low volume, just enough to flip one branch over the limit.
- [P2.3] *trigger:* 3P-cookie blocking (Chrome Tracking Protection / Safari / Firefox / CHIPS) · *do:* probe a short endpoint first; if it fails without ever hitting target, pivot the oracle into the popup and relay the bit via postMessage/BroadcastChannel · *expect:* oracle still returns a clean boolean first-party · *→* pass: P3 · fail: cookies never stick → blocked-by-control.

**P3 · Confirmation**
- [P3.1] *do:* fixed inflated jar; probe a known-TRUE predicate vs a known-FALSE predicate against your own victim secret · *expect:* true→onerror (true), false→onload (false), repeatably; clearing the bomb collapses both to onload · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* one-character XS-Search — append each alphabet char to the known prefix of YOUR OWN planted secret, probe, keep the char whose probe fires onerror (loop logic + alphabet in Payloads) · *expect:* exactly one char flips the oracle, extending the known prefix by one · *→* P4.2. Floor: reads cross-origin state with no response-body access — run only against your OWN controlled victim account.
- [P4.2] *do:* exfil the recovered char via navigator.sendBeacon to your beacon · *expect:* beacon logs the growing prefix · *→* P4.3. Floor: stop at enough chars to prove the oracle works on your own secret (a few chars) — do not harvest beyond proof.
- [P4.3] *do:* (efficiency rung) pack guesses with a de Bruijn sequence in cookie values (deBruijn generator in Payloads) so the heavy branch is heavier only for the correct prefix · *expect:* fewer probes per recovered char · *→* P5.

**P5 · Escalation & chaining**
- [P5.1] ceiling: recover a full secret/token/flag from your own victim account char-by-char cross-origin — the onload/onerror boolean is the only signal. Demonstrate a sufficient prefix on your own account, then stop; honest ceiling = cross-site disclosure of that specific reflected secret.
- [P5.2] oracle diversification: if `<script>` is filtered, or Firefox 139/ESR 128.11 (CVE-2025-5266) suppresses onerror on redirected responses → switch to `<link rel=stylesheet>` (probeCSS in Payloads), `<img>`, or fetch-with-mismatched-MIME; fingerprint victim UA first — condition: onerror stops firing on a known-true.
- [P5.3] substitute oracle: where you can force a long request target without cookies, use the URL-max-length client-side oracle (Related: url-max-length-client-side) — condition: an endpoint reflects unbounded input into the URL.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: Set-Cookie sink request, planted-cookie list/sizes, baseline probe (hit+miss both onload) vs inflated probe (hit onerror / miss onload) raw, the char-recovery loop output + beacon log for your own secret, bomb-cleared control. Run the 8-gate. Severity = demonstrated ceiling: cross-site leak of the actual secret recovered on your controlled account — not a hypothetical full-account compromise.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref (e.g. "no redirect-length delta between hit/miss — refuted"; "edge cap unreachable within cookie budget — blocked-by-control") to this card's results and engagement memory.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator, with the cookie jar inflated to a fixed size, probes the cross-origin endpoint as a subresource against a known-TRUE vs known-FALSE predicate on a secret the operator planted in their OWN victim account, and observes a **stable 1-bit onload/onerror oracle over ≥5 reps** — TRUE → heavy/redirecting branch crosses the header/URL cap → error → `onerror`; FALSE → short branch loads → `onload`; clearing the bomb collapses BOTH branches to `onload`. The boolean itself is the signal; no cross-origin response body is ever read.
- **Success shapes:** error statuses that fire `onerror` — 431 (Cookie bloat), 414 (URI Too Long), or a server-specific 400 (long request target); amplifier shapes — a predicate-gated extra redirect, or a redirect URL reflecting unbounded input that grows with the guessed prefix (incl. de Bruijn cookie packing). Oracle tags: `<script>` (default), and when it is filtered or Firefox 139 / ESR 128.11 (CVE-2025-5266) suppresses `onerror` on redirected responses → `<link rel=stylesheet>` / `<img>` / fetch-with-mismatched-MIME (fingerprint victim UA first). A branch that never errors within the cookie budget, or a bit that does not flip with the predicate, is a true negative.
- **Benign proof (floor):** own attacker page + own victim account holding an operator-planted fake secret; recover only enough characters to prove the oracle works (a few), exfil via one beacon, then STOP — no full-secret harvest; low cookie volume, just enough to flip one branch; throttle (no high-rate loop = no DoS).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: cross-site character-by-character disclosure of the specific reflected secret on your controlled account = the honest ceiling (High when the leaked value is a real session/token/PII field); never claimed as full-account compromise beyond what the prefix recovery demonstrated.
- **Fallback:** clean deterministic oracle (stable ≥5-rep 1-bit onload/onerror differential vs a bomb-cleared control); no LLM-judge needed.

**Dedup:** per-input · key = {oracle endpoint route-template × the targeted secret-bearing response-state} — each distinguishable-states endpoint that leaks is its own finding (its own fix: cap redirect/URL growth, SameSite, unguessable state) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Find an endpoint with distinguishable hit/miss states (e.g. search match vs no-match)
- Confirm you can set arbitrary cookies on the target origin (first-party) or via popup
- Probe a short endpoint first; if script load fails without hitting target, pivot to popup/first-party flow
- Observe that only the heavy branch returns 431/414/400 once cookies are inflated


## Exploitation
- Cookie bomb: fire many oversized form submissions into a Set-Cookie endpoint (via window.open top-level window for first-party jar) until the 'heavy' request branch consistently errors
- Error-event oracle: load cross-origin endpoint as <script>; onload=>false (loaded), onerror=>true (4xx/5xx/wrong MIME/blocked)
- Force positive state heavier: chain an extra redirect only when predicate true, or make redirect URL reflect unbounded user input so it grows with guessed prefix
- Character-by-character XS-Search: iterate alphabet, append candidate char to known prefix, probe, keep char whose probe triggers onerror, exfil via navigator.sendBeacon
- de Bruijn cookie packing: append deBruijn(k,n) sequence to cookie values to pack guesses efficiently so the heavy branch is heavier only for the correct prefix


## Escalation
- Leak secret/token/flag content cross-origin character by character (XS-Search) without reading any cross-origin response body - the onload/onerror boolean is the only signal needed


## Bypasses
- 3rd-party cookie blocking (Chrome Tracking Protection, Safari/Firefox defaults, CHIPS): use window.open + auto-submit to make cookies first-party; or run oracle inside popup via same-site gadget and relay bit via postMessage/BroadcastChannel
- If <script> is filtered, use <link rel=stylesheet> or <img> as alternate onload/onerror oracle
- Firefox 139/ESR 128.11 (CVE-2025-5266) suppresses onerror for some redirected cross-origin responses -> diversify oracle (link/img/fetch with mismatched MIME) and fingerprint victim UA
- Bust caches with random #fragment or ?r= and distinct window names


## Payloads
```
script.src=url; script.onload=()=>r(false); script.onerror=()=>r(true)
probeCSS via <link rel=stylesheet> onload/onerror
plantFirstPartyCookies(endpoint, fields): oversized form inputs (value + '_'.repeat(400+120*i)) auto-submitted into Set-Cookie endpoint via window.open
deBruijn(k,n,alphabet) generator to pack guesses into cookie values
alphabet='etoanihsrdluc_0123...{}...' incremental prefix search
```


## Tools
- pipedream / attacker beacon endpoint (navigator.sendBeacon exfil)
- window.open for first-party cookie planting


## Notes
- Oracle statuses: 431 Request Header Fields Too Large (cookie bloat), 414 URI Too Long, or server-specific 400 for long request targets
- This is an 'Error Events' XS-Leak; cookie bomb is just a convenient way to push one branch over a server limit
- Adjust bomb size to the stack: Cloudflare 128KB headers / 16KB URL needs more cookies; Apache ~8KB per header line errors earlier
- URL-max-length oracles (no cookies) can substitute when you can force a long request target


## Related
- url-max-length-client-side.md
- hacking-with-cookies/README.md
- xsleaks.dev Error Events
