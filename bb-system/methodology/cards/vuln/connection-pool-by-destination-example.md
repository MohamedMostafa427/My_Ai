# Connection Pool by Destination (XS-Leak)

`pentesting-web/xs-search/connection-pool-by-destination-example.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xs-search/connection-pool-by-destination-example.md)

> A per-destination connection-pool XS-Leak: attacker-rendered HTML inside the victim origin saturates the 6-concurrent-connection queue for a specific resource, and a single timed request reveals whether secret-dependent markup is present, leaking data char-by-char.

## Fire when you see (fingerprints)
- HTML injection rendered inside the victim origin (e.g. notes/comments) reachable via injection + CSRF
- A fixed same-origin subresource all pages load (e.g. /js/purify.js) usable as the contended destination
- App has create/remove style state (forms) that re-render attacker content into target-origin windows
- Form submissions that open responses in auxiliary windows (target="xxx"/target="_blank")


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm BOTH (a) an HTML-injection sink that renders inside the victim origin (notes/comments) reachable via injection + CSRF, AND (b) a fixed same-origin subresource every page loads (e.g. `/js/purify.js`) usable as the contended destination · *expect:* your injected `<img src=/js/purify.js?x>` markup actually renders and the browser fetches that URL from the victim origin · *→* pass: P1 · fail: no in-origin HTML sink or no stable shared subresource → class not present, stop.
- [P0.2] two controlled accounts — attacker page + a victim session (your own 2nd account) carrying a KNOWN planted canary in the secret-dependent markup; proxy on; headful Chrome profile; capture a clean timing baseline.

**P1 · Surface mapping**
- [P1.1] identify the in-origin HTML-injection sink and the exact create/remove(/edit) forms that re-render attacker content into target-origin auxiliary windows (`target="xxx"`/`_blank`) — one line per flow (add_note/remove_note shape in Payloads).
- [P1.2] pick the contended destination: a same scheme/host/port subresource loaded on the page (purify.js or equivalent); confirm a random query busts cache on it.

**P2 · Detection probes**
- [P2.1] *trigger:* injection renders + shared subresource chosen · *do:* inject a note with >6 `<img src=/js/purify.js?i>` tags to saturate the per-destination socket queue, then `timeScript()` a random-query `<script src=/js/purify.js?rand>` and record onerror timing · *expect:* a measurable load-time delta between saturating-note-present vs absent · *→* pass: P3 · fail: no delta → destination not contended (HTTP/2 coalescing? try another subresource) → note in P5.

**P3 · Confirmation**
- [P3.1] *do:* calibrate known positive vs negative controls — run the full add_note → sleep(500) → remove_note(1) → timeScript sequence for a note that WILL survive vs one that won't · *expect:* surviving-injected-note case reproducibly SLOWER (`time > 100ms` per Payloads), surviving-other-note faster · *→* pass: P4. Floor: tune the threshold on your own calibration, never a guessed constant.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* calibrated threshold · *do:* run one char — payload `${prefix}${letter}` + ~78 `<img/src=/js/purify.js?i>` tags, add_note, remove_note(1), timeScript, `>100ms`⇒letter matched (see Payloads) · *expect:* exactly one alphabet letter crosses the threshold and matches your planted canary's next char · floor: operate against YOUR planted canary only. · *→* pass: P4.2.
- [P4.2] *do:* iterate the loop to recover the full planted canary char-by-char · *expect:* recovered string == planted canary · floor: stop at the self-planted canary — one full recovery is the ceiling proof; never aim the loop at any real/third-party secret.

**P5 · Escalation & chaining**
- [P5.1] ceiling = char-by-char exfil of any secret-dependent markup rendered in the victim origin (private token/content). Chain: needs HTML injection + CSRF (Related: xs-search/XS-Leaks README) to drive add/remove. Key pivot — this per-destination oracle survives the global-pool mitigations (partitioning/cache) that kill the 256-socket trick, so when connection-pool-example.md (Related) dies to partitioning, pivot here.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: calibration run (pos vs neg controls with timings), per-char timing log (`[letter,time]` via sendBeacon), recovered-canary == planted-canary proof, raw injection + remove reqs, HAR, screen recording of the loop. Run the 8-gate. Severity = demonstrated info-disclosure ceiling (what the leaked markup actually was), not imagined.

**P7 · Write-back**
- record confirmed / refuted (e.g. "destination not contended — HTTP/2 coalescing") / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a stable 1-bit timing oracle over repeated rounds against a self-planted canary — with the per-destination socket queue saturated by the injected note's `<img src=/js/purify.js?i>` tags (>6), a random-query `<script src=/js/purify.js?rand>` load time crosses the calibrated threshold (`>100ms`) only when the injected note survived `remove_note(1)`, and the recovered string equals the planted canary. Calibrated against known positive/negative controls, never a guessed constant.
- **Success shapes:** the contended destination is any fixed same-scheme/host/port subresource every page loads (`/js/purify.js` or equivalent); the timer is a parser-driven `<script>`/`<img>` `onerror` (not `fetch()`, which may not contend identically). Signal = positive-control reproducibly slower than negative-control across rounds. No delta is NOT an immediate refute → first suspect HTTP/2 coalescing or a warm cache (bust it with a random query) before recording a negative.
- **Benign proof (floor):** operate ONLY against your own second-account session carrying a KNOWN planted canary; one full char-by-char recovery of that canary is the ceiling proof — then stop. Never aim the loop at a real or third-party secret; low request volume, no availability impact.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — a real cross-origin secret (private token/content) recovered char-by-char from a logged-in victim's session; the precondition (HTML injection + CSRF to drive add/remove, same network partition) is recorded separately. Band down for a partial / CTF-only oracle.
- **Fallback:** clean deterministic oracle (calibrated timing threshold + recovered-canary == planted-canary).

**Dedup:** per-input · key = each (in-origin HTML-injection sink + the contended same-origin subresource) oracle is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Inject a note containing >6 <img src=/js/purify.js?i> tags to fill the per-destination socket queue
- Time a <script src=/js/purify.js?rand> load: slower load == the contended (injected) note survived; faster == the other note survived
- Calibrate against known positive/negative controls


## Exploitation
- Build payload: `${prefix}${letter}` followed by ~78 `<img/src=/js/purify.js?i>` tags; add_note() it
- Remove note index 1 so only the flag note OR the injection note remains
- timeScript() a random-query <script> to /js/purify.js and measure onerror timing; >100ms threshold => letter matched
- Iterate alphabet, append matched letter to prefix, repeat to extract the secret character by character


## Escalation
- Char-by-char exfiltration of a secret string rendered in the victim origin (e.g. CTF flag, private token/content)


## Bypasses
- Narrow per-destination (same scheme/host/port/destination) oracle survives global connection-pool mitigations and cache/network partitioning that kill the classic 256-socket trick
- Random query string (purify.js?${Math.random()}) avoids warm cache that would erase the timing signal
- Uses parser-driven <script> as timer rather than fetch(), which may not contend identically


## Payloads
```
const payload = `${prefix}${letter}` + Array.from(Array(78)).map((e,i)=>`<img/src=/js/purify.js?${i}>`).join("")
x.src = "https://victim/js/purify.js?" + Math.random(); x.onerror = ()=>resolve(Date.now()-start)
if (time > 100) return 1; // letter present
```


## Tools
- terjanq safelist.html gist (SekaiCTF 2022 exploit)


## Notes
- NOT the classic global 'block 255 sockets, measure the 256th' oracle — it is a same-destination contention oracle
- Requires attacker flows and probe to stay in the same network bucket/partition as the victim-generated requests


## Related
- connection-pool-example.md
- xsleaks.dev Connection Pool
- xs-search / XS-Leaks README (defenses)
