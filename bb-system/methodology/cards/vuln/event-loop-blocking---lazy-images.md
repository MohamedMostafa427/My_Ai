# XS-Leak: Event-Loop Blocking + Lazy Images

`pentesting-web/xs-search/event-loop-blocking-+-lazy-images.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xs-search/event-loop-blocking-+-lazy-images.md)

> Cross-site boolean oracle that converts conditional native lazy-image loading into a timing side channel by making those image fetches contend with attacker-timed requests, leaking data (e.g. CTF flag chars) without observing the image requests directly.

## Fire when you see (fingerprints)
- Target renders attacker-injectable posts/content in a deterministic order (e.g. alphabetical) and allows HTML injection
- App serves content from a Node.js endpoint whose event loop can be blocked by many concurrent image requests to '/'
- Image requests not directly observable due to CSP / img-src restriction / Cache-Control: no-store
- Native loading=lazy images whose fetch depends on viewport position
- Ability to create+remove posts to reset the oracle (e.g. /create and /remove endpoints)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm all four preconditions — (a) HTML injection into posts/content, (b) deterministic render order (e.g. alphabetical), (c) a Node endpoint whose `/` can be event-loop-blocked, (d) image fetches not directly observable (CSP `img-src` / `Cache-Control: no-store`) · *expect:* each confirmed with the exact header/behaviour · *→* pass: P1 · fail: oracle not buildable here, stop.
- [P0.2] controlled victim session/bot (yours) + controlled attacker page; proxy on; seed a KNOWN test secret in your own account so any leak is self-verifying; baseline timing of N fetches with no injected post.

**P1 · Surface mapping**
- [P1.1] identify the injectable content sink + its render-order rule (what fixes a post's position relative to the secret) and the reset primitive (`/create`+`/remove` or equivalent) used to clean the oracle each round.

**P2 · Detection probes**
- [P2.1] *trigger:* lazy-load gated on viewport · *do:* inject one post = guess-char + big `<canvas height=NNNNpx>` + 20× `<img loading=lazy src=/?i>` (see Payloads); drive render with `window.open(TARGET)` ×5 · *expect:* guess sorts BEFORE secret → injected lazy images load (contention); AFTER → they don't · *→* pass: P2.2 · fail: images eagerly fetched (0×0) or no contention → recalibrate sizes/threshold. · floor: low request volume, controlled target only.
- [P2.2] *do:* measure contention — time 30 `no-cors` fetch() to `TARGET/?test` (timing loop in Payloads) · *expect:* bimodal timing — A-case ~1500ms (slow, images loading) vs Z-case ~700ms (fast); threshold ~≥1000ms · *→* pass: P3 · fail: too noisy → fall back to rAF/MessageChannel/PerformanceObserver longtask. · floor: 30 samples is the per-round ceiling — do NOT raise concurrency to degrade the server; stop at a readable trend.

**P3 · Confirmation**
- [P3.1] *do:* deterministic two-point confirm — run the oracle once with a guess KNOWN to sort before the seeded secret and once KNOWN to sort after, identical sample count · *expect:* slow vs fast separate cleanly across the threshold, repeatable over medians · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* linear/binary-search ONE character position of your seeded secret, deleting the probe post each round (calibrate canvas per env — e.g. 1850px local → 3350px headless) · *expect:* recovered char matches the known seed · *→* pass: P4.2.
- [P4.2] *do:* extend to 2–3 positions to prove the oracle generalizes across the charset · *expect:* recovered substring matches seed · *→* capability demonstrated, STOP. · floor: leak only your own seeded value; if ever pointed at a real cross-account secret, recover one char as proof and stop (stop-on-PII analogue).

**P5 · Escalation & chaining**
- [P5.1] name the ceiling: cross-site char-by-char read of a secret rendered in another user's view. Variants/Related: connection-pool XS-Leak (needs an external image callback), performance.now+force-heavy-task; same visibility-gated-fetch idea with nested `<object>`/`<iframe srcdoc>` or responsive `srcset+sizes`. Pivot: a secret that renders in a victim-authenticated view under the same order rule.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture baseline timing distribution + A-case vs Z-case distributions + the chosen threshold + recovered-vs-seeded char(s) + the injected-post payload + HAR/screenshots of the timing loop; run the 8-gate. Severity = demonstrated ceiling: a working cross-site boolean oracle leaking controlled chars (XS-Leak, typically Medium) — do not inflate to 'full account read' without showing the real secret surface. Note `Document-Policy: force-load-at-top` / privacy defenses as blocked-by-control if present.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (lazy threshold uncalibratable, eager 0×0 fetch destroys signal, Document-Policy disables it) + the exact canvas height/threshold that worked or failed + evidence ref to this card's Live results and engagement memory; refutations first-class (fragile oracle).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator, with the oracle primed (one injected post = guess-char + calibrated `<canvas>` + a lazy-`<img>` block) in the operator's OWN victim account holding a planted known secret, runs the probe once with a guess KNOWN to sort BEFORE the secret and once KNOWN to sort AFTER, and observes a **stable slow/fast split over ≥5 reps** on medians — before → injected lazy images load → fetch contention → slow (≥ the calibrated threshold); after → no load → fast; deleting the probe post collapses both to fast. The boolean itself is the signal; the image requests are never directly observed.
- **Success shapes:** the measurable slowdown confirms from EITHER source — server-side event-loop blocking (many `/` fetches on a Node endpoint) or socket/connection-pool contention. Clocks: `performance.now()` median over ~30 samples, or fallback `requestAnimationFrame` / `MessageChannel` / `PerformanceObserver` longtask when jitter swamps the delta. The same visibility-gated oracle generalises to nested `<object>`/`<iframe srcdoc>` trees and responsive `srcset`+`sizes`. A wrong `<canvas>` height or 0×0-eager-fetch (signal destroyed) is a per-environment mis-calibration (1850px local → 3350px headless; Chromium ~1250px 4G / ~2500px slow-link), NOT a true negative.
- **Benign proof (floor):** leak only your own planted value; recover one—few chars to prove the oracle, exfil via one beacon, then STOP (stop-on-PII analogue); ≤30 samples/round and do NOT raise concurrency to degrade the server (no DoS). `Document-Policy: force-load-at-top` / JS-disabled / privacy defaults → record blocked-by-control, not refuted.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Medium — a working cross-site boolean oracle leaking attacker-controlled chars (XS-Leak); High only when the recovered value is a real session/token/PII field rendered in a victim's view. Never inflated to full-account read without showing the real secret surface.
- **Fallback:** clean deterministic oracle (stable ≥5-rep slow/fast timing differential vs a probe-deleted control); no LLM-judge.

**Dedup:** per-input · key = {the ordered injectable-content sink (route-template) × the targeted secret-bearing view} — each distinguishable timing oracle is its own fix (cap/randomise order, size lazy loads, `Document-Policy`) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Inject a post whose content pushes lazy <img> in/out of the lazy-load threshold depending on alphabetical position relative to the secret
- Issue many timed fetch() requests to the target while the victim bot renders; classify slow (images loading, post before flag) vs fast (images not loaded, post after flag)
- Calibrate canvas height empirically per browser/mode (local vs headless) - e.g. 1850px local raised to 3350px for remote headless bot
- Average/median many samples (e.g. 30 requests) and pick a threshold (e.g. >=1000ms) between the A-case (~1500ms) and Z-case (~700ms)


## Exploitation
- Inject post = secret-guess char + <canvas height=NNNNpx> + 20x <img loading=lazy src=/?i>; a big canvas fills the screen so injected lazy images load only when the injected post renders first (char alphabetically before flag)
- Open the posts page multiple times (window.open x5) to drive the victim render and trigger the conditional image loads
- Measure contention: time 30 no-cors fetch() to TARGET/?test; slowdown from server-side event-loop blocking OR socket/connection saturation reveals the boolean
- Linear/binary search the charset per position, deleting the probe post each round to keep the oracle clean


## Escalation
- Leak a secret string (CTF flag) character-by-character cross-site
- Generalizable Boolean oracle: same visibility-gated-fetch idea works with nested <object>/<iframe srcdoc> trees and responsive images (srcset+sizes) for SS-Leaks


## Bypasses
- Works despite CSP/img-src blocking direct observation of the image request, and despite Cache-Control: no-store (uses timing, not callback)
- Document-Policy: force-load-at-top and some privacy defenses can DISABLE the load-on-scroll/viewport oracle (defensive note)


## Payloads
```
inp.value = str + '<br><canvas height="3350px"></canvas><br>' + Array.from({length:20}).map((_,i)=>`<img loading=lazy src=/?${i}>`).join('')
timing loop: for(i<30){s=performance.now(); await fetch(TARGET+'/?test',{mode:'no-cors'}).catch(()=>1); t+=performance.now()-s} isFound = t>=1000
window.open(TARGET) x5 to force victim render
```


## Notes
- Does NOT need an external image callback (unlike connection-pool variant) - only a measurable slowdown from event-loop blocking or connection contention
- Fragile; calibrate per environment: Chromium lazy thresholds reduced (~1250px on 4G, ~2500px slower links); unspecified image sizes may be treated 0x0 and eagerly fetched, destroying signal
- Give lazy images explicit size; add cache-buster to every image URL; native lazy only defers when JS enabled
- If performance.now() too noisy, fall back to requestAnimationFrame/MessageChannel/PerformanceObserver longtask


## Related
- pentesting-web/xs-search/connection-pool-example.md
- pentesting-web/xs-search/performance.now-+-force-heavy-task.md
