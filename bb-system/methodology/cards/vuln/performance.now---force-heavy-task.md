# XS-Search via performance.now() + Forced Heavy Task

`pentesting-web/xs-search/performance.now-+-force-heavy-task.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xs-search/performance.now-+-force-heavy-task.md)

> A cross-site timing leak where the attacker amplifies the hit branch into much heavier parse/layout/validation work and measures the difference with performance.now() (or the Long Tasks API) around a cross-origin embed to extract a secret character by character.

## Fire when you see (fingerprints)
- Authenticated endpoint embeddable cross-origin via <object>/<iframe> (SameSite/CSP permitting)
- Search/preview/render endpoint whose response size or DOM/layout work changes on a hit
- Reflection of large attacker-controlled body only on a match
- Validation/highlighting/diff/regex (ReDoS-style) gadget that only runs expensive path on a hit


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* pick one authenticated, secret-bearing endpoint (site search / order-history filter / wishlist / preview) and embed it cross-origin from your attacker page via `<object>`/`<iframe>`; watch whether `onload` fires with the victim cookie attached · *expect:* embed reaches authenticated state AND a known-hit query yields a visibly different response size / DOM than a known-miss · *→* pass: P1 · fail (XFO / `frame-ancestors` / CORP / Fetch-Metadata blocks embed, or no hit/miss delta): class not present here, stop.
- [P0.2] attacker page on your own origin/VPS + victim = your own account B holding a known test secret; proxy on; capture clean baseline of the candidate request and of a known-hit vs known-miss response.

**P1 · Surface mapping**
- [P1.1] Search/filter endpoints that reflect a large body (or many rows) only on a match — list each with its query param.
- [P1.2] Preview/render endpoints (Markdown/HTML, syntax-highlight, diff) where one branch builds much more DOM/layout.
- [P1.3] Validation/filter gadgets whose expensive path (pattern/regex ReDoS-style, highlighter, templating) runs only on a hit.

**P2 · Detection probes**
- [P2.1] *trigger:* candidate endpoint from P1 · *do:* embed in a fixed 2000×2000 `<object>` (see Payloads), time `end-start` around `onload`, warm up with dummy probes, then calibrate a threshold from known-hit vs known-miss medians · *expect:* hit median exceeds miss median by a separable multi-ms gap · *→* pass: P3 · fail: next probe.
- [P2.2] *do:* amplify the hit branch — force a match to reflect a much larger body / more DOM nodes (see `msg=<char>.repeat(...)` in Payloads), not just repeated text (gzip/brotli hide repeats) · *expect:* hit/miss gap widens into reliable multi-ms territory · *→* pass: P3 · fail: switch to DOM/layout amplification rather than body size.
- [P2.3] *do:* fallback oracle — `PerformanceObserver` `longtask` (buffered) around the embed (see Payloads), boolean `max(duration)>=50ms` · *expect:* long-task entry on the hit branch only · *→* pass: P3 (use when timers are coarsened) · fail: branch not heavy enough, return to P2.2.

**P3 · Confirmation**
- [P3.1] *do:* deterministic one-variable test — take a KNOWN prefix of account B's secret, probe `prefix+correct_char` vs `prefix+wrong_char`, median of ≥3 runs each, cache-busted · *expect:* correct ≥ threshold, wrong < threshold, reproducible across repeats · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* lock the oracle — fix viewport, warm-up, per-candidate median, timeouts on `onload` so a stalled probe can't wedge the loop · *expect:* stable classifier across the charset · floor: the amplified heavy body is a load vector — keep iterations minimal, own account only, never run at scale against the target.
- [P4.2] *do:* recover ONE unknown next character of account B's secret end-to-end · *expect:* exactly one char crosses threshold and matches ground truth · floor: one-char proof demonstrates the primitive — stop here before a full dump unless extraction reliability must be shown.

**P5 · Escalation & chaining**
- [P5.1] *do:* ride to ceiling — extract enough of account B's secret char-by-char to prove reliable full recovery (your own test secret; stop at proof, never exfil real third-party data) · *expect:* contiguous correct-prefix growth · ceiling = disclosure of whatever that secret is (session/CSRF token or PII → higher; low-value field → Low).
- [P5.2] chains: where the cross-origin embed is blocked, pivot via same-site **HTML injection** (Related) to embed the authenticated endpoint; when timers are coarsened or Site-Isolation moves the frame, pivot to **performance.now-example.md** (postMessage/event-loop variant) or **event-loop-blocking-+-lazy-images.md** (Related). State the pivot condition per chain.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: baseline miss vs hit timing distributions + computed threshold, raw req/resp of the amplified hit, HAR/screenshot of the `<object>` load, and the per-char extraction log with ground truth alongside. Run the 8-gate. Severity = demonstrated ceiling — the value actually leaked, not the theoretical max; a coarse or low-value leak is Low.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control (name the control: XFO, `frame-ancestors`, CORP, Fetch-Metadata, coarsened timers, compression) + evidence ref to this card's `## Live results` and engagement memory. Refutations are first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a stable 1-bit timing oracle over ≥5 reps (median/average vs a calibrated threshold, warmed-up, cache-busted) that distinguishes a KNOWN-hit from a KNOWN-miss state of your OWN account B's secret — a cross-origin `<object>`/`<iframe>` embed of the authenticated endpoint, `performance.now()` measured around `onload`, the hit branch amplified into a much heavier parse/layout/validation task so the hit median exceeds the miss median by a separable multi-ms gap. Confirmed when `prefix+correct_char` ≥ threshold and `prefix+wrong_char` < threshold, reproducible across repeats, and the recovered char matches ground truth.
- **Success shapes:** raw-delta oracle (`end-start` around a fixed 2000×2000 `<object>` load) when timers are fine enough; `PerformanceObserver` `longtask` boolean (`max(duration) ≥ 50ms` on the hit branch only) as the coarse fallback when `performance.now()` is coarsened; amplification via larger reflected body (`msg=<char>.repeat(1e6)`), more DOM nodes, or an expensive validation/highlight/ReDoS-style branch — DOM/layout work preferred over repeated text (gzip/brotli hide repeats). An empty longtask observer is not a negative if the raw-delta oracle separates — check Site-Isolation frame/process placement.
- **Benign proof (floor):** victim = your OWN account B holding a known test secret; recover ONE unknown next character end-to-end to prove the primitive then stop (never a full dump of real third-party data); the amplified heavy branch is a load vector — minimal iterations, own account, never run at scale against the target (No-DoS).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: demonstrated ceiling = the value actually leaked char-by-char, not the theoretical max — a session/CSRF token or PII cross-origin leak = higher; a coarse or low-value field = Low. Precondition = the endpoint stays embeddable+authenticated (SameSite / third-party cookies / CSP `frame-ancestors` / XFO / CORP / Fetch-Metadata permit it) and a hit/miss work delta exists.
- **Fallback:** clean deterministic oracle (median hit ≥ threshold ∧ miss < threshold over ≥5 reps, or the `longtask` boolean on the hit branch only); extraction verified against your own ground-truth secret.

**Dedup:** per-input · key = {secret-bearing endpoint route-template × the hit/miss amplification vector (body-size / DOM-layout / validation-gadget)} — each embeddable oracle is its own leak+fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Warm up with dummy probes, then calibrate a threshold from known-hit and known-miss samples
- Measure end-start around object.onload of a cross-origin <object> sized 2000x2000
- Alternatively observe PerformanceObserver 'longtask' entries (>=50ms) as a coarse boolean oracle
- Classify each candidate with median/average of multiple runs vs threshold


## Exploitation
- Craft candidate query so a hit forces a much larger reflected body / more DOM nodes / expensive client-side processing
- Embed target in large fixed-size <object> and time load via performance.now()
- Iterate charset extending known flag prefix; when timing >= threshold, accept the char and continue


## Escalation
- Full secret/flag extraction character-by-character once a reliable hit/miss timing delta exists
- Pair with same-site HTML injection to embed authenticated endpoint and turn hit/miss into timing oracle


## Bypasses
- Defeat HTTP cache with random query params / filler so probes don't collapse
- Avoid compression masking by increasing DOM/layout work, not just repeated text (gzip/brotli shrink repeats)
- Keep embedded viewport large and deterministic so rendering cost isn't hidden
- Long Tasks API as fallback oracle when timer precision is coarsened


## Payloads
```
object.width='2000px'; object.height='2000px'; object.data=url; object.onload=()=>resolve(performance.now()-start)
search=${char}&msg=<char>.repeat(1000000)  // amplify hit-branch body
new PerformanceObserver(list=>...).observe({type:'longtask',buffered:true}); return Math.max(0,...longtasks)>=50
```


## Tools
- performance.now()
- PerformanceObserver (longtask)
- deelay.me (delay proxy, used in PoC)
- attacker VPS HTTP listener


## Notes
- Oracle is the forced WORK gap, not just request time; needs multi-millisecond delta in 2025+ (coarsened timers)
- Cross-origin isolation (COOP/COEP) gives finer timers but usually conflicts with embedding cross-origin targets; assume non-isolated attacker page
- Verify embedding reaches authenticated state: SameSite, 3rd-party cookies, CSP frame-ancestors, X-Frame-Options, CORP, Fetch Metadata can block it
- Add timeouts/error handling since object/iframe load events aren't guaranteed


## Related
- XS-Leaks execution timing
- event-loop-blocking-+-lazy-images.md
- HTML injection (same-site)
