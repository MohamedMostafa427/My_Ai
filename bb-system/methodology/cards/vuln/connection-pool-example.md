# XS-Leak via Browser Connection Pool Exhaustion

`pentesting-web/xs-search/connection-pool-example.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xs-search/connection-pool-example.md)

> A cross-origin timing side channel where an attacker exhausts the browser's limited socket pool so that the load-time of a cross-site resource (e.g. whether a victim's page/post contains the flag) leaks state one character at a time.

## Fire when you see (fingerprints)
- Victim app renders attacker-influenced content ordered alphabetically (posts/notes/search results) so presence/absence shifts load behaviour
- CSRF-reachable create/delete/edit endpoints (e.g. POST /create, POST /remove, /edit/{id}) usable from a cross-origin form
- Cookies set SameSite=Lax (so top-level navigation / window.open carries them) within the 2-minute Lax-POST window
- A search or list endpoint whose response size/time depends on a secret match (e.g. /tasks?search=dice{ )
- Bot/admin that visits an attacker-supplied URL


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a state-dependent resource — victim app renders attacker-influenced content ordered alphabetically (posts/notes/search) so presence/absence shifts load behaviour, AND CSRF-reachable create/delete/edit, AND/OR a search-list endpoint whose response size/time tracks a secret match · *expect:* a reproducible load-time difference between secret-matches vs not · *→* pass: P1 · fail: no state-dependent timing → stop.
- [P0.2] confirm cookie posture SameSite=Lax (so `window.open` top-nav carries cookies) within the 2-min Lax-POST window; two controlled accounts, victim session holds a KNOWN planted canary; proxy on; record your profile's socket limit (255 headful / 99 headless).

**P1 · Surface mapping**
- [P1.1] map CSRF-reachable create/delete/edit endpoints (POST `/create`, `/remove`, `/edit/{id}`) drivable from a cross-origin form — one line each.
- [P1.2] map the oracle surface: alphabetically-ordered list, OR a search endpoint (`/tasks?search=`) whose timing/size tracks a secret match, OR a page whose own load time can be inflated (carrot-style).
- [P1.3] confirm the visitor that renders it — your victim session or a bot/admin that fetches an attacker-supplied URL.

**P2 · Detection probes**
- [P2.1] *do:* occupy SOCKET_LIMIT-1 (255 headful / 99 headless) sockets with long-sleeping `no-cors` fetches to distinct sleep-server subdomains (DNS wildcard), held via AbortController · *expect:* subsequent same-partition requests measurably queue/slow · *→* pass: P3 · fail: sockets not blocking → suspect HTTP/2 coalescing/reuse (Notes) → pivot to per-destination variant.
- [P2.2] *trigger:* alphabetical-ordering oracle · *do:* variant-safelist — CSRF-create a post prefixed with known canary + many `<img>` loads, delete index 0, time 5 probe fetches to a neutral origin (example.com) over 3 rounds (see Payloads) · *expect:* `avg > 250ms` when injected HTML survived (canary at index 0), faster otherwise · *→* pass: P3.
- [P2.3] *trigger:* lazy-load + server main-thread contention · *do:* variant-Huli — `<img loading=lazy>` under a tuned `<canvas height="3350px">` so 'A'-prefixed notes load images but 'Z'-prefixed don't; ~30-round fetch timing (see Payloads) · *expect:* threshold separation (e.g. A≈1500ms vs Z≈700ms) giving a cutoff · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* calibrate known-slow vs known-fast controls (carrot: `?search=dice{` slow vs `?search=XXXX` fast) and set TIMELIMIT = midpoint; re-measure with a warm-up round, `cache:no-store`, fixed credentials mode · *expect:* the two controls separate reproducibly across averaged rounds · *→* pass: P4. Floor: empirical threshold per browser/profile/run, never a guessed constant.

**P4 · Exploitation ladder**
- [P4.1] *do:* run one oracle char against your planted canary — block SOCKET_LIMIT-1, `window.open` target with random query (defeats cache + carries Lax cookie), time the probe batch (see Payloads) · *expect:* one branch crosses TIMELIMIT = that char matched · floor: against YOUR planted canary only; navigations hit your own session. · *→* pass: P4.2.
- [P4.2] *do:* iterate (linear or binary-search the charset) to recover the full planted canary; exfil chars via sendBeacon to your own webhook · *expect:* recovered == planted canary · floor: stop at the self-planted canary — one full recovery is the ceiling proof; never aim the loop at real third-party secrets.

**P5 · Escalation & chaining**
- [P5.1] *trigger:* flag page's own load time is the oracle · *do:* carrot-style amplification — CSRF-inflate YOUR OWN record's title (`title='A'.repeat(1e6)` on your note) so the page loads slow, then pool-time its access · floor: single controlled record, low volume — this tests the MISSING protection on your own data, NOT a DoS; stop at the timing trend, never degrade shared availability.
- [P5.2] ceiling + chains: char-by-char exfil of flag / CSRF-protected content / search-indexed PII from a logged-in victim's cross-origin session; self-driving loop = CSRF inject+delete (Related: CSRF) + timing oracle. If the global pool is dead to partitioning/coalescing (Notes), pivot to Related: connection-pool-by-destination-example.md; img URLs must respect the page CSP (Related: CSP).

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: socket-blocking proof, calibration (slow vs fast controls + chosen TIMELIMIT), averaged per-char timing logs, recovered-canary == planted proof, raw CSRF create/remove/edit reqs, HAR, screen recording. Run the 8-gate. Severity = demonstrated info-disclosure ceiling; state the portability caveat honestly (CTF-origin; partitioning reduces real-world reliability).

**P7 · Write-back**
- record confirmed / refuted (e.g. "global pool dead — network partitioning; pivoted to per-destination") / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a stable 1-bit timing oracle over averaged rounds against a self-planted canary — with `SOCKET_LIMIT-1` sockets held by long-sleeping cross-origin `no-cors` fetches, a probe batch's time crosses the calibrated `TIMELIMIT` only in the secret-matching branch, and the recovered string equals the planted canary. Threshold derived from a known-slow vs known-fast control (`?search=dice{` vs `XXXX`), never a guessed constant.
- **Success shapes:** socket limit 255 headful / 99 headless; variant-safelist (alphabetical-ordering oracle, `avg>250ms` over 3 rounds, 5 probes to a neutral origin) · variant-Huli (lazy-load `<img loading=lazy>` under a tuned `<canvas height="3350px">`, ~30 rounds, A≈1500ms vs Z≈700ms) · carrot (CSRF-inflate your own record's title `'A'.repeat(1e6)` then pool-time the page). Use `window.open` (not `fetch`) for the victim navigation so SameSite=Lax cookies ride. Socket blockers not blocking is NOT a refute → suspect HTTP/2 reuse/coalescing or partitioning first.
- **Benign proof (floor):** two controlled accounts, victim session holds a KNOWN planted canary; one full char-by-char recovery of that canary is the ceiling proof — then stop. Self-owned record for the carrot inflation (this tests the missing protection, never a DoS); low volume; never aim the loop at a real third-party secret.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — a real cross-origin secret (flag / CSRF-protected content / search-indexed PII) recovered from a logged-in victim's session; precondition (CSRF-reachable create/delete + SameSite=Lax within the 2-min Lax-POST window + same partition) recorded separately. State the portability caveat honestly — partitioning/coalescing reduce real-world reliability; band down for CTF-only.
- **Fallback:** clean deterministic oracle (calibrated `TIMELIMIT` + recovered-canary == planted-canary).

**Dedup:** per-input · key = each (secret-dependent surface / ordered-list or search endpoint + the timing-oracle variant) is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Identify a state-dependent resource whose load time differs when a secret matches vs not
- Confirm you can occupy ~255 sockets (headful Chrome) / ~99 (headless) with long-sleeping cross-origin fetches on distinct origins
- Calibrate a known-slow vs known-fast case to derive a time threshold before brute-forcing
- Measure 5 (or N) probe requests to a neutral origin and compare average latency against the threshold


## Exploitation
- Block SOCKET_LIMIT-1 sockets with fetch() to a sleep-server across distinct subdomains (DNS wildcard), mode:no-cors, held via AbortController
- Trigger the victim navigation (window.open with random query to defeat cache) so the target's own requests compete for the last free socket
- Time a batch of probe fetches to a neutral host (example.com) with performance.now(); longer time => target was loading many resources => secret matched that branch
- Exploit variant 1 (safelist): CSRF-create a post prefixed with known flag + many <img> loads, delete index 0, infer alphabetical ordering vs flag from socket contention
- Exploit variant 2 (Huli): use lazy-loaded <img loading=lazy> under a tuned <canvas height> threshold so 'A'-prefixed notes load images but 'Z'-prefixed do not; binary-search the charset
- DiceCTF carrot variant: CSRF to inflate the flag page's title to ~1,000,000 chars so the flag page itself loads slowly, then connection-pool-time its access
- Exfiltrate leaked chars via navigator.sendBeacon / fetch to attacker webhook/ngrok


## Escalation
- Full character-by-character exfiltration of a secret (flag, CSRF-protected content, search-indexed PII) from a logged-in victim's cross-origin session
- Chain CSRF (content injection + deletion) with the timing oracle to build a self-driving leak loop


## Bypasses
- Use window.open rather than fetch for the victim navigation so SameSite=Lax cookies are sent
- Random query strings + cache:no-store to defeat HTTP caching of probe requests
- Binary search over the charset to cut requests when the oracle is stable


## Payloads
```
for(i=0;i<255;i++) fetch(`http://${i}.sleepserver.com/sleep/60`,{mode:'no-cors',signal:controller.signal})
window.open('https://target/?'+Math.random().toString(36).slice(2),'pwn')
payload += `<img src=js/purify.js?${i.toString(36)}>` // distinct URLs respecting CSP
str+'<br><canvas height="3350px"></canvas><br>'+Array.from({length:20}).map((_,i)=>`<img loading=lazy src=/?${i}>`).join('')
x.title.value='A'.repeat(1000000); x.action='https://carrot-INSTANCE.mc.ax/edit/0'; x.submit() // CSRF inflate
```


## Tools
- sleep-server (npm) with DNS wildcard subdomains to freeze blocked sockets
- ngrok / attacker webhook for exfil
- performance.now() timing
- puppeteer/headless admin bot for testing thresholds


## Notes
- Modern browsers weaken the GLOBAL shared socket pool: Firefox State/Network Partitioning partitions connection pooling; Brave shipped pool-party mitigations — prefer same-partition scenarios or the per-destination connection-pool variant
- HTTP/2 connection coalescing means different hostnames may reuse the same socket if they share backend/cert; HTTP/1.1/2/3 may reuse connections — if socket blockers stop working, suspect reuse/coalescing before assuming the leak died
- Thresholds are empirical: average multiple rounds, warm-up round, keep same credentials mode, cache:no-store; recalibrate per browser/profile/headless-vs-headful run
- CTF-origin technique (Sekai 2022 safelist, DiceCTF 2022 carrot) — portability to real targets is reduced by partitioning


## Related
- connection-pool-by-destination-example.md
- xs-search (XS-Leaks)
- CSRF
- CSP
