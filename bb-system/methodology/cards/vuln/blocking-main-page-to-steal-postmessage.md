# Blocking the Main Page to Steal a postMessage

`pentesting-web/postmessage-vulnerabilities/blocking-main-page-to-steal-postmessage.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/postmessage-vulnerabilities/blocking-main-page-to-steal-postmessage.md)

> A race-condition postMessage theft: stall the parent page's event loop with a synchronous gadget so a process-isolated attacker child frame/popup finishes bootstrapping and installs onmessage before the parent sends the next sensitive postMessage.

## Fire when you see (fingerprints)
- Parent page sends a sensitive postMessage to an iframe/popup it created, especially with wildcard targetOrigin '*'
- Receiver (child) is a blob:/null-origin document that can become process-isolated from the parent
- Parent 'message' handler contains a synchronous gadget reachable before the secret send: loose == comparison (coerces non-strings), loops over attacker-controlled length fields, or debug leftovers (if(e.data.slow){for...})
- Flow where parent waits for a child 'loaded'/ack message before revealing a secret (e.g. Postviewer, preview-modal patterns)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a parent page sends a SENSITIVE `postMessage` to a child it creates (iframe/popup) with wildcard `targetOrigin '*'` — grep www (Vue) + news (Nuxt) bundles and live flows (OAuth/Discord popup, payment/3DS iframe, preview/share modal) for `postMessage(<secret>, '*'` paired with a parent `addEventListener('message'` · *expect:* at least one flow posting a secret/token to a controllable child with `'*'` · *→* pass: P1 · fail: no wildcard sensitive send → class not present, stop.
- [P0.2] two controlled identities (an attacker page you host + your own IG session as victim); proxy on; both windows yours. Capture the baseline parent↔child exchange in DevTools. Floor: the "blocking" is a few-ms event-loop stall on YOUR OWN test parent — benign, never a server-side DoS; steal only your own test secret.

**P1 · Surface mapping**
- [P1.1] list each parent→child postMessage flow: sender origin, child type (iframe vs popup; blob:/null-origin?), the secret posted, and whether `targetOrigin` is `'*'` or exact — one line each.
- [P1.2] for each, locate the parent `message` handler and flag attacker-reachable SYNCHRONOUS gadgets reachable BEFORE the secret send: `==` loose compare (coerces non-strings), loops over `e.data.*.length`, debug `if(e.data.slow){for...}`.

**P2 · Detection probes**
- [P2.1] *trigger:* a wildcard sensitive send exists · *do:* verify the child document can become attacker-controlled (blob:/null-origin, or you can navigate the popup/iframe) and process-isolated · *expect:* child is steerable/null-origin · *→* pass: P2.2 · fail: child origin fixed+trusted → not exploitable, stop.
- [P2.2] *do:* measure the gadget — fire a large `Uint8Array`/`ArrayBuffer` via transfer-list into the parent handler's `==` path (see Payloads) · *expect:* measurable main-thread stall in the parent (busy event loop) · *→* pass: P2.3 · fail: try the loop-over-`length` / debug-`slow` gadget; if none reachable pre-send, refuted.
- [P2.3] *do:* child-existence oracle — poll `win.length===1` / `frames.length>0` from the attacker context · *expect:* reliable "child exists" signal before firing · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* run the full race once against your OWN test secret — (1) trigger victim to create the child, (2) detect child, (3) fire the stall gadget at the parent, (4) while stalled, `postMessage` your payload to the child so it installs `onmessage`, (5) let the parent resume and send the secret · *expect:* your injected child handler receives the real secret the parent intended for the legit child · *→* pass: theft confirmed, P4. Floor: your own secret only.

**P4 · Exploitation ladder**
- [P4.1] *do:* stabilize the race — reuse a single popup/window to cut navigation jitter, tune `setTimeout` empirically, and with `'*'` keep re-sending the child payload until installed · *expect:* repeatable capture (succeeds on >1 of N attempts) · *→* pass: P4.2.
- [P4.2] *do:* classify the stolen secret's power — OAuth code/token, CSRF value (`ig-usid`/news `ssid`), session-bootstrap data, or payment token · *expect:* a concrete secret whose capture yields real impact on your own account · *→* pass: P5.

**P5 · Escalation & chaining**
- [P5.1] *do:* popup / non-frameable variant — if the target isn't frameable, win from a popup using a self-reloading blob document (see Payloads) that re-arms `onload` just before the victim cleans up its listener · *expect:* same secret capture via the `window.open` flow · *→* ceiling via popup.
- [P5.2] chain to impact: stolen OAuth code/token → ATO (Related: `postmessage-vulnerabilities`; cross to OAuth); stolen CSRF token → authed state-change CSRF. Pivot = the stolen value is replayable from the attacker origin. Same single-thread primitive as Related `xs-search#busy-event-loop`.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the vulnerable sender + handler source (file+line), baseline exchange, the attacker page, DevTools console showing the injected child receiving the secret, the success/total attempt ratio, HAR + video PoC. Run the 8-gate; severity = demonstrated ceiling (what the stolen secret actually lets you do on your own account) — not a theoretical "postMessage leak."

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "all sensitive sends use exact `targetOrigin` + validate `event.source` → refuted-here") + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** in a controlled headless browser, the full race is run against the operator's OWN test parent carrying a planted sentinel secret; the attacker-injected child's `onmessage` receives that exact sentinel (observed via a DOM marker — `console.log`/`window.__x`, not the real secret). Reproduce across repeated attempts (succeeds on ≥1 of N, several reps) so a scheduling fluke is rejected.
- **Success shapes:** a pre-send synchronous stall gadget reachable in the parent handler — `==` coercion of a large `Uint8Array`/`ArrayBuffer` passed in the transfer-list, a loop over `e.data.*.length`, or a debug `if(e.data.slow){for...}`; child delivered as an iframe OR, for non-frameable targets, a self-reloading null-origin blob popup; wildcard `targetOrigin '*'` sensitive send; child-exists oracle `win.length===1`/`frames.length>0` before firing.
- **Benign proof (floor):** a planted sentinel secret in the operator's own test parent ONLY; capture it in the attacker context via a DOM marker; never a real user's secret. The stall is a few-ms event-loop block on your own test parent, never a server-side DoS.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — cross-window theft of a sensitive secret into the attacker origin; rising to Critical when the stolen value is an OAuth code/token proven to take over a controlled account. Precondition = victim interaction to open the child + a wildcard sensitive send, recorded separately.
- **Fallback:** clean deterministic oracle (attacker context observes the planted sentinel).

**Dedup:** per-input · key = each parent→child sender flow (sender origin + handler file:line + the secret-bearing message) is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Audit the parent's message handler for any attacker-reachable synchronous work before the sensitive postMessage: == coercion, loops over e.data.*.length, debug 'slow' loops
- Detect child existence via win.length===1 / frames.length>0 heuristics
- Confirm the destination window's document can become attacker-controlled and that targetOrigin is '*'


## Exploitation
- 1) Trigger victim to create/load the target iframe; 2) detect the child exists; 3) send a message that hits an expensive synchronous gadget in the parent; 4) while the parent event loop is stalled, send your payload to the child iframe; 5) child installs onmessage and leaks the next secret the parent sends
- Loose-comparison gadget: send a large Uint8Array/ArrayBuffer so == coerces it to string, spending noticeable receiver time
- Transfer-list detach: victim.postMessage(buffer,'*',[buffer.buffer]) transfers ownership instead of copying (delay is browser/size/gadget-dependent)


## Escalation
- Steal the next sensitive postMessage secret (cross-window data theft / potential ATO depending on secret)
- Popup / non-frameable variant: when target isn't frameable, win from a popup using a self-reloading attacker document that creates another onload just before the victim cleans up its listener


## Bypasses
- Popup self-reload (location = URL.createObjectURL(new Blob([innerHTML],{type:'text/html'}))) defeats non-frameable targets and frame-location restrictions
- Process isolation of null-origin blob documents keeps the child running while the parent is blocked


## Payloads
```
const buffer = new Uint8Array(1e7); victim.postMessage(buffer, '*', [buffer.buffer])
setTimeout(()=>{ location = URL.createObjectURL(new Blob([document.documentElement.innerHTML],{type:'text/html'})) }, 150)
```


## Notes
- Race window is only a few ms: poll win.length===1 before firing the slow gadget, reuse a single popup/window to cut navigation jitter, tune setTimeout empirically, and with '*' keep re-sending the child payload until installed
- Same single-thread primitive as busy-event-loop XS-Leaks, but here the aim is to arm the malicious child before the parent resumes
- Defenses: exact targetOrigin (not '*'), validate both event.origin and event.source on receipt, keep untrusted input out of synchronous pre-send handlers, re-check the destination window lifecycle before releasing a secret


## Related
- xs-search#busy-event-loop
- postmessage-vulnerabilities
