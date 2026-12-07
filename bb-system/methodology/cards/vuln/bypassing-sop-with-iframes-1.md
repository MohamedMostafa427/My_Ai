# Bypassing SOP with Iframes (opaque-origin null)

`pentesting-web/postmessage-vulnerabilities/bypassing-sop-with-iframes-1.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/postmessage-vulnerabilities/bypassing-sop-with-iframes-1.md)

> Defeat a postMessage handler's e.origin===window.origin check by forcing both compared origins to the string 'null' using a sandboxed (opaque-origin) iframe and an inherited-sandbox popup, then reach an unsafe innerHTML sink.

## Fire when you see (fingerprints)
- window.onmessage handler comparing e.origin !== window.origin
- message handler assigning data.body (or similar) to innerHTML
- handler gated by a secret identifier shared via postMessage
- page is embeddable (no X-Frame-Options / frame-ancestors restriction)
- data.type === 'render' style message routing


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* grep IG JS bundles for a `message` listener (`onmessage`/`addEventListener('message')`) that compares `e.origin` to `window.origin` AND writes a message field (e.g. `data.body`) to `.innerHTML`; note whether the gate is origin-only or origin-OR-identifier (`if (e.origin!==window.origin && data.identifier!==identifier) return`) with `data.type==='render'` routing · *expect:* such a handler + innerHTML sink exists on a reachable page · *→* pass: P1 · fail: no such sink, class not present, stop.
- [P0.2] stand up a controlled attacker page (your origin) + the IG target page + a controlled victim IG session; proxy on; confirm the sink page is embeddable (no `X-Frame-Options`/`frame-ancestors`) and note the SameSite of any cookie the framed context needs; baseline one legit render message.

**P1 · Surface mapping**
- [P1.1] each postMessage listener that lands a message field in `innerHTML` (page → message field → sink), e.g. an `/iframe.php`-style render/embed endpoint, affiliate/widget frame, or payment iframe bridge.
- [P1.2] the gate per listener: origin-only vs origin-OR-secret-identifier (`&&`) vs `data.type` routing — the `&&` form passes on EITHER a matching origin OR a known identifier.
- [P1.3] embeddability + cookie posture: which sink pages are framable and whether the sink needs `SameSite=None` to function when framed.

**P2 · Detection probes**
- [P2.1] *trigger:* sink page is framable · *do:* embed it in `<iframe sandbox="allow-scripts">` (omit `allow-same-origin`) and postMessage a benign `{type:'render',body:'<b>x</b>'}` · *expect:* handler sees `e.origin==='null'`; if the gate is origin-only, the render fires · *→* pass: P3 · fail: gate also needs the identifier → P2.2.
- [P2.2] *trigger:* gate is origin-OR-identifier · *do:* inspect for the secret `identifier` branch and whether a first (null-origin) message can exfil it back via a reply postMessage · *expect:* identifier is leakable · *→* pass: P3 · fail: no identifier branch (origin-only path already covered by P2.1).

**P3 · Confirmation**
- [P3.1] *do:* baseline (cross-origin postMessage from your plain attacker page → blocked by the origin check, no render) vs one-changed-variable (same payload from the sandboxed opaque-origin iframe, `e.origin==='null'`) · *expect:* render fires ONLY in the null-origin case → the origin check is defeated by the opaque origin · *→* pass: P4.
- [P3.2] *do:* (if identifier-gated) leak the identifier via the first null-origin XSS, then replay it in `data.identifier` from a context whose origin no longer matches · *expect:* `data.identifier===identifier` satisfies the alternate branch and the render fires · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* deliver the img/audio `onerror` payload through the flawed check (use the payload block in Payloads — sandbox flags + srcdoc popup chain) so the unsanitized `innerHTML` path executes (DOMPurify only guards the normal `data.body` flow) · *expect:* JS executes in the TARGET origin · FLOOR: benign `alert`/console marker, your own collector.
- [P4.2] *do:* payload reads an origin-scoped secret (e.g. `alert(localStorage.html)`) · *expect:* target-origin data returns → proves true cross-origin XSS, not sandbox-local execution · *→* pass: P5.

**P5 · Escalation & chaining**
- [P5.1] ride to ceiling: exfiltrate origin-scoped secrets (localStorage / session material) from the authenticated IG origin to your collector → chain to ATO; reference Related (postMessage vulns, XSS-via-innerHTML, DOMPurify bypass). pivot: the sink executes in an authenticated IG origin holding session/token material. FLOOR: your controlled victim account only, one-record proof, no third-party data — stop at the single redacted record.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline (blocked cross-origin message) + modified (null-origin message that renders), the single changed variable (opaque-origin iframe / replayed identifier), before/after (no-exec → exec), raw attacker HTML + the handler source, screenshot of execution in the target origin + HAR of the exfil beacon. Run the 8-gate. Severity = demonstrated ceiling (origin-scoped data read / ATO), honest to what executed.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. page not embeddable, `frame-ancestors` set, sink actually sanitized) + evidence ref to this card's `## Live results` and engagement memory; refutations first-class — a non-framable sink or a true-sanitized path closes this route for next session.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a headless browser runs the opaque-origin chain and a benign DOM marker EXECUTES in the TARGET origin (sentinel `window.__x` set / `console.log` observed) via the `renderContainer.innerHTML` sink — not that the payload string appears in the HTML. Baseline: a plain cross-origin `postMessage` is rejected by `e.origin!==window.origin`; the render fires ONLY through the bypass, isolating the one changed variable.
- **Success shapes:** the `innerHTML` sink executes via `img`/`audio` `onerror` (HTML-body context) when EITHER (a) BOTH compared strings are `'null'` — the receiver is in a sandbox-without-`allow-same-origin` context (opaque `window.origin`) AND the sender is an inherited-sandbox popup (opaque `e.origin`), so `e.origin===window.origin`; OR (b) the leaked `identifier` is replayed so `data.identifier===identifier` satisfies the alternate `&&` branch from a non-matching origin. DOMPurify guards only the normal `data.body` flow. A non-firing render is NOT a negative unless both the dual-null path and the identifier-replay path were tried.
- **Benign proof (floor):** a single benign DOM marker (`window.__x`/`console.log`), never `alert()`; read one origin-scoped sentinel you planted, then stop — do not exfiltrate real `localStorage`/session material; your own controlled victim only.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — XSS executing in the authenticated target origin reading origin-scoped data — rising to Critical when the exfiltrated origin-scoped secret is shown to take over the controlled account. Precondition = victim interaction + an embeddable sink, recorded separately.
- **Fallback:** clean deterministic oracle (DOM marker executes in the target origin).

**Dedup:** per-input · key = each `postMessage` listener (page → message field → `innerHTML` sink) is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Identify a postMessage listener whose origin check can be satisfied by origin==='null' or by a leakable identifier
- Check whether the target page can be framed (embeddable) and whether cookies would need SameSite=None


## Exploitation
- SOP bypass 1: embed target in <iframe sandbox="allow-scripts"> (omit allow-same-origin) so the document gets an opaque origin serialized as 'null', making e.origin==='null'
- SOP bypass 2: with allow-popups set (and NOT allow-popups-to-escape-sandbox), a popup opened from the opaque-origin iframe inherits the sandbox and also has origin 'null', so window.origin==='null' too — both sides match
- First XSS leaks the secret identifier via postMessage; second payload includes the known identifier so data.identifier===identifier satisfies the alternate branch and executes in the target origin


## Escalation
- XSS executes in the target origin -> read localStorage (e.g. alert(localStorage.html)), exfiltrate origin-scoped secrets
- Chains two messages: steal identifier, then deliver final innerHTML payload to top page navigated to /iframe.php


## Bypasses
- Sandbox without allow-same-origin => opaque origin => origin string 'null' defeats e.origin===window.origin
- allow-popups without allow-popups-to-escape-sandbox => popup inherits opaque origin (both compared values 'null')
- Knowing the secret identifier satisfies data.identifier===identifier even when sender origin no longer matches


## Payloads
```
<iframe sandbox="allow-scripts" src="https://target/iframe.php">
f.sandbox = "allow-scripts allow-popups allow-top-navigation"
x.postMessage({type:'render',identifier,body:'<img/src/onerror=alert(localStorage.html)>'},'*')
srcdoc popup chain: open('/iframe.php') then w.postMessage({type:'render',body:'<audio/src/onerror="...payload...">'},'*')
```


## Notes
- DOMPurify sanitizes the normal data.body flow; the bypass delivers HTML through the flawed origin check to the unsanitized innerHTML path
- Requires the page to be embeddable; cookies may need SameSite=None for the framed context


## Related
- postmessage vulnerabilities
- SOP bypass
- DOMPurify
- XSS via innerHTML
