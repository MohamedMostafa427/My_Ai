# SOME - Same Origin Method Execution

`pentesting-web/xss-cross-site-scripting/some-same-origin-method-execution.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/some-same-origin-method-execution.md)

> A constrained JSONP/callback sink limited to [\w.] is weaponized by running it in a same-origin popup that uses window.opener to invoke a sensitive method/click a control in a richer same-origin document.

## Fire when you see (fingerprints)
- JSONP or callback endpoint that reflects a callback identifier into a <script> response
- Callback value restricted to [\w._] (dotted method path only, no arbitrary JS)
- Server emits something like <script>opener.{callback}</script> or {callback}(data)
- Callback endpoint is a minimal document with no useful DOM of its own
- Interesting/sensitive DOM lives on a different same-origin page


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* find a JSONP/callback endpoint that reflects the callback identifier into a `<script>` response (pattern `<script>opener.{callback}</script>` or `{callback}(data)`); confirm the value is filtered to `[\w._]` (dotted method path, no arbitrary JS). *expect:* callback reflected into script context, non-word/dot chars stripped or 400. *→* pass: P1 · fail: no filtered-callback sink → class absent, stop. *Fork:* filter absent / arbitrary JS lands → ordinary XSS, pivot to xss card, abandon SOME.
- [P0.2] controlled attacker page (your origin) + controlled victim account/session on target; proxy on; baseline the callback endpoint response and the interesting-DOM page.

**P1 · Surface mapping**
- [P1.1] enumerate callback/JSONP sinks (params `callback=`/`jsonp=`/`cb=`) reflecting into script context — one line per sink.
- [P1.2] enumerate same-origin pages holding privileged controls reachable with the victim session (OAuth approve, form submit, state-changing buttons); confirm each is same-origin with the callback endpoint — SOP is checked against documents' *current* origins.

**P2 · Detection probes**
- [P2.1] *do:* set `callback=alpha123`. *expect:* reflected verbatim as `<script>opener.alpha123</script>`. *→* pass: word-char path confirmed, P2.2 · fail: encoded/not reflected → not SOME.
- [P2.2] *do:* set a dotted path `callback=document.forms.length`; also probe a non-`[\w._]` char (`foo()` / `foo;bar`). *expect:* dots preserved unescaped, `()`/`;` stripped-or-400 (confirms the constrained-but-dotted primitive). *→* pass: P3 · fail: dots stripped → no method path, reassess.

**P3 · Confirmation**
- [P3.1] *do:* derive the DOM method path to a benign control with the SOME targeting tool, then wire the double-window flow (attacker page opens itself → opener navigates to the interesting-DOM page → auxiliary window loads the callback endpoint with callback = dotted path, e.g. `document.forms[0].submit`). *expect:* the referenced method fires in the opener's authenticated document. *→* pass: SOME confirmed, P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* invoke a benign no-op method/read on the interesting page in YOUR victim account. *expect:* method executes in the victim's authenticated context. *floor:* controlled victim only; benign method first.
- [P4.2] *do:* ride to a privileged control — click OAuth approve / submit a state-changing form — within your own accounts. *expect:* privileged action performed via the callback-only primitive. *floor:* controlled-accounts-only; stop at one demonstrated privileged action; never fire against third-party users.

**P5 · Escalation & chaining**
- [P5.1] chain to CSRF-like privileged-action execution (Related: CSRF, JSONP abuse): SOME-driven OAuth approve → account-link → ATO. *pivot:* same-origin privileged control + authenticated victim + opener relationship intact (COOP / `rel=noopener` absent).

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the attacker PoC page source, the callback endpoint raw req/resp showing the `[\w._]` filter + reflected `opener.{path}`, a screen recording/HAR of the double-window flow firing the method, and before/after state of the privileged action in the victim account; record COOP/noopener-absent as the enabling condition. Run the 8-gate; severity = demonstrated ceiling (method invoked vs privileged action landed), never imagined.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (COOP or `rel=noopener` present → opener severed) + evidence ref to this card's results and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a headless browser runs the two-window flow and observes the attacker-chosen same-origin method **invoked** in the opener's authenticated document (a benign no-op method with an observable side-effect / sentinel) — not merely that `opener.{callback}` is reflected. Confirmed against a control: with `Cross-Origin-Opener-Policy` / `rel=noopener` present the opener is severed and the method must NOT fire (blocked-by-control = true negative); and the callback is verified constrained-but-dotted (`[\w._]`, with `()`/`;` stripped-or-400).
- **Success shapes:** callback reflected into script context as `<script>opener.{path}</script>` (or `{callback}(data)`); the dotted method path preserved unescaped while non-`[\w._]` chars are stripped/400; the method fires in the opener's CURRENT (interesting-DOM) document, which must be same-origin with the callback endpoint. If the filter is absent and arbitrary JS lands, it is ordinary XSS, not SOME — pivot (not a SOME negative).
- **Benign proof (floor):** controlled victim account only; invoke ONE benign no-op method/read first; the privileged-action rung (OAuth approve / state-changing submit) — controlled accounts only, stop at one demonstrated action, never fire against third-party users.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: a benign method invoked in the victim's authenticated context = Medium (interaction-required); a privileged state-changing action landed (OAuth approve → account-link/ATO) = High. Scored from the action that actually landed.
- **Fallback:** clean deterministic oracle (headless-browser observation of the method firing + the COOP/`noopener`-absent control); the privileged-action rung grounded in the per-role access map (`COVERAGE-MODEL.md`).

**Dedup:** per-input · key = each callback/JSONP sink (route-template × `callback`/`jsonp`/`cb` param) × the same-origin privileged method it reaches — each sink needs its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Identify a callback param reflected into script context but filtered to word chars + dots
- Confirm the endpoint is same-origin with the page holding the valuable DOM/controls
- If the callback is NOT filtered (arbitrary JS possible), treat it as ordinary XSS instead


## Exploitation
- Attacker page opens itself in a new window (new window gets opener referencing initial page)
- Initial page is navigated to the interesting-DOM document
- Second (auxiliary) window loads the vulnerable callback endpoint and sets callback to a dotted method path reached via opener (e.g. opener.document.forms[0].submit or a click handler path)
- The callback executes opener.<method path>, invoking the action in the opener's now-interesting document


## Escalation
- Invoke sensitive methods or click privileged controls (e.g. OAuth approve, form submit) in the victim's authenticated context
- Chain to CSRF-like privileged-action execution despite the callback-only primitive


## Tools
- SOME Generator (someattack.com/Playground/SOMEGenerator) — build PoC
- Targeting Tool (someattack.com/Playground/targeting_tool) — derive a clickable element's DOM method path
- SOME Playground vulnerable example


## Notes
- window reference survives navigation of the referenced browsing context, but SOP is checked against documents' CURRENT origins — auxiliary page and opener's current doc must be same-origin
- Cross-Origin-Opener-Policy (COOP) and rel=noopener sever the opener relationship and defeat the attack
- Server pattern <script>opener.{callback}</script> is why the callback itself need not repeat 'opener'


## Related
- pentesting-web/xss-cross-site-scripting
- JSONP abuse
- CSRF
