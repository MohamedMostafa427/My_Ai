# Shadow DOM & Declarative Shadow DOM XSS surfaces

`pentesting-web/xss-cross-site-scripting/shadow-dom.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/shadow-dom.md)

> Shadow DOM is not a security boundary for same-realm script; Declarative Shadow DOM plus setHTMLUnsafe and live-DOM-returning sanitizers create XSS and post-exploitation recon surfaces.

## Fire when you see (fingerprints)
- Web Components / custom elements with attachShadow usage
- <template shadowrootmode="open"> (or shadowrootmode attribute) in server-rendered HTML
- Calls to Element.setHTMLUnsafe() / ShadowRoot.setHTMLUnsafe()
- Sanitizers configured with returnDOM:true (return DocumentFragment)
- attachShadow({serializable:true}) / shadowrootserializable, attachShadow({clonable:true}) / shadowrootclonable
- Apps that hydrate SSR components, import remote HTML into custom elements, or wrap parsing APIs in 'safe HTML' helpers
- mode:'closed' shadow roots hiding tokens/CSRF/UI


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a Shadow DOM surface — Web Components/custom elements using `attachShadow`, `<template shadowrootmode=open>` in server-rendered HTML, a call to `Element.setHTMLUnsafe()`/`ShadowRoot.setHTMLUnsafe()`, a sanitizer configured `returnDOM:true`, or `serializable:true`/`clonable:true` roots · *expect:* at least one present in page source/JS bundle · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] controlled browser session + devtools; proxy on. Note the gate: Shadow DOM is not a security boundary for same-realm script — this class needs a same-realm JS primitive (DOM XSS) or a DSD-parsing HTML sink to matter; baseline the candidate sink.

**P1 · Surface mapping**
- [P1.1] enumerate open shadow roots (see Payloads enumerator) and recursively walk nested roots; list host elements. One line.
- [P1.2] list HTML sinks that parse DSD — `setHTMLUnsafe()` or SSR parse (NOT `innerHTML`) — and any "safe HTML" helper wrapping a sanitizer that returns live DOM/`DocumentFragment`.
- [P1.3] list `mode:'closed'` roots and any `serializable`/`clonable` opt-ins (post-XSS recon targets).

**P2 · Detection probes**
- [P2.1] *trigger:* a sink takes attacker HTML · *do:* feed `<template shadowrootmode=open>` through it · *expect:* a real shadow root materializes via `setHTMLUnsafe`/SSR (none via `innerHTML`) · *→* pass: P3 · fail: P2.2.
- [P2.2] *trigger:* app runs HTML through a sanitizer · *do:* submit markup containing a hidden DSD subtree; inspect whether output is a string or live DOM · *expect:* a live-DOM (`returnDOM:true`) return preserves the DSD subtree = bypassable · *→* pass: P3 · fail: next probe.

**P3 · Confirmation**
- [P3.1] *do:* baseline benign markup vs one DSD payload carrying an event handler (`<template shadowrootmode=open><img src=x onerror=…>`, or the `slotchange` gadget — see Payloads; `<script>` from strings stays inert) · *expect:* the handler fires (`alert(document.domain)`) = DSD→executable DOM on this target · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* DSD executes · *do:* benign same-origin proof `alert(document.domain)`, then read one same-origin value · *expect:* script runs in the page origin · *→* pass: P5. *floor:* benign popup/console only; no real-user action.
- [P4.2] *trigger:* `closed` roots hide tokens/CSRF/UI · *do:* hook `attachShadow` before component init (see Payloads) to capture closed roots · *expect:* closed-root reference captured, hidden secret readable · *→* pass: P5. *floor:* read ONE token to prove, STOP.

**P5 · Escalation & chaining**
- [P5.1] *trigger:* own XSS/recon primitive · *do:* dump opted-in roots — `getHTML({serializableShadowRoots:true})`, `cloneNode(true)` (see Payloads) · *expect:* hidden tokens/comments/feature-flags/internal UI state · *floor:* one secret as proof, no bulk exfil.
- [P5.2] *trigger:* `<template>` allowed by a sanitizer without recursive sanitization, output re-rendered via `setHTMLUnsafe`/SSR · *do:* mutation-XSS via re-parse in a different context (Related `xss-cross-site-scripting` DOM/mXSS) · *expect:* sanitized markup becomes executable on re-parse · pivot: a re-render path exists.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the sink input, the DSD/hook payload, before/after DOM state, console+screenshot of the handler firing or the captured closed-root/token; run the 8-gate. Honest severity: Shadow DOM alone is NOT a vuln — rate the demonstrated effect (DSD-XSS = its XSS severity; closed-root/serializable dump = token-disclosure severity, and only with a real same-realm primitive). No XSS primitive → informational.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control with the evidence path to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a headless browser loads the DSD/hook payload and a benign DOM marker **executes** (sentinel `window.__x` set / `console.log` observed) from the shadow tree — not that `<template shadowrootmode>` merely appears in the HTML. Gate: Shadow DOM is not a boundary, so the signal requires a real same-realm primitive — a sink that parses DSD into executable DOM, or a before-init `attachShadow` hook that captures a `closed` root.
- **Success shapes:** an event-handler gadget inside DSD fires via `setHTMLUnsafe()`/SSR parse (via `innerHTML` it never materializes — innerHTML silence is **not** a negative); the `slotchange` gadget (leading text node → default slot) fires; `javascript:`/event gadgets inside the shadow tree (string `<script>` staying inert is **expected**, not a negative); a `returnDOM:true`/`DocumentFragment` sanitizer path where a hidden DSD subtree survives `appendChild`; a captured `closed`-root reference; `getHTML({serializableShadowRoots:true})`/`cloneNode(true)` dumping an opted-in root.
- **Benign proof (floor):** a benign marker (window sentinel / console) — never `alert/confirm/prompt`; for closed-root / serializable recon read ONE planted token to prove, then STOP; no bulk exfil, no real-user context.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Shadow DOM alone is NOT a vuln — DSD→executable DOM = its XSS severity (stored in another controlled user's context = High; reflected/interaction-required = Medium); a closed-root/serializable token dump = token-disclosure severity, and only with a real same-realm primitive; no XSS primitive → Info.
- **Fallback:** clean deterministic oracle (DOM-marker execution / captured closed-root reference).

**Dedup:** per-input · key = each DSD-parsing sink (`setHTMLUnsafe`/SSR parse / live-DOM-returning sanitizer) × its injection context — each needs its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Enumerate open roots: for(const el of document.querySelectorAll('*')){if(el.shadowRoot)console.log(el,el.shadowRoot)} and recursively walk nested roots
- Hook attachShadow before component init to capture closed roots
- Check whether a sink parses DSD: innerHTML does NOT create declarative shadow roots, setHTMLUnsafe() DOES
- Test sanitizer output: if it returns live DOM a hidden DSD subtree may survive


## Exploitation
- Inject DSD via setHTMLUnsafe / SSR parse: <template shadowrootmode=open> containing an event-handler payload
- Prefer event handlers / javascript: URLs / event gadgets inside shadow tree — <script> from HTML strings stays inert
- slotchange gadget: leading text node assigned to default slot fires onslotchange
- Bypass sanitizer that returns DocumentFragment: hidden DSD reintroduced on target.appendChild(frag)


## Escalation
- Closed-root interception -> steal secrets/CSRF tokens apps wrongly hide in closed shadow DOM
- Post-XSS recon: dump opted-in serializable/clonable roots to read hidden tokens/comments/feature flags/internal UI state


## Bypasses
- <template>/DSD treated as inert markup by some sanitizers
- Allowing <template> without recursively sanitizing contents, or allowing shadowrootmode attribute, converts inert markup to executable DOM
- mutation XSS (mXSS) when sanitized markup is re-parsed in a different context
- Returning a string is safer than live DOM because innerHTML serialization omits shadow roots


## Payloads
```
<div id=host><template shadowrootmode=open><img src=x onerror=alert(document.domain)></template></div>
x<template shadowrootmode=open><slot onslotchange=alert(1)>
(()=>{const o=Element.prototype.attachShadow;window.__shadowRoots=[];Element.prototype.attachShadow=function(init){const r=o.call(this,init);window.__shadowRoots.push({host:this,mode:init.mode,root:r});return r}})()
host.getHTML({serializableShadowRoots:true}); host.cloneNode(true)
```


## Tools
- Browser devtools / custom JS hooks


## Notes
- closed mode only hides root from element.shadowRoot; same-realm code can still intercept creation
- DiceCTF 'shadow' challenge chains DOM XSS + closed shadow root abuse + CSS extraction


## Related
- pentesting-web/xss-cross-site-scripting (DOM XSS, mutation XSS)
