# Iframe Traps — Persisting Same-Origin XSS

`pentesting-web/iframe-traps.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/iframe-traps.md)

> A post-XSS persistence technique: a same-origin XSS traps the victim's whole session inside a full-viewport iframe so the attacker page survives navigation and keeps harvesting forms, keystrokes, XHR/fetch and storage.

## Fire when you see (fingerprints)
- a confirmed same-origin XSS (reflected/stored/DOM) on an app the victim keeps browsing
- sensitive routes WITHOUT X-Frame-Options: DENY or CSP frame-ancestors 'none' (SAMEORIGIN/'self' do NOT stop same-origin framing)
- SPA that does client-side routing (Navigation API / pushState) rather than full page loads
- hosted payment iframe / PSP hosted fields on a checkout page (skimmer target)
- POST-only reflected XSS reachable via CSRF/auto-submit form


## Test Plan
> Senior-tester execution order for post-XSS iframe-trap persistence. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding. Note: this is a persistence/escalation overlay on an ALREADY-confirmed same-origin XSS, not a standalone bug — honest ceiling = data actually harvested + the underlying XSS.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm (a) a same-origin XSS primitive already fires in the target origin (from the xss hunt), and (b) at least one sensitive route (account / order-history / wallet / checkout) returns WITHOUT `X-Frame-Options: DENY` and WITHOUT `CSP: frame-ancestors 'none'` · *expect:* XSS executes in-origin AND the route is framable (`SAMEORIGIN` / `'self'` do NOT block same-origin framing) · *→* pass: P1 · fail: no same-origin XSS → nothing to persist, stop; every sensitive route is `DENY`/`frame-ancestors 'none'` → trap can't hold the session, stop.
- [P0.2] establish your own controlled "victim" test account in a clean browser profile + your own attacker log endpoint (`//attacker/log`, `//attacker/keys`); proxy on; baseline-capture the XSS response and the target routes' headers.

**P1 · Surface mapping**
- [P1.1] routing model — determine whether the SPA drives route changes via the Navigation API or History `pushState/replaceState` (watch which events fire on in-app nav); dictates which hook the implant needs.
- [P1.2] enumerate framable sensitive same-origin routes to trap (profile, order history, wallet/balance, address book, checkout) + record each route's XFO/`frame-ancestors` posture.
- [P1.3] locate the hosted payment iframe / PSP hosted fields on checkout (iframe origin + field names) — the skimmer target.
- [P1.4] note the XSS delivery shape — GET-reflected (land directly) vs POST-only reflected (needs CSRF/auto-submit to land) vs stored.

**P2 · Detection probes**
- [P2.1] *trigger:* framable route from P1.2 · *do:* load that route in an iframe from a same-origin context · *expect:* it renders (no `DENY`/`frame-ancestors 'none'` break) · *→* pass: P3 · fail: pick another route or stop.
- [P2.2] *do:* in the framed window hook the Navigation API `navigate` event (fallback: wrap `pushState/replaceState` + `popstate/hashchange`) and click an in-app link · *expect:* the hook fires on an SPA transition that never fires the iframe `load` event · *→* pass: route-hooking viable, P3 · fail: only full-load nav → load-only hooking.

**P3 · Confirmation**
- [P3.1] *do:* from the XSS sink inject the top-level-guarded full-viewport iframe implant described in Exploitation (guard → `position:fixed;inset:0` iframe at a same-origin route → `history.replaceState` URL mirror → Navigation/History hook → `fetch`+capture-phase `input` exfil); drive it with your own victim session · *expect:* address bar mirrors the framed path while all nav stays inside the frame, and `//attacker/log` receives a fetch/input entry — baseline (no implant) loses the session on first nav; with implant it stays trapped and logging continues · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* capture one navigation + one form submission from your own victim session · *expect:* method+URL at `//attacker/log` · floor: your own controlled victim account, benign data only.
- [P4.2] *do:* capture-phase `input` hook logs a named field value you type into your own account's login/profile form · *expect:* field name+value at `//attacker/keys` · floor: type only your own throwaway creds — one capture proves it, stop.
- [P4.3] *do:* log one framed `fetch`/XHR and read one same-origin `localStorage`/`sessionStorage` token · *expect:* one token/line · floor: your own account, stop on first.

**P5 · Escalation & chaining**
- [P5.1] *do (ceiling):* checkout skimmer — hide the legit hosted payment iframe and overlay a pixel-perfect fake collector on your own checkout, prove ONE forwarded field while the real flow still succeeds (Magecart-style) · floor: NO real PAN/CVV — controlled TEST card only, your own order, never a real victim, never actually abuse payment; demonstrate one captured field then STOP.
- [P5.2] *do:* chain POST-only reflected XSS → land victim via CSRF/auto-submit → switch into the trap so the payload survives the first POST; `credentialless`-iframe variant turns self-XSS/login-CSRF into ATO without killing the live session (ref Related `iframes-in-xss-and-csp.md`, `clickjacking.md`) · pivot: a login-CSRF or self-XSS otherwise rated unexploitable.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline route headers (XFO/CSP), the injected implant, before/after (nav leaves origin vs session trapped), raw req/resp of the `//attacker` log hits, screenshot of the spoofed address bar (fakeAddress effect) + HAR; run the 8-gate; severity = demonstrated ceiling (harvested data / skimmer capture, inheriting the underlying XSS) — do NOT claim RCE.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g., all sensitive routes `DENY`/`frame-ancestors 'none'` = blocked) + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** this is a PERSISTENCE overlay on an ALREADY-confirmed same-origin XSS (validate that XSS separately). A headless browser carrying the operator's OWN "victim" session replays the implant; the clean-context validator observes BOTH (a) in-app navigation stays INSIDE the full-viewport iframe — the address bar mirrors the framed path via `history.replaceState` and the top-window implant survives the transition, whereas the no-implant baseline LOSES the session on first nav — AND (b) a benign sentinel entry (a navigation, a named-field `input` value typed into the controlled account, a framed `fetch`, or a same-origin storage token) arrives at the operator's OWN collector (`//attacker/log` / `//attacker/keys`). The underlying XSS fires a benign DOM marker (`window.__x`/`console.log`), never `alert()`.
- **Success shapes:** Navigation-API `navigate` hook fires on an SPA transition that never fires the iframe `load` event · History fallback (`pushState`/`replaceState` + `popstate`/`hashchange`) catches full-load nav · capture-phase `input` listener logs a named field value · overridden framed `fetch` logs method+URL · same-origin `localStorage`/`sessionStorage` token read · `X-Frame-Options: SAMEORIGIN` / CSP `frame-ancestors 'self'` do NOT stop same-origin framing (still trappable). A cross-origin navigation / top-page refresh / new-tab open / child `top.location` assignment ENDS the trap — an escape boundary, not a negative; a route served with `DENY` / `frame-ancestors 'none'` is `blocked-by-control`.
- **Benign proof (floor):** your OWN controlled victim account in a clean browser profile; ONE captured navigation/field/token to your OWN collector, then STOP; the checkout-skimmer rung uses a controlled TEST card on your own order (NO real PAN/CVV) and proves ONE forwarded field while the real flow still succeeds, then STOP; never trap a real user.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: demonstrated ceiling = data actually harvested from the controlled victim session (navigation / form submissions / typed credentials / same-origin storage), inheriting the underlying same-origin XSS = High; a skimmer forwarding a controlled payment field = Critical-capable (floor-capped to one TEST-card field) — never claim RCE. Precondition = a confirmed same-origin XSS + a framable sensitive route (no `DENY`/`frame-ancestors 'none'`), recorded separately.
- **Fallback:** clean deterministic oracle (session-persists-across-nav vs the no-implant baseline + a benign marker received at the operator collector); the XSS exec is the standard headless-browser DOM-marker oracle.

**Dedup:** per-input · key = the underlying same-origin XSS sink (route-template × injection context) the trap rides — the persistence overlay collapses into that one XSS finding (ceiling = harvested data), not a separate finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm the target can frame itself from a same-origin context (no DENY / frame-ancestors none on route)
- Check whether app uses Navigation API or History pushState/replaceState for route changes


## Exploitation
- Top-level guard, then create a position:fixed full-viewport iframe (inset:0;width:100vw;height:100vh;z-index max) pointed at a same-origin route
- Mirror the framed path into the address bar with history.replaceState() so the victim sees normal URLs
- Hook the framed window's Navigation API 'navigate' event (catches SPA transitions that never fire iframe load); fall back to wrapping pushState/replaceState + popstate/hashchange
- Re-instrument DOM and network hooks after every full iframe load (new document replaces instrumented one); use a WeakSet to avoid double-instrumenting
- Override framed window.fetch to log method+url to //attacker/log before calling original
- Capture-phase 'input' listener on framed document exfils every named field's value (typed credentials)
- requestFullscreen({navigationUI:'hide'}) after a user gesture to hide browser chrome (short-lived concealment only)


## Escalation
- Harvest navigation, form submissions, typed credentials, XHR/fetch traffic, same-origin storage across the whole session
- Checkout skimmer: hide the legit hosted payment iframe and overlay a pixel-perfect fake collector that forwards/replays PAN/CVV while real flow still succeeds
- More aggressive: rewrite the hosted-field iframe's own URL to an attacker frame that proxies the PSP flow and skims inside iframe context
- Collect autofill/password-manager data before victim notices URL never changed
- POST-only reflected XSS -> land victim via CSRF/auto-submit -> switch into trap so payload survives first POST
- credentialless iframe chains can turn self-XSS/login-CSRF into ATO without destroying the live session


## Bypasses
- X-Frame-Options: SAMEORIGIN and CSP frame-ancestors 'self' do NOT prevent a same-origin XSS from framing the app
- If inline JS blocked by CSP, host the implant in a same-origin external script, same-origin child route, or framable same-origin HTML gadget
- OPSEC: re-focus iframe on mouseleave, disable context menu, re-sync URL after each route change


## Tools
- JS-Tap (weaponized JavaScript for red teams)
- Navigation API / History API (route hooking)


## Notes
- Hard boundaries that END the trap: cross-origin navigation (SOP kills DOM/URL/network inspection), closing the tab, refreshing the top page, opening a route in a new tab, child script assigning top.location
- Always wrap same-origin DOM access in try/catch — iframe load also fires for failed loads and access throws after cross-origin nav
- Do NOT rely on blocking Esc/F11/Ctrl+L/tab-switch — browser-owned escape paths generally win
- DENY or frame-ancestors 'none' on sensitive routes is the real defense


## Diagrams to review (not in text)
- `../images/image (1248).png` — TrustedSec regEvents screenshot — shows the registered event hooks / JS-Tap style event instrumentation list; look at which browser events are being captured. Prose summarizes the concept but not the specific events in the shot.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1248).png
- `../images/image (1249).png` — TrustedSec fakeAddress screenshot — demonstrates the spoofed address bar created via history.replaceState so the framed path looks like real navigation. Concept is described in text; screenshot shows the visual result.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1249).png


## Related
- clickjacking.md
- xss-cross-site-scripting/iframes-in-xss-and-csp.md

