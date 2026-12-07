# postMessage Vulnerabilities

`pentesting-web/postmessage-vulnerabilities/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/postmessage-vulnerabilities/README.md)

> Cross-window messaging flaws where a sender leaks sensitive data via wildcard targetOrigin, or a receiver's addEventListener handler trusts attacker data due to missing/weak origin checks, leading to data theft, DOM XSS, prototype pollution, OAuth token exfiltration and account takeover.

## Fire when you see (fingerprints)
- JS source containing window.addEventListener("message", ...) or $(window).on('message', ...)
- targetWindow.postMessage(message, '*') — wildcard targetOrigin in sender code
- Handlers that skip event.origin validation, or validate with indexOf()/search()/match()/startsWith on origin
- Receiver assigns event.data to location.href / innerHTML / eval after only a substring (http:/https:) check
- Pages framable (no X-Frame-Options / no CSP frame-ancestors) that also postMessage sensitive data
- Analytics/marketing SDK gadgets (fbevents, CAPIG capig-events.js) that forward URL params via postMessage and attach listeners only when window.opener exists
- Callback/GUID tokens built from Math.random() (e.g. 'f'+(Math.random()*(1<<30)).toString(16)) also used to name plugin iframes
- Message types like IWL_BOOTSTRAP / FACEBOOK_IWL_BOOTSTRAP, init:post {xfbml:1}


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* a cross-window message surface · *do:* re-grep the CURRENT app + SSR bundles for inbound `addEventListener('message'` / `$(window).on('message'` · *expect:* if prior recon found **ZERO inbound listeners across the bundles** (receiver-origin-check class refuted-here), and the bundles have since been rebuilt, re-confirm · *→* pass: P1 ONLY if a new inbound listener appears; if still zero → receiver class refuted, pivot to the sender-leak + bridge surfaces (P1.2/P1.3) and skip the P2 receiver probes.
- [P0.2] controlled attacker+victim accounts; proxy on; attacker iframe/popup harness; Posta / postMessage-tracker loaded; `getEventListeners(window)` in DevTools.

**P1 · Surface mapping**
- [P1.1] Inbound listeners (if P0.1 finds any): per listener record its origin check (`none`/`indexOf`/`search`/`match`/`startsWith`) and its sink (`location.href`/`innerHTML`/`eval`).
- [P1.2] Outbound senders with wildcard `targetOrigin` — grep `postMessage(…, '*')`. Known pattern: outbound to a native app bridge (e.g. `window.<AppBridge>` / `webkit.messageHandlers.<AppBridge>` via a `postMessageToAppHandler`-style call carrying a social-login type) + a fixed third-party origin (e.g. YouTube). Flag any `'*'` send carrying sensitive data on a framable page.
- [P1.3] Third-party SDK gadgets (e.g. GTM, a third-party analytics tag, fbevents) — **NOT first-party code; discard** unless one handles first-party session/OAuth data (e.g. gtm.js / a CDN-challenge postMessage already classified as third-party).

**P2 · Detection probes** (only if P0.1 found a listener)
- [P2.1] *do:* from attacker origin, postMessage to the listener · *expect:* handler acts without validating `event.origin` · *→* pass: P3.
- [P2.2] *do:* if it uses a weak check, craft the bypass (Bypasses) — `indexOf`/`startsWith` prefix, or `search`/`match` regex-dot (`www.s.fedomain.com` matches `safedomain`) · *expect:* check passes for attacker origin · *→* pass: P3.
- [P2.3] *do:* **sender-leak (always applicable):** frame/open a page that outbound-posts with `'*'`; host an attacker listener · *expect:* sensitive data delivered cross-origin · *→* pass: P3. **Floor:** only where the page is framable (no XFO/frame-ancestors) and posts sensitive data.

**P3 · Confirmation**
- [P3.1] *do:* baseline same-origin message accepted vs attacker-origin message with one changed field · *expect:* sink fires on attacker data (navigation/`innerHTML`/`eval`) OR the leaked value is captured at the attacker listener · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* DOM XSS in the app origin — drive the confirmed sink (`event.data` → `location.href=javascript:…` with the required `http:` behind a `//` comment, or → `innerHTML`, see Payloads) · *expect:* `alert(document.domain)` in the app (`www`) origin · *→* pass: P5. **Floor:** one benign proof.
- [P4.2] *do:* bridge reach (post-XSS, WebView only) — from the XSS call `postMessageToAppHandler` to the native app bridge · *expect:* bridge action observed · *→* pass: P5. **Floor:** controlled device/account, benign action, one proof; this is an XSS escalation, not a standalone pM bug (honest-severity).

**P5 · Escalation & chaining**
- [P5.1] XSS in the app origin → read same-origin OAuth dialog/arbiter → steal OAuth code/token → ATO (Related: xss-cross-site-scripting; chain to oauth/account-takeover). **Floor:** controlled victim, one redacted record, stop.
- [P5.2] postMessage → prototype pollution: send a `__proto__` payload (see Payloads) that a merging listener lands in a JS sink (Related: nodejs-proto-prototype-pollution). Pivot condition = a listener merges `event.data` into an object.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the listener/sender source, attacker-origin harness, baseline vs spoofed message, before/after sink state, raw frames (Posta log) + video PoC. Run the 8-gate; severity = demonstrated ceiling (leak < DOM-XSS < OAuth-ATO). Do NOT cite `event.isTrusted` as a boundary.

**P7 · Write-back**
- record the refutation first-class ("zero inbound listeners, current bundles, <date>") plus any sender-leak/bridge result + evidence ref to this card's results and engagement memory; refutations revive on bundle refactor.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** in a controlled headless browser, EITHER (receiver) an attacker-origin `postMessage` drives the confirmed sink so a **benign DOM marker executes in the app (`www`) origin** (`window.__x` set / `console.log` observed — not that the payload merely appears in HTML), OR (sender) a page that outbound-posts with wildcard `targetOrigin '*'` delivers a **planted sentinel secret to the operator's attacker-origin listener**. The same-origin/baseline message is the control; the signal fires only on the attacker-origin path.
- **Success shapes:** per-sink context — navigation (`event.data`→`location.href=javascript:…//http:` past a substring-only `http:` check), `innerHTML` HTML-body, `eval`; origin-check bypasses that let the message through (none · `indexOf` prefix · `search`/`match` regex-dot `www.s.fedomain.com`→`safedomain` · opaque-`"null"` sandbox equality · forced-null `e.source`); trusted-relay / partner-origin XSS bridge re-posting an allowed type; CAPIG `IWL_BOOTSTRAP` origin→`${host}/sdk/.../iwl.js` script-load; `Math.random()` guid prediction firing `mpn.setupIconIframe`; sender-leak sentinel captured cross-origin only where the page is framable (no XFO/frame-ancestors). `event.isTrusted` is NOT a boundary; a payload reflected in HTML that never executes is a true negative.
- **Benign proof (floor):** one benign DOM marker (never `alert/confirm/prompt` — freezes automation), or one planted sentinel in the operator's own test parent captured in the attacker context; controlled victim, one redacted record for any chained OAuth value, then STOP. Native app-bridge reach only on a controlled device, one benign action (XSS escalation, not a standalone pM bug).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: DOM-XSS executing in the app origin = High; cross-window leak of a sensitive value = High; rising to Critical when the marker/leak is proven to read a same-origin OAuth code/token → takeover of a controlled account. Precondition (victim interaction to frame/open + a wildcard sensitive send) recorded separately.
- **Fallback:** clean deterministic oracle (DOM-marker execution / sentinel captured at the attacker listener).

**Dedup:** per-input · key = each listener sink (origin-check + `location.href`/`innerHTML`/`eval`) and each wildcard sender flow (host + handler file:line + message type) is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Grep JS for window.addEventListener('message') and jQuery $(window).on; run getEventListeners(window) in DevTools console; use Elements -> Event Listeners panel
- Use browser extensions Posta or postMessage-tracker to intercept and display messages
- For each listener, determine whether it validates event.origin (and event.source) strictly and whether it validates message shape before acting
- Locate same-origin HTML/JS relay endpoints (marketing previews, login popups, OAuth error pages) that reflect URL params into postMessage with attacker-supplied targetOrigin/targetWindow
- Check sender targetOrigin: '*' plus sensitive data = leak if page is framable or openable


## Exploitation
- Framable page + wildcard targetOrigin: navigate the victim iframe to attacker origin to receive the sensitive message
- No origin check + navigation sink: send event.data starting with javascript: and place required http: substring behind a // comment to run JS in receiver origin
- Origin-only trust + trusted relay: open victim via popup/iframe so window.opener exists, navigate an attacker window to a relay on the trusted origin that echoes attacker fields, so the privileged listener accepts spoofed message types/tokens
- postMessage -> prototype pollution / XSS: iframe the page and send a __proto__ payload that reaches a JS sink
- Origin -> script-src pivot (CAPIG): send IWL_BOOTSTRAP so handler persists host=event.origin in localStorage, then startIWL() loads ${host}/sdk/<pixel_id>/iwl.js from any CSP-allowed origin
- Trusted partner XSS bridge: XSS in partner.com drops relay gadget (onmessage=e=>eval(e.data.cmd)) so attacker messages re-posted from partner origin pass parent's event.origin allowlist and hit innerHTML sink
- Math.random() callback prediction: leak PRNG outputs via window.name of auto-named plugin iframes, force more via init:post {xfbml:1}, feed a V8 Z3 predictor to forge the next guid() callback token and trigger the DOM-XSS sink


## Escalation
- DOM XSS / JS execution in the hosting (privileged) origin -> read same-origin OAuth dialogs/arbiters -> steal OAuth codes/tokens -> full account takeover
- Backend-generated shared script concatenating user rule params -> stored XSS served to every site loading capig-events.js
- Analytics SDK calling backend APIs with attacker token + location.href/document.referrer in body -> read OAuth code/token from victim URL in attacker's request logs


## Bypasses
- Do NOT use event.isTrusted as sender authorization — it only means the browser dispatched the event, not that it came from a trusted origin
- indexOf() origin check: 'https://app-sj17.marketo.com'.indexOf('https://app-sj17.ma') passes for crafted prefixes
- search()/match(): string arg converted to regex, '.' is a wildcard -> 'www.s.fedomain.com' matches safedomain
- escapeHtml that overwrites properties fails on objects without hasOwnProperty (e.g. Error, File with read-only name)
- e.origin == window.origin bypass: sandboxed iframe without allow-same-origin has opaque origin serialized as 'null'; popup inheriting sandbox also 'null' so the equality passes despite not being same-origin
- e.source check alone insufficient: WindowProxy stays the same object across navigation; e.source can be forced null via iframe that posts then is immediately deleted
- Framing-protection bypass: when XFO/frame-ancestors block iframes, use window.open() + setTimeout postMessage to the new tab; some mobile webviews degrade XFO to unsupported ALLOW-FROM when frame-ancestors present
- document.domain can be set to relax SOP within the parent domain


## Payloads
```
window.postMessage('{"__proto__":{"isAdmin":True}}', '*')
onload="this.contentWindow.postMessage('javascript:print()//http:','*')"
img onerror relay gadget: <img src="" onerror="onmessage=(e)=>{eval(e.data.cmd)};">
top.frames[1].postMessage('Partner.learnMore|<img src=x onerror=alert(document.domain)>|b|c','*')
prototype-pollution payload: '{"__proto__":{"editedbymod":{"username":"<img src=x onerror=...>"}}}'
forged callback: 'f'+(predictedFloat*(1<<30)).toString(16).replace('.','')+'&type=mpn.setupIconIframe&iconSVG=%3cimg%20src%3dx%20onerror%3d...%3e'
```


## Tools
- Posta (github.com/benso-io/posta)
- postMessage-tracker (github.com/fransr/postMessage-tracker)
- eventlistener-xss-recon
- v8-randomness-predictor (Z3)
- browser DevTools getEventListeners(window)


## Notes
- Strict event.origin check only holds if the trusted origin itself cannot run attacker JS — a partner-origin allowlist is NOT a security boundary
- Validate event.origin AND event.source AND the expected message shape before acting on sensitive data
- Wide message surface (many types, no structure validation) = more pivot gadgets once any trusted iframe is compromised


## Related
- nodejs-proto-prototype-pollution
- xss-cross-site-scripting
- bypassing-sop-with-iframes-1.md
- bypassing-sop-with-iframes-2.md
- blocking-main-page-to-steal-postmessage.md
- steal-postmessage-modifying-iframe-location.md

