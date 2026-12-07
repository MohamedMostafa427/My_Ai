# Browser Extension ClickJacking

`pentesting-web/browser-extension-pentesting-methodology/browext-clickjacking.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/browser-extension-pentesting-methodology/browext-clickjacking.md)

> Clickjacking against browser extensions - iframing web_accessible_resources privileged HTML pages, or DOM-based occlusion of password-manager autofill dropdowns - to coerce one victim click into changing extension state or exfiltrating autofilled credentials/PII/cards.

## Fire when you see (fingerprints)
- Extension manifest.json with web_accessible_resources listing HTML pages (e.g. skin/*, popup.html, phishing.html, inpage.js)
- Privileged extension HTML reachable at chrome-extension://[PACKAGE ID]/[PATH] without X-Frame-Options/CSP frame-ancestors
- Password-manager autofill UI injected into page DOM: custom elements like <protonpass-root>, <protonpass-root-xyz>, open/closed ShadowRoot containing an iframe
- Extension pages served with CORS headers and addressable via runtime.getURL()
- MV3 web_accessible_resources missing narrow matches/extension_ids restrictions


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the IG program ships an in-scope browser extension — search Chrome Web Store / Firefox AMO / Edge Add-ons for an Instant Gaming publisher, and grep IG's own JS/HTML for `chrome-extension://`, `runtime.getURL`, `web_accessible_resources`, a bundled `manifest.json` · *expect:* an IG-published extension with a manifest · *→* pass: P1 · fail: IG scope is web + mobile apps only, no extension → the classic WAR-iframe variant is NOT present, and the DOM-autofill variant is a flaw in the victim's THIRD-PARTY password manager (not an IG asset) → out of scope, stop.
- [P0.2] if an IG extension exists: install it in a controlled browser profile, proxy on, pull the `.crx`/manifest, record the extension ID. Floor: test ONLY the IG-published extension — a third-party password manager's autofill UI is out of scope for this program.

**P1 · Surface mapping**
- [P1.1] enumerate `web_accessible_resources` in the IG manifest; list every framable HTML page (`skin/*`, `popup.html`, etc.) reachable at `chrome-extension://[ID]/[path]`, and whether MV3 `matches`/`extension_ids` narrow access.
- [P1.2] for each WAR HTML page, identify its scripts/message handlers and the privileged action they expose (state change, whitelist, message to background/service-worker). Listing a file ≠ privilege — confirm from code+manifest.

**P2 · Detection probes**
- [P2.1] *trigger:* a privileged WAR HTML page · *do:* embed `chrome-extension://[ID]/<path>` in an iframe from an attacker page · *expect:* it renders — no `X-Frame-Options: DENY` / CSP `frame-ancestors 'none'` · *→* pass: P2.2 · fail: framing blocked → refuted for that page, next page.
- [P2.2] *do:* verify the exposed page's handler actually performs a privileged action on click (not merely renders) · *expect:* a sensitive control exists (e.g. "Disable for this site", "Click to whitelist") · *→* pass: P3 · fail: no privileged control → not exploitable.

**P3 · Confirmation**
- [P3.1] *do:* overlay PoC on YOUR OWN controlled profile — iframe the WAR page at ~0.01 opacity, align a decoy button over the sensitive control (see Payloads) · *expect:* one decoy click toggles the extension state / fires the privileged action · *→* pass: clickjack confirmed, P4. Floor: own profile only; prefer a reversible state toggle, not a destructive action.

**P4 · Exploitation ladder**
- [P4.1] *do:* demonstrate the state change end-to-end — one coerced click disables a protection / whitelists the attacker page · *expect:* observable extension-state change on your profile · *→* pass: P5.
- [P4.2] *do:* (only if an IG extension injects an autofill/credential UI into the page DOM) occlude it with the opacity / `pointer-events:none` / Popover tricks (see Payloads) and coerce a click to select a stored item · *expect:* your attacker-form inputs fill with your own test card/PII, readable from the page · *→* pass: P5. Floor: your own stored test data only; stop on the first self-owned record.

**P5 · Escalation & chaining**
- [P5.1] escalation: attacker-controlled site → one click exfils non-domain-scoped data (card/PII) from your test profile; trusted-site-with-XSS/subdomain-takeover → multi-click credential+TOTP theft across `*.example.com`. Chain to Related `browext-xss-example.md` (extension XSS + clickjacking, Steam Inventory Helper style) and `pentesting-web/clickjacking.md`. Pivot = WAR page framable + no frame-ancestors.
- [P5.2] passkey note: if an IG extension handles WebAuthn and the RP doesn't bind the challenge to session, DOM-clickjacking hides the passkey prompt to elicit the confirming click. Hold unless an IG extension genuinely exposes this.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the manifest `web_accessible_resources` entry; the framable-page proof (no XFO/CSP); the overlay PoC HTML; before/after extension state; (autofill variant) the filled attacker form with your own data redacted. Screenshot + video PoC (needs ≥1 click + pixel alignment). Run the 8-gate; severity = demonstrated ceiling on the IG extension ONLY — not a password-manager-generic claim.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (most likely "no IG-published extension in scope → class absent / out of scope, refuted-here") + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** in a controlled browser profile, a single scripted click through the opacity/overlay harness produces an observable privileged change captured before/after — the WAR page's control flips extension state (protection disabled / site whitelisted), OR the occluded autofill dropdown fills the attacker form with the operator's OWN planted sentinel card/PII, read back from the DOM. Gated on the framability control: the page renders in an iframe with no `X-Frame-Options: DENY` / CSP `frame-ancestors 'none'` (a page that sets them = refuted for that page).
- **Success shapes:** WAR page framable at `chrome-extension://[ID]/<path>` (opacity-0.01 iframe over a decoy); autofill-hide variants — root `opacity:0`, open-ShadowRoot child iframe `opacity:0 !important`, `document.body.style.opacity=0.001`, full overlay `pointer-events:none` + Popover `showPopover()`, partial overlay max-z/Top-Layer, follow-mouse refocus. MetaMask-style `https:`/`http:` protocol guard = blocked-by-control, not a negative for other pages.
- **Benign proof (floor):** own browser profile; own planted sentinel card/PII only; prefer a reversible state toggle; one coerced click; stop on the first self-owned record. Scope is the IG-published extension ONLY — a third-party password manager's autofill UI is out of scope.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — one coerced click exfiltrates non-domain-scoped card/PII or flips a protection; rising to Critical on a trusted-site-with-XSS/subdomain-takeover variant giving multi-click credential+TOTP theft across `*.domain`. Precondition = ≥1 user click + pixel alignment, recorded separately.
- **Fallback:** clean deterministic oracle (before/after state + sentinel autofill readback, gated on framability).

**Dedup:** mixed · the bare missing `frame-ancestors`/XFO posture collapses by root cause to one hardening finding + count; each distinct framable privileged action / autofill sink actually exploited stays per-input (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Enumerate web_accessible_resources in manifest.json and identify framable HTML pages with privileged scripts/message handlers
- Test embedding chrome-extension://[ID]/path in an iframe from an attacker page; verify no frame-ancestors/XFO protection
- Verify the exposed page's own scripts/message handlers actually expose privileged actions (not granted merely by listing the file)
- For password managers: focus an injected login/card/PII field, observe the autofill dropdown render in page DOM, test whether its root element style (opacity) is tamperable from the page


## Exploitation
- Iframe a privileged web_accessible page at near-zero opacity and align a decoy button over a sensitive control (e.g. 'Disable PrivacyBadger for this Website', 'Click to whitelist')
- Chain extension XSS with clickjacking (Steam Inventory Helper style)
- DOM-based autofill clickjacking: inject invisible focusable login/PII/card form, focus input to summon autofill dropdown, hide/occlude the extension UI while keeping it clickable, align a believable control (cookie banner/CAPTCHA/Close) under the hidden dropdown, coerce click to select stored item, read filled values and exfiltrate
- Follow-mouse variant: move focused input under cursor and periodically refocus so a single click anywhere selects an item


## Escalation
- Attacker-controlled site: one click exfiltrates non-domain-scoped card data (number/expiry/CVC) and PII (name/email/phone/address/DOB)
- Trusted site with XSS/subdomain-takeover/cache-poisoning: multi-click theft of credentials + TOTP (managers autofill across *.example.com subdomains/parent)
- Passkeys: if RP doesn't bind WebAuthn challenge to session, XSS intercepts the signed assertion while DOM clickjacking hides the passkey prompt to elicit confirming click


## Bypasses
- Hide extension root via opacity:0 on page-DOM-attached root element
- Hide child iframe inside open ShadowRoot (dynamic <protonpass-root-*> tag)
- BODY/HTML opacity tricks (document.body.style.opacity=0.001) to keep clicks working while page looks normal / shows screenshot lookalike
- Full overlay with pointer-events:none so clicks pass through to hidden dropdown; keep persistent via Popover API (showPopover)
- Partial overlay occluding all but a few clickable pixels, attacker overlay last in DOM with max z-index or Top Layer
- MetaMask bypassed by requiring https:/http: protocol (not chrome:)


## Payloads
```
<iframe src="chrome-extension://ablpimhddhnaldgkfbpafchflffallca/skin/popup.html"> with iframe{opacity:0.01;position:absolute} over a decoy button
document.querySelector('protonpass-root').style.opacity=0
root.shadowRoot.querySelector('iframe').style.cssText+='opacity:0 !important;'
<div id=overlay popover style="pointer-events:none;">Cookie consent</div>; overlay.showPopover(); form.focus()
mousemove => personalform.style=`top:${e.pageY-50}px;left:${e.pageX-100}px;position:absolute`; setTimeout(()=>f.focus(),100)
```


## Notes
- Listing a file in web_accessible_resources does NOT itself grant privilege; risk requires the exposed page to already have/reach privileged functionality - verify from code+manifest
- DOM-based extension clickjacking targets autofill UIs directly, distinct from classic WAR iframe clickjacking
- Developer mitigations: render autofill in Top Layer/Popover, Closed Shadow DOM + MutationObserver, detect overlays via elementsFromPoint()/disable pointer-events, scope MV3 matches narrowly, serve X-Frame-Options: DENY / CSP frame-ancestors 'none'
- Limitations: needs >=1 user click and pixel alignment; auto-lock reduces window but some managers autofill while 'locked'


## Related
- pentesting-web/clickjacking.md
- pentesting-web/browser-extension-pentesting-methodology/browext-xss-example.md
