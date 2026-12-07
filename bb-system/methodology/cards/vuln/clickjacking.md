# Clickjacking

`pentesting-web/clickjacking.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/clickjacking.md)

> Tricking a user into clicking invisible/disguised framed UI (and modern variants: double-click UI redress, SVG-filter cross-origin iframe distortion, sandboxed Basic-Auth modals, extension autofill redress) to perform sensitive actions.

## Fire when you see (fingerprints)
- Sensitive page (settings, payment, OAuth consent, account deletion) framable: missing/weak X-Frame-Options and CSP frame-ancestors on the actual HTTP response
- X-Frame-Options only in <meta> (ignored) or only on main page not sub-routes/error pages
- X-Frame-Options: ALLOW-FROM / ALLOWALL / invalid value (treated as no header)
- Enforced CSP with permissive frame-ancestors * overriding XFO; frame-ancestors only in Report-Only
- Form fields prepopulatable via query/GET parameters
- Single-click sensitive actions (OAuth permission accept) -> DoubleClickjacking target
- Framable endpoint rendering secrets (tokens/reset codes/API keys)
- Password-manager / browser-extension autofill dropdowns injected into page


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* request a sensitive page WITH a valid session and read the REAL HTTP response headers (ignore `<meta>`) — an email-change / account-settings / checkout-payment / OAuth-consent / partner-payout page · *expect:* no effective framing policy — missing XFO AND no enforced `frame-ancestors`, or an `ALLOW-FROM`/`ALLOWALL`/typo value (= header absent) · *→* pass: P1 · fail: `DENY`/`SAMEORIGIN` or enforced `frame-ancestors 'self'` on every sensitive route → basic CJ absent (but P5 DoubleClickjacking still applies to 1-click OAuth).
- [P0.2] controlled attacker page + victim = operator's own 2nd session; proxy on; test in current Chrome AND Firefox — the browser render is the proof, not the header read. Operator fires each staged click manually.

**P1 · Surface mapping**
- [P1.1] sensitive single-/few-click actions as framing targets: email-change, profile-edit, checkout/payment, order-cancel, a privileged account-switch/payout, an OAuth consent accept, account deletion.
- [P1.2] header census — for EACH sensitive page + sub-route + error page, with valid session, record every `X-Frame-Options` occurrence and `frame-ancestors` in CSP and CSP-Report-Only, across the primary SPA origin / a secondary SSR origin / a separate staff portal; note any CDN-injected or CDN-altered headers.
- [P1.3] prepopulation surface: forms whose fields fill from query/GET params (e.g. an email-change form, or analytics-tag reflected params) so the victim only submits.
- [P1.4] framable-secret & auth-modal surface: pages rendering tokens/reset codes/API keys/an invoice-download → SVG-filter distortion candidates; a staff-portal `401 WWW-Authenticate` (HTTP Basic) host → sandboxed Basic-Auth-modal phishing candidate.

**P2 · Detection probes**
- [P2.1] *do:* apply the header-combination truth table (see card Bypasses) — `DENY`/`SAMEORIGIN` in any value blocks; all-invalid-only = no header; enforced `frame-ancestors` overrides XFO; permissive/wildcard-subdomain `frame-ancestors` or Report-Only-only = framable · *expect:* at least one sensitive route resolves to effectively-framable · *→* pass: P3 · fail: all routes block → stop basic CJ (jump to P5.1).
- [P2.2] *do:* re-request SPA shell, server-rendered sub-routes, legacy paths and error pages behind the same host · *expect:* a sensitive route MISSES the header its main page carries (per-response gap) · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* actually frame the candidate page from an attacker origin with the basic opacity overlay (see Payloads) in current Chrome AND Firefox · *expect:* the page renders inside the iframe and the decoy click reaches it — render is the proof · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* basic overlay → coerce ONE sensitive click on the own victim account (e.g. a settings toggle) · *expect:* observable state change on account B · *→* pass: P4.2. *floor:* own account only.
- [P4.2] *do:* prepopulate-then-submit — an email-change form pre-filled via query param, decoy submit · *expect:* victim account B's email set to attacker value · *→* pass: P5. *floor:* own accounts only — this is the ATO rung; never touch real users.
- [P4.3] *do:* drag&drop write — `ondragstart setData('text/plain','attacker@…')` dropped into a framed field where prepopulation is blocked (see Payloads) · *expect:* attacker text lands in the framed form · *→* pass: P5. *floor:* own account.

**P5 · Escalation & chaining**
- [P5.1] DoubleClickjacking on an OAuth consent accept (1-click) using the `mousedown→click` gap or the no-iframe popup `moveTo()` PoC (see Payloads) → permission/account grant; *pivot:* bypasses XFO/`frame-ancestors` entirely, so fire this EVEN IF P0 found headers present — it is the ceiling path on a hardened estate.
- [P5.2] XSS+Clickjacking: prepopulate a quote-breakout form (an HTML-sanitizer quote-gap) or an analytics-tag `@js:`-style eval param, trick submit → XSS executes in victim context → chain `xss-cross-site-scripting/` to ATO.
- [P5.3] SVG-filter distortion of a framed secret (reset code / API key / partner invoice) into a fake CAPTCHA whose `input pattern` enforces the real secret → victim transcribes it (see Payloads); or a sandboxed Basic-Auth modal on a staff-portal 401 for credential phishing. ceiling: secret capture / credential phish.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the per-route header census (baseline) + the framing PoC HTML + screen-recording of the coerced click landing the action on own account B (before/after state) + raw req/resp of the resulting state-change (program prefers video). Run the 8-gate. Severity = demonstrated ceiling: trivial-toggle CJ = Low/Med; CJ or DoubleCJ landing an email-change→ATO or an OAuth grant = High. Honest-severity: do NOT claim ATO unless the email-change→reset→login chain is actually completed.

**P7 · Write-back**
- record per-route framable/blocked verdict + which variant landed to this card's `## Live results` and engagement memory. A fully-headered estate is a first-class refute for basic CJ — but log DoubleClickjacking (header-agnostic) separately so it is not written off with it.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** two-part, replayed in current Chrome AND Firefox: (1) framability — the REAL HTTP response of the sensitive route (valid session, `<meta>` ignored) carries no effective policy (missing `X-Frame-Options` AND no enforced CSP `frame-ancestors`, or only `ALLOW-FROM`/`ALLOWALL`/typo = header absent / Report-Only-only / permissive-or-wildcard `frame-ancestors`); and (2) the page RENDERS inside an attacker-origin iframe and one scripted decoy click lands an observable before/after state change on the operator's OWN account B — the browser render is the proof, not the header read. DoubleClickjacking is header-agnostic: a 1-click action (OAuth consent) coerced via the `mousedown→click` gap confirms EVEN WHEN XFO/`frame-ancestors` are present.
- **Success shapes:** basic `opacity:0.1` overlay + decoy; prepopulate-then-submit (an email-change form filled via query param); Drag&Drop write (`ondragstart setData`) where prepopulation is blocked; DoubleClickjacking (iframe `mousedown→click` gap, or no-iframe popup `moveTo()`); SVG-filter distortion of a framed secret into a fake CAPTCHA (`input pattern` enforces the real secret; Safari → `feFlood`+`feColorMatrix`+`feComposite`); sandboxed-iframe Basic-Auth modal on the 401 host. Reject: `DENY`/`SAMEORIGIN`/enforced `frame-ancestors 'self'` on the real response of EVERY sensitive route = true negative for basic CJ (never for DoubleCJ).
- **Benign proof (floor):** own attacker page + own 2nd-session account B; prefer a reversible toggle; one coerced click; stop at the first observable state change. Do NOT claim ATO unless the email-change→reset→login chain is actually completed on B.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Low/Med — a trivial-toggle coerced click; High — CJ or DoubleCJ landing an email-change→ATO, an OAuth permission grant, or a framed-secret capture. Precondition = ≥1 victim click (+ pixel alignment for DoubleCJ), recorded separately.
- **Fallback:** clean deterministic oracle (framability header check + before/after state change on own account B, gated on the live browser render).

**Dedup:** mixed · the bare missing/weak `X-Frame-Options`/`frame-ancestors` posture collapses by root cause to one header-hardening finding + count; each distinct framable sensitive action actually landed (and each header-agnostic DoubleCJ target) stays per-input (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- For each sensitive page request WITH valid session, record every X-Frame-Options occurrence and frame-ancestors in CSP and CSP-Report-Only; ignore <meta>
- Apply header-combination rules (DENY/SAMEORIGIN in any value blocks; all-invalid = no header)
- Confirm by actually framing page from another origin in current Chrome & Firefox with basic payload - browser result is proof


## Exploitation
- Basic opacity:0.1 iframe + decoy 'Click me' div overlay
- Multistep payload (firstClick/secondClick divs)
- Prepopulate form via query params so victim only submits
- Drag&Drop to write attacker text into framed form (ondragstart setData)
- XSS+Clickjacking: prepopulate self-XSS form then trick submit -> executes XSS in victim context
- DoubleClickjacking: double-click, use mousedown->click gap to slip target control under pointer (bypasses XFO/frame-ancestors)
- Popup-based DoubleClickjacking (no iframe): same-origin popup moveTo() tracks cursor then redirect back to target
- SVG filter:url(#id) on cross-origin iframe -> feDisplacementMap/feComposite/feColorMatrix warp victim UI, distort secrets into CAPTCHA to coerce transcription, pixel-probe state machine reads UI state w/o JS
- Sandboxed iframe (allow-scripts, no allow-popups) navigated to 401 WWW-Authenticate -> browser Basic Auth modal for phishing
- Browser-extension DOM autofill clickjacking: occlude password-manager dropdown, coerce click to fill attacker inputs


## Escalation
- Single-click OAuth consent accept -> account/permission grant
- Distort framed secret into fake CAPTCHA -> victim transcribes token/reset code/API key into attacker input (pattern enforces real secret)
- Pixel-probe state machine gates overlay bitmaps -> walk victim through multi-step resets/approvals/destructive confirmations without touching DOM
- XSS-on-RP overlaying extension passkey dialog (Dashlane) -> UI-redress to account access


## Bypasses
- <meta> XFO/CSP ignored by browsers
- ALLOW-FROM/ALLOWALL/typo = header effectively absent
- frame-ancestors overrides XFO; permissive/wildcard-subdomain frame-ancestors defeats XFO: DENY
- Report-Only CSP blocks nothing and doesn't override XFO
- sandbox="allow-forms allow-scripts" without allow-top-navigation neutralizes frame-busting JS
- Sandbox popup restriction does not suppress browser Basic Auth modal
- Safari lacks feTile - use feFlood+feColorMatrix+feComposite spatial mattes


## Payloads
```
iframe{opacity:0.1;z-index:2}+div{z-index:1} with 'Click me' overlay
<iframe sandbox="allow-modals allow-popups allow-forms allow-same-origin allow-scripts" style="opacity:0.3" src=".../profile/"> + draggable div ondragstart setData('text/plain','attacker@gmail.com')
<iframe src="https://victim" style="filter:url(#captchaFilter)"> + <input pattern="^6c79...">
basic.src="https://httpbin.org/basic-auth/user/pass" inside sandbox="allow-scripts" iframe
frame-buster: if(top!==self){top.location=self.location}
defense: Content-Security-Policy: frame-ancestors 'self';
```


## Tools
- PortSwigger clickjacking docs/academy
- SVG filter primitives (feImage/feFlood/feOffset/feGaussianBlur/feDisplacementMap/feComposite/feColorMatrix/feTile/feMorphology/feTurbulence)


## Notes
- Mitigations that DON'T work: meta-tag policies, ALLOW-FROM, report-only CSP, per-page-only headers
- SVG-filter clickjacking (lyra.horse 2025) proves filter graph is Turing-complete (full adder) for reading UI state
- DoubleClickjacking PoC: paulosyibelo.com 2024; Dashlane passkey advisory Aug 2025


## Related
- iframe-traps.md
- browser-extension-pentesting-methodology/browext-clickjacking.md
- xss-cross-site-scripting/ (XSS+clickjacking)

