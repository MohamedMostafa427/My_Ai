# SVG Sanitizer Bypasses

`pentesting-web/xss-cross-site-scripting/svg-sanitizer-bypasses.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/svg-sanitizer-bypasses.md)

> Multiple families of SVG sanitizer bypass — namespace/element-name confusion, SMIL runtime mutation, browser-side XSLT via processing instruction or Link header, and Safari <use> same-origin import — that survive filtering and execute script when the SVG is viewed in a script-capable context.

## Fire when you see (fingerprints)
- App accepts SVG upload and serves/renders it in a script-capable context (direct navigation or embedded document, not plain <img>)
- Server-side SVG sanitizer / filter claims to strip scripts
- Uploaded file served from the same origin as the victim app
- Sanitizer uses a DOM parse + querySelectorAll filter (potential case/selector mismatch)
- Response headers (Content-Type: text/xml, Link:) partly attacker-controlled


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* the app accepts an SVG upload AND serves it same-origin in a script-capable context. *do:* upload a benign SVG via avatar/profile, a support attachment (support thread / contact form), or partner asset; open the stored file by DIRECT NAVIGATION (not `<img>`). *expect:* file served unchanged, same-origin, rendered as a document (script-capable). *→* pass: P1 · fail: served only as `<img>` / from a cross-origin CDN (a vendor/CDN host) / rewritten → class dead here (card Notes: `<img>` is not a valid test), stop.
- [P0.2] owned account; proxy on; for every probe diff the sanitizer OUTPUT (stored-served DOM) against the submitted input — not the input alone.

**P1 · Surface mapping** _(XSS lands in whatever origin serves the file — user-content subdomain vs www — which sets impact)_
- [P1.1] Avatar/profile-image upload (`avatar.jpg` present in target tree) — prime sink if it accepts `image/svg+xml` and serves navigably.
- [P1.2] Support attachment via a support thread / contact form — file served back to staff (a staff/admin portal) or to the customer.
- [P1.3] Partner/affiliate asset/logo upload — served on partner pages.

**P2 · Detection probes** _(test sanitizer OUTPUT in the real browser; goal alert(document.domain))_
- [P2.1] *do:* namespace confusion — XHTML-namespaced `<frame src=javascript:>` inside SVG (Payloads). *expect:* a filter treating every descendant as SVG lets the HTML frame + js: survive; executes on navigation. *→* pass: P3 · fail: stripped → next.
- [P2.2] *do:* element-name case mismatch — `<foreignobject><img onerror>` (Payloads). *expect:* lowercase `querySelectorAll('foreignobject')` misses `foreignObject`; handler preserved. *→* pass: P3 · fail: next.
- [P2.3] *do:* SMIL link mutation — `<animate attributeName=href values="JavaScript:alert(1)">` (Payloads); Safari-only `<animateTransform … fill=freeze>` variant. *expect:* parent `<a>` href mutated to javascript: after a static-link check. *→* pass: P3 (needs a click; Safari variant needs a CSP permitting js: URLs — Notes) · fail: next.
- [P2.4] *do:* browser XSLT via retained `<?xml-stylesheet?>` PI with `data:text/xsl;base64,…` (Payloads; stylesheet uses `x:element`+`concat('scr','ipt')`). *expect:* XSLT builds a script element and runs. *→* pass: P3 · fail: next. Severity caveat: Chromium 158 default-off — only still-supporting builds (Notes).
- [P2.5] *trigger:* response headers partly attacker-controlled (Content-Type text/xml, Link). *do:* Firefox `Link: <data:…XSLT>; rel=stylesheet; type=text/xsl` (Payloads); OR Safari same-origin import `<use href="/path/test.gif#x">` + GIF carrying `<image onerror>` (Payloads). *expect:* per-browser execution. *→* pass: P3. Caveat: Firefox 161 drops Link-header XSLT.

**P3 · Confirmation**
- [P3.1] *do:* for the family that fired, reload the served file by direct navigation in the matching browser; confirm `alert(document.domain)` shows the VICTIM origin (not about:blank/data:), reproducibly. *expect:* popup domain = app origin. *→* pass: P4. Floor: benign alert only.

**P4 · Exploitation ladder**
- [P4.1] *do:* swap alert → a benign same-origin read in the victim origin (e.g. presence of your own CSRF token (`<csrf-token>`), or a non-sensitive DOM node). *expect:* script runs with victim-origin privileges = stored XSS. *→* P5. Floor: own session; no other-user data; benign proof.

**P5 · Escalation & chaining**
- [P5.1] *do:* ride the stored XSS by serving origin — the app/customer origin → use the CSRF token (`<csrf-token>`, read-from-GET) to perform one authed action; a staff/admin-portal viewer → customer→staff crossing (a known staff-directory leak on that portal). *expect:* a named chain + pivot (the origin that serves the SVG). *→* ceiling = stored XSS → ATO/privileged-action as demonstrated. Floor: own accounts; stop at proof; chain → file-upload / XSS cards (Related).

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: submitted SVG + sanitizer OUTPUT bytes + the changed element + before/after DOM diff + direct-navigation screenshot of `alert(document.domain)` + browser/version (per-browser families) + served URL & content-type; video PoC. 8-gate; severity = demonstrated (stored XSS ceiling; downgrade when Safari-only + interaction + CSP-dependent, or a to-be-removed XSLT build — Notes).

**P7 · Write-back**
- Record confirmed / refuted (per family AND per browser/build) / blocked-by-control (current default DOMPurify strips it; served as `<img>` only) + evidence ref to this card's `## Live results` + memory. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a headless browser DIRECT-NAVIGATES (or embeds as a document — NOT `<img>`) the SANITIZER-OUTPUT file as served same-origin, and a benign DOM marker EXECUTES in the victim origin (sentinel `window.__x` set / `console.log` observed) — not that the markup merely survived in the stored bytes — reproducibly, in the browser/build the family needs; confirm the marker runs on the VICTIM app origin (not `about:blank`/`data:`). Diff the served DOM against the submitted input, never the input alone.
- **Success shapes (per family × per browser):** namespace confusion — XHTML-namespaced `<frame src=javascript:>` / `<iframe srcdoc>` survives a filter treating all descendants as SVG; element-name case mismatch — lowercase `querySelectorAll('foreignobject')` misses `foreignObject` → `<img onerror>` preserved; SMIL link mutation — `<animate attributeName=href values="JavaScript:…">` rewrites the parent `<a>` href (needs a click), Safari `<animateTransform attributeName=href type=invalid … fill=freeze>` (needs interaction + a CSP permitting `javascript:` URLs); browser XSLT via retained `<?xml-stylesheet?>` PI (`data:text/xsl;base64,` + `x:element`/`concat('scr','ipt')`) — only still-supporting builds (Chromium default-off v158); Firefox `Link: <data:…>; rel=stylesheet; type=text/xsl` XSLT (needs response-header control; dropped Firefox 161); Safari `<use href="/path/test.gif#x">` same-origin import of `<image … onerror>` markup. A family that no-fires in a browser that removed/never had it is a TRUE NEGATIVE for that build — not a missing shape.
- **Benign proof (floor):** benign DOM marker only, never `alert()`/`confirm()`/`prompt()`; your own uploaded file + own account; the ride-along proof reads only your own non-sensitive same-origin DOM node / own CSRF token, then STOP.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: stored XSS executing on the app/customer origin = High; a stored XSS in a staff/admin-panel viewer crossing to a privileged principal, or riding the own-session CSRF token into an authed action = Critical. Score the rung PROVEN — downgrade when Safari-only + interaction + CSP-dependent, or an XSLT build slated for removal. Precondition = SVG upload accepted + served same-origin in a script-capable context (not `<img>`/cross-origin CDN) + the per-family browser/CSP requirement — recorded separately.
- **Fallback:** clean deterministic oracle (DOM marker executes on direct navigation of the served output, in the matching browser).

**Dedup:** per-input · key = {each upload sink (host + route-template + the SERVING origin) × the sanitizer-bypass family (namespace / case-mismatch / SMIL / PI-XSLT / Link-XSLT / `<use>`-import)} — each distinct sink+family is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Compare the sanitizer's OUTPUT against the browser DOM, not just the submitted input
- Confirm the referenced/uploaded file is served from the same origin and unchanged
- Load the SVG via direct navigation or embedded document (script-capable), not as an <img>
- Test each family's payload and observe alert(document.domain) in the real browser (per-browser: Safari-specific for SMIL animateTransform and <use> import variants)


## Exploitation
- Namespace confusion: SVG child declares XHTML namespace so an HTML <frame src=javascript:> (or <iframe srcdoc>) survives a filter that treats all descendants as SVG
- Element-name case mismatch: sanitizer calls querySelectorAll('foreignobject') but browser name is foreignObject -> embedded <img onerror> preserved
- SMIL link mutation: <animate attributeName=href values="JavaScript:alert(1)"> changes parent <a> href to javascript: at runtime after a static-link check; Safari also accepts <animateTransform attributeName=href type=invalid> with fill=freeze
- Browser XSLT via PI: retained <?xml-stylesheet?> with href=data:text/xsl;base64,... XSLT template matching / builds a script element via x:element + concat('scr','ipt')
- Firefox XSLT via Link header: Content-Type text/xml + Link: <data:application/xml,XSLT>; rel=stylesheet; type=text/xsl, stylesheet document()s a second data: URL with <img onerror> into an SVG <foreignObject>
- Safari <use> same-origin import: <use href="/svg/test.gif#x"> imports SVG markup (with <image href=1 onerror>) from an attacker-controlled same-origin image filename+fragment


## Escalation
- benign alert(1)/alert(document.domain) -> stored XSS in victim context on same origin


## Bypasses
- Filter treats every SVG descendant as SVG -> HTML frame/iframe via XHTML namespace survives
- Lowercase querySelectorAll('foreignobject') misses foreignObject
- Static/whole-string href check passed by benign first values entry, then SMIL fill=freeze leaves javascript: URL active
- x:element + concat('scr','ipt') avoids a literal <script> tag in the XSLT stylesheet
- Retained <?xml-stylesheet?> PI / retained Link header carries data: XSL rather than a hosted stylesheet


## Payloads
```
<svg xmlns=...><frame xmlns="http://www.w3.org/1999/xhtml" src="javascript:alert(document.domain)"/></svg>
<svg xmlns=...><foreignobject><img src=x onerror=alert(1)></foreignobject></svg>
<svg xmlns=...><a><animate attributeName="href" values="JavaScript:alert(1)"/><text>XSS</text></a></svg>
<animateTransform attributeName="href" type="invalid" values="XXX;javascript:alert(1)//" begin=0s dur=0.1s fill="freeze"/> (Safari)
<?xml-stylesheet type="text/xsl" href="data:text/xsl;base64,BASE64_OF_STYLESHEET"?> before <svg/>; stylesheet uses x:element name={concat('scr','ipt')}
Link: <data:application/xml,URL_ENCODED_XSLT>; rel="stylesheet"; type="text/xsl" (Firefox)
<svg xmlns=...><use href="/svg/test.gif#x"/></svg> + GIF carrying <g id=x><image href=1 onerror=alert(1)/></g> (Safari)
```


## Tools
- Browser DevTools (DOM comparison)
- Hackvertor (encode(url) for nested data: URL encoding)
- DOMPurify (as sanitizer under test)


## Notes
- Browser XSLT is being removed: Chromium plans default-off in v158 (origin trial/enterprise exceptions); Firefox 161 drops XSLT from Link header — those variants apply only to still-supporting builds
- SMIL animateTransform and <use>-import variants are Safari-specific and need user interaction + a CSP permitting javascript: URLs; not claims against current default DOMPurify
- Loading an SVG as <img> is NOT a valid test — needs a script-capable viewing context


## Related
- file-upload workflow (../file-upload/)
- xslt-server-side-injection (server-side XSLT, distinct from browser-side)
- basic SVG upload examples (#xss-uploading-files-svg)
