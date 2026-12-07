# Browser Extension XSS Example

`pentesting-web/browser-extension-pentesting-methodology/browext-xss-example.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/browser-extension-pentesting-methodology/browext-xss-example.md)

> Web-accessible extension HTML pages that build DOM from URL params/storage (plus permissive web_accessible_resources and frameable pages) yield XSS/HTML-injection and clickjacking, but real impact depends on classifying the exact execution context and effective MV2/MV3 CSP.

## Fire when you see (fingerprints)
- Extension declares web_accessible_resources listing an HTML page (e.g. message.html, html/bookmarks.html)
- Content script builds chrome.runtime.getURL(page)+"?content="+... iframe src from storage/URL params
- Extension HTML reads URLSearchParams / location.search|hash and sinks into innerHTML / jQuery .html() / document.write / .append()
- Manifest content_security_policy permitting 'unsafe-eval' or 'unsafe-inline' (historical MV2)
- manifest sandbox.pages entry (sandbox CSP allows inline script + eval but opaque origin)
- externally_connectable / runtime message handlers; use_dynamic_url set on a resource


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm an IG-owned extension exists AND declares `web_accessible_resources` listing an HTML page (or a content script that builds a `chrome.runtime.getURL(page)+"?..."` iframe) — `jq '{manifest_version,content_security_policy,sandbox,web_accessible_resources,externally_connectable}' manifest.json`. *expect:* ≥1 WAR HTML page or getURL-iframe sink. *→* pass: P1 · fail: no IG extension / no WAR HTML page → class not present, stop (first-class refutation).
- [P0.2] load unpacked; note the extension ID; proxy on; DevTools open on the WAR page to watch CSP violations; controlled attacker page ready to host the embedding iframe.

**P1 · Surface mapping**
- [P1.1] Source→sink chains — `rg -n --glob '*.{js,html}' 'URLSearchParams|location\.(search|hash)|innerHTML|outerHTML|insertAdjacentHTML|\.html\(|document\.write|eval\(|new Function'`; record each `source → (decode/sanitize?) → sink`.
- [P1.2] Reachability class per sink — WAR page (`web_accessible_resources[].matches`/`resources`, `use_dynamic_url`) vs content-script-built iframe vs `sandbox.pages`.
- [P1.3] Effective CSP per context — manifest `content_security_policy` (MV3 extension_pages vs sandbox) deciding exec-vs-inject.

**P2 · Detection probes**
- [P2.1] *trigger:* WAR HTML page reads `?content=`/hash into a DOM sink. *do:* navigate the WAR page with the HTML-interpretation marker (`<b id=xss-probe>` + `chrome-extension://<id>/message.html?content=` from Payloads). *expect:* marker parsed as HTML (element present in DOM). *→* pass: P3 · fail: text-encoded → not injectable, next.
- [P2.2] *trigger:* content script builds iframe `src=getURL(page)+"?content="+...` from page-controlled data. *do:* from a controlled embedding page, rewrite the iframe src (iframe-src-rewrite primitive in Payloads). *expect:* attacker markup lands inside the extension-origin page. *→* pass: P3 · fail: src not page-influenced, next.
- [P2.3] *trigger:* frameable WAR page with privileged UI (e.g., bookmarks.html Add button). *do:* frame it cross-origin, check `frame-ancestors`/XFO. *expect:* page frames (no frame-ancestors) → clickjacking-able. *→* pass: P3 · fail: framing blocked, next.

**P3 · Confirmation**
- [P3.1] *do:* marker confirmed (P2.1/2.2) → swap to the context-appropriate execution probe (`<img src=invalid onerror=...>` in Payloads); watch DevTools. *expect:* script executes = XSS; markup inserts but exec blocked = HTML-injection only (CSP held — report as injection, NOT XSS). *→* pass: P4 (classify which).
- [P3.2] *do:* classify the execution context exactly — host-page main-world (content-script sink) vs extension-origin page (APIs available) vs `sandbox.pages` (opaque origin, no APIs). *expect:* one unambiguous context label driving impact. *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *exec-in-context:* fire the benign `alert`/`console` marker proving code runs in the classified context. *floor:* benign marker only, your own profile.
- [P4.2] *reach privileged APIs:* from an extension-origin exec, enumerate APIs in that context and call ONE benign privileged op (e.g., read your own extension `storage`); if the sink is host-page main-world, show it reads page DOM (NOT the isolated world) and record the weaker ceiling honestly. *floor:* one benign op, no data exfil.

**P5 · Escalation & chaining**
- [P5.1] *bridge pivot:* trace `runtime.sendMessage`/`connect`/`postMessage` consumers reachable from the exec context; if a privileged background handler trusts the message, chain WAR-XSS → background privileged action (→ `browser-extension-pentesting-methodology`). Sandbox-page XSS escalates ONLY if a non-sandboxed parent trusts sandbox `postMessage` without `event.source===frame.contentWindow` + a strict command schema (origin-string allowlist is useless for an opaque origin).
- [P5.2] *clickjacking chain:* overlay the frameable WAR page (P2.3) with decoy UI to force the victim to trigger a stored-payload action (Steam-Inventory-Helper shape) → UXSS/privileged action. *floor:* demonstrate on your own browser only.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the exact source→sink code excerpt + marker-parsed screenshot + exec-vs-blocked DevTools (alert or CSP violation) + context classification + `frame-ancestors` check + raw payload URL. Run the 8-gate; severity = demonstrated ceiling (extension-origin exec reaching privileged APIs = High; host-page-main-world or HTML-injection-only = Medium/Low).

**P7 · Write-back**
- record confirmed / refuted (e.g., "CSP blocked exec — HTML-injection only") / blocked-by-control + evidence ref to this card's `## Live results` + engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a headless browser loads the classified sink and a benign DOM marker EXECUTES in that context (sentinel `window.__x=1` set, or `console.log` observed) — not that the payload merely appears in the page HTML. Gated: first prove HTML interpretation with the non-script marker, then fire the context-appropriate exec probe; markup-inserted-but-exec-blocked (CSP held) is a true negative for XSS → report HTML-injection only.
- **Success shapes:** reachability — direct-navigated WAR page `chrome-extension://<id>/message.html?content=` vs content-script-built iframe `src=getURL(page)+"?content="+…` rewritten from the embedding page vs `sandbox.pages`; marker `<b id=xss-probe>` parsed (element in DOM) → exec probe `<img src=invalid onerror=window.__x=1>` fires the sentinel in the classified context: host-page main-world (content-script sink — gains the page world, NOT the isolated world), extension-origin page (origin + APIs), or `sandbox.pages` (script runs but opaque origin, no extension APIs — contained). Note `'unsafe-eval'` does NOT authorize the inline `onerror` (needs `'unsafe-inline'`/hash/nonce) and ordinary MV3 pages cannot relax `script-src` → exec-blocked there is a real negative, not a missed shape.
- **Benign proof (floor):** DOM marker (`window.__x`/`console.log`) only, never `alert/confirm/prompt`; own profile + own embedding page; at most one benign privileged op (read your own extension `storage`) for the extension-origin ceiling.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — exec in an extension-origin page reaching privileged APIs (or a chain to a background privileged action); Medium/Low — host-page-main-world exec or HTML-injection-only (CSP held). Precondition = victim loads the attacker embedding page / crafted URL, recorded separately.
- **Fallback:** clean deterministic oracle (headless marker execution in the classified context).

**Dedup:** per-input · key = extension-id + the WAR page / sink (the source→sink chain: source param + the DOM sink) — each sink is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- jq '{manifest_version, content_security_policy, sandbox, web_accessible_resources, externally_connectable, permissions, host_permissions}' manifest.json
- rg -n --glob '*.{js,html}' 'URLSearchParams|location\.(search|hash)|innerHTML|outerHTML|insertAdjacentHTML|\.html\(|document\.write|eval\(|new Function|set(Time|Inter)val|executeScript|postMessage|onMessage'
- Map the exact source->sink chain (e.g. location.search -> URLSearchParams -> .html()) noting any decode/sanitize between
- Check web_accessible_resources[].matches / extension_ids, not just path; if use_dynamic_url get runtime URL from extension
- Start with non-script marker <b id=xss-probe>probe</b> to prove HTML interpretation, then context-appropriate execution probe; inspect DevTools for CSP violations


## Exploitation
- Content-script iframe sink: embedding page can read the iframe's src (not the cross-origin doc), rewrite it to the extension URL with attacker content param, injecting markup into the extension page
- Direct navigation reachability test: create iframe to chrome-extension://<id>/message.html?content=<payload>
- DOM-based XSS: input value concatenated into HTML string then jQuery .append()/.html() (historical globalEval()/eval() path in specific MV2+jQuery combos)
- Clickjacking escalation: frameable web-accessible page (bookmarks.html) overlaid with decoy UI to force victim interaction with the extension page (e.g. trigger Add button to execute stored payload)


## Escalation
- After code execution, enumerate APIs available in THAT context and trace runtime.sendMessage / runtime.connect / postMessage consumers - impact = reachable privileged operations, not the origin alone
- Sandbox page XSS -> escalate only if privileged non-sandboxed parent trusts sandbox postMessage (require strict command schema + event.source === sandboxFrame.contentWindow; origin-string allowlist useless for opaque origin)
- UXSS / clickjacking chain (Steam Inventory Helper historical case)


## Bypasses
- 'unsafe-eval' does NOT authorize inline event handlers (onerror) - that needs 'unsafe-inline' or hash/nonce; ordinary MV3 pages cannot relax script-src to unsafe-eval/unsafe-inline
- Sandbox CSP is the exception: default policy permits inline script and eval(), but page runs in unique origin without extension APIs (contains the XSS)
- If markup inserts but all execution blocked by CSP, report HTML injection NOT XSS; look for privileged event handlers, attacker navigation, DOM clobbering, or message bridge instead


## Payloads
```
<img src='invalid' onerror='alert("XSS")'>
chrome-extension://abcdefghijklmnopabcdefghijklmnop/message.html?content=<encoded <img onerror>>
<b id=xss-probe>probe</b> (HTML-interpretation marker)
iframe src rewrite: baseURL+"?content="+encodeURIComponent(xssPayload)
```


## Tools
- jq (manifest triage)
- rg/ripgrep (source-to-sink grep)
- Chrome DevTools (CSP violation inspection)


## Notes
- Execution-context taxonomy is the key judgment: host-page-DOM-via-content-script (gains page main world, not content-script isolated world), ordinary extension page (extension origin + APIs), MV2 background page, MV3 service worker (no DOM -> message/API review), sandbox.pages (script allowed but opaque origin, no extension APIs)
- Do not assume a specific historical MV2/jQuery exploit chain generalizes - verify bundled jQuery impl and effective CSP
- Remediation: expose only needed resources/origins, build untrusted text with textContent/.text(), validate redirect schemes, keep strict CSP, avoid privileged UI in frameable web-accessible pages


## Related
- browser-extension-pentesting-methodology (parent)
- Chrome web-accessible-resources / sandbox docs
