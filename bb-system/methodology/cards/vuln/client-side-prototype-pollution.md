# Client-Side Prototype Pollution

`pentesting-web/deserialization/nodejs-proto-prototype-pollution/client-side-prototype-pollution.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/nodejs-proto-prototype-pollution/client-side-prototype-pollution.md)

> Attacker pollutes Object.prototype via a client-side source (hash/query/JSON/postMessage/form serializer) so inherited properties reach a script gadget sink, yielding DOM XSS, cookie/URL manipulation, or request tampering.

## Fire when you see (fingerprints)
- URL params of the form constructor[prototype][x]=y or __proto__[x]=y reflected into page behaviour
- JS that merges query strings / location.hash / form data / web messages into objects (deep-merge, $.extend, lodash _.merge, form-to-object helpers)
- decodeURIComponent / location.search / location.hash / postMessage handlers present in bundle
- large third-party bundles: Google Analytics, Google Tag Manager, Adobe DTM, Meta fbevents.js, Vue, jQuery, Mithril, Closure library
- client-side sanitizers reachable by config object: sanitize-html, DOMPurify, Closure HtmlSanitizer
- code creating empty objects/arrays then reading obj[key]/arr[0]; option objects passed to fetch()/Object.defineProperty


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* JS that merges a client-controlled source (query/hash/JSON/postMessage/form) into an object. *do:* grep the primary + secondary origins + third-party analytics/GTM bundles for `__proto__`, `constructor`, `[prototype]`, `merge`/`extend`/`deepAssign`, `location.hash`, `decodeURIComponent`, `postMessage`. *expect:* at least one merge/parse routine reachable from an attacker source · *→* pass: P1 · fail: no client-side merge sink → class not present here, stop.
- [P0.2] Controlled victim browser profile; Burp + DOM Invader on; proxy on; baseline the candidate page with a clean marker param. Floor note: if the CDN cache key strips the query string → run each probe on a *distinct locale path* (`/en/`, `/fr/`) so cache entries don't collapse.

**P1 · Surface mapping**
- [P1.1] the primary origin (a compiled SPA, e.g. Vue): query/hash params reflected into page behaviour; map any param feeding a config/option object.
- [P1.2] a secondary SSR origin: separate bundle set — map hash/query merge **and** SSR state-hydration globals (e.g. `__NUXT__`/`__NEXT_DATA__`) as a distinct source shape.
- [P1.3] Third-party tags in victim context: GTM, a third-party analytics tag, Meta fbevents.js, New Relic — each a gadget-corpus candidate (fbevents→`document.cookie`; Vue gadget CVE-2024-6783). Compare loaded lib versions to the BlackFan corpus before reversing minified code.
- [P1.4] Sinks/sanitizers: the app's HTML sanitizer (e.g. escapes `&<>` not quotes) / DOMPurify / sanitize-html config objects; on-target eval & script-loader sinks (e.g. a reflected analytics-tag `@js:`-style eval, setTimeout, dynamic `script.src`, fetch option objects).

**P2 · Detection probes**
- [P2.1] *do:* run ppfuzz/ppmap/proto-find over the primary + secondary origin sources, or DOM Invader auto-scan (query/hash/JSON/web-message). *expect:* tool reports `Object.prototype` polluted + a gadget reached · *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* manual canary `constructor[prototype][pp_canary]=reserved` (distinct locale path), then console `({}).pp_canary`. *expect:* returns `"reserved"` = prototype polluted · *→* pass: P3 · fail: retry `__proto__[pp_canary]=reserved` and JSON-body `{"__proto__":{"pp_canary":"reserved"}}`.
- [P2.3] *do:* instrument `Object.defineProperty(Object.prototype,'gadget',{get(){console.trace()}})`, refresh with payload, read the earliest *library-file* frame in the Call Stack. *expect:* a library frame reads the inherited prop = root-cause pollution point + live gadget · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* deterministic baseline vs one-changed-variable — load page WITHOUT the polluting param (confirm `({}).pp_canary===undefined`), then WITH it. *expect:* property appears only with the payload AND a real sink consumes it (not just the global) · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* pollute a prop feeding an innerHTML/srcdoc/createElement/`script.src` gadget → DOM XSS. *expect:* benign `alert(document.domain)`/callback in victim context. Floor: benign callback only, then stop · *→* pass: P5.
- [P4.2] *do:* non-XSS gadget — pollute a fetch option (`Object.prototype.body`/headers/credentials, see Payloads) or a value reaching `document.cookie` (fbevents) / a redirect URL. *expect:* app's own fetch carries injected data, or cookie/redirect controlled = turns "no-impact" pollution into end-to-end.
- [P4.3] *do:* poison a sanitizer config/allow-list (the app's HTML sanitizer/DOMPurify/sanitize-html; Closure `* ONERROR`/`* SRC` in Payloads). *expect:* previously-stripped markup survives → XSS even though HTML is "sanitized". Floor: benign marker tag.

**P5 · Escalation & chaining**
- [P5.1] Ride to ceiling: DOM XSS → full client-side compromise in victim context; or cookie/URL manipulation (fbevents→cookie, Vue CVE-2024-6783) as the honest ceiling when no innerHTML sink exists. Severity = what the gadget actually reaches.
- [P5.2] Chains (Related): (a) → **CSTI** — if a full Vue build / `Vue.compile` is present, pollute `Object.prototype.staticClass`/`staticStyle` then trigger template compile → JS exec (see client-side-template-injection-csti card); (b) → an on-target `@js:`-style analytics-tag eval / script loader if a polluted string flows in. Pivot: compiler or eval-sink reachable. Remove the polluted prop between tests to avoid breaking unrelated components.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: clean baseline (prop undefined) + polluted request (single changed param) + before/after DOM with the sink firing + raw req/resp + console/HAR screenshot of `({}).x` and the gadget. Reproduce on the controlled victim profile. Run the 8-gate; severity = demonstrated ceiling (DOM XSS vs cookie-write vs pure pollution), not imagined.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory. Refutations are first-class (e.g. "pollution lands on the primary origin but no reachable gadget in the compiled SPA build — refuted 2026-xx").


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** two stages in a controlled victim profile: (1) pollution proven — on a clean baseline `({}).pp_canary===undefined`, then WITH the payload `({}).pp_canary` returns the planted value (`constructor[prototype][pp_canary]=reserved`, `__proto__[…]`, or JSON `{"__proto__":{…}}`); AND (2) a real gadget CONSUMES the inherited prop with an observable effect — for the XSS path a benign DOM marker EXECUTES in victim context (sentinel `window.__x=1`/`console.log` via an `innerHTML`/`srcdoc`/`createElement`/`script.src` gadget), not that it merely appears in HTML. Pollution that lands with NO reachable gadget = true negative (first-class refute), not a finding.
- **Success shapes:** DOM-XSS gadget (innerHTML/srcdoc/createElement/`script.src`); equally-deterministic non-XSS gadgets — `fetch(url,{method})` inheriting polluted `body`/`headers`/`mode`/`credentials` (the app's OWN request carries injected data), a value reaching `document.cookie` (fbevents.js) or a redirect/URL, `localStorage.foo` prototype-chain read; sanitizer-config poisoning (the app's HTML sanitizer/`sanitize-html`/DOMPurify/Closure `* ONERROR`/`* SRC`) so previously-stripped markup survives then executes. Compare the loaded lib version to the BlackFan corpus; set the prop on a distinct locale path (`/en/`,`/fr/`) since the CDN may strip the query from the cache key.
- **Benign proof (floor):** DOM marker (`window.__x`/`console.log`) only, never `alert/confirm/prompt`; for a non-XSS gadget, one observable controlled value (own cookie, or the app's own fetch body) read back once; remove the polluted prop between tests so unrelated components don't break; own profile only.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — DOM XSS executing in victim context (full client-side compromise / chain to ATO); Medium — a cookie/URL/request-tampering gadget with no innerHTML sink (the honest ceiling, e.g. Vue CVE-2024-6783); never bare no-gadget pollution.
- **Fallback:** clean deterministic oracle (baseline-undefined → polluted `({}).x` + the gadget's observable effect).

**Dedup:** per-input · key = the pollution source (parser/merge routine) + the gadget sink it reaches — each source→gadget chain is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Run automated scanners: ppfuzz, ppmap, proto-find; browser extension PPScan auto-scans visited pages
- Use Burp DOM Invader to test query/hash/JSON/web-message sources and auto-scan for gadgets
- Instrument Object.prototype with a getter (Object.defineProperty(Object.prototype,'gadget',{get(){console.trace()}})) to see where a property is read
- Root-cause a pollution: set breakpoint on first JS line, refresh with payload (e.g. constructor[prototype][ppmap]=reserved), then run debugAccess() to break on get/set of the polluted prop and read the Call Stack
- In Call Stack prefer the earliest stack attached to a library file as the root-cause pollution point
- Manually grep source for srcdoc/innerHTML/iframe/createElement and for cookie/URL/setTimeout/eval/script-loader sinks


## Exploitation
- Pollute Object.prototype via vulnerable merge/parse source, then pivot to a script gadget that reads the inherited property
- DOM XSS gadgets: innerHTML/srcdoc/createElement/script.src sinks consuming inherited props
- Browser-API gadgets: fetch(url,{method}) inherits polluted body/headers/mode/credentials; Object.defineProperty descriptor abuse when value/get/set/configurable omitted
- Storage gadget: localStorage.foo follows prototype chain (getItem does not)
- Library-method gadgets accepting object args iterating attacker keys: jQuery.attr({...}), $.get, $.getScript, event helpers, analytics/tag-manager config objects, sanitizer allow-lists
- Non-XSS impact (GaLA/Follow-My-Flow): write document.cookie, build redirect/URL values, feed inherited values into setTimeout/eval/dynamic script loaders
- HTML sanitizer bypass by polluting sanitizer config/allow-list (sanitize-html, DOMPurify, Closure)


## Escalation
- DOM XSS → full client-side compromise in victim context
- Cookie manipulation and URL/redirect manipulation (e.g. Meta fbevents.js gadget reaching document.cookie; Vue gadget CVE-2024-6783)
- Turn previously 'no-impact' pollution into end-to-end exploit by inspecting cookie/URL/eval sinks, not just innerHTML


## Bypasses
- Sanitizer allow-list / config poisoning to defeat sanitize-html, DOMPurify, Closure HtmlSanitizer even when HTML is sanitized
- Truthiness/type-only checks (if(obj.html), typeof arr[0]==='string') that don't verify own-property


## Payloads
```
constructor[prototype][ppmap]=reserved
__proto__[x]=y
Object.prototype.body = "name=<img src=x onerror=alert(1)>"; fetch("/endpoint",{method:"POST"})
Object.prototype.value='<img src=x onerror=alert(1)>' then Object.defineProperty(victim,'html',{configurable:false,writable:false})
Object.prototype["* ONERROR"]=1; Object.prototype["* SRC"]=1  (Closure sanitizer bypass)
```


## Tools
- ppfuzz
- ppmap
- proto-find
- PPScan (browser extension)
- Burp DOM Invader
- BlackFan/client-side-prototype-pollution gadget corpus
- GaLA (Follow My Flow research framework)


## Notes
- Gadget = code abused once pollution exists; impact is NOT limited to DOM XSS (also cookie/URL manipulation)
- Compare loaded library version against BlackFan corpus before reversing minified code
- GaLA found 133 zero-day gadgets across 1M sites and weaponized 23 'no-impact' sites
- PortSwigger XSS cheat-sheet #prototype-pollution is a payload reference


## Diagrams to review (not in text)
- `https://miro.medium.com/max/1400/1*S8NBOl1a7f1zhJxlh-6g4w.jpeg` — DevTools Call Stack view during root-cause hunt: look for which stack frames attach to library files (right side) vs application code; pick the earliest library stack as root cause
  https://miro.medium.com/max/1400/1*S8NBOl1a7f1zhJxlh-6g4w.jpeg
- `../../../images/image (1140).png` — sanitize-html prototype pollution bypass payload - exact payload string to pollute the sanitizer config/allow-list
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1140).png
- `../../../images/image (1141).png` — DOMPurify prototype pollution bypass payload - exact payload to defeat DOMPurify via PP
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1141).png


## Related
- pentesting-web/xss-cross-site-scripting/dom-invader.md
- nodejs server-side prototype pollution
- HTML sanitizer bypass (DOMPurify, sanitize-html)
