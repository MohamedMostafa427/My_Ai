# Misc JS Tricks for XSS/WAF Bypass & Sandbox Escape

`pentesting-web/xss-cross-site-scripting/other-js-tricks.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/other-js-tricks.md)

> A grab-bag of JavaScript tradecraft: brute-forcing valid comment/newline/whitespace/string/URL/protocol characters for WAF and filter bypass, recovering the window object in sandboxes, leaking function source, and automated payload testing.

## Fire when you see (fingerprints)
- Reflected/DOM XSS sink where a filter or WAF strips specific chars
- javascript: URI handling (anchor.href / protocol parsing)
- DOM sink that parses URLs or HTML comments
- JS sandbox where window/eval/alert are not directly reachable
- Exposed .map source map files (sourceMappingURL)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm one trigger is real — (a) a reflected/DOM sink where injection reflects but a filter/WAF strips specific chars, (b) a JS sandbox where `window`/`eval`/`alert` aren't directly reachable, or (c) an exposed `.map` (`sourceMappingURL=` in a bundle). *expect:* blocked-but-reflected payload / live sandbox eval context / 200 on a `.map`. *→* pass: P1 · fail: no bypass surface — this card is an overlay on an existing XSS/sandbox finding, not a standalone class, stop.
- [P0.2] controlled accounts; proxy on; capture the exact block (which char/token trips the filter/WAF) or the sandbox entry object.

**P1 · Surface mapping**
- [P1.1] Pin the exact blocked position/context — HTML comment, newline break-out, function-call whitespace, string delimiter, URL / `javascript:` protocol parse, or HTML-comment-close; each needs a different char set. One line per context.
- [P1.2] (.map track) List reachable `.map` files from every `sourceMappingURL=` in the JS bundles.

**P2 · Detection probes**
- [P2.1] *do:* run the `eval()`/`String.fromCodePoint` brute loop (ref Detection) for the blocked position in the target's REAL JS engine. *expect:* a set of codepoints that parse with no SyntaxError where the literal char is filtered (e.g. alt whitespace 160 / 8192–8202, newline 0x2028 / 0x2029, `javascript:` seps 9/10/13/58). *→* pass: P3 · fail: position not bypassable, try next context.
- [P2.2] *do:* (sandbox) probe window-reach — `globalThis`/`parent`/`self`/`top`/`frames`/`document.defaultView`/`event.composedPath().pop()`/`Error.prepareStackTrace…getThis()` (ref Escalation). *expect:* one resolves to a live window/doc ref. *→* pass: P3 · fail: sandbox holds.
- [P2.3] *do:* (.map) fetch + run through `shuji`. *expect:* original sources recovered — read for secrets/endpoints/filter logic. *→* pass: P5 (feeds other classes).

**P3 · Confirmation**
- [P3.1] *do:* rebuild the blocked payload substituting the enumerated alt chars (alt whitespace/newline; surrogate pair to smuggle past byte-level WAF sigs) and fire once; compare against the same payload with the literal char. *expect:* the bypass variant parses + executes where the literal is still blocked — deterministic. *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* land a benign proof via the bypass set — `alert(document.domain)` / unique console marker, or in-sandbox `defaultView.alert(1337)` / dynamic `<script>` build (ref Payloads); if the goal is filter-logic/secret read, use `afunc.toString()` / `arguments.callee.toString()` to recover a target function body. *expect:* JS executes in page origin / function source returned. floor: benign marker only.

**P5 · Escalation & chaining**
- [P5.1] Ride the landed XSS to impact on YOUR OWN account — session/token read, act-as, ATO. Ceiling = the underlying XSS's reach. Chain → xss (index) / ATO.
- [P5.2] Sibling chains (Related): `prototype pollution` — use `debugAccess`/storage-hook breakpoints / ppmap to trap the `__proto__` set/read the bypass reaches; `.map` source → leaked endpoints/secrets feeding other classes; the enumerated bypass char-set is reusable across EVERY injection class on this target — write it to the arsenal.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: the enumerated accepted-codepoint set (note the JS engine — results vary per engine) + the literal-char-blocked vs bypass-char request pair + the executing payload (console marker / alert screenshot) + for sandbox the winning window-reach expression + for `.map` the recovered-source snippet (redacted) + HAR. Run the 8-gate. Severity rides the XSS the trick UNLOCKED — the bypass itself is not a finding: reflected = Med, stored = High, XSS→ATO = Critical; `.map` secret exposure scored on the secret. Honest: don't inflate a char-set win beyond the payload it actually landed.

**P7 · Write-back**
- Record which char sets / window-reaches worked and in WHICH engine, plus refuted positions and blocked-by-WAF results, with evidence ref to this card's `## Live results` and engagement memory. Engine-specific results and the reusable bypass set are first-class write-backs; refutations stop re-fuzzing dead positions.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a headless browser replays the bypass-variant payload at the live sink and a benign DOM marker EXECUTES in the target origin (sentinel `window.__x` set / `console.log` observed) where the SAME payload with the literal char is still blocked — the differential (bypass parses+runs ∧ literal filtered), not that the payload appears in HTML, is the signal. Sandbox branch: the window-reach expression resolves to a live `window`/`document` and the marker executes. `.map`/source-leak branch: the fetched `.map` or recovered function body parses to real source. Re-run the enumeration in the TARGET's actual JS engine — accepted-codepoint sets vary per engine.
- **Success shapes:** each blocked position confirmed by its own accepted-codepoint set executing while the literal is filtered — comment (`//` · `/* */` · `#!`/`-->` at line start), newline break-out (10/13/8232/8233), func-call whitespace (9-13/32/160/5760/8192-8202/8232/8233/8239/8287/12288/65279), string delimiters (34/39/47/96), `javascript:` separators (9/10/13/58), URL quirks (0-32 before protocol · 9/10/13/47/92 between slashes), HTML-comment-close (33/45/62), surrogate-pair multibyte vs byte-level WAF sigs; sandbox window-reach — `globalThis`/`parent`/`self`/`top`/`frames`/`document.defaultView`/`node.ownerDocument.defaultView`/`event.composedPath().pop()` (SVG `evt`)/`Error.prepareStackTrace…getThis()`/`with(document)`→`defaultView`; source leak — `afunc.toString()`/`String(afunc)`/`arguments.callee.toString()`, `.map`→shuji source. A set that fails in one context/engine is not a negative for the others.
- **Benign proof (floor):** benign DOM marker (`window.__x`/`console.log`) only — never `alert()`/`confirm()`/`prompt()` (freezes automation); the enumerated char-set and winning window-reach are reusable arsenal intel, not a finding; `.map`/function-source is recovery only — one redacted snippet then stop; your OWN context.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: the bypass/escape itself is NOT a finding — it rides the XSS it unlocked: reflected (victim-interaction) = Medium, stored executing in another controlled user's context = High, XSS→session/act-as/ATO = Critical; a `.map`/source leak scored on the secret it exposes. Precondition = the pre-existing injection/sandbox sink + the specific filter/WAF gap.
- **Fallback:** clean deterministic oracle (bypass-variant DOM marker executes while the literal is blocked; sandbox marker executes via the window-reach; `.map`/function source fetched and parses).

**Dedup:** per-input · key = {injection-sink route-template × context (comment / newline / whitespace / string / URL / js-protocol / HTML-comment-close / sandbox-reach / source-map)} — each sink+context is its own XSS fix; the enumerated char-set is cross-target arsenal intel, not a dedup key (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Hackability inspector (PortSwigger) to analyze attributes of a JS object
- Brute-force loops with eval()/String.fromCodePoint to enumerate chars accepted in a given position (comment, newline, func-call space, string delimiter, URL, javascript: protocol, HTML comment close)
- Download and analyze .map files (shuji) to recover original source
- Breakpoint helpers: override localStorage/sessionStorage getItem/setItem, or Object.defineProperty debugAccess to trap get/set of a property (find prototype pollution sinks e.g. ppmap)


## Exploitation
- Valid JS comment chars: //, /* */, #! (line start), --> (line start)
- Valid newline chars for breaking out: 0x0a,0x0d,0x2028(8232),0x2029(8233)
- Valid whitespace between function name and (): 9,10,11,12,13,32,160,5760,8192-8202,8232,8233,8239,8287,12288,65279
- Valid string-generating chars: 34("),39('),47(/ regex),96(`)
- javascript: protocol separators: codepoints 9,10,13,58 — e.g. <a href="javascript:alert(1337)">
- URL parsing quirks: chars 0-32 accepted before protocol; 9,10,13,47,92 between slashes (hostname confusion)
- HTML-comment-closing chars: 33(!),45(-),62(>)
- Surrogate-pair brute force to craft WAF-bypassing multibyte sequences


## Escalation
- Sandbox escape to window: globalThis, parent, self, top, frames; document.defaultView.alert(1); node.ownerDocument.defaultView; event.composedPath().pop() / event.path.pop(); Error.prepareStackTrace callSites getThis()
- with(document){with(element){}} event context lets <img src onerror=defaultView.alert(1337)> reach document props
- Function code leak: afunc.toString(), String(afunc), arguments.callee.toString() for anonymous funcs
- Create script dynamically: <img src onerror=s=createElement('script');s.append('alert(1337)');appendChild(s)>


## Bypasses
- Use enumerated alternate whitespace/newline/comment chars to evade regex-based XSS filters and WAFs
- Surrogate pairs to smuggle characters past byte-level WAF signatures
- -- decrement operator doubles as an assignment to overwrite an existing environment variable/value


## Payloads
```
<img src onerror=event.composedPath().pop().alert(1337)>
<svg><image href=1 onerror=evt.composedPath().pop().alert(1337)>
<img src onerror=defaultView.alert(1337)>
<a href="javascript:alert(1337)">Test</a>
Error.prepareStackTrace=function(e,c){c.shift().getThis().alert(1337)};new Error().stack
document.defaultView.alert(1)
```


## Tools
- PortSwigger Hackability inspector
- shuji (.map analyzer)
- puppeteer (automated payload brute-forcing across param values)
- eval-based char fuzzing loops


## Notes
- Surrogate-pair trick is weak for XSS itself but useful for WAF evasion
- Many char lists are taken from Gareth Heyes 'JavaScript for hackers' and HITCON 2019 bounty writeup — re-run the fuzz loops in the target's actual JS engine since results vary
- debugAccess/storage-hook breakpoints are for finding where weird properties (prototype pollution) are set/read
- puppeteer snippet iterates param values against a live challenge to find anomalous outputs


## Diagrams to review (not in text)
- `../../images/image (993).png` — Illustrates using the -- decrement assignment to overwrite/replace an existing JavaScript value in the environment (map js files context); shows the before/after of the assigned variable
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (993).png
- `../../images/image (329).png` — Second screenshot of the decrement (--) assignment replacing an existing JavaScript value; shows the resulting coerced numeric/NaN value
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (329).png


## Related
- xss-cross-site-scripting (index)
- prototype pollution
- js source map discovery (.map)
- WAF bypass
