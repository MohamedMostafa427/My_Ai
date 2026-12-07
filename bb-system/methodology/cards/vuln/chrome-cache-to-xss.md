# Chrome Disk-Cache to XSS (bfcache fallback)

`pentesting-web/xss-cross-site-scripting/chrome-cache-to-xss.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/chrome-cache-to-xss.md)

> Abuse Chrome's per-browser disk cache: prime the victim's cache with attacker-influenced bytes under a stable URL, defeat bfcache, then force a history navigation that restores those bytes in a document/execution context to land XSS.

## Fire when you see (fingerprints)
- API or debug endpoint reachable through one flow (e.g. fetch/XHR returning JSON) that can also be revisited as a top-level navigation or iframe target
- Endpoints returning 500/error bodies or JSON that get stored in disk cache on navigation
- Pages where window.open()/window.opener relationship can be established (popup flow)
- A second primitive present: HTML injection, CSP nonce reuse, JSONP, content-type confusion, path-traversal/alternate render modes
- Chrome/Chromium victim (technique is browser-local, not CDN/server cache)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the four-part combo — (a) a URL that returns attacker-influenced bytes (JSON / a 500 error body) AND (b) is later reachable as a top-level navigation or iframe target, on (c) a Chromium victim, with (d) a reachable render/execution gadget · *expect:* such a dual-context URL + gadget exist on the primary origin · *→* pass: P1 · fail: no dual-context URL or no gadget → class not present, stop.
- [P0.2] controlled victim = operator's OWN Chrome profile; proxy on; DevTools open (Network + Application→Back/forward cache + `notRestoredReasons`). Operator fires each step manually. *note:* this is BROWSER-LOCAL cache abuse — a server-side (CDN/server-cache) WCD remediation does NOT neutralize it. Baseline: record the candidate response and its `Cache-Control` + CDN cache markers.

**P1 · Surface mapping**
- [P1.1] URLs returning cacheable attacker-influenced bytes: verb-dispatcher error/500 JSON bodies, API/debug responses, reflected-param pages (e.g. a third-party analytics tag's reflected `@js:`-style eval params on the primary origin).
- [P1.2] the SAME URLs that are later a top-level-nav / iframe / opener-navigable target (address-bar reachable).
- [P1.3] execution/render gadgets on the primary origin (the mandatory second primitive): an unauth reflected analytics-tag `@js:`-style `eval()` sink (no CSP), and an HTML-sanitizer attribute-breakout (e.g. escapes `&<>` but NOT quotes).

**P2 · Detection probes**
- [P2.1] *do:* `open()` the candidate endpoint (returns 500/JSON), then navigate the opened tab to site root to cache it (see Payloads) · *expect:* Network panel marks the response served **(from disk cache)** on revisit · *→* pass: P3 · fail: not cached (no-store honored / CF strips) → try another endpoint.
- [P2.2] *do:* with a live `window.opener` relationship held, inspect Application→Back/forward cache after a back-nav · *expect:* not-restored reason `related-active-contents` / `RelatedActiveContentsExist` → disk-cache fallback engaged · *→* pass: P3 · fail: page fully restored (bfcache won) → evict via navigating through extra documents first, then retry. *note:* do NOT infer bfcache-disabled from `Cache-Control: no-store` — verify the actual reason.

**P3 · Confirmation**
- [P3.1] *do:* opener relationship held, trigger `history.back()` in the popup/tab · *expect:* Chrome restores the OLD cached body in a FRESH JS context (old bytes + fresh context = the disk-cache path; if too much live state returns you are in bfcache, not this). Reproduce twice · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* self-prime the victim profile's disk cache with attacker-influenced bytes at a stable URL via the controlled flow · *expect:* the bytes land in disk cache (P2.1 marker) · *→* pass: P4.2. *floor:* operator's own profile only.
- [P4.2] *do:* force the history nav so the restored body renders THROUGH a P1.3 gadget (`@js:` eval, or quote-breakout HTML) → fire a benign marker (title change / `console` beacon) · *expect:* attacker JS executes in the document context · *→* STOP at JS-execution proof. *floor:* benign marker only — do not read victim session data.

**P5 · Escalation & chaining**
- [P5.1] CSP-nonce-reuse variant: leak a nonce, change the injected payload, force bfcache eviction so old HTML loads from disk cache but re-executes attacker content in the new flow (ceiling: CSP bypass → persistent XSS). *pivot:* matters on a secondary SSR origin / a separate staff portal if they enforce CSP — the primary origin's eval sink is already CSP-free.
- [P5.2] ride the XSS to its ceiling on the own account (one session-scoped action) — chain `xss-cross-site-scripting/` (XSS→ATO). *pivot:* keep the whole chain in one browsing-context family (popup/iframe/same-site) to survive Chrome's cross-site HTTP-cache partitioning.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the DevTools Network **(from disk cache)** entry + Application bfcache not-restored reason + before/after of the rendered body + the executing marker + raw req/resp of the primed response; screen-record the full prime→back→execute chain (program prefers video). Run the 8-gate. Severity = demonstrated ceiling (XSS-in-victim-context; higher only if a session action actually lands). Record the exact Chrome build — the technique is version-sensitive.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory. If bfcache could not be defeated on the current Chrome build, that is a first-class refute — log it WITH the build number so the next session knows the eviction step, not the whole class, is what failed.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** in a controlled Chrome profile, the full prime→bfcache-defeat→`history.back()` chain ends with a benign DOM marker EXECUTING in the restored document (sentinel `window.__x=1` / `console.log`) — not that attacker bytes merely appear — AND DevTools proves the disk-cache path: the restored response is marked **(from disk cache)** in the Network panel with a bfcache not-restored reason (`related-active-contents` / `RelatedActiveContentsExist`), i.e. old bytes in a FRESH JS context. A full bfcache restore (too much live state returns) is the wrong path = true negative for this technique.
- **Success shapes:** bfcache-defeat — live `window.opener` (`related-active-contents`), OR eviction by navigating through enough documents while the old response stays in disk cache; cached bytes — a 500 / JSON / debug body primed under a stable URL; execution gadget (the mandatory second primitive) — HTML injection, CSP-nonce reuse, JSONP, content-type confusion, or an on-target reflected analytics-tag `@js:`-style eval / an HTML-sanitizer quote-breakout. Record the exact Chrome build; `Cache-Control: no-store` does NOT prove bfcache-disabled — verify the not-restored reason.
- **Benign proof (floor):** operator's OWN Chrome profile; self-primed cache only; one benign marker (title change / `console` beacon), never `alert()`; stop at JS-execution proof — do not read victim session data.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — attacker JS executing in the victim document context; Critical only if a session-scoped action / ATO actually lands on the own account. Precondition = victim primes their own cache + a defeatable bfcache on the build, recorded separately.
- **Fallback:** clean deterministic oracle (headless marker execution gated on the DevTools (from disk cache) entry + the bfcache not-restored reason).

**Dedup:** per-input · key = the primed cacheable URL + the execution gadget it is restored through (source→sink pair) — each its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Network panel entries marked served 'from disk cache'
- DevTools Application -> Back/forward cache panel shows not-restored reasons
- notRestoredReasons API exposes reasons such as 'related-active-contents' / RelatedActiveContentsExist
- If history.back() restores too much live state you are hitting bfcache, not disk cache; fresh JS context + old bytes = disk-cache fallback path you want
- Do NOT rely on Cache-Control: no-store to imply bfcache disabled — verify the actual not-restored reason


## Exploitation
- Repro chain: visit page -> open() an endpoint that returns 500 -> navigate opened tab to site root (caches the 500 response body in disk cache) -> history.back() -> bfcache disabled so Chrome restores cached body, rendering it in the page
- Prime victim's own cache with attacker-influenced bytes at a stable URL
- Chain cached bytes with a rendering/execution gadget so restored bytes execute as a document
- bfcache precedence: bfcache wins on back/forward if available, so it must be prevented or evicted to force disk-cache fallback


## Escalation
- Nonce CSP bypass via disk cache: leak a CSP nonce, change the injected payload, force bfcache eviction so browser loads old HTML from disk cache but re-executes attacker content in new flow
- Chain disk-cache render with HTML injection / JSONP / content-type confusion to upgrade cached response into executing document


## Bypasses
- Defeat bfcache by keeping a live window.opener relationship via window.open() -> triggers related-active-contents / RelatedActiveContentsExist not-restored reason -> disk-cache fallback
- Alternatively evict old bfcache entry by navigating through enough additional documents while leaving old HTTP response in disk cache (keeps old body, fresh execution context)
- Keep whole chain in same browsing-context family (popup/iframe/same-site navigation) to survive hardened cross-site HTTP cache partitioning in newer Chrome


## Payloads
```
open("http://target/api/token")  // returns 500, then navigate tab to / to cache it
history.back()  // restores disk-cached body when bfcache is blocked
```


## Tools
- Chrome DevTools (Network panel, Application > Back/forward cache, notRestoredReasons)


## Notes
- Browser-local cache abuse, NOT CDN/server-side cache poisoning (for shared-cache bugs see cache-deception)
- bfcache stores full page snapshot incl DOM+JS heap; disk cache stores responses/resources but NOT the JS heap
- Disk cache alone does not create XSS — always needs a second primitive to make cached bytes execute/render
- Version-sensitive: Chrome has changed bfcache eligibility and HTTP cache keying over time; verify each step in DevTools (2025+ no-store pages sometimes bfcache-eligible, cross-site top-level nav cache hardened)


## Related
- pentesting-web/cache-deception/README.md (CDN/server-side cache poisoning & deception)
