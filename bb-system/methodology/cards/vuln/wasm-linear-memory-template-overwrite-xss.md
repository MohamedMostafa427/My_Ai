# WASM Linear-Memory Template Overwrite -> DOM XSS

`pentesting-web/xss-cross-site-scripting/wasm-linear-memory-template-overwrite-xss.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/wasm-linear-memory-template-overwrite-xss.md)

> A memory-corruption bug in an Emscripten WASM module lets you overwrite the HTML format-template constant living in writable linear memory, so sanitized input becomes an executable JS handler at a DOM sink - bypassing input sanitization entirely.

## Fire when you see (fingerprints)
- App loads a .wasm module via Emscripten glue (Module.cwrap, Module.HEAPU8 typed views present on window/Module)
- Application state (chat/messages, buffers) is held inside WASM linear memory as C structs with pointer+length fields
- Input sanitizer encodes metacharacters before STORAGE, but final HTML is built from a baked format string like "<article><p>%.*s</p></article>" and dropped into innerHTML
- Serialized action state passed via URL param (e.g. ?s=<base64 JSON action list>) driving add/edit/delete operations
- Edit/update flow memcpy's new bytes into an existing buffer (candidate heap overflow in editMsg-style handlers)
- realloc-backed dynamic arrays that double capacity (grooming primitive)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the app loads a `.wasm` via Emscripten glue — check `Module.cwrap` / `Module.HEAPU8` typed views on `window`/`Module` from the console; app state (chat/messages/buffers) held in linear memory as C structs. *expect:* Emscripten glue + HEAPU8 reachable. *→* pass: P1 · fail: no WASM / not Emscripten → class absent, stop.
- [P0.2] proxy on; your own browser + DevTools; controlled account; locate the serialized-action input (e.g. `?s=<base64 JSON action list>`) that drives add/edit/delete.

**P1 · Surface mapping**
- [P1.1] map the render path: is final HTML built from a baked format string (e.g. `<article><p>%.*s</p></article>`) dropped into `innerHTML`? One line per DOM sink fed from WASM memory.
- [P1.2] map the mutation primitives: edit/update handlers that `memcpy` new bytes into an existing buffer (editMsg-style); realloc-backed arrays that double capacity (grooming primitive). One line each.

**P2 · Detection probes**
- [P2.1] *trigger:* sanitizer encodes metacharacters before STORAGE. *do:* store benign `<b>x</b>`; diff the sanitized source string vs the rendered DOM. *expect:* the source is encoded but the template around it is the mutable part → source-only sanitization, the SINK is the target. *→* pass: P2.2.
- [P2.2] *trigger:* `Module.HEAPU8` reachable. *do:* `searchWasmMemory("<article><p>%.*s</p></article>")` over HEAPU8 (Payloads) to locate the plain-byte stub. *expect:* stub found at a writable linear-memory offset → template is clobberable. *→* pass: P2.3.
- [P2.3] *trigger:* edit/update flow. *do:* edit a message with new length > original allocation and probe for a missing `new_len <= capacity` check. *expect:* bytes written past the buffer (intra-linear-memory heap overflow) — adjacent struct/data changes. *→* pass: P3. Floor: observe in YOUR tab only; a bad write can crash the page — keep edits small.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — break on the first `Module.cwrap`, step into the wasm call, capture the numeric pointer args; via HEAPU8 write ONE controlled byte into the located stub and re-render. *expect:* the single changed byte surfaces in the DOM template output = you control the sink. *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* allocator grooming — add N small messages to exceed initial capacity, forcing `realloc()` to place the msg array adjacent to a user-controlled buffer. *expect:* a layout where the overflow reaches a msg struct entry. *→* pass: P4.2.
- [P4.2] *do:* overflow the last message via the edit flow to clobber msg 0's `msg_data` pointer → point it at `stub_addr+1` (the +1 skips the leading `<` for tag alignment); use the raw-bytes edit in Payloads. *expect:* msg 0 now reads from the template region. *→* pass: P4.3.
- [P4.3] *do:* rewrite the template — edit msg 0 so its bytes overwrite `<article><p>%.*s</p></article>` with `img src=1      onerror=%.*s ` (Payloads). *expect:* template mutated in linear memory. *→* pass: P4.4.
- [P4.4] *do:* add a new message whose SANITIZED content is benign JS `alert(document.domain)`; render. *expect:* DOM emits `<img src=1 onerror=alert(document.domain)>` firing on insertion = DOM XSS from sanitized input. Floor: benign `alert(document.domain)` only, your own browser/account.

**P5 · Escalation & chaining**
- [P5.1] generalise the overwrite to any in-memory HTML template / JSON skeleton / URL pattern in linear memory to re-interpret sanitized data downstream. Pivot: another baked constant reachable from the same overflow.
- [P5.2] chain sibling WASM primitives (OOB read/write, UAF on heap objects, function-table misuse via unchecked indirect-call indices, JS↔WASM glue pointer mismatches); ride the DOM XSS → session/privileged action in victim context per xss-cross-site-scripting (Related). Pivot condition stated per primitive.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the sanitized (encoded) source string, the HEAPU8 stub offset, before/after memory of the template, the `?s=` action-list payload, the rendered `<img ... onerror=...>`, `alert(document.domain)` firing, screenshot + console log + HAR; run the 8-gate; severity = DOM XSS ceiling (what the executed JS reaches in app context) — do NOT inflate to RCE, it is sandboxed JS.

**P7 · Write-back**
- record confirmed / refuted (sanitizer covers the sink, bounds-checked edit, template immutable/out of writable memory) / blocked-by-control + evidence ref to this card's Live results and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a headless browser loads the sink after the linear-memory template overwrite and a **benign DOM marker EXECUTES** in the page context (sentinel `window.__x=1` set, or `console.log` observed) — not that the payload appears in HTML. Gated on the corruption landing: the template bytes are provably rewritten in writable linear memory (HEAPU8 read-back before/after) — without the overwrite the ceiling is zero.
- **Success shapes:** the baked stub `<article><p>%.*s</p></article>` is rewritten in `Module.HEAPU8` to an onerror-bearing template (`img src=1      onerror=%.*s `, msg_data pointer at `stub_addr+1` preserving the leading `<`), then a newly-added message whose SANITIZED content is a benign marker renders as `<img src=1 onerror=__marker__>` and the handler fires ON INSERTION at the `innerHTML` sink (HTML-body/attribute-handler context). True negatives: sanitizer also covers the SINK (not just the source) · bounds-checked edit path (no overflow) · template immutable or outside writable linear memory → markup-inserted-but-not-executed is a real negative (report memory-corruption only, not XSS).
- **Benign proof (floor):** DOM marker (`window.__x`/`console.log`) ONLY — never `alert/confirm/prompt` (freezes automation, unlike the card's demonstration payload); your own browser/account; keep memory writes small (a bad write crashes the page — observe in your tab only).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — DOM XSS executing in another controlled user's context / chained to a session or privileged action per `xss-cross-site-scripting`; do NOT inflate to RCE (sandboxed JS). Precondition = victim loads the attacker `?s=` action-list URL, recorded separately.
- **Fallback:** clean deterministic oracle (headless DOM-marker execution at the sink, after a HEAPU8-verified template overwrite).

**Dedup:** per-input · key = the WASM module's HTML-template DOM sink (the `innerHTML` populate path) + the memory-corruption entry (the unchecked `editMsg`/`memcpy` handler reached via `?s=`) — each distinct sink/primitive is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Break on the first Module.cwrap call in JS glue, step into the wasm call site, capture numeric pointer args (offsets into linear memory)
- From DevTools console read/write WASM memory via Module.HEAPU8 typed view
- Scan linear memory for the plain-byte HTML stub with a searchWasmMemory(str) helper over Module.HEAPU8
- Compare sanitized source string vs the rendered DOM output: if the sink template is the mutable part, source-only sanitization is bypassable
- Probe edit paths for missing new-length <= old-allocation check (intra-linear-memory heap overflow)


## Exploitation
- Attack the SINK (writable HTML template constant in linear memory), not the sanitized SOURCE string
- Allocator grooming: send N small messages to exceed initial capacity, forcing realloc() to place the msg array (s->mess) adjacent to a user-controlled buffer
- Overflow last message via edit flow to clobber a msg struct entry - overwrite msg_data pointer of message 0 to point at (stub_addr + 1) (the +1 skips leading '<' to keep tag alignment)
- Rewrite the template: edit message 0 so its bytes overwrite "<article><p>%.*s</p></article>" with "img src=1      onerror=%.*s "
- Trigger: add a new message whose sanitized content is JS (alert(1337)); rendering emits <img src=1 onerror=alert(1337)> which executes on insertion
- Generalize to any in-memory HTML template, JSON skeleton, or URL pattern embedded in linear memory to change how sanitized data is interpreted downstream


## Escalation
- Sanitized benign input -> executable JS in victim DOM context (full DOM XSS)
- Other WASM primitives to chain: OOB read/write in linear memory, UAF on heap objects, function-table misuse via unchecked indirect call indices, JS<->WASM glue mismatches


## Bypasses
- Defeats input sanitizers that encode metacharacters, because sanitization protects the source string only - the HTML template sink is left mutable in linear memory
- WASM W^X does not help: code pages are non-writable but constant DATA in linear memory is writable when program logic is buggy


## Payloads
```
searchWasmMemory("<article><p>%.*s</p></article>") // locate stub in Module.HEAPU8
Template rewrite target: "img src=1      onerror=%.*s "
Final message content (sanitized, becomes handler): alert(1337)
edit msgId:10 content with raw bytes "aaaaaaaaaaaaaaaa.\u0000\u0001\u0000P" to clobber pointer; edit msgId:0 content "img src=1      onerror=%.*s "; add content "alert(1337)" - whole JSON action list base64(btoa)-encoded into ?s=
```


## Tools
- Chrome DevTools (WASM debugging, HEAPU8 console access)
- Emscripten glue (Module.cwrap / Module.HEAPU8)
- writeBytes/readBytes/readBytesAsChars/searchWasmMemory JS helper snippets


## Notes
- Preconditions: Emscripten glue, app state in linear memory as structs, sanitize-before-store but render-from-template, and a linear-memory corruption primitive (heap overflow/UAF/unchecked memcpy)
- Defense: verify new length <= capacity in edit paths; keep immutable templates out of writable linear memory or integrity-check them; sanitize at the sink / avoid building HTML in WASM; validate JS<->WASM pointer ranges
- Source: Pwning WebAssembly - Bypassing XSS Filters in the WASM Sandbox (zoozoo-sec)


## Related
- pentesting-web/xss-cross-site-scripting (DOM XSS, innerHTML sinks)

