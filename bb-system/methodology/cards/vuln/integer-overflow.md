# Integer Overflow (Web Applications)

`pentesting-web/xss-cross-site-scripting/integer-overflow.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/integer-overflow.md)

> User-controlled numbers that allocate buffers, compute offsets or pass length checks can wrap/truncate/lose precision, producing logic bypasses, DOM XSS via bitwise truncation, parser differentials, and (in decoders/WASM/native) memory corruption to RCE.

## Fire when you see (fingerprints)
- Numeric request params: id, offset, count, limit
- Length/size headers: Content-Length, WebSocket frame length, HTTP/2 continuation_len
- File-format metadata parsed server/client side: image dimensions, chunk sizes, color-table counts, font tables
- Client JS using bitwise coercion gadgets: |0, ~~x, x<<0, x>>>0 before a bounds check
- Values parsed twice (JSON.parse + backend deserializer) = parser differential
- Emscripten/WASM modules, DataView/Uint8Array/ArrayBuffer, Module._copy-style native bindings
- Price/coupon/balance arithmetic; image/webp uploads and thumbnail/preview/archive-import pipelines


## Test Plan
> Senior-tester execution order for web integer overflow/truncation. Each case — *trigger* · *do* · *expect* · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm at least one user-controlled number drives a size/offset/arith path — point at a real param (`id`/`offset`/`count`/`limit`, cart qty, unit price, coupon/gift-card amount, wallet balance) or a client-bundle bitwise gadget (`rg` for `|0`, `>>>0`, `~~`, `parseInt(`, `Number(`, `BigInt(` — ref Detection) or a field parsed twice (client validate + API) · *expect:* ≥1 numeric sink reachable · *→* pass: P1 · fail: no user number into size/offset/arith → class absent, stop.
- [P0.2] controlled account; proxy on; baseline each numeric flow (normal qty/price/pagination response) for later delta.

**P1 · Surface mapping**
- [P1.1] financial arithmetic sinks — cart quantity, unit price, coupon/gift-card value, wallet top-up/spend, order total (client number → server multiply/add).
- [P1.2] bounds sinks — pagination `offset`/`limit`/`count`, bulk-API sizes, `id` params (number → bounds check or query `LIMIT`).
- [P1.3] client truncation sinks — bundle gadgets (`|0`, `~~`, `>>>0`) feeding a length/bounds check upstream of an `innerHTML`/markdown/template sink (DOM-XSS angle).
- [P1.4] parser-differential sinks — fields parsed twice (client `JSON.parse` + backend deserializer), incl. `>2^53` precision loss and JSON number-vs-string.
- [P1.5] decoder/native sinks — image/webp uploads + thumbnail/preview/archive-import (`.pkpass`-style wrappers), Emscripten/WASM modules, `DataView`/`Uint*Array` bindings (ref BLASTPASS note).

**P2 · Detection probes**
- [P2.1] *do:* boundary sweep the numeric field (use the Numbers payload / boundary list in Detection: `-1,0,127/128,255/256,32767/32768,65535/65536,2^31±,2^32-1,0x7fffffff/0x80000000/0xffffffff`) · *expect:* a value flips sign/wraps or passes a gate it shouldn't (e.g., "too expensive" passes, `limit` check passes with a huge unsigned) · *→* pass: P3 · floor: low volume, controlled account — not a DoS sweep.
- [P2.2] *do:* format/precision replay — resend the field as JSON number vs string, decimal vs hex (`0xffffffff`), scientific (`1e10`), `>1kB` digit string, and `n=9007199254740993` (`>2^53`; ref Payloads) · *expect:* a format the API accepts but client/UI rejects (or server rounds `>2^53`) = differential/desync · *→* pass: P3.
- [P2.3] *do:* client truncation — feed `raw=4294967295` into the gadget (`len = raw|0 → -1`; ref Payloads) upstream of the length/bounds check · *expect:* `slice`/bounds bypass preserves payload to the `innerHTML` sink · *→* pass: P3 (DOM-XSS angle).

**P3 · Confirmation**
- [P3.1] *do:* deterministic wrap confirm — baseline normal value vs a single boundary value, all else fixed · *expect:* observable wrap/truncation absent from baseline (price goes negative, `len=-1`, template overwritten) · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* logic/price bypass — show the server multiply/add wrap makes a controlled cart/order total negative or below a gate on YOUR OWN cart · *expect:* wrong total at cart/quote · floor: prove the wrong total at the cart/quote step and STOP — do NOT complete an underpriced/fraudulent purchase (payment abuse is off-floor); one screenshot of the wrapped total = proof.
- [P4.2] *do:* coupon/balance manipulation — wrap in coupon stacking / gift-card / wallet arithmetic on your own account until the balance/discount is wrong · floor: stop at the demonstrated wrong-balance state; never drain a real balance or cash out.
- [P4.3] *do:* DOM XSS via truncation — ride the length desync to land a payload at the `innerHTML`/markdown/template sink · *expect:* script executes in your own session · floor: benign `alert`/marker, your own session.

**P5 · Escalation & chaining**
- [P5.1] *do (reference-only / GATED):* decoder/native + WASM memory corruption — craft dimensions/chunk sizes (libwebp CVE-2023-4863 Huffman table) against a controlled target's image/thumbnail pipeline, or desync a WASM int check from its copy length to overwrite a writable template → DOM XSS (ref Related `wasm-linear-memory-template-overwrite-xss.md`) · floor: controlled non-prod target + approval, low volume, STOP at the crash/ASAN or template-overwrite signal — never crash shared/prod workers (DoS); heap corruption → renderer RCE needs a SEPARATE sandbox escape, do NOT claim RCE without it.
- [P5.2] chain the logic-bypass primitive into business-logic (price tampering) and the truncation primitive into the xss card · pivot: the wrong total reaches the order API / the desync'd `len` reaches an `innerHTML` sink.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline + the boundary value + the single changed field + before/after (normal vs wrapped) + raw req/resp + rendered-DOM screenshot/HAR; run the 8-gate; severity = demonstrated ceiling (logic/price scaled to the $ actually proven; DOM XSS per the xss card; memory-corruption NOT claimed unless demonstrated end-to-end).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g., server uses checked arithmetic / rejects `>2^53` / re-validates server-side) + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** the wrap/truncation itself produces an observable inconsistent state on a replay — NOT that a boundary value was merely accepted. Per manifestation, on controlled accounts, baseline vs the single boundary value with all else fixed: (price/coupon/balance) a provably wrong total/balance (goes negative or below a gate) captured before/after; (DOM-XSS) a headless browser at the `innerHTML`/markdown/template sink EXECUTES a benign DOM marker (`window.__x`/`console.log`) because the truncated length desynced the bounds check — not that the payload appears in HTML; (parser-differential) a format the API accepts but the client rejects (or a server-rounded `>2^53`) yielding a divergent stored/used value.
- **Success shapes:** signed wrap (`2147483648|0` → `-2147483648`), unsigned wrap (`-1>>>0` → `4294967295`), fast-truncation (`4294967297|0` → `1`), precision loss `>2^53` (`9007199254740993`), PHP float-conversion (not a silent wrap — loss via later DB/pack/FFI truncation). Per-sink: server-multiply price wrap at cart/quote; pagination `offset`/`limit`/`count` gate passing with `0`/`-1`/huge-unsigned; client `|0`/`~~`/`>>>0` truncation feeding an `innerHTML`/template sink; JS↔WASM/native int-check vs copy-length desync. Reject only a value that neither wrapped nor desynced.
- **Benign proof (floor):** one screenshot of the wrapped total at cart/quote then STOP — never complete an underpriced/fraudulent purchase; one demonstrated wrong-balance state — never drain or cash out; benign DOM marker (never `alert()`), your own session; decoder/WASM memory-corruption is GATED (controlled non-prod + approval) — stop at the ASAN/crash/template-overwrite signal, never crash shared/prod workers (DoS).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: the rung actually shown, not the class — price/balance wrap = business-logic band scaled to the $ proven (High for direct economic impact on controlled accounts); truncation DOM-XSS per the xss card (High when it executes in another controlled user's context); memory-corruption → renderer RCE claimed ONLY if demonstrated end-to-end with a separate sandbox escape, never from the crash alone.
- **Fallback:** clean deterministic oracle (observed wrap/truncation + before/after state, DOM-marker execution, or a repeatable timing delta where a DB sink is reached).

**Dedup:** per-input · key = each numeric sink (host + route-template + the param/field + its pipeline: arithmetic / bounds / client-truncation / parser-differential / decoder) is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send boundary values: -1,0,127,128,255,256,32767,32768,65535,65536,2147483647,2147483648,4294967295,9223372036854775807/8,0x7fffffff,0x80000000,0xffffffff
- Replay same field in varying formats: JSON number vs string, decimal vs hex (0xffffffff), scientific (1e10), >1kB digit strings, positive vs negative boundary
- Burp Intruder Numbers payload From -10 To 4294967300 Step 1, pad length 10, hex prefix 0x
- Source-grep client bundle: rg for |0, >>>0, ~~, parseInt(, Number(, BigInt(, Math.imul, Buffer.alloc, ArrayBuffer, DataView, Uint(8|16|32)Array, WebAssembly
- Symptoms: limit/pagination check passes but query runs with 0/-1/huge unsigned; frontend blocks value backend accepts; UI value != value used by API/renderer/WASM


## Exploitation
- Fixed-width server multiply wrap (Java/C#/native/DB): price=21474850 -> *100 wraps to negative, passes 'too expensive' check
- DOM XSS via truncation: raw|0 with raw=4294967295 -> len=-1 bypasses max-length check; slice(0,-1) keeps payload then hits innerHTML sink
- JS<->WASM/native boundary: value checked as uint32 in JS (raw>>>0) then re-cast/multiplied native side -> desync checked value, allocated size, copied length
- Heap overflow via image decoder: crafted dimensions/chunk sizes/color-table counts (libwebp CVE-2023-4863 Huffman table)
- Browser renderer int overflow -> memory corruption -> renderer RCE (needs separate sandbox escape)
- WASM linear-memory corruption -> overwrite writable HTML templates -> DOM XSS


## Escalation
- Logic bypass -> price/coupon/balance manipulation
- Bitwise-truncation length desync -> DOM XSS at innerHTML/markdown/template sink
- Decoder integer bug -> heap corruption -> renderer RCE (+ sandbox escape for OS compromise)
- WASM integer bug -> template-overwrite DOM XSS


## Bypasses
- Precision loss above Number.MAX_SAFE_INTEGER (2^53-1): JSON.parse('{"n":9007199254740993}').n
- Signed wrap (2147483648|0 = -2147483648); unsigned wrap (-1>>>0 = 4294967295); fast-truncation (4294967297|0 = 1)
- Client-side validation vs API-side second parse differential


## Payloads
```
JSON.parse('{"n":9007199254740993}').n
(2147483648 | 0) -> -2147483648
(-1 >>> 0) -> 4294967295
(4294967297 | 0) -> 1
len = raw|0 with raw=4294967295 -> -1 (slice/innerHTML bypass)
```


## Tools
- Burp Intruder
- AFL++/Honggfuzz + libFuzzer harness (WebP/PNG/protobuf)
- Fuzzilli (JS engine grammar fuzzing)
- boofuzz (WebSocket/HTTP2 length fields)
- ripgrep (rg) source review


## Notes
- Modern PHP does NOT silently wrap: exceeding PHP_INT_MAX converts to float; vuln arises via float precision loss or later DB/pack/FFI truncation
- BLASTPASS (2025): libwebp CVE-2023-4863 reachable via .pkpass ZIP wrapper/preview pipeline, not just raw image — enumerate thumbnailers, archive imports, OCR/media workers, notification renderers
- Safe arithmetic: Java Math.multiplyExact, Rust checked_add/checked_mul, Go bits.Add64 carry, Clang -fsanitize=integer
- CVE-2024-7025 (Chrome layout) and CVE-2024-9123 (Chrome Skia) show HTML/CSS alone can reach heap corruption


## Related
- binary-exploitation/integer-overflow-and-underflow.md
- wasm-linear-memory-template-overwrite-xss.md
