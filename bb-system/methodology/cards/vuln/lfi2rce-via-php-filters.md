# LFI to RCE via PHP Filter Chains

`pentesting-web/file-inclusion/lfi2rce-via-php-filters.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/file-inclusion/lfi2rce-via-php-filters.md)

> A PHP include()/require() that accepts an attacker-controlled path with php://filter can be turned into arbitrary code execution by chaining convert.iconv/base64 filters to synthesize a PHP payload entirely in memory, with no file write, and the same primitive gives a blind error-based file-read oracle.

## Fire when you see (fingerprints)
- PHP app with file inclusion sink: include/require/include_once with user-controlled path (?file=, ?page=, ?action=include)
- php:// wrapper (especially php://filter) not blocked by allow_url_include config or filters
- include wrapper appends .php to the supplied path (forces php://temp trick)
- LFI that returns no file output (blind) -> candidate for error-based oracle
- PHP file-read primitives reachable: file_get_contents, finfo, hash_file, getimagesize
- iconv/mbstring available (convert.iconv filters)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a PHP include/require sink takes an attacker-controlled path (?file= / ?page= / ?action=include) AND php:// wrappers aren't blocked — send `?file=php://filter/convert.base64-encode/resource=<known file>` at the param that reaches include() · *expect:* a base64 blob in the body (not the rendered page, not a denylist error) · *→* pass: P1 · fail: no wrapper reach (allow_url_include off / php:// on a WAF denylist / not an include sink) → class not present, stop.
- [P0.2] controlled target only; proxy on; capture a clean baseline of the sink rendering a legit local file (`?file=index`). Note PHP version and that iconv/mbstring (convert.iconv) are present.

**P1 · Surface mapping**
- [P1.1] enumerate every include/require sink + param that lands in a path: ?file=, ?page=, ?template=, ?lang=, ?action=include, path-segment routers. One line per sink; flag which echo the included content (direct read) vs render nothing (blind → oracle-only).
- [P1.2] per sink test the .php-append behaviour: `resource=index` vs `resource=index.php` — a delta means the wrapper appends `.php`, which forces a `php://temp` resource for the chain.

**P2 · Detection probes**
- [P2.1] *do:* `?file=php://filter/convert.base64-encode/resource=index.php` · *expect:* base64 that decodes to index.php's real source · *→* pass: filter engine live, P3 · fail: P2.2.
- [P2.2] *trigger:* sink includes but echoes nothing (blind) · *do:* ONE error-based probe — a single memory-bomb chain (repeated `convert.iconv.UTF8.UCS-4LE | dechunk`, see Payloads) · *expect:* 1-bit oracle — HTTP 500 / out-of-memory vs clean 200 depending on the first leaked base64 digit · *→* pass: blind read oracle live, P3 · fail: P2.3 · floor: controlled target, one request, serialized — never parallelize the memory bomb across the worker pool (DoS-adjacent).
- [P2.3] *trigger:* P1.2 showed .php-append · *do:* repeat P2.1 with `resource=php://temp` · *expect:* chain still returns output despite the append (php://temp tolerates arbitrary suffix) · *→* pass: write-less sink usable, enables P4.3 · fail: wrapper hard-blocks php://temp.

**P3 · Confirmation**
- [P3.1] *do:* baseline (`?file=index.php` → rendered HTML) vs one-changed-variable (`?file=php://filter/convert.base64-encode/resource=index.php`) · *expect:* the second response is base64 whose decode === the first's PHP source byte-for-byte · *→* pass: filter read confirmed, P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* dump `/etc/passwd` via the read oracle (synacktiv php_filter_chains_oracle_exploit / lightyear in Tools) · *expect:* one record recovered (`root:x:0:0...`) · *→* read primitive demonstrated · floor: ONE benign file, stop at the first record.
- [P4.2] *do:* read one app secret (framework config / .env-in-webroot / PHP session store path from P1) · *expect:* one DB cred / API key, redacted on capture · *→* escalate P5.2 · floor: one secret proves it — stop-on-PII, stop.
- [P4.3] *trigger:* P2.3 passed (php://temp usable) · *do:* build the base64-prepend chain emitting `<?=`$_GET[0]`;;?>` into `resource=php://temp` (synacktiv php_filter_chain_generator; base64 string + conversions map in Payloads), then `?0=id` · *expect:* command output (`uid=...`) in the response with no file written to disk · *→* RCE demonstrated · floor: benign cmd (id/hostname) only, single proof, no persistence, operator fires.

**P5 · Escalation & chaining**
- [P5.1] *do:* include `file:///proc/self/environ` (or /proc/self/cmdline) through the same sink · *expect:* env block with injected creds/tokens · *→* pivot to SSRF cloud-ssrf (Related) for cloud-metadata creds.
- [P5.2] *do:* feed P4.2-leaked creds into an authenticated pivot, or stage them back into the P4.3 php://temp RCE · *expect:* authenticated access / confirmed RCE from recovered material.
- [P5.3] *trigger:* php://filter denylisted · *do:* fall back to sibling wrappers (data://, expect://) per the file-inclusion parent (Related) · *expect:* alternate code-exec/read path.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline render + filter request + decoded source side-by-side + (RCE) raw req/resp showing `?0=id` → uid output + HAR + screenshot. Run the 8-gate. Severity = demonstrated ceiling: filter read-only = High (source/secret disclosure); write-less RCE in php://temp = Critical. Do not claim RCE on a read-only proof.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "php:// blocked at WAF", ".php-append defeats resource and php://temp is blocked") + evidence ref to this card's ## Live results and engagement memory. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** read rung — `php://filter/convert.base64-encode/resource=<known file>` returns base64 whose decode === that file's bytes byte-for-byte (blind sink → the error-based memory-bomb reconstructs a known benign sentinel over repeats); RCE rung — the base64-prepend chain into `resource=php://temp` emits ``<?=`$_GET[0]`;;?>`` and `?0=id` returns command output with **no file written to disk**.
- **Success shapes:** read = base64 decodes to the known source byte-for-byte, OR the error-based 1-bit oracle (HTTP 500 / out-of-memory vs clean 200 on the first leaked base64 digit) reconstructs a benign sentinel (e.g. the `root:x:0:0` line of `/etc/passwd`) consistently across reps; RCE = Linux `uid=`/`gid=` via `?0=id`, with `php://temp` tolerating the wrapper `.php`-append and stray `=` stripped by `convert.iconv.UTF8.UTF7`.
- **Benign proof (floor):** read rung — ONE benign/non-secret file, stop at the first record (`root:x:0:0`), never dump app secrets/keys; RCE rung — one benign cmd (`id`/`hostname`), single proof, nothing written to disk, no persistence; run the memory-bomb oracle serialized, one request — never parallelize it across the worker pool (DoS-adjacent); operator-fires.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — write-less RCE in `php://temp` via the base64-prepend chain; filter read-only (source/secret disclosure, no exec path reached) tops out at High.
- **Fallback:** clean deterministic oracle (byte-for-byte base64 decode / repeated 1-bit error oracle / `uid=`).

**Dedup:** per-input · key = host + route-template of the `include`/`require` sink + the param carrying the `php://filter/...` chain (each sink is its own fix) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm php://filter works: ?file=php://filter/convert.base64-encode/resource=index.php returns base64 of the file
- If output suppressed, test error-based oracle: chain many convert.iconv.UTF8.UCS-4LE passes + dechunk to force a 1-bit memory-exhaustion vs success signal
- Determine whether wrapper appends .php (affects resource choice: use php://temp with arbitrary suffix)


## Exploitation
- Base64-prepend construction: convert.iconv.UTF8.CSISO2022KR always prepends \x1b$)C; chain iconv conversions so prepended bytes become the next needed base64 char, then base64-decode/encode to strip garbage; loop to build whole payload then final base64-decode to emit PHP code for include()
- Use php://temp as resource (arbitrary suffix allowed) to avoid wrapper .php-append breaking the chain and to execute without writing a file
- Suffix addition (wrapwrap / closure) to make output match required formats (JSON, PNG magic bytes); closure chain length depends only on prefix+suffix not file size
- Error-based file-read oracle: rotate base64 digits to front with iconv shuffles + dechunk memory bomb to leak a target file byte-by-byte even with no echo
- Lightyear digit-set jumps: build alternate base64 digit sets (e.g. convert.iconv.IBM1144.HP-ROMAN8|...) turning a digit into newline, prepend hex char + dechunk to jump chunks, then 6-query dichotomy tree halves candidate digit set to dump large files via GET


## Escalation
- Blind LFI read -> dump /etc/passwd, PHP session stores, config files, credentials
- Pivot leaked credentials or staged payload back into the base64-prepend method to achieve RCE inside php://temp (write-less sink)
- Classic RCE payload <?=`$_GET[0]`;;?> included -> command execution via ?0=/command


## Bypasses
- Wrapper appends .php: use php://temp whose resource name tolerates arbitrary suffixes
- Stray '=' signs in base64 removed with convert.iconv.UTF8.UTF7 filter
- convert.base64-decode ignores non-base64 chars (tolerant), enabling garbage-stripping passes
- URL-length limits kept in check by Lightyear chunk pruning / GET-safe payloads


## Payloads
```
php://filter/convert.iconv.UTF8.CSISO2022KR|convert.base64-encode|convert.iconv.UTF8.UTF7|<per-char iconv chains>|convert.base64-decode/resource=php://temp
base64 of <?=`$_GET[0]`;;?> == PD89YCRfR0VUWzBdYDs7Pz4
convert.iconv.UTF8.CSISO2022KR  (prepends \x1b$)C)
memory-bomb oracle: repeated convert.iconv.UTF8.UCS-4LE | dechunk
Lightyear: convert.iconv.IBM1144.HP-ROMAN8|convert.iconv.IBM1122.IBM1026|convert.iconv.8859_1.IBM037
```


## Tools
- synacktiv/php_filter_chain_generator (prefix/payload generator)
- ambionics/wrapwrap (adds suffixes)
- eilon-avi/php-closure (adds suffixes, chain size independent of file)
- ambionics/lightyear (blind file-dump oracle with digit-set jumps)
- synacktiv/php_filter_chains_oracle_exploit (error-based file read, GET-safe)


## Notes
- Core trick (loknop, hxp CTF 2021 includer's revenge): generate arbitrary output purely with PHP filters, no file write required
- The full conversions{} map (per-base64-char iconv chains) is the reusable primitive; a brute-force PHP generator enumerates all 64 base64 chars' encodings
- Works against include sinks even when the attacker controls no file on the target
- Error-based oracle turns the same filter machinery into a read primitive against PHP file functions beyond include()


## Related
- file-inclusion (LFI/RFI parent)
- php wrappers (php://filter, php://temp, data://, expect://)
- SSRF cloud-ssrf (file:///proc/self/environ for env creds)
