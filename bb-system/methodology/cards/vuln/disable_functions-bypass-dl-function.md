# disable_functions Bypass via dl()

`network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-dl-function.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-dl-function.md)

> PHP's dl() loads a shared extension at runtime; an attacker-built native module exporting a command-exec function (wrapping execve/system) bypasses disable_functions, but it is only reachable on CLI/embed/CGI-cmdline SAPIs and requires writing a matching .so/.dll into extension_dir.

## Fire when you see (fingerprints)
- phpinfo / foothold output: PHP_SAPI value of cli, embed, or cgi-from-cmdline (NOT fpm-fcgi / apache2handler)
- dl() present and not in disable_functions; enable_dl allows dynamic loading
- Writable extension_dir path
- Known PHP_VERSION, architecture, debug/non-debug, ZTS/NTS, ZEND_MODULE_API_NO from phpinfo


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* this class is post-exploitation — it presupposes you already hold in-scope PHP code-exec; from that foothold run the triage PHP (`phpinfo()` + `php_sapi_name()` + `enable_dl` + `extension_dir` + `disable_functions`, see Detection) · *expect:* `PHP_SAPI` ∈ {cli, embed, cgi-from-cmdline} AND `dl()` present/not-disabled AND `enable_dl` allows AND a writable `extension_dir` · *→* pass: P1 · fail: SAPI is `fpm-fcgi`/`apache2handler`, or no `extension_dir` write, or no prior foothold → dead end, stop (check SAPI BEFORE building anything).
- [P0.2] stand up a controlled/throwaway instance matching the victim build for module testing; proxy on; confirm `php_sapi_name()` live (do not trust `function_exists('dl')` from old writeups). Floor: a failed `dl()` can kill the PHP worker — never test a mismatched module against a live/shared worker.

**P1 · Surface mapping**
- [P1.1] The live SAPI + `enable_dl` + `dl()` availability — the gate.
- [P1.2] The actual writable path into `extension_dir` (a separate file-write primitive, container/shared-hosting mistake, or post-exploit drop — a generic `/uploads` is NOT enough).
- [P1.3] The exact build-match parameters the `.so`/`.dll` must satisfy: `PHP_VERSION`, OS/CPU arch, ZTS/NTS, debug/non-debug, `ZEND_MODULE_API_NO`.

**P2 · Detection probes**
- [P2.1] *trigger:* SAPI gate passed · *do:* confirm `dl` is absent-because-SAPI vs absent-because-disabled, and that `enable_dl` is not locked (`INI_SYSTEM`, deprecated ≥ 8.3) · *expect:* `dl()` callable in this SAPI · *→* pass: P3 · fail: fall back to FPM/FastCGI / `LD_PRELOAD` / module-specific (Related `README.md`), stop.
- [P2.2] *trigger:* `extension_dir` known · *do:* test a benign throwaway-file write into `extension_dir` · *expect:* write succeeds — the real bottleneck cleared · *→* pass: P3 · fail: no `dl()` path here, stop.

**P3 · Confirmation**
- [P3.1] *do:* on a controlled box build a benign PHP extension matching the P1.3 ABI (`phpize`/`./configure`/`make`), export a no-op probe fn, drop it into `extension_dir`, `dl()` it · *expect:* `extension_loaded()` true + probe returns = module loads cleanly (ABI matches, worker survives) · *→* pass: P4. Floor: validate ABI on the throwaway instance first — a mismatch may crash the worker.

**P4 · Exploitation ladder**
- [P4.1] *do:* swap the probe for `bypass_exec($cmd)` wrapping native exec; `dl()` and run ONE benign command (`id`/`whoami`, use Payloads) · *expect:* command output returns = `disable_functions` bypassed, native code in-process · floor: benign command only; this is escalation of an already-held foothold, not a standalone finding.

**P5 · Escalation & chaining**
- [P5.1] Ceiling = full command execution bypassing `disable_functions` and `open_basedir` in-process; honest severity is the delta over the pre-existing PHP-exec foothold. Pairs with any file-write primitive that reaches `extension_dir`; if `dl()` is blocked, chain to Related `README.md` module/version-specific bypasses.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: triage output (SAPI / `enable_dl` / `extension_dir` / ABI params), the `extension_dir` write proof, the module load (`extension_loaded` true), the single benign-command output, raw req/resp. Run the 8-gate. Severity = honest delta — escalation of an existing in-scope foothold to a `disable_functions` bypass, not a standalone RCE; note the worker-crash risk was controlled by throwaway ABI-validation.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory — e.g. "`PHP_SAPI=fpm-fcgi` → `dl()` dead-end on IG web tier" is a first-class refutation that stops the next session rebuilding a module.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** after `dl()` loads the operator-built matching-ABI extension, `extension_loaded('bypass')` returns true AND the exported `bypass_exec()` returns benign read-only command output that PHP's `disable_functions` blocks — native code executing in-process. Reject only true negatives.
- **Success shapes:** Linux `.so` → `bypass_exec('id')`/`whoami` returns `uid=…`/`gid=…`; Windows `.dll` → `bypass_exec('whoami')` returns `DOMAIN\user` (or `systeminfo`). The intermediate no-op probe loading cleanly (`extension_loaded` true, worker survives) confirms ABI match before the exec rung. A failed/mismatched `dl()` that crashes the worker is a true negative, not the signal.
- **Benign proof (floor):** validate ABI on a throwaway instance first (a mismatch may kill the PHP worker); then one read-only command (`id`/`whoami`) via the loaded module. No shell, no file-write beyond the module, no persistence — this is escalation of an already-held in-scope PHP foothold.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: honest DELTA over the pre-existing PHP-exec foothold — full command exec bypassing `disable_functions`/`open_basedir` in-process; precondition (SAPI ∈ cli/embed/cgi-from-cmdline + writable `extension_dir` + prior foothold) recorded, not folded into the band.
- **Fallback:** clean deterministic oracle (per-OS command output).

**Dedup:** per-input · key = host + SAPI + writable `extension_dir` exec sink (one `dl()`-reachable exec primitive per host) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Run triage PHP: phpinfo(); echo PHP_VERSION, php_sapi_name(), PHP_ZTS, PHP_INT_SIZE*8, ini_get('enable_dl'), ini_get('extension_dir'), ini_get('disable_functions')
- Confirm whether dl is absent because disabled vs because SAPI does not support it
- If PHP_SAPI is fpm-fcgi or apache2handler, dl() is usually a dead end for web exploitation — check SAPI BEFORE building a payload
- Do not trust function_exists('dl')==true from old writeups; validate the live SAPI


## Exploitation
- Build malicious PHP extension matching victim build: phpize && ./configure && make (shared object under modules/)
- Export a PHP function e.g. bypass_exec($cmd) that wraps native command execution (execve/system)
- Upload compiled module into extension_dir, then: if(!extension_loaded('bypass')) dl('bypass.so'); echo bypass_exec($_GET['cmd']);
- Extension code runs inside the PHP process once loaded


## Escalation
- Loaded native extension executes arbitrary native code in-process -> full command execution bypassing disable_functions and open_basedir


## Bypasses
- dl() bypass is the primitive itself (loads native ext to regain exec); if not viable, fall back to FPM/FastCGI, LD_PRELOAD, or module/version-specific bypasses


## Payloads
```
dl('bypass.so'); echo bypass_exec($_GET['cmd']);
Windows variant: dl('bypass.dll')
```


## Tools
- phpize
- ./configure
- make
- gcc toolchain matching victim ABI


## Notes
- dl() only available for CLI and embed SAPIs, and CGI SAPI run from command line — usually NOT available in normal PHP-FPM/mod_php web requests
- Biggest bottleneck: need write access to extension_dir (arbitrary upload to /uploads is not enough) — exploitable in CTFs/weak labs, shared-hosting/container misconfig, a separate file-write primitive reaching extension_dir, or post-exploitation
- Module must match OS/CPU arch, libc/toolchain, ZEND_MODULE_API_NO, debug-vs-nondebug, ZTS-vs-NTS — mismatch fails or crashes (a failed dl() may kill the PHP worker)
- enable_dl is INI_SYSTEM and deprecated as of PHP 8.3.0 — usually cannot flip at runtime
- open_basedir is not the real barrier here; landing a valid .so in the extension load path is
- PHP 8+: disabled functions removed from function table, so userland enumeration differs from old posts


## Related
- README.md (broader module/version-dependent disable_functions bypasses)
