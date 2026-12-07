# disable_functions Bypass via PHP-FPM / FastCGI

`network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-php-fpm-fastcgi.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-php-fpm-fastcgi.md)

> Speaking raw FastCGI directly to a PHP-FPM listener lets an attacker inject PHP directives (auto_prepend_file, open_basedir) and load a malicious extension to achieve code execution even when disable_functions blocks system/exec.

## Fire when you see (fingerprints)
- PHP-FPM worker listening on TCP 127.0.0.1:9000 or a Unix socket /var/run/php/php-fpm.sock (e.g. php7.0-fpm.sock)
- SSRF primitive that supports gopher:// (reach backend FastCGI)
- phpinfo() output showing disable_functions populated but PHP-FPM reachable
- nginx/web server fronting php-fpm with fastcgi_pass misconfig allowing direct backend reach
- FastCGI parameters PHP_VALUE / PHP_ADMIN_VALUE in scope


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm you can speak raw FastCGI to a PHP-FPM pool on an in-scope, controlled host — direct TCP `127.0.0.1:9000`, a readable/writable Unix socket (`/var/run/php/php*-fpm.sock`), a `gopher://`-capable SSRF, or an nginx `fastcgi_pass` misconfig — AND `disable_functions` is populated (phpinfo or a blocked `system()`) · *expect:* live FCGI listener reachable + disable_functions non-empty · *→* pass: P1 · fail: no FastCGI reach / not hardened → class not present here, stop.
- [P0.2] proxy on; operator-fires every record; establish your controlled request/SSRF position; capture a clean baseline FastCGI response for the candidate SCRIPT_FILENAME (bogus vs real).

**P1 · Surface mapping**
- [P1.1] enumerate reachable FastCGI endpoints: TCP `127.0.0.1:9000` (+ other pool ports), each socket under `/var/run/php/`, and any SSRF sink accepting `gopher://127.0.0.1:9000/...`.
- [P1.2] enumerate a valid pool-executable `SCRIPT_FILENAME` (an existing `.php` under DOCUMENT_ROOT, e.g. `/var/www/html/index.php`); note `security.limit_extensions` — the pool runs nothing without this.

**P2 · Detection probes**
- [P2.1] *do:* send one raw FastCGI record with a bogus SCRIPT_FILENAME · *expect:* `Primary script unknown` (listener alive, script invalid) vs a real body (valid script) · *→* pass: P2.2 · fail: not a FastCGI speaker, next surface.
- [P2.2] *do:* via FCGIClient/Gopherus (see Payloads) inject `PHP_VALUE` with `auto_prepend_file=php://input` + `allow_url_include=On`, POST body `<?php phpinfo(); ?>` · *expect:* phpinfo returned = attacker PHP executed in-pool · *→* pass: P3 · fail: directive injection blocked → next surface.
- [P2.3] *do:* read `disable_functions` from that phpinfo · *expect:* note the value but DO NOT trust it — documented misleading oracle: `PHP_VALUE disable_functions=` shows empty yet enforcement still blocks calls (INI_SYSTEM; php_value won't overwrite) · *→* record, prove real enforcement at P3.

**P3 · Confirmation**
- [P3.1] *do:* baseline vs one-changed-variable — same request, body `<?php system('id'); echo PHP_EOL; phpinfo(); ?>` via the prepend · *expect:* `uid=...` returned → arbitrary OS exec confirmed; OR phpinfo shows empty disable_functions while `system()` is silent → only constrained PHP-exec confirmed (NOT a df bypass) · *→* pass (route by which held): P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* (constrained-exec rung) inject `open_basedir=/` via PHP_VALUE, then `readfile('/etc/hostname')` through the prepend · *expect:* file contents = open_basedir relaxed to arbitrary read · floor: read ONE benign file; if a read exposes 3rd-party secrets/PII, one redacted capture then stop.
- [P4.2] *do:* (true df-bypass rung, CONTROLLED target only) FuckFastcgi — stage a `.so` recompiled against the exact phpinfo PHP version/build in a writable dir, inject `extension_dir`+`extension` via `PHP_ADMIN_VALUE`, trigger load · *expect:* extension loads → OS command exec despite disable_functions = full RCE · floor: operator-fires; dropping a `.so` on a live host is invasive — controlled instance only, remove the artifact, no persistence.
- [P4.3] *do:* (pure-PHP variant) BorelEnzo `sendmail_path` abuse when `mail()` is callable + local MTA path known · *expect:* command runs via sendmail_path = RCE without a `.so` · floor: controlled target only.

**P5 · Escalation & chaining**
- [P5.1] CVE-2019-11043 (phuip-fpizdam) where nginx `fastcgi_split_path_info`+`fastcgi_pass` are misconfigured → pre-auth FPM RCE · floor: it corrupts FPM worker memory / can crash workers (availability risk) — CONTROLLED target only, stop at the first PoC signal, never run at volume on prod.
- [P5.2] ride the reach: FastCGI listener reachable only via `gopher://` SSRF = SSRF→RCE — cross-ref `cloud-ssrf` / `9000-pentesting-fastcgi`; the P4.1 `open_basedir=/` read pivots to local-file disclosure of app source/creds.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline FastCGI resp (bogus + valid SCRIPT_FILENAME), the exact crafted record (PHP_VALUE/PHP_ADMIN_VALUE visible), the changed variable, before (`system()` blocked) → after (executing), raw req/resp + HAR + screenshot of `id`/phpinfo. Run the 8-gate. Severity = demonstrated ceiling: arbitrary-read (P4.1) vs full RCE (P4.2/4.3/5.1) — do NOT claim RCE if only the misleading-empty-disable_functions constrained-exec held.

**P7 · Write-back**
- record confirmed / refuted (e.g. "PHP_VALUE df-clear refuted on this build — phpinfo empty but system() blocked") / blocked-by-control + evidence ref to this card's Live results and engagement memory. Refutations first-class — log the exact PHP version/build so the next session doesn't re-burn the extension recompile.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** via the in-pool `auto_prepend_file=php://input` prepend, benign `id` output (`uid=…`) is returned WHILE a baseline `system('id')` stays blocked — proving a TRUE disable_functions bypass (loaded `.so` extension / `sendmail_path` / CVE-2019-11043), or a unique-token OOB callback for blind. CRITICAL inversion: `phpinfo()` showing `disable_functions` *empty* is NOT the signal — documented misleading oracle (`php_value`/`php_admin_value` cannot overwrite the `INI_SYSTEM` `disable_functions`; enforcement persists). The lesser constrained rung confirms by a benign sentinel file (`/etc/hostname`) returned after `open_basedir=/` — arbitrary read, not RCE.
- **Success shapes:** RCE rung — Linux `uid=`/`gid=` from `id`, or an OOB token (FuckFastcgi `extension_dir`+`extension` `.so`-load, BorelEnzo `sendmail_path`, and CVE-2019-11043 pre-auth all land the same primitive → same signal). Arbitrary-read rung — verbatim contents of a benign non-secret file. `phpinfo()`-empty-disable_functions while `system()` is still silent = constrained-exec only, explicitly NOT a pass for the bypass oracle.
- **Benign proof (floor):** RCE → one benign `id` / OOB token; the `.so` stage is controlled-instance only — remove the artifact, no persistence; CVE-2019-11043 corrupts worker memory → stop at the first PoC signal, never at volume on prod. Read → ONE benign file; if a read exposes 3rd-party secrets/PII, one redacted capture then stop.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical for the true bypass (OS command exec via loaded extension / `sendmail_path` / CVE-2019-11043); the `open_basedir=/` arbitrary-read-only rung bands High — do NOT claim RCE when only the misleading-empty constrained-exec held. Precondition (raw-FastCGI reach: TCP 9000 / socket / `gopher://` SSRF / `fastcgi_pass` misconfig) recorded separately.
- **Fallback:** clean deterministic oracle (command output / OOB, plus sentinel-file read); never `phpinfo()`'s `disable_functions` value.

**Dedup:** per-input · key = each reachable FastCGI listener/pool (host + TCP port / socket path / SSRF sink) × exploit rung is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Enumerate/reach a FastCGI listener on 127.0.0.1:9000 or a readable/writable Unix socket
- Confirm you can speak raw FastCGI (direct TCP, socket, gopher:// SSRF, or proxy misconfig)
- Confirm a valid SCRIPT_FILENAME that the pool can execute
- Check phpinfo() for disable_functions, PHP version/build, extension_dir (but note phpinfo can misrepresent actual enforcement of disable_functions)


## Exploitation
- Gopherus to generate a FastCGI payload for the listener and inject FastCGI params (useful to set auto_prepend_file and relax open_basedir, NOT to clear disable_functions)
- PHP FCGIClient class (Pierrick Charron) with crafted PHP_VALUE: 'disable_functions= \nallow_url_include=On\nopen_basedir=/\nauto_prepend_file=php://input' plus POST body carrying PHP payload
- FuckFastcgi (w181496 / BorelEnzo fork): load attacker-controlled PHP extension via extension_dir + extension inside PHP_ADMIN_VALUE to get RCE despite disabled functions
- BorelEnzo pure-PHP variant abusing sendmail_path instead of a .so (needs mail() callable + local MTA path)
- CVE-2019-11043 PHP-FPM RCE via phuip-fpizdam


## Escalation
- FastCGI param injection -> auto_prepend_file=php://input -> arbitrary PHP execution within disable_functions constraints
- Load malicious .so extension via PHP_ADMIN_VALUE extension/extension_dir -> full RCE bypassing disable_functions entirely
- open_basedir relaxed to / -> arbitrary file read across filesystem


## Bypasses
- PHP_VALUE disable_functions= does NOT reliably re-enable disabled functions (disable_functions is INI_SYSTEM; php_value/php_admin_value will not overwrite it per PHP-FPM docs)
- phpinfo() may show empty disable_functions while enforcement still blocks calls - misleading oracle
- Real path to RCE is loading an external extension, not clearing disable_functions


## Payloads
```
$php_value = "disable_functions = \nallow_url_include = On\nopen_basedir = /\nauto_prepend_file = php://input";
PHP_ADMIN_VALUE with extension_dir=<writable> and extension=<malicious.so>
$code = "<?php system($_REQUEST['command']); phpinfo(); ?>" delivered as POST body with auto_prepend_file=php://input
fsockopen("unix:///var/run/php/php7.0-fpm.sock",...) + fwrite base64-decoded FastCGI record
```


## Tools
- Gopherus (https://github.com/tarunkant/Gopherus)
- FuckFastcgi (https://github.com/w181496/FuckFastcgi and BorelEnzo/FuckFastcgi fork)
- phuip-fpizdam (CVE-2019-11043)
- Vulhub CVE-2019-11043 docker env
- CyberChef (URL Decode -> To Base64 for payload prep)


## Notes
- Author doubts PHP_VALUE disable_functions clearing works in modern PHP-FPM; extension-loading (FuckFastcgi) is the reliable RCE path
- NOTE: malicious extension must be recompiled against the exact PHP version/build the server uses (check phpinfo)
- Real targets also need a writable location for the .so and a request path where the pool executes the chosen SCRIPT_FILENAME
- PHP 8+ : old sample extensions using TSRMLS_CC need adjustment


## Related
- 9000-pentesting-fastcgi.md
- php-useful-functions-disable_functions-open_basedir-bypass
