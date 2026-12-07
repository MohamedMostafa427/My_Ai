# disable_functions bypass - PHP 7.0-7.4 (*nix only)

`network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-php-7.0-7.4-nix-only.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-php-7.0-7.4-nix-only.md)

> A memory-corruption PoC that abuses a debug_backtrace() use-after-free (PHP bug 76047) in PHP 7.0-7.4 on Linux to overwrite an internal closure function handler with zif_system, giving command execution despite disable_functions.

## Fire when you see (fingerprints)
- PHP version banner 7.0, 7.1, 7.2, 7.3 or 7.4 on a *nix/Linux host (X-Powered-By: PHP/7.x, phpinfo)
- disable_functions in php.ini blocks system/exec/shell_exec/passthru etc. but you can still write/run arbitrary PHP (webshell, file upload, LFI-to-PHP, deserialization gadget)
- Linux target (PoC die()s on PHP_OS containing 'WIN')
- opcache present (exploit uses str_shuffle to defeat string interning)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* you already have arbitrary PHP execution (webshell, upload, LFI-to-PHP, deserialization gadget) and disable_functions blocks system/exec/shell_exec/passthru. *do:* confirm PHP 7.0-7.4 (`phpversion()` / `X-Powered-By: PHP/7.x`), `PHP_OS` not Windows, and `ini_get('disable_functions')` non-empty. *expect:* PHP 7.0-7.4 on *nix + disable_functions set. *→* pass: P1 · fail (PHP 5/8, Windows, or no PHP-exec foothold): class absent, stop.
- [P0.2] controlled host; proxy on; baseline: via the foothold confirm you can run arbitrary PHP but a direct `system('id')` is blocked. floor: prefer a replica/controlled instance — the next phases run a heap-grooming exploit that can segfault the worker.

**P1 · Surface mapping**
- [P1.1] single surface — the PHP-exec foothold where the mm0r1 `exploit.php` can be placed/run (webshell, upload, include, unserialize); the exploit body is the payload, no external endpoint to enumerate.

**P2 · Detection probes**
- [P2.1] *do:* via the foothold dump `PHP_VERSION`, `PHP_OS`, `ini_get('disable_functions')`, and whether opcache is enabled. *expect:* 7.0-7.4, *nix, exec blocked, opcache present (the exploit uses `str_shuffle` to beat string interning). *→* pass: P3 · fail: out of the supported range → refute.

**P3 · Confirmation**
- [P3.1] *do:* drop the mm0r1 php7-backtrace-bypass `exploit.php` (Tools) and call `pwn('uname -a')` — BENIGN marker only (see Payloads). baseline = direct `system('uname -a')` returns the disabled-function error. *expect:* `uname -a` output rendered in the response, not `UAF failed` / `Couldn't determine binary base`. *→* pass: P4. floor: ⛔ memory-corruption — a failed UAF can segfault the FPM worker; ONE operator-fired controlled attempt, no retry-loop (repeated crashes = availability degradation = out-of-floor). If it dies, tune `$n_alloc` once, else abort.

**P4 · Exploitation ladder**
- [P4.1] read rung: `pwn('id'); pwn('uname -a'); pwn('hostname')`. *expect:* output as the web-server account → OS command exec by overwriting the internal closure handler with zif_system, defeating disable_functions. STOP — one benign marker is the proof. floor: no data exfil, no persistence.
- [P4.2] (reference-only) persistent shell / read DB creds / pivot (card Escalation): NAME it, do not fire on a live BB target. floor: ⛔ persistence + secret-exfil = out-of-floor — operator-approval + controlled host only.

**P5 · Escalation & chaining**
- [P5.1] ceiling = authed RCE amplifier: upgrades a constrained PHP-code-exec foothold (LFI/upload/deserialization) to full OS command exec — the delivery primitive sets reachability and base severity. If the version/OS gate fails, pivot to sibling disable_functions-bypass cards (imagick, mod_cgi, win32std). Reliability caveat: distro patches / heap layout affect success.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: version + disable_functions dump, baseline blocked `system()`, the exploit req + response showing `uname -a`/`id` output, screenshot/HAR. Run the 8-gate. Severity = demonstrated ceiling (authed RCE), honest about the required foothold; flag the worker-crash/availability caveat so triage knows it was operator-fired on a controlled instance.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "PHP 8 — out of range", "UAF unreliable on patched build") with evidence ref to this card's `## Live results` and engagement memory; refutations first-class (dead version ranges stop future burns).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** benign read-only command output (`uname -a`/`id`/`hostname`) rendered in the response from `pwn(<cmd>)`, WHILE the baseline direct `system(<cmd>)` returns the disabled-function error — the internal closure handler was overwritten with `zif_system`. The exploit's die strings are the negative, never a positive: `UAF failed`, `Couldn't determine binary base address`, `Couldn't parse ELF header`, `Couldn't get basic_functions address`, `Couldn't get zif_system address`. An OOB token confirms a blind command.
- **Success shapes:** Linux command output — `uid=`/`gid=` from `id`, the `uname -a` kernel string, `hostname`. Linux-only PoC (it `die()`s on `PHP_OS` containing `WIN`), so a Windows shape is N/A — not a negative.
- **Benign proof (floor):** one benign marker (`uname -a`/`id`) on a single operator-fired attempt. Memory-corruption: a failed UAF can segfault the FPM worker → controlled instance only, no retry-loop (repeated crashes = availability degradation), tune `$n_alloc` once then abort. No persistent shell, no secret/DB-cred exfil.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — OS command exec as the worker account defeating disable_functions (authed RCE amplifier; precondition = PHP 7.0-7.4 *nix + PHP-exec foothold, plus the heap-layout/distro-patch reliability caveat, recorded separately).
- **Fallback:** clean deterministic oracle (command output vs baseline blocked; OOB for blind).

**Dedup:** per-input · key = the PHP-exec foothold + the PHP 7.0-7.4 `debug_backtrace()` UAF (bug 76047) bypass primitive on host+SAPI (each distinct disable_functions-bypass mechanism/foothold is its own finding) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm you have arbitrary PHP execution but OS command functions are disabled: var_dump(ini_get('disable_functions'));
- Confirm PHP major/minor version with phpversion()/PHP_VERSION and that PHP_OS is not Windows
- Run the PoC calling pwn('uname -a') and observe command output rendered in the response


## Exploitation
- Drop the mm0r1 php7-backtrace-bypass exploit.php as a PHP payload (webshell, upload, include, or unserialize gadget chain) and call pwn("<cmd>")
- Mechanics: Vuln::__destruct unsets $this->a then grabs (new Exception)->getTrace() to retain a reference to a freed zend_string (UAF); Helper object is reclaimed into the freed slot to build arbitrary read/write (leak()/write() over $abc / $helper->a)
- Walk the ELF of the PHP binary in memory (parse_elf) to locate basic_functions table, then get_system() to resolve zif_system's address
- Craft a fake closure object inside $abc, set internal func type (offset 0xd0+0x38 = 1) and internal func handler (offset 0xd0+0x68 = zif_system), then invoke ($helper->b)($cmd) to run system($cmd)


## Escalation
- Command execution as the web-server account -> drop a persistent shell, read app secrets/DB creds, pivot
- If UAF fails, increase $n_alloc (default 10) to improve heap grooming reliability


## Bypasses
- Defeats disable_functions entirely by replacing an internal handler rather than calling a blocked builtin
- str_shuffle(str_repeat('A',79)) prevents opcache interning the trigger string so the UAF buffer is uniquely allocatable
- Dual backtrace path: (new Exception)->getTrace() for PHP<7.4, debug_backtrace() fallback when args missing on PHP>=7.4


## Payloads
```
pwn("uname -a");
write($abc, 0xd0 + 0x38, 1, 4); // internal func type
write($abc, 0xd0 + 0x68, $zif_system); // internal func handler
($helper->b)($cmd);
```


## Tools
- mm0r1/exploits php7-backtrace-bypass exploit.php


## Notes
- Historical PoC (dated 30/01/2020); memory layout, build options and distro patches affect reliability
- Reference implementation only — not destructive by itself but runs arbitrary OS commands, so treat as REFERENCE/operator-fire on real targets
- Bug: https://bugs.php.net/bug.php?id=76047


## Related
- disable_functions / open_basedir bypass parent (README.md)
- disable_functions-bypass-php-5.2.3-win32std-ext-protections-bypass.md
- LFI/file-upload/deserialization as the delivery primitive for the PHP payload
