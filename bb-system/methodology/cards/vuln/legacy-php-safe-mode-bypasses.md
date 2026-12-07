# Legacy PHP safe_mode Bypasses (Windows backslash, fopen srpath, proc_open LD_PRELOAD)

`network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/legacy-php-safe-mode-bypasses.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/legacy-php-safe-mode-bypasses.md)

> Three historical PHP safe_mode restriction bypasses (removed in PHP 5.4): a Windows leading-backslash command-path trick giving OS command execution, a srpath:// fopen write-outside-location trick, and a Linux proc_open LD_PRELOAD environment-injection path to run commands outside safe_mode.

## Fire when you see (fingerprints)
- ini_get('safe_mode') enabled (PHP <= 5.3; removed in 5.4.0)
- PHP_VERSION 5.2.9 or earlier on Windows for the backslash primitive
- empty safe_mode_exec_dir
- exec()/system()/passthru() still callable (not in disable_functions)
- proc_open() enabled with a writable directory (LD_PRELOAD variant)
- PHP 5.2.0 build for the srpath:// fopen bypass


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm you ALREADY hold PHP execution on the host (upload / LFI-include / existing RCE) AND it is jailed by safe_mode — preflight `var_dump(PHP_OS, PHP_VERSION, ini_get('safe_mode'), safe_mode_exec_dir, disable_functions)` (see Detection) · *expect:* `safe_mode=1` AND `PHP_VERSION ≤ 5.3` (Windows ≤5.2.9 for backslash; 5.2.0 for srpath; Linux proc_open for LD_PRELOAD) · *→* pass: P1 · fail (the expected case on this estate: observed PHP 8.5.7 ≫ 5.4, safe_mode removed in 5.4.0) → class not present, STOP, do not fire.
- [P0.2] authorized/controlled legacy host only; proxy on; operator-fires every exec rung; benign markers only (`id`/`whoami`/`hostname` per scope). Reference-only/legacy lab material (card Notes + floor rule 6).

**P1 · Surface mapping**
- [P1.1] Hunt subdomain sprawl (CT logs / DNS) for a stale legacy PHP ≤5.3 host — the ONLY way this class appears (current estate fingerprints PHP 8.5.7). Fingerprint PHP_VERSION + safe_mode on each candidate.
- [P1.2] On such a host, identify which primitive is live: `exec`/`system`/`passthru` callable + empty `safe_mode_exec_dir` (backslash, Windows); `proc_open` + a writable dir (LD_PRELOAD, Linux); `fopen` (srpath, PHP 5.2.0).

**P2 · Detection probes**
- [P2.1] *trigger:* Windows, PHP ≤5.2.9, empty exec dir · *do:* backslash loopback test (see `exec('\ping -n 1 127.0.0.1',…)` in Payloads) · *expect:* ping output / rc=0 → primitive live; `Invalid absolute path.` → patched (≥5.2.10) · note: empty result is NOT proof of patch — recheck disable_functions/exec_dir/PATH (card Detection) · operator-fires.
- [P2.2] *trigger:* PHP 5.2.0 build · *do:* `fopen("srpath://../…/x","a")` (see Payloads) · *expect:* a file written outside the intended location.
- [P2.3] *trigger:* Linux, proc_open enabled, writable dir · *do:* set `env['LD_PRELOAD']` to a writable `.so` hooking `getuid()` (see Payloads) · *expect:* the hooked lib runs the command outside safe_mode (output moved to `.comm1`).

**P3 · Confirmation**
- [P3.1] *do:* baseline exec WITHOUT the leading `\` (blocked / `Invalid absolute path.`) vs WITH the `\` prefix — the single `\` is the only delta · *expect:* the command executes only with the prefix → safe_mode path-construction bug (PHP #45997) confirmed · *→* P4 · operator-fires, benign marker.

**P4 · Exploitation ladder**
- [P4.1] *do:* benign command exec via the confirmed primitive — file-backed PoC writes a `cmd.bat`, runs it via the `\` launcher, reads redirected output from disk (card Exploitation); run `id`/`whoami`/`hostname` only · *expect:* benign-marker output returns → RCE as the web-server account · floor: benign marker ONLY, operator-fires, stop at proof, no pivot/lateral · boundary: for backslash, ONLY exec/system/passthru are confirmed — do NOT extend to every process API (card Notes); srpath = file-write-outside-location, LD_PRELOAD = exec-outside-safe_mode, each stays at one benign proof.

**P5 · Escalation & chaining**
- [P5.1] *do:* name the ceiling — arbitrary OS command execution as the web-server identity (backslash) / command exec outside safe_mode (LD_PRELOAD) = RCE · chain: php-useful-functions disable_functions/open_basedir bypass (card Related) IF the real jail is disable_functions not safe_mode — but this is NOT a generic disable_functions bypass · ⛔ all affected releases obsolete → reference-only; honest severity on the 8.5.7 estate = N/A unless a legacy host is produced.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: preflight var_dump (PHP_OS/VERSION/safe_mode/exec_dir/disable_functions) + baseline (no `\`, blocked) + modified (`\` prefix, benign output) with the single changed variable highlighted + raw req/resp + the benign-marker output file; video PoC preferred. Run the 8-gate; severity = demonstrated ceiling (benign-marker RCE on a legacy host = high/critical ON THAT HOST ONLY) — do NOT claim impact on the 8.5.7 production estate. Redact any host/path leakage per evidence-hygiene.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control (e.g. `Invalid absolute path.` → patched ≥5.2.10; safe_mode=0 or PHP≥5.4 → class gone; disable_functions blocks the exec family) + evidence ref to this card's `## Live results` and engagement hunt memory. Refutations first-class — every host fingerprinting as PHP ≥5.4 / safe_mode off is a refute-here; log it so the class isn't re-probed on the modern estate.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a benign read-only command executes ONLY with the primitive's delta and not without it — backslash rung: `exec('\ping -n 1 127.0.0.1')` / `whoami` / `hostname` returns output WITH the leading `\` while the no-`\` baseline is blocked (`Invalid absolute path.` = patched ≥5.2.10); LD_PRELOAD rung: the preloaded `getuid()` hook's command output surfaces in `.comm1`; srpath rung: a benign sentinel file appears OUTSIDE the intended location. A unique-token OOB callback is an equal first-class signal for any rung.
- **Success shapes:** per-OS — Windows backslash output (ping loopback reply, `whoami`→`domain\user`, `hostname`); Linux `id`→`uid=…`/`gid=…` via the LD_PRELOAD hook; srpath = file-written-outside-location (verbatim sentinel at the traversed path). Only `exec`/`system`/`passthru` are confirmed for the backslash flaw — a blocked `proc_open`/`popen` is NOT a negative for the exec family. An empty result on an old build is NOT proof of patch (re-check `disable_functions`/`safe_mode_exec_dir`/`PATH`/service-account process-creation rights).
- **Benign proof (floor):** ONE benign-marker command (`id`/`whoami`/`hostname`) or one sentinel file, operator-fired, one shot, stop at proof — no pivot, no persistence.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: benign-marker OS command execution on a CONFIRMED legacy host = Critical→High ON THAT HOST ONLY; a PHP≤5.3 + safe_mode fingerprint alone is `unreached` until proven; on the PHP≥5.4 estate (safe_mode removed in 5.4.0) = N/A.
- **Fallback:** clean deterministic oracle (per-OS benign output / OOB token / out-of-place sentinel); no judge needed.

**Dedup:** per-input · key = host + primitive (backslash-exec / srpath-fopen / LD_PRELOAD-proc_open); each host×primitive = its own finding; every host fingerprinting PHP≥5.4 / safe_mode off is a refute-here (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Preflight: var_dump(PHP_OS, PHP_VERSION, ini_get('safe_mode'), ini_get('safe_mode_exec_dir'), ini_get('disable_functions'))
- Verify backslash primitive with a loopback ping: exec('\ping -n 1 127.0.0.1', $out, $rc)
- PHP 5.2.10+ returns 'Invalid absolute path.' for the leading-backslash form
- Empty result on old build is NOT proof of patch: check disable_functions, safe_mode_exec_dir, PATH, service-account process-creation permissions


## Exploitation
- Windows: prefix command with '\' so php_exec() separator pointer is string start; with empty exec dir the launcher receives '\command' and runs it under the web-server identity
- File-backed web PoC writes a cmd.bat ('cmd>abysssec.txt 2>&1'), runs exec('\start cmd.bat'), reads redirected output from disk
- fopen srpath:// traversal writes a file outside the intended location (shared hosting, attacker can already run PHP)
- Linux proc_open: set env ['LD_PRELOAD'=>path.'/a.so'] (5th arg = child env); loader preloads lib while launching /bin/sh -c; a hooked getuid() runs the command from .comm before the shell finishes, output moved to .comm1


## Escalation
- Backslash primitive => arbitrary OS command execution as web-server account
- proc_open LD_PRELOAD => command execution outside safe_mode restrictions


## Bypasses
- Leading '\' confuses safe_mode command-path construction (PHP bug #45997, fixed 5.2.10)
- LD_PRELOAD via proc_open's custom-environment argument escapes safe_mode
- srpath:// scheme bypasses fopen path restriction


## Payloads
```
exec('\ping -n 1 127.0.0.1', $out, $rc)
exec('\start cmd.bat')
php -r 'fopen("srpath://../../../../../../../dir/pliczek", "a");'
$environment = ["LD_PRELOAD" => $path."/a.so"]; proc_open("id > /tmp/a", $spec, $pipes, ".", $environment);
```


## Tools
- exec()/system()/passthru()
- proc_open()
- fopen()
- a custom LD_PRELOAD .so hooking getuid()


## Notes
- NOT a generic disable_functions bypass; all affected PHP releases are obsolete, safe_mode removed in 5.4.0
- Shared code path means only exec/system/passthru are confirmed for the backslash flaw; do not extend to every process API
- Reference-only / legacy lab material; the backslash PoC executes the cmd request param as an OS command


## Related
- php-useful-functions-disable_functions-open_basedir-bypass
- PHP bug #45997
- CVE-less legacy
