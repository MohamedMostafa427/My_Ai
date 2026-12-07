# LFI to RCE via PHP Temporary Upload Files

`pentesting-web/file-inclusion/lfi2rce-via-temp-file-uploads.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/file-inclusion/lfi2rce-via-temp-file-uploads.md)

> PHP stores every multipart upload in a temp file for the request's duration; an LFI that can include that temp path (found via wildcard/brute-force or a crash that interrupts cleanup) executes the uploaded PHP payload for RCE.

## Fire when you see (fingerprints)
- Confirmed LFI/include() taking attacker-controlled path (e.g. ?inc=, ?i=, ?page=)
- PHP backend accepting multipart/form-data uploads (any endpoint, even if it never persists the file)
- Windows PHP target (temp dir C:\Windows\Temp, prefix 'php', .TMP suffix) — brute-force feasible
- php://filter wrappers reachable through the include (for crash variant)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a working LFI/include sink (attacker-controlled path, e.g. ?inc= / ?i= / ?page=) AND that the app accepts multipart/form-data uploads anywhere (even an endpoint that never persists the file) · *expect:* the LFI includes a known local file; a multipart POST returns 200 · *→* pass: P1 · fail: no include sink or no multipart acceptance → class not present, stop.
- [P0.2] controlled target only; proxy on; baseline the LFI sink and one benign upload.

**P1 · Surface mapping**
- [P1.1] fingerprint OS + temp dir (Windows `C:\Windows\Temp`, prefix `php`, `.TMP` vs Linux `/tmp` or configured upload_tmp_dir) and list: the LFI sink, every multipart-accepting endpoint, and whether php://filter is reachable through the include (needed for the crash variant). OS decides the path: Windows → wildcard (feasible); Linux → needs a disclosure/race or a version-matched crash.

**P2 · Detection probes**
- [P2.1] *do:* include a known OS-specific absolute path via the LFI (`c:\windows\win.ini` on Windows / `/etc/passwd` on Linux) · *expect:* that file's contents → confirms OS and that absolute includes work · *→* pass: P2.2 (Windows) or P2.3 (Linux).
- [P2.2] *trigger:* Windows target · *do:* while a multipart upload carrying a PHP payload is in flight, include `c:\windows\temp\php<<` (FindFirstFile wildcard; narrow with `php1<<` / `phpA<<` — masks in Payloads) · *expect:* the payload marker in the response = the wildcard located the live temp file · *→* pass: P3 · fail: wildcard not honoured → try narrower masks, else P5.2.
- [P2.3] *trigger:* Linux target · *do:* assess a path-disclosure/race primitive (phpinfo, session upload progress) since blind suffix brute-force is impractical here; only if the target is a version-matched PHP 7.0/7.2 lab consider the crash variant · *expect:* a way to learn or keep the temp name · *→* pass: P3 · fail: no primitive → P5.2 · floor: the crash variant segfaults the worker (availability hit) — version-matched controlled lab ONLY, never a shared/production pool, operator-approved.

**P3 · Confirmation**
- [P3.1] *do:* upload a PHP payload carrying a unique marker (e.g. `spyd3r`) in a multipart part, then include its temp path (Windows wildcard, or the known/kept Linux path) · *expect:* the marker rendered in the include response = the temp file was included and executed before cleanup · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* Windows · *do:* include via the `php<<` wildcard to run the uploaded PHP → drop a minimal web-shell · *expect:* output from a benign cmd (id/whoami) · *→* RCE demonstrated · floor: bounded masks, no mass brute-force (DoS-adjacent), benign cmd, one proof, operator fires.
- [P4.2] *trigger:* version-matched 7.0/7.2 lab only · *do:* segfault-on-upload (string.strip_tags 7.0 / quoted-printable 7.2 payloads in Payloads) to interrupt cleanup and keep the temp file, then a bounded suffix search for the marker · *expect:* marker found → the include executes the payload · floor: worker-crash = availability impact — controlled lab ONLY, never production, operator-approved, bounded concurrency; do not use outside a matched build.

**P5 · Escalation & chaining**
- [P5.1] *do:* ride the included uploaded PHP → persistent web-shell → full RCE · *expect:* reliable command exec · floor: benign proof, clean up any dropped file.
- [P5.2] *trigger:* neither wildcard nor crash works (modern Linux, high-entropy temp names) · *do:* pivot to a sibling LFI2RCE that supplies a path oracle — phpinfo race (lfi2rce-via-phpinfo), php_session_upload_progress, nginx-temp-files (file-inclusion parent, Related) · *expect:* a temp-path disclosure that makes the include deterministic.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the multipart upload with marker + the include request (wildcard / temp path) + marker in the response + benign-cmd output + HAR/screenshot. Run the 8-gate. Severity = demonstrated ceiling: uploaded-PHP include executed = Critical (RCE); a race/crash observed without execution is unproven. Never run the crash variant just to "prove" availability impact.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "Linux high-entropy temp names, no oracle available", "wildcard not honoured by the sink") + evidence ref to this card's ## Live results and engagement memory. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** the unique marker (e.g. `spyd3r`) in the uploaded multipart PHP part is rendered/executed in the include response when the sink points at the live temp path = the per-request upload temp file was `include`d and executed before cleanup.
- **Success shapes:** Windows — `FindFirstFile` wildcard `c:\windows\temp\php<<` (narrow `php1<<`/`phpA<<`) locates the temp file → marker executes; Linux — the kept/known temp path included → marker executes; benign cmd output (Linux `uid=`/`whoami`; Windows `whoami` / `NT AUTHORITY\…`) from the dropped web-shell. A race/crash observed **without the marker executing** is unproven, not a confirmation.
- **Benign proof (floor):** one upload carrying a benign marker; bounded Windows masks, no mass brute-force (DoS-adjacent); benign cmd, single proof, clean up any dropped file; the PHP 7.0/7.2 segfault variant only in a version-matched controlled lab, NEVER a shared/production pool (worker crash = availability impact), operator-approved.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — RCE (uploaded PHP executed via the temp-file include).
- **Fallback:** clean deterministic oracle (marker executes / `uid=`).

**Dedup:** per-input · key = host + route-template of the `include` sink + the multipart-accepting endpoint / OS temp-dir (each sink is its own fix) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- PHP writes upload body to a temp file; deletes it at request end unless move_uploaded_file() is called — race the LFI against that cleanup
- Windows: GetTempFileName yields <path>\php<uuuu>.TMP, only lower 16 bits used -> max 65,535 names, brute-forceable
- Linux: temp names have high entropy -> direct brute force impractical; need a separate disclosure/race primitive to learn the path


## Exploitation
- Windows: FindFirstFile allows wildcards in LFI path -> include('c:\\windows\\temp\\php<<') locates the temp file; narrow with masks like php1<< or phpA<<
- Linux crash variant (PHP 7.0/7.2 specific): trigger a segfault with a php://filter chain during the multipart upload so cleanup is interrupted and the temp file survives, then LFI-include it from the temp dir and brute-force the 6-char suffix
- Upload a PHP payload file and include it via LFI to execute it


## Escalation
- Successful include of uploaded PHP -> RCE / web-shell


## Bypasses
- Windows wildcard include (php<<) sidesteps needing the exact randomized name
- Segfault-on-upload keeps the temp file past request end to defeat automatic cleanup


## Payloads
```
http://site/vuln.php?inc=c:\windows\temp\php<<   (Windows wildcard mask; also php1<< / phpA<<)
PHP 7.0 segfault: include("php://filter/string.strip_tags/resource=/etc/passwd")
PHP 7.2 segfault: include("php://filter/convert.quoted-printable-encode/resource=data://,%bfAAAA...%ff%ff%ff%ff...AAAA")
Brute-force loop: GET /index.php?i=/tmp/php{6-char a-zA-Z0-9 suffix} and check for payload marker (e.g. spyd3r)
```


## Tools
- requests (Python PoC: POST upload while triggering segfault, then brute-force /tmp/php<suffix>)
- easyengine/php7.0 Docker image (PHP 7.0 test env)


## Notes
- The php://filter segfault payloads are version-specific crashes for PHP 7.0/7.2, NOT reliable on current releases — reproduce only in a matching controlled env
- Default upload temp dir = configured upload_tmp_dir or the system temp dir
- 62^6 exhaustive suffix search is illustrative, not efficient — constrain candidate space from observed temp-name behavior or use bounded concurrency; don't overwhelm the target
- Core difficulty on Linux is predicting the intentionally randomized temp filename


## Related
- pentesting-web/file-inclusion/ (LFI techniques)
