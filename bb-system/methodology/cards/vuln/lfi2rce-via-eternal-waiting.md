# LFI2RCE via Eternal Waiting (PHP temp-upload race)

`pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/file-inclusion/lfi2rce-via-eternal-waiting.md)

> Turns a relative-path LFI into RCE by uploading webshell temp files and hanging the include forever so you have time to brute-force PHP's randomly-named temporary upload files and include one.

## Fire when you see (fingerprints)
- PHP app with Local File Inclusion controlling a relative path inside include()
- PHP temp upload dir (upload_tmp_dir unset → system temp, commonly /tmp on Unix)
- Temp filenames shaped like php[a-zA-Z0-9]{6} (common, not guaranteed)
- Server stack is Apache mod_php, PHP-FPM, or Nginx (affects worker/timeout math)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a PHP LFI where a RELATIVE path is controlled inside `include()` · *expect:* including a known relative path reflects that file's content/parse in the response · *→* pass: P1 · fail: no relative-path include, class not present, stop.
- [P0.2] controlled target, LOW volume only; proxy on; baseline the include sink. Floor: this class inherently DoSes other clients when connections are held — cap at a handful of connections, measure-and-release, never sustain or run the keyspace brute-force on a live target.

**P1 · Surface mapping**
- [P1.1] the `include()` sink taking a relative path (the LFI); note that including the vulnerable page itself is enough to trigger the eternal-include loop.
- [P1.2] confirm the EFFECTIVE `upload_tmp_dir` and filename alphabet on THIS target (don't assume `/tmp` or digits — some containers drop digits); note the stack (Apache MPM + `MaxRequestWorkers` / PHP-FPM pool size / Nginx ~512) that sets the concurrency math.

**P2 · Detection probes**
- [P2.1] *do:* send ONE multipart upload (≤ `max_file_uploads`=20 benign marker files) to any endpoint, hold it briefly, and include one guessed temp path · *expect:* timing/error evidence that PHP stages uploads in the temp dir during the request = temp-upload primitive present · *→* pass: P2.2 · fail: uploads not staged/includable, class dead.
- [P2.2] *do:* on ONE connection include the eternal-wait file `/sys/kernel/security/apparmor/revision` (see Payloads); time the hang, then release · *expect:* the include hangs and pins the worker = eternal-wait primitive present · floor: ONE connection, release immediately after confirming the hang — never hold at scale · *→* pass: P3 · fail (absent in Docker): no eternal file, go to P5.1.

**P3 · Confirmation**
- [P3.1] *do:* on a controlled lab mirror (or a single low-volume pass), upload a benign-nonce webshell temp file, hang one include, and include that ONE known/disclosed temp name · *expect:* the nonce executes = chain mechanically proven · floor: the missing-limit proof is “uploads persist + include executes one staged file”; do NOT run the 56.8-billion-name brute-force against the live target (that is both DoS and unbounded scanning) — stop at the trend · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] RCE ceiling (lab/controlled only): one benign-nonce webshell executed via an included temp file · floor: never run the production-scale connection flood or keyspace brute-force; the honest live-target ceiling is LFI + a documented-but-DoS-gated RCE path · *→* P4.2.
- [P4.2] accelerator check (observe, don't weaponize): read PHP-FPM `request_terminate_timeout` (pool `www.conf`; `0`=disabled) and confirm whether a forced worker kill ORPHANS temp files · *expect:* a config/behavior reading showing timed-out uploads leave files on disk = acceleration condition present · floor: confirm the behavior only — do NOT mass-produce orphans on a live target.

**P5 · Escalation & chaining**
- [P5.1] if the eternal-wait file is absent (Docker) or the chain is DoS-gated, pivot to the sibling temp-file primitive the target exposes without a sustained flood — ref Related: `lfi2rce-via-temp-file-uploads` (segfault variant), phpinfo uploads, `compress.zlib` race, nginx temp files; pivot = which primitive is reachable.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the LFI include delta; the single-connection hang timing (start→release); upload-staging evidence; on lab, the executed nonce; raw req/resp + HAR; run the 8-gate; severity = demonstrated ceiling (usually LFI + credible RCE path, NOT full RCE unless safely shown on a controlled mirror); explicitly note that no sustained DoS was run.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory; a Docker-absent eternal file or a DoS-gated chain is a first-class blocked-by-control refutation.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on a controlled lab mirror (or a single low-volume pass), a UNIQUE benign nonce from an included uploaded temp webshell executes (nonce in the response) = arbitrary PHP; a unique-token OOB callback from the benign webshell is an equal first-class signal. The LIVE-target floor proof is the missing-limit TREND, not exploitation: uploaded temp files PERSIST in `upload_tmp_dir` AND one known/disclosed temp name includes-and-executes — never the 56,800,235,584-name keyspace brute-force or a connection flood.
- **Success shapes:** nonce echoed in-band, OR OOB token, OR a single `id`→`uid=`. The eternal-wait primitive confirms by the include pinning a worker on `/sys/kernel/security/apparmor/revision` — ABSENT in Docker containers (that absence is `unreached` → sibling pivot, not a clean negative). Confirm the EFFECTIVE `upload_tmp_dir` + filename alphabet on THIS target (some containers drop digits) rather than assuming `/tmp` / `php[a-zA-Z0-9]{6}`.
- **Benign proof (floor):** one executed nonce on a lab mirror, OR a handful of measure-and-release connections showing persistence — cap connections, never sustain the hold, never run the keyspace brute-force or mass-orphan temp files on a live target (this class inherently DoSes held clients).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: nonce executed on a controlled mirror = Critical (RCE); live-target honest ceiling = LFI (High) + a documented-but-DoS-gated RCE path, not full RCE. The `request_terminate_timeout` orphan-file accelerator is OBSERVED, never weaponised.
- **Fallback:** clean deterministic oracle (unique nonce echo / OOB token); no judge needed.

**Dedup:** per-input · key = the include-sink route-template (each LFI sink = its own finding; a Docker-absent eternal file or a DoS-gated chain is a first-class blocked-by-control refute-here) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm effective upload_tmp_dir and filename alphabet on the target rather than assuming /tmp or digits
- Derive actual filename alphabet from target environment (some containers generate names without digits)
- Measure server concurrency: Apache MaxRequestWorkers under active MPM, PHP-FPM pool size, Nginx ~512 parallel default
- Check PHP-FPM request_terminate_timeout (/etc/php/<ver>/fpm/pool.d/www.conf); 0 = disabled


## Exploitation
- Only a relative path inside an include must be controlled
- Upload many files per request (default max_file_uploads=20) carrying a webshell to populate PHP temp dir
- Make the include never end by including /sys/kernel/security/apparmor/revision (eternal read; NOT available in Docker containers)
- While the include hangs, use remaining connection(s) to brute-force the random temp filenames and include one → RCE
- Keyspace: 62^6 = 56,800,235,584 names (19,770,609,664 if no digits used)
- Apache math: 149 conns × 20 = 2980 temp files, last conn brute-forces (~530h @10req/s; ~19.7h with 4000 conns)
- PHP-FPM accelerator: if forced worker termination (request_terminate_timeout) skips end-of-request cleanup, timed-out uploads ORPHAN temp files on disk — repeatedly time out uploads to mass-produce candidates (100 conns×20/30s ≈ 66.7 files/s; 100000 files in ~25min → ~0.5h brute-force @300req/s)
- Including the vulnerable LFI page itself is enough to trigger the eternal include loop / timeout


## Escalation
- Successful include of a webshell temp file = RCE


## Bypasses
- Avoids needing nginx log poisoning, a segfault 0-day, or a path disclosure (listed pros of the technique)
- Orphaned-temp-file condition via forced PHP-FPM worker kill removes the need for long-lived DoS connections


## Payloads
```
include("/sys/kernel/security/apparmor/revision"); — eternal-wait file
max_file_uploads = 20 (default cap per request)
```


## Tools
- php -a CLI (to test eternal include)
- custom multi-connection upload + brute-force harness


## Notes
- This DoSes other clients while connections are held
- Temp-file cleanup behavior on forced worker kill must be confirmed against the specific PHP/FPM version — it is the whole acceleration mechanism
- Variant of the temp-file-upload segfault technique but without a 0-day


## Related
- lfi2rce-via-temp-file-uploads.md (segmentation-fault variant on PHP 7.0/7.2)
- PHP wrappers/protocols LFI techniques
