# phar:// Deserialization (PHP Object Injection)

`pentesting-web/deserialization/phar-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/phar-deserialization.md)

> A phar:// path passed to a PHP filesystem function auto-deserializes attacker-crafted PHAR metadata into a live object, triggering a gadget's magic method (e.g. destructor system()) for RCE on PHP 7.x.

## Fire when you see (fingerprints)
- PHP application (PHP < 8.0 for automatic metadata deserialization)
- Attacker-controlled path reaches file_exists()/filesize()/file_get_contents()/fopen() etc.
- Ability to upload a file whose path can be referenced as phar://<uploaded>
- A usable gadget class with a dangerous magic method (__destruct/__wakeup) present in the app
- On PHP 8.x: explicit Phar::getMetadata() call on an untrusted archive


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm PHP (PHPSESSID cookie, `X-Powered-By`, `.php` routes) and its version band — PHP <8.0 auto-deserializes PHAR metadata on stream-wrapper open; on 8.x you instead need a reachable `Phar::getMetadata()` on untrusted input · *expect:* PHP confirmed + version band known + at least one filesystem function taking an attacker-influenced path exists · *→* pass: P1 · fail: not PHP, or no attacker-reachable filesystem sink, stop.
- [P0.2] controlled account with an upload primitive; proxy on; baseline a normal upload (record the stored server path) and a baseline filesystem-op request.

**P1 · Surface mapping**
- [P1.1] Upload endpoints that persist a referenceable server path (avatar, review/screenshot images, support attachments, import/CSV).
- [P1.2] Filesystem sinks on attacker-influenced paths: `file_exists`/`filesize`/`file_get_contents`/`fopen`/`getimagesize`/`is_file`, plus `?file=`/`?path=`/`?template=`-style params and server-side image re-processing.
- [P1.3] Whether any such path lets you set a `phar://` scheme (raw concatenation, no scheme allowlist).
- [P1.4] Gadget inventory: autoloadable classes with `__destruct`/`__wakeup` reaching a dangerous sink (source audit; or framework chains via PHPGGC).
- [P1.5] PHP 8.x only: explicit `Phar::getMetadata()` calls on untrusted archives (source/endpoint grep).

**P2 · Detection probes**
- [P2.1] *trigger:* a filesystem sink + a benign uploaded file at a known path · *do:* point the sink's path param at `phar://<uploaded-benign-file>` · *expect:* behavior differs from a plain path (distinct error/stat/timing) proving the `phar://` wrapper is honored · *→* pass: P2.3 · fail: wrapper blocked or sink unreachable, stop · floor: benign file only, no destructive op.
- [P2.2] *do:* upload a PHAR built with a JPEG magic-byte stub (`\xff\xd8\xff…`, see Payloads) through an image upload · *expect:* accepted and stored at a known path · *→* pass: P2.3 · fail: robust image parsing rejects it (the stub does NOT beat real decode) — need a non-image sink/upload.
- [P2.3] *do:* establish a usable gadget — source-audit for a `__destruct`/`__wakeup` → sink class, or select a PHPGGC chain for the framework in use · *expect:* at least one concrete gadget class present and autoloadable · *→* pass: P3 · fail: no gadget → metadata reconstructs but no exec; info-only, note and stop.
- [P2.4] *trigger:* PHP 8.x · *do:* confirm a code path calls `Phar::getMetadata()` on your uploaded archive · *expect:* that call is reachable with attacker input · *→* pass: P3 · fail: 8.x without `getMetadata` on untrusted input → not exploitable, stop.

**P3 · Confirmation**
- [P3.1] *do:* deterministic one-variable test — build a PHAR whose metadata is a BENIGN gadget (command = OOB DNS/HTTP callback or `id`), upload, trigger the filesystem op on `phar://uploaded` (use the `create_phar.php` / `setMetadata` in Payloads); compare against the same op on a plain file · *expect:* the gadget magic method fires only for the `phar://` archive (OOB callback hit / benign output / distinct side effect) · *→* pass: P4 · floor: operator-fires; benign command only.

**P4 · Exploitation ladder**
- [P4.1] *do:* prove code execution with a non-destructive command (`id`/`whoami`) or an OOB DNS/HTTP callback to your listener · *expect:* callback received / benign output reflected · floor: STOP at the benign proof — no destructive commands, no file writes, no lateral movement; operator fires each request.
- [P4.2] *do:* (alternative where command output isn't observable) gadget reads a single non-sensitive marker file to confirm in-context filesystem read · *expect:* marker content returned · floor: one marker only, no third-party/secret files.

**P5 · Escalation & chaining**
- [P5.1] name the ceiling — full RCE in the app's PHP context via the destructor→`system()` chain, demonstrated (not weaponized) by the benign callback. Chains: **deserialization / PHP object-injection gadget library** for app-specific chains; **file-upload bypass** (Related) when the image-signature/stub check must be defeated to land the PHAR. Anything past the benign proof (post-exploitation, destructive) needs explicit operator approval — out of scope here.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: the `create_phar` script + the uploaded artifact and its server path, baseline plain-path op vs `phar://` op (raw req/resp), the OOB callback log / benign command output, before/after. Run the 8-gate. Severity = RCE when code-exec is demonstrated; downgrade to object-injection / no-exec if only metadata reconstruction (no gadget) was shown.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control (PHP ≥8 without `getMetadata`, scheme allowlist, robust image parsing, no usable gadget) + evidence ref to this card's `## Live results` and engagement memory. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on a replay, the gadget's magic method fires ONLY for the `phar://<uploaded>` archive and not for the same op on a plain file — a unique-token OOB DNS/HTTP callback from the app's PHP context, OR benign read-only command output matched to the per-OS success set. Built by setting the PHAR metadata to a BENIGN gadget (`setMetadata`), uploading, then triggering a filesystem function (`filesize`/`file_exists`/`file_get_contents`/`fopen`/`getimagesize`) on `phar://uploaded`; the reconstruction+exec, not mere metadata parsing, is the signal.
- **Success shapes:** PHP <8.0 — stream-wrapper open auto-deserializes metadata (`__destruct`/`__wakeup` gadget → sink); PHP 8.x — only a reachable `Phar::getMetadata()` on the untrusted archive fires it; command-exec confirmed by `uid=`/`gid=` (Linux `id`), `NT AUTHORITY`/`systeminfo` (Windows), or the unique-token OOB callback (blind); alt rung — gadget reads a single non-sensitive marker file (in-context FS read) when command output is not observable; upload bypass — JPEG-magic stub (`\xff\xd8\xff` + `__HALT_COMPILER`) slips a simplistic signature check (does NOT beat real image decode). Metadata reconstructs but no usable gadget = object-injection, not RCE (downgrade, not a negative for the exec rung).
- **Benign proof (floor):** operator-fires each request; benign read-only command (`id`/`whoami`) or OOB token only — no destructive commands, no file writes, no lateral movement; one marker file for the FS-read rung (no third-party/secret files); stop at the benign proof (post-exploitation/weaponization needs explicit operator approval, out of scope here).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — RCE in the app's PHP context demonstrated (per-OS output or OOB callback); downgrade to object-injection / no-exec when only metadata reconstruction (no usable gadget) was shown. Precondition = PHP version band (<8.0, or 8.x with reachable `getMetadata`) + an attacker-influenced path into a filesystem sink with no scheme allowlist + a usable autoloadable gadget — recorded separately so the authenticated-upload requirement never silently discounts the Critical band.
- **Fallback:** clean deterministic oracle (per-OS read-only output or unique-token OOB callback fired only by the `phar://` archive).

**Dedup:** per-input · key = {filesystem-sink route-template × the attacker-controlled path param reaching `phar://` × the gadget chain} — each sink/entrypoint reaching the wrapper is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Find a filesystem sink taking an attacker-influenced path; test with phar:// wrapper on an uploaded archive
- Identify an autoloadable gadget class whose __destruct/__wakeup reaches a dangerous sink
- On PHP 8.x, grep for Phar::getMetadata() on untrusted input (metadata no longer auto-deserializes)


## Exploitation
- Build a PHAR whose metadata is a serialized gadget object (setMetadata($object)) and upload it
- Trigger a filesystem function on phar://uploaded.phar (e.g. filesize) → metadata object reconstructed → magic method runs
- Example gadget: AnyClass::__destruct { system($this->data) } with $data='whoami'


## Escalation
- Destructor/wakeup gadget chain → arbitrary command execution (RCE)
- Craft the PHAR stub to begin with JPEG signature bytes (\xff\xd8\xff) to slip past naive content-type/signature checks on upload


## Bypasses
- JPEG magic-byte stub prefix to evade simplistic image-signature validation (does NOT bypass robust validation / real image parsing)


## Payloads
```
$phar=new Phar('test.phar'); $phar->startBuffering(); $phar->addFromString('test.txt','text'); $phar->setStub("\xff\xd8\xff\n<?php __HALT_COMPILER(); ?>"); $phar->setMetadata(new AnyClass('whoami')); $phar->stopBuffering();
filesize("phar://test.phar");
php --define phar.readonly=0 create_phar.php
```


## Tools
- php CLI with phar.readonly=0


## Notes
- PHP < 8.0: opening phar:// via stream wrapper auto-deserializes metadata; PHP 8.0+ defers it to Phar::getMetadata()
- Requires a usable gadget class already present in the target application
- Classic PHP object-injection technique (RIPS Technologies 2018)


## Related
- pentesting-web/deserialization
- PHP object injection / gadget chains
- file upload bypass
