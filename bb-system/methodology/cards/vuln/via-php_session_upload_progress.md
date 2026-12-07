# LFI2RCE via PHP_SESSION_UPLOAD_PROGRESS

`pentesting-web/file-inclusion/via-php_session_upload_progress.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/file-inclusion/via-php_session_upload_progress.md)

> Abuse PHP's upload-progress session writer to plant attacker-controlled PHP into a session file that an LFI then includes, yielding RCE even when the app never starts a session.

## Fire when you see (fingerprints)
- PHP backend with a reachable LFI/file-inclusion sink
- session.upload_progress.enabled=On (PHP default)
- session files stored at /var/lib/php/sessions/ (sess_<PHPSESSID>)
- Attacker can set the PHPSESSID cookie to a chosen value (controllable session id)
- Multipart form accepts a field named PHP_SESSION_UPLOAD_PROGRESS
- Target does not require session.auto_start


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm both legs of the chain — (a) a reachable LFI/file-inclusion sink (a param whose value is `include()`d server-side) and (b) a PHP backend. Point at the exact param + include evidence (e.g. `?page=../../../etc/passwd` returns passwd). *expect:* LFI on PHP confirmed. *→* pass: P1 · fail: no LFI or not PHP → class absent, stop.
- [P0.2] proxy on; controlled session; choose a PHPSESSID value (e.g. `iamorange`); baseline a multipart-accepting endpoint.

**P1 · Surface mapping**
- [P1.1] fix the session save path to include: default `/var/lib/php/sessions/sess_<id>`; note alternatives from phpinfo / LFI of php.ini (`session.save_path`, `/tmp`). One line per candidate path.
- [P1.2] identify any endpoint accepting `multipart/form-data` — the upload-progress writer fires on ANY multipart POST carrying a file part; the app needs no upload feature of its own.

**P2 · Detection probes**
- [P2.1] *trigger:* PHPSESSID is attacker-controllable. *do:* send the multipart POST with field `PHP_SESSION_UPLOAD_PROGRESS` + a file part + `Cookie: PHPSESSID=<chosen>` (curl in Payloads), then LFI-read the session path. *expect:* `sess_<chosen>` now exists. *→* pass: P2.2 · fail: no file → `upload_progress.enabled=Off`, stop. Note: plain `-d` (urlencoded, no file part) does NOT write the file — must be `-F` multipart with a real file part.
- [P2.2] *trigger:* session file created. *do:* set the progress value to marker `blahblahblah`; LFI-read `sess_<chosen>`. *expect:* the marker appears verbatim, serialized behind the `upload_progress_` + key prefix. *→* pass: P2.3.
- [P2.3] *trigger:* session file present. *do:* watch whether the file vanishes immediately after the request. *expect:* cleanup=On (default) → deleted post-upload → exploitation is a race; cleanup=Off → persists (trivial). *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* plant a BENIGN PHP marker as the progress value (`<?php echo "UPX-".md5(7);?>`) and LFI-include `sess_<chosen>` while it exists; baseline = including a clean file returns raw bytes. *expect:* the marker is executed (computed/echoed) not shown raw → PHP exec confirmed. Floor: benign marker only. *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* cleanup=On. *do:* win the race — parallelise plant (upload) + trigger (include) until the include catches the file present. *expect:* intermittent successful execution. Floor: bounded parallelism on a controlled target — a PoC race, not a sustained flood; stop at the first hit, operator-fires.
- [P4.2] *trigger:* the sink requires the payload at offset 0 (CTF needed content to start `@<?php`). *do:* strip the `upload_progress_` prefix — triple-base64 the payload and chain `php://filter convert.base64-decode` over the include (Escalation/Payloads); base64 decode drops the non-alphabet prefix bytes. *expect:* the payload lands at the start and executes. *→* pass: P4.3.
- [P4.3] *do:* escalate proven PHP-exec to a benign RCE proof — `id` / `hostname` / `uname -a`. *expect:* command output in the response = RCE demonstrated. Floor: read-only commands only; NO writes/exfil/destructive; one proof then stop.

**P5 · Escalation & chaining**
- [P5.1] LFI-free twin — upload-progress session serializer mismatch → PHP object injection (Related: deserialization). Pivot: the session is read back with a mismatched serializer handler, no LFI needed.
- [P5.2] php://filter LFI2RCE family (Related): the same `convert.base64-decode` gadget proven here enables sibling filter-chain RCE primitives.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture baseline (clean include), the multipart plant req/resp, the LFI read showing the written marker, the include executing (raw-vs-executed before/after), the benign `id` output, raw req/resp + HAR + screenshot; run the 8-gate; severity = RCE only if command exec landed, else the LFI alone (if the race is never won or the prefix is unstrippable).

**P7 · Write-back**
- record confirmed / refuted (upload_progress disabled, race unwinnable, prefix unstrippable) / blocked-by-control + evidence ref to this card's Live results and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays the chain and observes attacker PHP EXECUTE when the LFI includes the planted session file — first a benign PHP marker that is **computed/echoed, not shown as raw source** (baseline: including a clean file returns raw bytes), then a read-only OS command returning the per-OS pattern. Blind → a unique-token OOB callback from the egress IP.
- **Success shapes:** PHP-exec = benign marker evaluated, e.g. `<?php echo "UPX-".md5(7);?>` → `UPX-8f14e45fceea167a5a36dedd4bea2543` (computed, not the literal source); OS cmd = Linux `uid=`/`gid=` from `id` (or `hostname`/`uname -a`); OOB = unique DNS/HTTP token from the target. The session file is created ONLY by an `-F` multipart POST carrying a real file part + the `PHP_SESSION_UPLOAD_PROGRESS` field + a chosen `PHPSESSID` (plain `-d` urlencoded does NOT write it); `cleanup=On` (default) makes inclusion a race; the `upload_progress_` prefix is stripped with triple-base64 + `php://filter convert.base64-decode` when offset-0 content is required. True negatives / blocked: `session.upload_progress.enabled=Off` (no file) · race never won AND prefix unstrippable (LFI-only, no exec) · PHPSESSID not attacker-controllable.
- **Benign proof (floor):** benign marker + ONE read-only command, single proof then STOP; bounded parallelism for the race (a PoC race, not a sustained flood — no DoS); nothing written to disk beyond the transient session file; no persistence; operator-fires.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — server-side code execution (OOB or per-OS marker) via the included session file; if the race is never won or the prefix is unstrippable the ceiling drops to the underlying LFI's own reach (file read), not RCE.
- **Fallback:** clean deterministic oracle (benign PHP marker evaluated / `uid=` / unique OOB token).

**Dedup:** per-input · key = host + route-template of the LFI `include`/`require` sink (the param that includes the session file) — each distinct include sink is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send a multipart POST with field PHP_SESSION_UPLOAD_PROGRESS + any file part and a chosen PHPSESSID cookie; check that sess_<id> appears in the session dir
- Confirm the progress value (e.g. 'blahblahblah') is written verbatim into the serialized session file
- Check whether session.upload_progress.cleanup is On (default) — if so the file is deleted immediately after upload, making inclusion a race


## Exploitation
- Set Cookie: PHPSESSID=<chosen>; POST multipart with PHP_SESSION_UPLOAD_PROGRESS=<php payload> plus a file part to create sess_<chosen> containing attacker data
- Point the LFI at /var/lib/php/sessions/sess_<chosen> while the file exists so the embedded PHP executes
- Win the cleanup race (default cleanup=On deletes data right after upload) by repeatedly uploading + including in parallel


## Escalation
- Serialized session data is prefixed with session.upload_progress.prefix (default 'upload_progress_') + the key, so payload is not at the start of the file
- CTF constraint required the included content to begin with '@<?php'; remove the leading prefix by base64-encoding the payload 3 times and decoding with php://filter convert.base64-decode (base64 decode drops the non-alphabet prefix bytes, leaving only the attacker payload)
- Chain to full RCE once arbitrary PHP in the session file is included


## Payloads
```
curl http://127.0.0.1/ -H 'Cookie: PHPSESSID=iamorange' -F 'PHP_SESSION_UPLOAD_PROGRESS=blahblahblah' -F 'file=@/etc/passwd'
convert.base64-decode chained 3x over a triple-base64'd payload to strip the upload_progress_ prefix
```


## Tools
- curl
- php://filter convert.base64-decode wrapper


## Notes
- Works even when the app did not start a session and session.auto_start=Off
- A related object-injection path uses the same upload-progress session writer WITHOUT needing LFI (upload-progress session serializer mismatch — see deserialization page)
- Original technique: Orange Tsai HITCON CTF 2018 One Line PHP Challenge


## Related
- pentesting-web/file-inclusion
- pentesting-web/deserialization (upload-progress session serializer mismatch)
- php://filter LFI2RCE
