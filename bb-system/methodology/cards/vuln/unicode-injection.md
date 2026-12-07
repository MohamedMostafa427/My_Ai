# Unicode Injection - post-validation normalization/Best-Fit to ASCII metachars

`pentesting-web/unicode-injection/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/unicode-injection/README.md)

> When an app validates input in one Unicode representation but then implicitly normalizes/re-encodes/Best-Fit-converts it, benign-looking Unicode lookalikes mutate into ASCII metacharacters AFTER validation - yielding XSS, SQLi, path traversal/LFI, command injection or logic bugs.

## Fire when you see (fingerprints)
- Input validated then uppercased/lowercased/normalized before use (Unicode->ASCII transform after check)
- Microsoft SQL Server with varchar/char/text columns and non-UTF collations / code pages (CP1252 shown as iso_1)
- Implicit conversion nvarchar->varchar; dynamic SQL using non-Unicode literals 'payload' instead of N'payload'
- Case-insensitive collations (*_CI_* e.g. French_CI_AS) on security-sensitive comparisons
- Backend transforms \u prefix into % (㱋 -> %3c4b -> <4b)
- Backend mishandles emojis / converts between Windows-1252 and UTF-8 then to ASCII


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm ≥1 fingerprint — a filtered field later uppercased/lowercased/normalized or stored in MSSQL `varchar/char/text` under a non-UTF/CI collation (`iso_1`/CP1252), or a backend rewriting `\u`→`%`, or emoji/encoding-mismatch handling. Point at the exact param + the transform evidence. *expect:* a value sent in one representation is stored/echoed as a different ASCII char. *→* pass: P1 · fail: class not present here, stop.
- [P0.2] establish controlled attacker+victim accounts; proxy on; capture a clean baseline comparing **pre-insert request** vs **post-read stored/rendered** value — the mutation hides in the read-back, not the reflected request.

**P1 · Surface mapping**
- [P1.1] enumerate every field validated/filtered then reused in a sink — HTML render, SQL literal, filesystem path, OS command, equality/allow-deny check. One line per sink class.
- [P1.2] if MSSQL observable: map narrow (`varchar/char/text`) vs `nvarchar` columns and the collation (`SERVERPROPERTY('Collation')`, `INFORMATION_SCHEMA.COLUMNS`); narrow + non-UTF + `*_CI_*` is the hot path.

**P2 · Detection probes**
- [P2.1] *trigger:* filtered field reaches storage/render · *do:* send one fullwidth lookalike `U+FF1C ＜` through the filter · *expect:* the **stored/read-back** value shows ASCII `<` (Best-Fit/normalize mutated it post-filter) · *→* pass: P3 · fail: next.
- [P2.2] *trigger:* backend takes `\u`-style escapes · *do:* send `㱋` (`㱋`) / `<` · *expect:* backend emits `%3c`→`<` (prefix rewrite) · *→* pass: P3 · fail: next.
- [P2.3] *trigger:* CI collation on a security comparison · *do:* submit an identifier differing only by case or a fullwidth variant (`IIF('abc'='ABC',1,0)`-style collision) · *expect:* treated-equal where the app assumed case-sensitive · *→* pass: P3 (logic branch) · fail: next.

**P3 · Confirmation**
- [P3.1] *do:* baseline vs one-changed-variable — insert the ASCII payload (filter blocks/logs it benign) vs the Unicode lookalike (passes filter); read the post-storage value for both · *expect:* the lookalike row holds the real metachar while the filter recorded it benign — mutation is provably post-validation · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] Stored XSS — store the `<script>`/`<img onerror>` lookalikes (see Payloads), render in **your** victim context · *expect:* `alert(document.domain)` fires in the victim view. floor: controlled victim only, no injection into shared/other-user surfaces.
- [P4.2] SQLi — inject one balanced fullwidth quote to force a provable delta · *expect:* parse error or boolean flip. floor: read-only boolean/error proof — no `UPDATE/DELETE/DROP`, no stacked queries.
- [P4.3] Path traversal/LFI — store the dot/backslash lookalikes that mutate to `..\..\..\Windows\win.ini` (see Payloads), trigger the path reuse · *expect:* one benign non-sensitive file reads back. floor: one file, then stop.
- [P4.4] `?`-fallback / emoji chain — rebuild blocked syntax (`<?php`, `<img onerror>`) via `?`-fallback or the Windows-1252→UTF-8→ASCII chain in Payloads · *expect:* reconstructed metachar lands in the sink. floor: benign marker payload.

**P5 · Escalation & chaining**
- [P5.1] CI-collation logic bypass → collide a privileged username/API-key/role/object-ID/allow-deny entry · *expect:* an authz/identity decision flips. floor: controlled accounts, one-record proof, stop.
- [P5.2] chain to Related sinks once the metachar lands unescaped: full SQLi (→ SQLi card), stored-XSS→ATO, LFI→source/secret disclosure, command injection. pivot: mutated metachar reaches that sink un-re-validated.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture pre-insert payload (benign Unicode), post-read stored value (ASCII metachar), the filter log/response proving it passed, baseline vs modified, raw req/resp, and screenshot/HAR of the sink firing (alert / file contents / SQL error). Run the 8-gate; severity = demonstrated ceiling (stored XSS in a controlled context ≠ universal; a boolean SQLi ≠ a claimed dump).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory; note the winning representation + collation. Refutations first-class — a UTF-8-end-to-end stack with a binary collation kills this class; log it.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on a one-changed-variable replay (the ASCII form blocked/logged-benign by the filter vs the Unicode lookalike that passes it), compare the PRE-insert payload against the POST-read stored/rendered value — the lookalike row holding the real ASCII metachar while the filter recorded it benign proves the mutation is POST-validation — then confirm the landed sink with its own class oracle: XSS → a headless browser renders the stored value in the operator's OWN victim context and a benign DOM marker EXECUTES (not that the lookalike merely stored); SQLi → a repeated timing delta on a boolean/sleep predicate (vs baseline) or an operator-planted sentinel row — never the real table; LFI/path-traversal → one benign non-sensitive file (e.g. `..\..\..\Windows\win.ini`) returned verbatim; command-injection → a unique-token OOB callback or a benign per-OS marker (`uid=`/`gid=` Linux · `NT AUTHORITY\SYSTEM` Windows), read-only.
- **Success shapes:** fullwidth/compatibility lookalike → ASCII metachar on narrow-column / `nvarchar`→`varchar` Best-Fit conversion (`U+FF1C ＜`→`<`); `\u`→`%` prefix rewrite (`< → %3c → <`); `?`-fallback reconstruction of blocked syntax (`<?php`); Windows-1252→UTF-8→`ASCII//TRANSLIT` emoji/encoding-mismatch chain resurrecting `<img onerror>`; per-DBMS SQLi fingerprint — MSSQL `WAITFOR DELAY`/`Incorrect syntax near` is the hot path given narrow `varchar/char/text` + non-UTF `*_CI_*` collation (also MySQL `SLEEP()`, Postgres `pg_sleep()`, Oracle `dbms_lock.sleep`/`ORA-`, SQLite `randomblob`); CI-collation case/fullwidth collision (`IIF('abc'='ABC',1,0)=1`) on a security comparison. A missing sink shape (a Windows SQLi fingerprint, a sandboxed-origin XSS downgrade) is a reduced ceiling, not a negative for the others.
- **Benign proof (floor):** controlled victim context only, no injection into shared/other-user surfaces; read-only boolean/error SQLi — no `UPDATE/DELETE/DROP`, no stacked queries; ONE benign file then stop; benign DOM marker (never `alert()`) / OOB token; one-record proof on any CI-collation collision.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: stored XSS in another controlled user's context / a planted-sentinel SQLi data path / cross-account LFI of a secret = High; injection → code-exec, or a CI-collation collision beating an allow/deny or role check (privileged identity) = Critical; a boolean/timing-only SQLi with no data path = High-at-most. Precondition = a validate-then-transform boundary + the mutated metachar reaching the sink un-re-validated — recorded separately.
- **Fallback:** clean deterministic oracle per injection sink (DOM marker / timing+per-DBMS / sentinel file / OOB-per-OS); the CI-collation logic/authz branch has no clean programmatic oracle → LLM-judge on the raw PoC+response only, grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), flagged judge-confirmed.

**Dedup:** mixed — per-input for each landed injection sink (XSS/SQLi/LFI/cmd-inj param = its own fix) · collapse-by-root-cause for the shared validate-then-normalize/Best-Fit locus and the CI-collation identity collisions (one canonicalization/collation fix, count the sinks it feeds) · key = {sink route-template × param × the mutation (normalize / Best-Fit / `\u`→`%` / encoding-chain)} for the former, {the transform locus / the CI-collated comparison} for the latter (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Recon MSSQL collation/code page: SELECT SERVERPROPERTY('Collation'); SELECT DATABASEPROPERTYEX(DB_NAME(),'Collation'); query INFORMATION_SCHEMA.COLUMNS for DATA_TYPE/CHARACTER_SET_NAME/COLLATION_NAME
- Compare PRE-insert vs POST-read values (not just the reflected request) to catch DB-side mutation
- Check whether the app uses VARCHAR metadata + Unicode client input; probe both 'payload' and N'payload'
- Test case collisions: SELECT IIF('abc'='ABC',1,0) and LIKE under CI collation
- Try \u-prefixed chars to see if backend rewrites \u to %


## Exploitation
- SQL Server Windows Best Fit: fullwidth/compatibility Unicode lookalikes silently map to ASCII metachars on nvarchar->varchar conversion (not standard normalization)
- Stored XSS after DB storage: insert N'<script>alert(x)</script>' lookalikes that filter misses but MSSQL converts to real <script> when later rendered
- Path traversal/LFI after storage: Unicode dot/slash/backslash lookalikes stored in narrow column become ..\..\..\Windows\win.ini when reused to build paths
- ? fallback reconstruction: when no Best Fit mapping exists, Windows code pages fall back to ? - rebuilds blocked syntax like <?php
- Unicode normalization (uppercase/lowercase) transforms Unicode to new ASCII chars post-check
- \u -> % transform injects arbitrary chars (< -> %3c -> <)
- Emoji / encoding-mismatch chain: Windows-1252->UTF-8 then UTF-8->ASCII//TRANSLIT normalizes a quote-like char into < making img onerror payload execute


## Escalation
- Stored XSS in victim/rendered context
- SQLi via injected quote/metachars
- Path traversal/LFI to read sensitive files
- Command injection; logic bypass (CI-collation collisions on usernames/API keys/role names/object IDs/allow-deny lists)


## Bypasses
- Defeats ASCII-only input filters because the dangerous char only exists AFTER post-validation conversion/normalization
- CI collations defeat case-sensitive allow/deny-list and equality assumptions


## Payloads
```
FULLWIDTH LESS-THAN U+FF1C '＜' -> '<' in narrow varchar column
N'〈script〉alert(ʹxʹ)〈/script〉' -> <script>alert('x')</script>
N'．．∖．．∖．．∖Windows∖win.ini' -> ..\..\..\Windows\win.ini
N'<˭php' -> <?php (? fallback)
< (char 㱋 '㱋' => %3c4b => <4b when \u->% )
mb_convert_encoding($a,'UTF-8','Windows-1252') then iconv('UTF-8','ASCII//TRANSLIT',...) on '＜img src=x onerror=alert(document.domain)//' -> <img src=x onerror=alert(document.domain)//
```


## Tools
- unicode-explorer.com (find needed lookalike chars / codepoints)


## Notes
- Core pattern: (1) validate in one representation, (2) implicit convert/normalize/re-encode, (3) converted value becomes dangerous after validation
- MSSQL 'text' literals are non-Unicode by default even into NVARCHAR columns - use N prefix for wide strings
- Try fullwidth, modifier and other compatibility chars for < > ' " / \ . - ?


## Related
- pentesting-web/unicode-injection/unicode-normalization.md
- SQLi
- XSS
- path-traversal / LFI
- WorstFit (Orange Tsai/DEVCORE), Synacktiv SQL Server Unicode

