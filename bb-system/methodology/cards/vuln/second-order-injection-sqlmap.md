# Second-Order SQL Injection with sqlmap

`pentesting-web/sql-injection/sqlmap/second-order-injection-sqlmap.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/sqlmap/second-order-injection-sqlmap.md)

> Automate second-order SQLi where the payload is stored in one request and executed when a later request reads/renders it, driving the full store-retrieve-execute flow with sqlmap.

## Fire when you see (fingerprints)
- Input stored in one endpoint but rendered/consumed by a different view/export/moderation/admin endpoint
- Registration/profile fields later shown in admin panels
- Filenames or image metadata queried later
- Sorting/filtering preferences saved server-side and replayed
- Workflow state executed only after a preview/export/moderation action
- Stored value with unmatched quote ' causes SQL error, HTML truncation, or 500 on a later consumer page
- Storage POST returns 302 redirect whose Location is the newly created record that immediately evaluates the stored value


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the store→consume split — a value you save in endpoint A is later rendered/parsed by a DIFFERENT consumer B (admin/view/export/moderation), and an unmatched `'` in the stored value breaks B (SQL error, HTML truncation at the render, or 500) while A merely stores (often a 302 to the new record) · *expect:* breakage surfaces on B, not A · *→* pass: P1 · fail: not second-order here, stop.
- [P0.2] controlled attacker account(s) for storage + a controlled consumer context (your own admin/moderation view or your own record's details/export); proxy on; save `store.txt` (the storage POST) and the trigger request (`details.txt`/`second.txt`). Floor: operator fires sqlmap; controlled accounts only.

**P1 · Surface mapping**
- [P1.1] enumerate store→consume pairs: registration/profile field → admin panel; filename/image EXIF → later query; saved sort/filter pref → replayed query; workflow state → preview/export/moderation render. One line per pair.
- [P1.2] for each pair capture the storage request (`store.txt`) and the exact consumer URL/request that reads it (the `--second-url` target, or a full `--second-req` file).
- [P1.3] note transport quirks that force the tooling: storage POST 302s to the new record (sink = `Location`)? fresh anti-CSRF token per store/trigger? session dropped after a bad probe?

**P2 · Detection probes** (manual, before sqlmap)
- [P2.1] *do:* store a single unmatched `'` in one field, then visit EVERY consumer · *expect:* SQL error / HTML truncation at the render / 500 on B = the second-step query is the injectable sink · *→* pass: P3 · fail: next field/consumer · floor: one quote, no dump.
- [P2.2] *do:* store balanced `''` (or `'-- -`) vs the single `'` · *expect:* the error vanishes when balanced = the quote is breaking SQL context, not tripping a generic input filter.
- [P2.3] *trigger:* the consumer reflects the stored value · *do:* store `' UNION SELECT 1,2,3-- -` (see Payloads), increment the column count until the consumer renders cleanly again, then swap a marker for `version()`/`user()` · *expect:* DB banner reflected in the rendered record = UNION column located.

**P3 · Confirmation**
- [P3.1] *do:* deterministic store→retrieve→execute — baseline (benign stored value, consumer renders normally) vs one-changed (payload stored), replaying the FULL flow each time (first response only stores, so a negative heuristic on A is not decisive) · *expect:* consumer behavior flips exactly per payload (error↔clean, or injected value reflected) · *→* pass: P4.
- [P3.2] *do:* confirm with sqlmap — `sqlmap -r store.txt -p <param> --second-url "<consumerURL>"` (or `--second-req details.txt`) · *expect:* sqlmap flags the param injectable via the second request.

**P4 · Exploitation ladder** (operator-fired, minimal)
- [P4.1] *trigger:* storage POST 302s to the sink · *do:* `--technique U`, follow the redirect, answer NO to resending the POST body so sqlmap GETs the generated `Location` as the consumer (see Payloads) · *expect:* UNION output in the rendered record.
- [P4.2] *trigger:* the injected value must reach the trigger verbatim · *do:* a tamper script that runs the side-effect chain (register payload as email → logout → login) and returns the payload unchanged — `--second-req` does NOT inject into a `*` placeholder, so route via tamper/`--preprocess`/local proxy · *expect:* each attempt replays the full flow.
- [P4.3] *do:* prove impact at the floor — `--banner`/`--current-db`/`--current-user`, or a single row from YOUR own record · *expect:* DB identity / one controlled row · floor: NO `-a` mass dump, NO third-party PII — one redacted row proves access, then stop.

**P5 · Escalation & chaining**
- [P5.1] full extraction with `-a` ONLY where scope explicitly permits, and stop at schema + one-record proof; chain: create account with SQLi in `email` → logout → login → trigger execution (see Escalation).
- [P5.2] pivot to first-order SQLi (Related: SQL injection) on sibling params; if stacked queries + `FILE` priv surface, note the SQL→RCE pathway as a hypothesis only — do not fire.

**P6 · Validation (8-gate) & evidence**
- [P6.1] stabilize diffing first — `--string`/`--not-string`/`--regexp`/`--code`/`--text-only` to pin the stable fragment; `--csrf-token`/`--csrf-url`, `--live-cookies cookies.txt`, `--safe-req`/`--safe-freq` to hold the session. Capture: `store.txt`, the trigger request, baseline vs payload consumer response, the injected value in the render, the sqlmap log, HAR. Run the 8-gate. Severity = demonstrated ceiling (one-row/schema read proven), not the imagined full dump.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card and engagement memory; second-order refutations are first-class — a consumer that never executes the stored value saves the next pass burning it.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator drives the FULL store→retrieve→execute flow twice — baseline (a benign stored value → consumer B renders normally) vs one-changed (the single stored payload) — and observes consumer B's behavior flip deterministically and repeatably (SQL error ↔ clean render, an operator-planted sentinel row, or a reflected `version()`/`user()` banner surfacing in B's render) tied to the STORED value, not to storage response A (whose negative basic heuristic is not decisive, since A only stores). sqlmap corroborates via `--second-url`/`--second-req` flagging the stored param injectable through the second request. Proof is the signal (a bounded-sleep timing delta or the planted sentinel/banner in B) — never the real table.
- **Success shapes:** per DBMS — MySQL `SLEEP()` / `error in your SQL syntax`; Postgres `pg_sleep()` / `PG::SyntaxError`; MSSQL `WAITFOR DELAY` / `Incorrect syntax near`; Oracle `dbms_lock.sleep` / `ORA-`; SQLite `randomblob`. UNION-reflected sink: increment selected-marker count (`' UNION SELECT 1,2,3-- -` → widen) until B renders clean, then swap one marker for `version()`/`user()` and read the banner in B. Second-order transport shapes that still confirm: storage POST 302s to the new-record `Location` (`--technique U`, follow redirect, answer NO to resending the POST body so the `Location` is GET'd as the consumer); fresh anti-CSRF per attempt (`--csrf-token`/`--csrf-url`/`--csrf-method`); session dropped after a bad probe (`--live-cookies`/`--safe-req`/`--safe-freq`); value must reach the trigger verbatim → tamper/`--preprocess`/local proxy (`--second-req` does NOT inject into a `*` placeholder). An unmatched `'` that breaks A (first-order) instead of B is a different finding, not a negative here.
- **Benign proof (floor):** operator-fired sqlmap, controlled accounts only; one unmatched `'` to locate the sink (no dump), then `--banner`/`--current-db`/`--current-user` or ONE row from the operator's OWN record as proof — NO `-a` mass dump, NO third-party PII; bounded sleeps only (no DoS); stop at the one-row/schema read.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: a demonstrated one-row / schema read through the second-order sink = High; a stacked-queries + `FILE`-priv SQL→RCE path is a hypothesis only (do not fire) and is scored solely if separately landed. Scored at the reach PROVEN, never the imagined full dump.
- **Fallback:** clean deterministic oracle (repeatable consumer-B flip / bounded timing delta / planted-sentinel row across the full store→retrieve→execute replay).

**Dedup:** per-input · key = each stored parameter × its delayed consumer sink (storage endpoint A + the consumer route-template B that executes it) — each store→consume pair is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Store a record containing an unmatched delimiter such as ' then visit every view/export/moderation/details endpoint that later consumes it
- Vulnerable query is in the second step if the stored value causes SQL error, HTML truncation where the record renders, or other failure on the consumer
- Confirm through the full store -> retrieve -> execute flow for every payload attempt
- For reflected UNION sink, increment selected marker count until the delayed page renders again, then replace markers with version()/user() to locate reflected columns


## Exploitation
- sqlmap -r store.txt -p param --second-url to point at the GET URL that executes/reads the injection
- sqlmap --second-req file.txt to supply a full custom trigger request from a file
- When storage POST redirects to the sink: use --technique U, follow the redirect, answer NO to resending the POST body so sqlmap requests the generated Location as a GET consumer
- tamper script that performs auxiliary actions (register payload as email, logout, login) and returns the payload unchanged - runs once per payload attempt
- --preprocess hook to modify the full HTTP request before send (add nonce/param/header normalization)
- --postprocess hook to strip dynamic HTML so sqlmap diffs only the stable fragment


## Escalation
- Full data extraction with -a only when engagement scope permits
- Chain complex flows: create account with SQLi in email -> logout -> login -> trigger execution request


## Bypasses
- --csrf-token / --csrf-url / --csrf-method when store or trigger needs a fresh anti-CSRF token per attempt
- --live-cookies cookies.txt to reload session cookies refreshed by a background browser/Burp macro
- --safe-req + --safe-freq to keep session alive when app logs you out after failed probes
- --string / --not-string / --regexp / --code / --text-only to stabilize diffing when sink response contains banners, ads, timestamps, or UGC junk
- --minify not here (that is viewstate) - noise reduction via --technique restriction when UNION already known


## Payloads
```
' UNION SELECT 1,2,3-- -
' UNION SELECT 1,2,3,4,5-- -
' UNION SELECT version(),user(),3,4,5-- -
sqlmap -r login.txt -p username --second-url "http://10.10.10.10/details.php"
sqlmap -r login.txt -p username --second-req details.txt
sqlmap -r create.req -p stored_parameter --technique U
sqlmap --tamper tamper.py -r login.txt -p email --second-req second.txt --prefix "a2344r3F'" --technique=U --dbms mysql --union-char "DTEC" -a
```


## Tools
- sqlmap
- custom tamper scripts (Python)
- Burp/local proxy via --proxy


## Notes
- --second-req does NOT replay the payload into a * placeholder in the second request; if the trigger needs the injected value use tamper/--preprocess/local proxy
- Do not rely on --eval for the second request; official --eval is for the primary request flow only
- A negative basic heuristic is not decisive for second-order since the first response only stores
- tamper function must return a payload (return it unchanged when only side-effect requests matter)


## Related
- sqlmap usage
- SQL injection
