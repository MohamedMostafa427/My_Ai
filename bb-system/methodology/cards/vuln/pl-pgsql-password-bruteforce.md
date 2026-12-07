# PL/pgSQL Password Bruteforce

`pentesting-web/sql-injection/postgresql-injection/pl-pgsql-password-bruteforce.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/postgresql-injection/pl-pgsql-password-bruteforce.md)

> With PL/pgSQL and the dblink extension available, an attacker creates a server-side function that brute-forces PostgreSQL credentials from inside the database using self-connections.

## Fire when you see (fingerprints)
- PostgreSQL back end reachable via SQL injection or direct query access
- pg_language row for 'plpgsql' present (installed by default)
- PUBLIC holds USAGE on plpgsql language AND user has CREATE on target schema
- dblink extension present (or CREATE EXTENSION dblink permitted)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a PostgreSQL backend reachable via SQL injection or direct query access (this card is a post-exploitation primitive assuming that access already exists); run `SELECT version()` · *expect:* a PostgreSQL banner returns through your query channel · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] work on a controlled/test target with a DB user whose password you set yourself; proxy on; baseline a known-good query. Floor: the query access itself is a separate finding — do not treat this brute as the proof of access.

**P1 · Surface mapping**
- [P1.1] identify the exact query-exec channel (injectable param or SQL console) where you can both `CREATE FUNCTION` and `SELECT` its result back.

**P2 · Detection probes**
- [P2.1] *do:* `SELECT lanname,lanacl FROM pg_language WHERE lanname='plpgsql'` · *expect:* empty `lanacl` (PUBLIC holds USAGE) · *→* pass: P2.2 · fail: `{admin=U/admin}` = language locked down, likely blocked, stop.
- [P2.2] *do:* test `CREATE` privilege on the target schema (PG15+ no longer grants CREATE on `public` by default) · *expect:* create succeeds · *→* pass: P2.3 · fail: no CREATE, stop.
- [P2.3] *do:* check `dblink` exists, else `CREATE EXTENSION dblink` · *expect:* `dblink` callable · *→* pass: P3 · fail: cannot create extension, stop.

**P3 · Confirmation**
- [P3.1] *do:* create the `brute_force` function (Payloads) and call it twice for a known test user — once with the correct password, once with a wrong one · *expect:* the correct password returns the word (self-connect via `dblink` succeeds); the wrong one is swallowed by `sqlclient_unable_to_establish_sqlconnection` — proving the login-success/failure oracle · *→* pass: P4. Floor: use the DB user whose password you set yourself.

**P4 · Exploitation ladder**
- [P4.1] *do:* demonstrate the brute primitive over a TINY keyspace that includes the known test password (few-entry dictionary variant, Payloads) · *expect:* the function returns the correct password = mechanism proven · floor: ⚠ do NOT run the full `65..122` 4-char space (minutes-to-hours, resource abuse) against real credentials — prove on the controlled user and STOP at the trend.

**P5 · Escalation & chaining**
- [P5.1] *do:* use a recovered controlled credential to authenticate as the higher-privileged DB user, or pivot via `dblink` to another reachable host · *expect:* one auth success · floor: controlled creds only, one proof, then stop. Pivot to the **sql-injection** / **postgresql-injection** cards.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the `pg_language` ACL output, the `CREATE FUNCTION` statement, the before/after oracle calls (correct vs wrong password) with the returned word, raw query-channel req/resp, screenshot. Run the 8-gate. Severity = demonstrated ceiling (oracle proven / one controlled credential recovered), never "all DB passwords" extrapolated.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory; refutations are first-class (e.g. "`plpgsql` lanacl `{admin=U/admin}`", "no CREATE on schema (PG15+)", "`dblink` absent and CREATE EXTENSION denied", "target user does not exist so no confirm possible").


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a deterministic login-success boolean from the server-side `brute_force()` function, proven on a DB user whose password the OPERATOR set: the function RETURNs the candidate word iff the `dblink()` self-connect authenticates, and swallows `sqlclient_unable_to_establish_sqlconnection` on every wrong candidate (RETURN NULL) — correct-vs-wrong returns opposite, repeatable results. The login success/failure is the oracle; the "real table" here is the authentication itself, never a credential dump.
- **Success shapes:** privilege gate — `SELECT lanname,lanacl FROM pg_language WHERE lanname='plpgsql'` → empty `lanacl` (PUBLIC holds USAGE), CREATE on the target schema succeeds (PG15+ no longer grants CREATE on `public` by default), `dblink` present or `CREATE EXTENSION dblink` permitted. Oracle fire — correct password → word returned (self-connect `SELECT 1` succeeds); wrong → `sqlclient_unable_to_establish_sqlconnection` caught → NULL. Dictionary variant pulls a wordlist over `dblink` from a remote postgres. Locked-down negatives (NOT a vuln on this surface) — `lanacl {admin=U/admin}` (REVOKE applied), no CREATE on schema, `dblink` absent + CREATE EXTENSION denied, or the target user does not exist (no confirm possible).
- **Benign proof (floor):** confirm the oracle on the operator-set-password user over a TINY keyspace that INCLUDES the known password (few-entry dictionary variant) then STOP at the trend — ⚠ never run the full `65..122` 4-char space against real credentials (minutes-to-hours, resource abuse); no credential use beyond the single controlled proof.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: score the demonstrated ceiling — oracle proven / ONE controlled credential recovered; this is a POST-EXPLOITATION primitive presupposing SQL/query access (that access is a SEPARATE finding, not proven by this brute). A recovered controlled credential → auth as a higher-privileged DB user / `dblink` lateral is High at most, bounded by what was shown; never extrapolate to "all DB passwords." Precondition (plpgsql USAGE + CREATE on schema + `dblink` + a query-exec channel + the target user exists) recorded separately.
- **Fallback:** clean deterministic oracle (the `dblink` login-success boolean: correct→word, wrong→`sqlclient_unable_to_establish_sqlconnection`).

**Dedup:** collapse-by-root-cause · key = {db-host × the plpgsql-PUBLIC-USAGE + CREATE-on-schema + `dblink` misconfiguration} — one systemic DB-privilege finding (the recovered-credential rung tracked under it), not per-password (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- SELECT lanname,lanacl FROM pg_language WHERE lanname='plpgsql' (empty lanacl = PUBLIC can use)
- Verify CREATE privilege on the schema (PG15+ no longer grants CREATE on public by default)
- Confirm dblink function exists or can be created with CREATE EXTENSION dblink


## Exploitation
- Create a PL/pgSQL function that loops candidate passwords and calls dblink() to attempt a login, catching sqlclient_unable_to_establish_sqlconnection to detect failures and RETURN on success
- 4-char charset brute (chr(a)||chr(b)||... over 65..122)
- Dictionary attack: pull a wordlist over dblink from a remote postgres and try each entry


## Escalation
- Recovered credentials -> authenticate as higher-privileged DB user / lateral DB access via dblink to other hosts


## Payloads
```
CREATE OR REPLACE FUNCTION brute_force(host TEXT,port TEXT,username TEXT,dbname TEXT) RETURNS TEXT AS $$ ... FOR a IN 65..122 LOOP ... PERFORM(SELECT * FROM dblink('host='||host||' port='||port||' dbname='||dbname||' user='||username||' password='||word,'SELECT 1') RETURNS (i INT)); RETURN word; EXCEPTION WHEN sqlclient_unable_to_establish_sqlconnection THEN END; ... $$ LANGUAGE 'plpgsql';
select brute_force('127.0.0.1','5432','postgres','postgres');
dictionary variant: FOR word IN (SELECT word FROM dblink('host=1.2.3.4 user=name password=qwerty dbname=wordlists','SELECT word FROM wordlist') RETURNS (word TEXT)) LOOP ...
```


## Tools
- dblink (PostgreSQL extension)


## Notes
- Target user must exist on the DB for the brute to confirm
- Even 4-char brute may take several minutes
- REVOKE ALL PRIVILEGES ON LANGUAGE plpgsql FROM PUBLIC changes lanacl to {admin=U/admin}, signalling locked-down language


## Related
- sql-injection
- postgresql-injection
