# ORM Injection / ORM Leak Oracles

`pentesting-web/orm-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/orm-injection.md)

> Passing attacker-controlled keys/objects into ORM filter/where/find APIs (Django, Beego, Prisma, Strapi, Entity Framework/OData, Dynamic LINQ, Ransack) lets an attacker traverse relations and use operator predicates to leak secrets (passwords, reset tokens, TFA seeds) as a boolean/timing oracle, bypass filters, forge auth, and even reach RCE.

## Fire when you see (fingerprints)
- Handlers spreading request data into filters: Article.objects.filter(**request.data) (Django), prisma.article.findMany(req.body.filter) / where: req.query.filter (Prisma), Post.ransack(params[:q]) (Ruby)
- field__operator DSL in URLs: ?filter=created_by__user__password__icontains=pbkdf (Django/Beego); q=password=~$argon2id$ (Harbor)
- Strapi Content API with undocumented where key: ?where[updatedBy][resetPasswordToken][$startsWith]=d
- OData/EF: /odata/...?$filter=CreatedBy/TfaSecret ge 'M' ; result counts or pagination metadata reflecting matches
- Dynamic LINQ error 'Methods on type 'Assembly' are not accessible' on a sort/filter param
- Responses exposing an oracle: row presence, count, meta.pagination.total, response length, or timing; auth tables reachable via relations (updatedBy/createdBy/owner/user/admin)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* point at a request-data→ORM-filter sink — a param reaching `filter/where/find` (`?filter=`, `?where[...]`, `?q=`, `?sort=/order=`, OData `?$filter=`, GraphQL `where:`) plus an identifiable engine (Django / Node+Prisma / Strapi `/admin` / .NET-EF / Beego / Rails-Ransack). *expect:* a user key plausibly reaching an ORM predicate on a known stack. *→* pass: P1 · fail: no ORM-filter surface, class not present, stop.
- [P0.2] establish controlled attacker+victim accounts (both yours); proxy on; baseline the candidate list/search request — record status, `meta.pagination.total` / row-count / body-length / response-time.

**P1 · Surface mapping**
- [P1.1] Enumerate list/search endpoints that spread request data into queries — REST collection GETs with `filter/where/q/sort/order`, OData `$filter`, GraphQL `where:`. One line per shape.
- [P1.2] Flag the subset carrying a relation back to auth tables (`user/createdBy/updatedBy/owner/admin`) with secret columns (`password`, `resetPasswordToken`, `tfa_secret`, `api_key`) — these are the oracle-bearing sinks.
- [P1.3] Fingerprint the ORM engine (errors, headers, bundle strings, Strapi `/admin`, EF `$filter`) → load the matching primitive set from Exploitation; skip engines not present.

**P2 · Detection probes**
- [P2.1] *do:* Strapi/Prisma where-key smuggle — baseline `GET /api/<coll>` vs `GET /api/<coll>?where[id][$lt]=-1`. *expect:* both 200 but `meta.pagination.total`→0 on vuln; unchanged/stripped = patched. *→* pass: P3 · fail: next.
- [P2.2] *do:* Django/Beego lookup op — append `?<field>__startswith=a` or relational `...__user__password__icontains=pbkdf` (ref Payloads). *expect:* row-count/length delta between matching vs non-matching prefix. *→* pass: P3 · fail: next.
- [P2.3] *do:* OData/EF comparison — `?$filter=CreatedBy/TfaSecret ge 'M'&$top=1` (ref Payloads). *expect:* result count / pagination reflects the ge/lt match. *→* pass: P3 · fail: next.
- [P2.4] *do:* Dynamic LINQ parser probe — inject an invalid expression into a sort/filter param. *expect:* parser error, esp. `Methods on type 'Assembly' are not accessible` = reflection sink confirmed. *→* pass: P3 (RCE track) · fail: next.
- [P2.5] *do:* Prisma type-confusion — `{"resetToken":{"not":"E"}}` against a self/own-record endpoint. *expect:* predicate widens, matches rows a bare equality would not. *→* pass: P3 · fail: class refuted on this sink.

**P3 · Confirmation**
- [P3.1] *do:* deterministic baseline-vs-one-variable using a KNOWN value of YOUR OWN account — probe a matching vs a non-matching prefix of your own reset token/hash. *expect:* the oracle (total>0 vs 0 / length delta / timing) flips exactly with the known char — proves a real, controllable predicate oracle. *→* pass: P4. floor: calibrate on your own secret, never a third party's.

**P4 · Exploitation ladder**
- [P4.1] *do:* extract 3–5 chars of YOUR OWN account's secret prefix (reset token/hash) via the oracle, accounting for collation (case-insensitive default → use regex/GLOB/BINARY; MSSQL orders punct<digits<letters). *expect:* recovered chars equal the real value = extraction primitive proven. floor: STOP at own-account proof — one controlled extraction demonstrates it; do NOT exfil a real admin/third-party secret. If only a timing oracle exists, keep it low-volume single-shot — never fire catastrophic-backtracking `password__regex` (ReDoS = DoS, floor-barred).
- [P4.2] *do:* relation traversal / filter bypass — pivot `created_by__user__password` or a many-to-many loopback (`categories__articles__id`) to reach a guarded table via your own data. *expect:* the joined secret field becomes queryable through the relation.
- [P4.3] *do:* (Dynamic LINQ only, CVE-2023-32571) reach `MethodInfo.Invoke` with a BENIGN method returning Object (echo/identity), not an OS command. *expect:* method executes = RCE reachability proven. floor: benign call only — no command exec, no arbitrary assembly load against live infra.

**P5 · Escalation & chaining**
- [P5.1] Leaked reset/magic token (oracle, your controlled victim acct) → drive the normal reset flow (Strapi `/admin/forgot-password` + `/admin/reset-password`) → takeover of your OWN second account → admin JWT. Ceiling: controlled-account ATO. Chain → auth-bypass.
- [P5.2] Sibling chains (Related): `nosql-injection.md` (same operator-smuggle on Mongo), `server-side-javascript-injection.md`, `sql-injection` if the sink is raw SQL. Pivot: operator keys reach a non-ORM sink.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: baseline req/resp + modified req/resp with the single changed key highlighted + before/after oracle value (total/count/len/time) + recovered-char table matched against your known own-account value + raw HTTP + screenshot/HAR. Run the 8-gate. Severity = demonstrated ceiling: own-data boolean/count oracle = Med; proven cross-account secret-leak primitive = High; token-leak→controlled-ATO = Critical; Dynamic LINQ RCE reachability = Critical. Do not claim ATO/RCE unless the controlled chain actually landed.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control (validators strip unknown `where` keys; field+operator allow-list; sanitizeFilter) with evidence ref to this card's `## Live results` and engagement memory. Refutations are first-class — a stripped-key result stops the next session re-probing dead sinks.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a controlled boolean / count / length / timing oracle that flips deterministically with a KNOWN prefix of the operator's OWN account secret (reset token / hash) — matching vs non-matching prefix, repeated vs baseline — never extracting a third party's secret; the Dynamic LINQ sub-case confirms via the parser error + a benign reflected method echo / OOB.
- **Success shapes:** Strapi/Prisma where-key smuggle — `meta.pagination.total`/row-count flips (baseline vs `where[id][$lt]=-1`; matched vs non-matched `$startsWith` prefix); Django/Beego `field__op` (`__startswith`/`__icontains`, relational `created_by__user__password__contains`, M2M loopback) — row-count/length delta; OData/EF `$filter … ge/lt 'M'` — result-count/pagination reflects the comparison; Prisma type-confusion `{not}/{startsWith}/{contains}` — predicate widens; Harbor `q=password=~…` / `parseExprs` overwrite; a bounded timing/ReDoS oracle ONLY when responses are identical (single-shot); Dynamic LINQ — `Methods on type 'Assembly' are not accessible` parser error = sink, benign `MethodInfo.Invoke` echo = RCE reachability. Account for collation (case-insensitive default → regex/GLOB/BINARY; MSSQL punct<digits<letters) — a mis-ordered probe is not a true negative.
- **Benign proof (floor):** your own attacker+victim accounts; calibrate on a KNOWN prefix of YOUR OWN reset-token/hash, recover a few chars to prove the primitive then STOP — never exfil a real admin/third-party secret; token-leak→ATO driven on your OWN second account (Strapi `/admin/forgot-password`+`/admin/reset-password`); Dynamic LINQ benign method only, no OS command / no assembly load against live infra; keep timing low-volume single-shot (no catastrophic-backtracking `password__regex` = DoS).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: own-data boolean/count oracle = Medium; proven cross-account secret-leak primitive = High; leaked-token→controlled-account ATO (admin JWT) or Dynamic LINQ RCE reachability = Critical — only if the controlled chain actually landed.
- **Fallback:** clean deterministic oracle (boolean/count/length/timing flip on a known own value; parser-error + benign `Invoke` echo, OOB when blind, for Dynamic LINQ).

**Dedup:** per-input · key = host + route-template + the injected filter/where key (× ORM engine) — each leak-bearing sink needs its own field+operator allow-list fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send a relational/operator key and watch for differential responses (matched vs not) — presence/count/length/timing
- Safe differential: baseline GET /api/<collection> vs GET /api/<collection>?where[id][$lt]=-1 — on vulnerable Strapi both 200 but total changes to 0; patched strips the key so total unchanged
- Dynamic LINQ: send invalid expression to detect parser, then the blocked/allowed reflection pair; 'Assembly not accessible' error confirms sink
- Harbor/Beego: probe GET /api/v2.0/users?q=password=~$argon2id$ and watch returned rows
- Account for DB collation: default MySQL/MariaDB/SQLite/MSSQL often case-insensitive — use regex/GLOB/BINARY for case-sensitive secrets


## Exploitation
- Django: lookup expressions to brute secrets char by char — {"username":"admin","password_startswith":"a"}; relational traversal created_by__user__password__contains; group/permission M2M pivots created_by__user__groups__user__password
- Filter bypass: traverse a relation back to the guarded table so is_secret=False applies to a joined row while attacker relation selects secret data (categories__articles__id=2)
- ReDoS error/time oracle when responses are identical: password__regex with catastrophic backtracking (PostgreSQL has no regex timeout protection differences; MariaDB no timeout)
- Beego/Harbor: parseExprs overwrites non-relation segment so email__password__startswith=foo passes Filterable(email) but executes password__startswith; fuzzy builder appends __icontains after validation
- Prisma: include/select to pull related user password; where operator injection {startsWith}/{not}/{contains}; type confusion {"resetToken":{"not":"E"}} matches any user -> auth bypass; many-to-many loopback to leak unpublished/other data; OR/NOT + 1000-string CONTAINS_LIST for timing
- Strapi: smuggle undocumented where tree -> boolean oracle on resetPasswordToken/email, chain leaked token with /admin/forgot-password + /admin/reset-password for admin ATO + JWT
- EF/OData: TextFilter reflection helper wraps every string property in .Contains(term) (Directus CVE-2025-64748 leaked token/tfa_secret); $filter ge/lt comparison binary-search per char
- Dynamic LINQ (System.Linq.Dynamic.Core) CVE-2023-32571: reach any method via MethodInfo.Invoke (returns Object) -> OS command exec / load arbitrary assembly -> RCE
- Ransack: q[user_reset_password_token_start]=0..9 brute-force reset token


## Escalation
- Boolean/timing oracle -> full secret exfiltration (password hashes, salts, reset tokens, TOTP seeds) one char at a time
- Leaked reset/magic-link token -> account/admin takeover via normal reset flow -> admin JWT
- Dynamic LINQ reflection -> RCE and arbitrary assembly loading


## Bypasses
- Harbor filter:"false" deny-list bypassed because only first __ segment validated while parseExprs overwrites later segment
- Strapi validators inspect only known keys and silently keep unknown ones; query transformer merges via ...rest spread into ORM sink
- OData: even when contains() disabled, ge/lt comparison on exposed EDM properties still leaks
- Dynamic LINQ accessible-type allowlist bypassed because 2016 change allowed any public method returning an accessible type, and Invoke returns Object


## Payloads
```
{"created_by__user__password__contains":"pass"}
created_by__user__groups__user__password
{"created_by__user__password__regex":"^(?=^pbkdf2).*.*.*.*.*.*.*.*!!!!$"} (ReDoS oracle)
/search?filter=created_by__user__password__icontains=pbkdf (Beego)
email__password__startswith=foo (Harbor parseExprs overwrite)
{"resetToken":{"not":"E"},"password":"newpass"} ; resetToken[not]=E ; /reset?resetToken[contains]=argon2
GET /api/articles?where[updatedBy][resetPasswordToken][$startsWith]=d
GET /odata/Articles?$filter=CreatedBy/TfaSecret ge 'M'&$top=1
GET /posts?q[user_reset_password_token_start]=0 (Ransack)
```


## Tools
-  sqlmap-style custom brute scripts
- Z3 (not here)
- Joi/Ajv/Zod (defense)
- sanitizeFilter / Ransack allow-list (defense)


## Notes
- Treat any middleware translating user strings into ORM operators (Prisma/Sequelize wrappers, EF dynamic LINQ, Beego Filter, Ransack) as high-risk sinks unless strict field+operator allow-lists exist
- Collation calibration (punctuation/digit ordering, case sensitivity) dramatically speeds binary-search leaks
- Affected real CVEs: Strapi CVE-2026-27886/GHSA-rjg2-95x7-8qmx (fixed 5.37.0), Directus CVE-2025-64748, Dynamic LINQ CVE-2023-32571 (fixed 1.3.0), Harbor patch bypass v2.13.1


## Related
- nosql-injection.md
- server-side-javascript-injection.md
- 9200-pentesting-elasticsearch.md
- sql-injection

