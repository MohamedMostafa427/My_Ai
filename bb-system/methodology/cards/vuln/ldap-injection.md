# LDAP Injection

`pentesting-web/ldap-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/ldap-injection.md)

> Injection into LDAP search filters built from unsanitized user input — manipulates filter logic to bypass authentication/authorization, enumerate attributes, and blind-extract directory data char-by-char.

## Fire when you see (fingerprints)
- Login or search forms backed by an LDAP/AD directory (search-then-bind authentication)
- Directory servers: OpenLDAP (executes only first filter), ADAM/Microsoft LDS (errors on two filters), SunOne Directory Server 5.0 (executes both)
- phpLDAPadmin present (Google dork: intitle:"phpLDAPadmin" inurl:cmd.php)
- Filter templates mixing uid with memberOf group gates
- Login handlers that decode input more than once before building the filter
- Zimbra with external LDAP search-filter auth + lazy auto-provisioning


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* find a login or search backed by an LDAP/AD directory (search-then-bind), phpLDAPadmin (`intitle:"phpLDAPadmin" inurl:cmd.php`), or a filter mixing `uid` + `memberOf` gate — point at the exact param + evidence it is directory-backed (leaked `javax.naming`/`ldap_*`/directory-server banner, a memberOf group gate, filter-syntax error) · *expect:* a bare `*` or an unbalanced `)` perturbs the response or throws a filter-syntax error · *→* pass: P1 · fail: DB/custom-auth login (e.g. a PHP `login`/`prelogin` with no directory evidence) → class not present on that surface; pivot to staff portals or stop.
- [P0.2] controlled in-group + out-of-group test users (for the group-gate rung); proxy on; baseline the login/search request. For a staff/admin portal or sibling corporate hosts: archive the scope ticket ID first.

**P1 · Surface mapping**
- [P1.1] Staff/back-office directory logins — a staff/admin portal, self-hosted GitLab (LDAP auth), orchestration/BI dashboards on sibling corporate hosts — search-then-bind candidates (the public app's auth is session-cookie/custom, no directory fingerprint).
- [P1.2] Directory-backed SEARCH features — people/user directory, group lookup, member/address-book search in a staff/admin portal where input lands in a filter.
- [P1.3] Filter templates with a `memberOf` group gate (authz applied after bind) — the group-gate-bypass surface.

**P2 · Detection probes**
- [P2.1] *do:* inject `*` into user and/or password (see wildcard line in Payloads) · *expect:* `(&(user=*)(password=*))` returns a match / login proceeds → injectable · *→* pass: P3 · fail: P2.2. (Password-side wildcard still works in filter context even when the directory hashes it — card Notes.)
- [P2.2] *do:* force a True/False response oracle with balanced-root payloads (see Blind TRUE / Blind FALSE in Payloads) · *expect:* a stable OK-vs-KO delta between the two · send only ONE balanced root filter — a malformed/trailing filter throws a client error (that error is itself a reaches-the-filter signal, not the oracle).
- [P2.3] *do:* double-encode `*` as `%252A` (see double-encoded line in Payloads) · *expect:* it behaves as `*` ONLY given a genuine second server-side decode — client-side validation alone is NOT evidence (card Notes).
- [P2.4] *do:* extra-bind timing oracle — compare `admin*` vs an impossible prefix with the same wrong password · *expect:* a stable latency delta (match + bad-bind adds an LDAP round trip) · floor: a few repeats only, confirm with directory logs — no mass sampling (no-automated-abuse).

**P3 · Confirmation**
- [P3.1] *do:* baseline = valid-shaped but non-matching input (→ KO); one-changed-variable = same input + one injected balanced-root wildcard clause (→ OK/match) · *expect:* a controlled KO→OK flip driven solely by the injected clause → filter-logic injection proven (not a lucky match) · *→* P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* auth bypass — close/reopen filter groups so the password check lands in an always-true OR branch (see auth-bypass lines in Payloads), against your OWN test account first · *expect:* authenticated as the targeted entry without its password · floor: own account, one controlled bypass · note: for search-then-bind, widening the search alone does NOT defeat the later bind — distinguish accept-any-result logins (card Notes).
- [P4.2] *do:* group-gate bypass — move the `memberOf` check into an OR branch for your out-of-group user with valid creds (see Group-gate payload) · *expect:* access granted though outside the group · valid only if the app does not recheck membership after binding.
- [P4.3] *do:* blind attribute extraction — iterate a substring filter (`(&(sn=…)(password=A*))`-style; see GET blind-dump payload) MANUALLY char-by-char · *expect:* OK/KO distinguishes the next char · FLOOR: dangerous rung — extract only enough to prove the oracle (1–2 chars of one non-sensitive attribute, or confirm one redacted record exists) then STOP; low-volume, manual, no full dump (no-automated-abuse + no-exfiltration).

**P5 · Escalation & chaining**
- [P5.1] *do:* ride to ceiling — auth-bypass → authenticated/admin when the app trusts the search result as sole gate; blind → attribute/password-hash extraction (demonstrated to one record only) · chain: rate-limit-bypass#wrapper-dependent-failure-accounting (card Related) where a non-local login path lacks per-account lockout (external-provisioning/Zimbra-style oracle — only if such a flow exists; none fingerprinted here).
- [P5.2] *do:* once a bind/injection lands on a staff portal, chain to network-services pentesting-ldap for post-auth directory enumeration (staff account/group map) · pivot: a working filter injection → directory read.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: baseline (KO) + modified (OK) req/resp with the single injected clause highlighted; for auth-bypass, before/after session state; for blind, the OK/KO pair for ONE char + one masked record; directory-log correlation for the timing oracle; HAR; video PoC preferred. Run the 8-gate; severity = demonstrated ceiling (auth bypass to staff/admin = critical/high; blind oracle proven but one-record = high/med), honest. Redact PII per evidence-hygiene; never attach Intruder/LDAP_FUZZ run logs that read as brute force (program OOS clause).

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control (e.g. input properly filter-escaped, single-decode only, membership re-checked post-bind) + evidence ref to this card's `## Live results` and engagement hunt memory. Refutations first-class — a login proven DB-backed (not directory) or properly escaping metacharacters is a refute-here; log it so staff-portal logins aren't re-fired blind.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a controlled KO→OK flip driven SOLELY by one injected balanced-root clause vs a byte-identical non-matching baseline (boolean oracle), OR a stable extra-bind latency delta over ≥5 reps for a matching prefix (`admin*`) vs an impossible prefix with the same wrong password (timing oracle). Auth-bypass rung: authenticate to a CONTROLLED test entry via an always-true OR branch without its password; the logged-out/benign baseline must be denied.
- **Success shapes:** per-directory-server behaviour — OpenLDAP executes only the FIRST filter · ADAM/MS-LDS THROWS on two filters (that error = reached-the-filter, not a negative) · SunOne executes BOTH; the TRUE probe `*)(objectClass=*))(&objectClass=void` returns data while the FALSE twin `void)(objectClass=void))...` returns none; double-decode counts only with a genuine SECOND server-side decode (`%252A`→`%2A`→`*`), client-side validation is not evidence; a password-side wildcard still bites in filter context even when the directory hashes it. Widening a search alone is NOT a bypass of a later password bind — distinguish accept-any-result logins.
- **Benign proof (floor):** the boolean/timing flip, OR ONE controlled auth-bypass, OR 1–2 chars of ONE non-sensitive attribute (or confirm one masked record exists) — then STOP; manual, low-volume, no `*`/LDAP_FUZZ brute-force run, never the real password/hash.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: auth-bypass to a staff/admin directory identity = Critical→High; blind oracle with one-record attribute read = High→Medium; boolean/timing proven with no data path = Medium.
- **Fallback:** clean deterministic oracle (boolean KO→OK + timing delta + logged-out control). For the auth-bypass/authZ verdict, ground the LLM-judge in the per-role access map + threat model (`COVERAGE-MODEL.md`) → three-way verdict.

**Dedup:** per-input · key = endpoint route-template + the injected parameter (each injectable param = its own finding; a login proven DB-backed, or properly filter-escaping metacharacters, is a refute-here) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Inject `*` into user/password; (&(user=*)(password=*)) returns a match if injectable
- Force True/False response oracle with balanced-root payloads and compare returned data
- Keep ONE balanced root expression (clients reject malformed/trailing filters); send only 1 filter to avoid errors
- Blind char-by-char: iterate alphabet against (&(sn=administrator)(password=A*)) style prefixes, OK vs KO distinguishes
- Double-decode detection: double-encode `*` as %252A -> %2A -> *; needs an actual second server-side decode (client-side validation is not evidence)
- Extra-bind timing oracle: search-then-bind returns same failure for zero-match and match+bad-password, but the latter adds an LDAP round trip — compare admin* vs impossible prefix latency; confirm with directory logs


## Exploitation
- Login bypass by closing/reopening filter groups so the password check lands in an always-true OR branch
- Widen a search filter to select a different directory entry (note: does not bypass a later password bind by itself)
- Search-time group-gate bypass: move a memberOf check into an OR branch for a user with valid creds but outside the group
- Attribute brute-force enumeration via substring filters (*)(attribute=val*)
- Blind data dump: iterate characters building (&(sn=administrator)(password=MA*)) matching prefixes


## Escalation
- Authentication bypass -> authenticated/admin access when app trusts search result as sole gate
- Blind injection -> full attribute/password-hash extraction char-by-char
- Group-gate bypass -> authorization escalation only if app does not recheck membership after binding
- External-provisioning oracle (Zimbra) -> password-response oracle; local per-account lockout absent for non-local logins


## Bypasses
- %00 null byte to truncate trailing filter components
- Double URL-encoding of metacharacters to defeat a single-decode validation layer
- Balanced-root crafting to satisfy clients that reject malformed/trailing filters


## Payloads
```
Wildcard auth: user=* password=* -> (&(user=*)(password=*))
user=*)(|(password=* / password=test) -> (&(user=*)(|(password=*)(password=test))
username=admin)(!(&(|  pass=any)) -> admin matched, (|) FALSE makes NOT-true -> auth bypass
user=*))%00 -> (&(user=*))%00 truncates rest of filter
Group-gate: username = targetuser)(|(uid=targetuser -> (&(uid=targetuser)(|(uid=targetuser)(memberOf=cn=app-users,...)))
VALUE1 = *)(ObjectClass=*))(&(objectClass=void -> splits into first executed filter (&(objectClass=*)(ObjectClass=*))
Blind TRUE: *)(objectClass=*))(&objectClass=void
Blind FALSE: void)(objectClass=void))(&objectClass=void
Double-encoded wildcard: %252A and fragment *)(sAMAccountName=a*
GET blind dump: ?action=dir&search=admin*)(password=<flag><char>
```


## Tools
- PayloadsAllTheThings LDAP Injection (LDAP_FUZZ.txt, LDAP_attributes.txt wordlists)
- Custom Python scripts (attribute discovery brute-forcer; special blind injection without `*`)
- Burp Intruder with LDAP_FUZZ list
- Blackhat Europe 2008 Blind LDAP Injection PDF (referenced)


## Notes
- (&) and (|) are NOT portable true/false filters — they don't match RFC 4515 grammar
- LDAP may hash whatever you put in password (clear/md5/smd5/sh1/sha/crypt), so password-side wildcards still work in filter context
- Widening a search alone does NOT bypass a later password bind — distinguish accept-any-result logins from search-then-bind
- Blind injection and double-decode require genuine server-side behavior; client-side validation alone is not evidence


## Diagrams to review (not in text)
- `EN-Blackhat-Europe-2008-LDAP-Injection-Blind-LDAP-Injection.pdf` — Embedded reference PDF (not an image): Blackhat Europe 2008 paper on blind LDAP injection technique — open for the full blind-extraction methodology
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/EN-Blackhat-Europe-2008-LDAP-Injection-Blind-LDAP-Injection.pdf


## Related
- network-services-pentesting/pentesting-ldap.md
- rate-limit-bypass.md#wrapper-dependent-failure-accounting (Zimbra GraphQL source-IP gap)
- RFC 4515 LDAP search filter grammar

