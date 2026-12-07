# Unicode Normalization

`pentesting-web/unicode-injection/unicode-normalization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/unicode-injection/unicode-normalization.md)

> Normalization/transliteration discrepancies (NFKC/NFKD folding, casefold, best-fit, overflow) let a 'safe' Unicode input become dangerous ASCII after a security control runs, enabling filter bypass, account collisions, cookie-prefix bypass, and argument injection.

## Fire when you see (fingerprints)
- A value echoed back changes after submission (sent KELVIN SIGN U+212A %e2%84%aa, 'K' comes back) -> normalization in use
- Signup/invite accepts raw Unicode; login/reset/admin-search/SSO callback canonicalizes (NFC/NFKC/casefold/IDNA)
- Regex-validated URL/input in open-redirect or SSRF flows
- Security-critical cookies with __Host-/__Secure- prefixes
- Windows-backed sinks reaching ANSI APIs / CLI wrappers (code pages 932/936/950)
- ASCII character blocklists with brittle validation


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* echo probe — send `KELVIN SIGN U+212A` (`%e2%84%aa`) into any reflected field (or the multi-char `Leonishan` canary) · *expect:* a plain `K` / `Leonishan` comes back = normalization in use · *→* pass: P1 · fail: retest casefold/IDNA-only flows (login/reset/SSO) before declaring the class absent.
- [P0.2] establish controlled attacker+victim accounts; proxy on; baseline every candidate flow (signup, login, reset, search, cookie set).

**P1 · Surface mapping**
- [P1.1] enumerate validate-then-normalize sinks: ASCII blocklist/filter then NFC/NFKC/casefold/uppercase; regex-validated URL in redirect/SSRF; `__Host-`/`__Secure-` cookies; Windows-backed sinks reaching ANSI/CLI wrappers. One line per sink.
- [P1.2] for account collisions: list every flow consuming the SAME logical identifier (signup, invite, login, reset, admin-search, SSO callback) — store-raw on one + match-canonical on another is the bug.

**P2 · Detection probes**
- [P2.1] *trigger:* field strips `'` then normalizes · *do:* send fullwidth apostrophe `%ef%bc%87` · *expect:* a real `'` surfaces downstream (query/error) after the strip · *→* pass: P3 · fail: next.
- [P2.2] *trigger:* identifier stored raw on one endpoint · *do:* register attacker acct with a folding char (`K`/fullwidth), then login/reset using the ASCII-folded form · *expect:* the request resolves to the raw account (cross-endpoint mismatch) · *→* pass: P3 · fail: next.
- [P2.3] *trigger:* security-critical cookie w/ prefix · *do:* inject leading Unicode whitespace before `__Host-`/`__Secure-` (`String.fromCodePoint(0x2000)`/`0x00A0`, see Payloads) · *expect:* server trims+honors the prefix while the browser treats the name as distinct · *→* pass: P3 · fail: next.
- [P2.4] *trigger:* Windows sink reaching ANSI (CP 932/936/950) · *do:* prefix an option-like input with `%AD` (soft hyphen) · *expect:* a literal `-` appears in logs/downstream process args · *→* pass: P3 · fail: next.

**P3 · Confirmation**
- [P3.1] *do:* baseline vs one-changed-variable — submit the ASCII form (blocked) vs the compatibility-char form (passes) into the same sink, and capture the normalized downstream value · *expect:* the compatibility form folds to bytes identical to the blocked ASCII — unambiguous fold proof · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] SQLi filter bypass — build the payload from compatibility chars (use the fullwidth map + `' or 1=1-- -` template in Payloads) · *expect:* benign boolean/error delta only. floor: read-only, no destructive/stacked queries.
- [P4.2] XSS — smuggle HTML-significant chars via compatibility forms (`%e2%89%ae`/`%u226e`, see Payloads) past the filter into a controlled render · *expect:* `alert(document.domain)`. floor: controlled victim context only.
- [P4.3] Account collision — demonstrate duplicate-account creation or a reset token routed to the folded twin · *expect:* reset/lookup lands on the collided account. floor: controlled accounts, one-record proof, stop.

**P5 · Escalation & chaining**
- [P5.1] ride account-collision → zero-interaction ATO on a controlled victim (reset confusion), or cookie-prefix fold → session fixation · *expect:* control of the victim session/account. floor: controlled victim only, one demonstration then stop.
- [P5.2] chain to Related: regex-normalized URL → open-redirect/SSRF (pivot to url-format-bypass card); Unicode-overflow (`0x4e41`→`A`, JS `fromCharCode`) to beat a blocklist feeding any sink above; soft-hyphen → argument injection/path traversal on a Windows sink. pivot: normalized-for-check-but-raw-at-use.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture sent bytes (percent-encoded Unicode), the normalized downstream value, the blocked-ASCII baseline, before/after account/cookie/session state, raw req/resp, screenshot/HAR. Run the 8-gate; severity = demonstrated ceiling (a collision on a controlled acct ≠ claimed mass ATO). Note: do not conflate homoglyph with normalization — the bytes must actually fold.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + which algorithm (NFC/NFKC/casefold/best-fit/overflow) and which flow; evidence ref to this card's `## Live results` + engagement memory. Refutations first-class — an endpoint that normalizes consistently on both sides kills the collision; log it.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on a one-changed-variable replay (the ASCII form blocked vs the compatibility-char form that passes), capture the normalized DOWNSTREAM value so the fold to bytes IDENTICAL to the blocked ASCII is unambiguous (not a homoglyph that merely looks alike) — then confirm the landed effect with its class oracle: SQLi → repeated timing delta / planted-sentinel row + per-DBMS fingerprint (never the real table); XSS → a benign DOM marker EXECUTES in the operator's OWN render context; account/identifier collision → on controlled accounts a reset token / lookup / session-binding provably routes to the FOLDED TWIN (before/after account state), judged against the per-role access map; cookie-prefix → the server trims leading Unicode whitespace and HONORS the `__Host-`/`__Secure-` prefix while the browser treats the name as distinct (session-fixation primitive on your own session); Windows arg-injection → a literal `-` from `%AD` surfaces in downstream process args/logs on CP 932/936/950.
- **Success shapes:** NFKC/NFKD compatibility fold (fullwidth `%ef%bc%87`→`'`, `%e2%89%ae`/`%u226e`→HTML-significant); casefold/IDNA collision (KELVIN `%e2%84%aa`→`K`, the `Leonishan` canary); Unicode-overflow truncation (`0x4e41`→`A`, JS `String.fromCharCode(0x10000+…)`→`1337`); soft-hyphen `%AD` + fullwidth slash `%ef%bc%8f` for Windows path/arg sinks; per-DBMS SQLi fingerprint (MySQL `SLEEP()`/Postgres `pg_sleep()`/MSSQL `WAITFOR DELAY`/Oracle `ORA-`/SQLite `randomblob`). Do NOT conflate homoglyph/confusable with normalization — the bytes must actually fold; a look-alike that does not fold is a TRUE NEGATIVE, not a missing shape.
- **Benign proof (floor):** read-only boolean/error SQLi (no destructive/stacked queries); benign DOM marker (never `alert()`); controlled attacker+victim accounts, one-record collision proof then STOP; cookie-prefix / session-fixation only on your own session; one `%AD`→`-` arg observation.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: zero-interaction ATO via cross-endpoint normalization mismatch, or a WAF-bypassing SQLi reaching a proven data path = Critical/High by demonstrated reach; cookie-prefix→session fixation, or stored XSS in another controlled user's context = High; a fold proven with no reachable sink = Low. Precondition = store-raw-on-one-flow + match-canonical-on-another (collision), or normalize-after-check (injection) — recorded separately.
- **Fallback:** clean deterministic oracle for the injection sinks (timing+per-DBMS / DOM marker) and the cookie-prefix parser-discrepancy; the account-collision authz branch has no clean programmatic oracle → LLM-judge on the raw PoC+response only, grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), flagged judge-confirmed.

**Dedup:** mixed — per-input for each injection sink (SQLi/XSS/redirect param = its own fix) · collapse-by-root-cause for the systemic normalization locus, the identity-collision flows, and the cookie-prefix handling (one canonicalization fix, count the flows/sinks) · key = {sink route-template × param × fold algorithm (NFC/NFKC/casefold/best-fit/overflow)} for the former, {the normalization boundary / the collided identifier flow} for the latter (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Echo probe: send U+212A (%e2%84%aa) and watch for 'K' in response; or multi-char canary normalizing to 'Leonishan'
- Local triage: unicodedata.normalize('NFKC', c) + urllib.parse.quote over candidate chars (U+212A, fullwidth U+FF07/FF02/FF0F, U+FE64/FE65, soft hyphen U+00AD)
- Account flows: replay same logical identifier as raw, lowercase, casefold(), NFC, NFKC, punycode, compatibility chars across every flow
- Cookie test: inject leading Unicode whitespace before __Host-/__Secure- and check if backend trims before validation while browser does not
- Windows argument-injection probe: prefix option-like inputs with %AD (soft hyphen) and look for '-' in logs/downstream process args


## Exploitation
- SQLi filter bypass: app strips ' then normalizes -> send %ef%bc%87 (fullwidth apostrophe) which folds to ' AFTER stripping, resurrecting injection
- XSS: compatibility characters normalize into HTML-significant chars (sent as %e2%89%ae or %u226e form) to smuggle past filters
- Account/identifier collisions: raw stored on one endpoint but canonicalized match on another -> duplicate-account creation, password-reset confusion, zero-interaction ATO
- Regex/SSRF/open-redirect: input normalized for the regex check but used as-is when fetched -> allowlist bypass
- Best-Fit/WorstFit (Windows): U+00AD soft hyphen -> '-' on CP 932/936/950 at ANSI conversion -> argument injection, path traversal, arg splitting, env-var confusion
- Unicode overflow: byte max 255 overflows (0x4e41,0x4f41,0x5041,0x5141 -> 'A') when sink truncates code point to single byte before validation/exec


## Escalation
- Full WAF-bypassing SQLi payload built entirely from compatibility chars (e.g. ' or 1=1-- -)
- Zero-interaction ATO via cross-endpoint normalization mismatch
- Cookie prefix bypass -> session fixation (__Host-/__Secure- confusion)
- Client-side overflow variant: String.fromCharCode(0x10000+0x31,...) -> '1337' to beat JS blocklists


## Bypasses
- NFKC/NFKD fold fullwidth symbols, superscripts, modifier letters, ligatures into ASCII
- Do NOT conflate with homoglyph/confusables: look-alike strings may not normalize to same bytes
- Soft hyphen U+00AD and fullwidth slash %EF%BC%8F combined for path sinks
- Unicode whitespace trimmed server-side but preserved by browser (parser discrepancy)


## Payloads
```
' or 1=1-- -  ==  %ef%bc%87+%e1%b4%bc%e1%b4%bf+%c2%b9%e2%81%bc%c2%b9%ef%b9%a3%ef%b9%a3+%ef%b9%a3
" or 1=1-- -  ==  %ef%bc%82+%e1%b4%bc%e1%b4%bf+%c2%b9%e2%81%bc%c2%b9%ef%b9%a3%ef%b9%a3+%ef%b9%a3
Fullwidth char map: ' %ef%bc%87, " %ef%bc%82, / %ef%bc%8f, = %e2%81%bc, o %e1%b4%bc, r %e1%b4%bf, 1 %c2%b9
document.cookie = `${String.fromCodePoint(0x2000)}__Host-session=fixated; Domain=.example.com; Path=/; Secure`
String.fromCharCode(0x10000 + 0x31, 0x10000 + 0x33, 0x10000 + 0x33, 0x10000 + 0x37) // 1337
recollapse -m 3,6,7 -e 1 'https://legit.example.com'
```


## Tools
- recollapse (regex/normalization fuzzing modes 3=normalization,6=casefold,7=byte-truncation)
- sqlmap_to_unicode_template
- ffuf (pipe recollapse output)
- ActiveScan++, Hackvertor, Shazzer Unicode table (PortSwigger overflow helpers)
- Python unicodedata


## Notes
- Four algorithms NFC/NFD/NFKC/NFKD; NFKC/NFKD most offensive (compatibility folding)
- Equivalence tables: appcheck-ng unicode_normalization.html and 0xacb.com/normalization_table
- Overflow research added to ActiveScan++/Hackvertor/Shazzer


## Diagrams to review (not in text)
- `../../images/image (312) (2).png` — Table of Unicode characters usable for XSS (which compatibility chars fold into HTML-significant characters). The specific char list is NOT fully restated in prose - open to read the exact code points.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (312) (2).png


## Related
- ../../generic-methodologies-and-resources/phishing-methodology/homograph-attacks.md
- SQL injection
- XSS
- Open Redirect / SSRF url-format-bypass
- Cookie security / __Host- __Secure- prefixes
