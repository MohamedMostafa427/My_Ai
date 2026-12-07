# Phone-Number / tel URI Parameter Injection & OTP Normalization

`pentesting-web/phone-number-injections.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/phone-number-injections.md)

> A tel URI phone number can carry semicolon-delimited parameters (ext, isub, phone-context) that, when validated/stored/rendered/forwarded inconsistently across components, reach injection sinks (XSS/SQLi/SSRF) or bypass exact-string controls such as OTP rate limiters.

## Fire when you see (fingerprints)
- Phone-number input fields treated as a plain string (registration, profile, 2FA/OTP enrolment, SMS delivery)
- Backend accepts tel URI suffixes / semicolon-delimited parameters: ;ext=, ;isub=, ;phone-context=
- OTP / SMS verification flow with a rate limiter keyed on the submitted phone string
- A delivery/telephony provider that normalizes parameterized numbers to one destination while the app keys state on the raw string
- Phone value later reflected, stored, logged, or forwarded to another parser/service


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* submit one phone number with a tel-URI suffix (`+<E164>;ext=1`, see Payloads) into a phone field and trace it · *expect:* the app accepts the suffixed value (where a plainly-invalid variant would be rejected) and it is stored/echoed/forwarded somewhere · *→* pass: P1 · fail: suffix rejected at every entry point, class not present, stop.
- [P0.2] controlled account(s) + your OWN phone number for any SMS/OTP; proxy on; baseline a clean phone submission through each flow.

**P1 · Surface mapping**
- [P1.1] Phone inputs: registration, profile update, 2FA/OTP enrolment, SMS/notification settings, checkout contact.
- [P1.2] The OTP/SMS verify flow and WHERE its rate-limit counter is keyed — raw submitted string vs provider-normalized destination.
- [P1.3] Downstream sinks for the stored phone: profile/admin render (XSS), DB lookup (SQLi), `phone-context` host resolution (SSRF), logs/invoices/telephony parser (parser discrepancy).

**P2 · Detection probes**
- [P2.1] *do:* submit `;ext=`, `;isub=`, `;phone-context=` suffixes (see Payloads) across the P1 entry points · *expect:* at least one component accepts and persists the raw suffix · *→* pass: P2.2 · fail: all components strip/normalize on input, stop.
- [P2.2] *do:* diff handling across components — compare what validation accepts vs what storage keeps vs what render emits vs what the SMS send normalizes · *expect:* a divergence (e.g. stored raw but provider collapses variants to one destination) — that discrepancy is the bug · *→* pass: P3.
- [P2.3] *trigger:* OTP flow keyed on the submitted string · *do:* send a few verification requests rotating `;ext=1/2/3` on the SAME base number · *expect:* each parameterized string gets its OWN attempt counter while all SMS land on one phone · *→* pass: P3.1 · floor: your own number, low volume, STOP at the counter-separation trend — do NOT brute the OTP and do NOT flood SMS (cost/abuse).
- [P2.4] *do:* only where the data flow supports it, place a sink probe inside a suffix — XSS marker in `isub`/`ext`, SQLi marker, `phone-context=<your-oob-host>` for SSRF (see Payloads) · *expect:* sink-specific signal (JS exec in the rendering component, SQL error/timing, DNS/HTTP OOB hit) · *→* pass: P3.2.

**P3 · Confirmation**
- [P3.1] *do:* deterministic rate-limit test — baseline: wrong OTP attempts on the bare number until the counter locks at limit L; changed variable: same attempts but rotate `;ext=` per attempt · *expect:* bare number locks, rotated suffixes do NOT (separate counters), provider still delivers all to your one phone · *→* pass: P4.1 · floor: one extra cycle max, stop at proof — never complete a brute-force.
- [P3.2] *do:* deterministic injection test — baseline benign phone vs the suffix-with-payload, one variable · *expect:* the payload injects/executes ONLY with the suffix, in the identified component · *→* pass: P4.2.

**P4 · Exploitation ladder**
- [P4.1] *do:* demonstrate the missing limit — show OTP attempt counters multiply per suffix variant for one real destination · *expect:* the counter never trends toward lockout across rotated variants · floor: this is the DoS/abuse-adjacent rung — prove the missing limit at low volume on your own account and STOP; do not actually brute to a valid OTP, no SMS flooding, no payment/SMS-cost abuse.
- [P4.2] *do:* ride the confirmed injection sink to a single benign one-record proof — stored XSS popping in your own profile viewed by account B / SQLi reading one benign row or version string / SSRF single OOB callback · *expect:* one clean proof per sink · floor: one record then stop; redact any third-party PII that surfaces.

**P5 · Escalation & chaining**
- [P5.1] OTP rate-limit bypass → OTP brute-force → **account takeover**: name the ceiling, but demonstrate only the enabling missing-limit on your own account; a full brute needs operator approval + a controlled victim account. Chains: **otp-bypass**, **rate-limit-bypass**, **2fa-bypass** (Related).
- [P5.2] suffix→sink chains: **xss** / **sqli** / **ssrf** (Related), pivot condition = the specific component consumes the raw suffix (render→XSS, DB lookup→SQLi, `phone-context` host-resolved→SSRF).

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: baseline vs suffixed request/response per component, the counter-separation evidence (locked bare-number run vs non-locked rotated run) plus single-destination delivery proof on your phone, and any sink PoC (screenshot / OOB DNS log / SQL delta). Redact your own phone/PII. Run the 8-gate. Severity = demonstrated ceiling — rate-limit bypass alone (Low/Med) vs chained ATO (High) vs the injection class's own severity; never score the imagined max.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control (input normalization strips suffix, counter keyed on normalized destination, provider rejects parameters, sink component sanitizes) + evidence ref to this card's `## Live results` and engagement memory. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** two rungs, each a deterministic signal on a clean replay. **Rate-limit rung:** a provably inconsistent counter state on the operator's OWN account/phone — a bare-number run of wrong-OTP attempts LOCKS at limit L, while an identical run rotating `;ext=1/2/3` per attempt does NOT lock (each parameterised string gets a separate counter) AND the provider still delivers every SMS to the one real destination; the lock-vs-no-lock delta plus single-destination proof is the oracle. **Injection rung:** per the component that consumes the raw suffix — XSS (benign DOM marker executes in the rendering component), SQLi (per-DBMS timing/sentinel), SSRF (`;phone-context=<oob>` resolved as host → unique-token OOB callback from the egress IP). "The suffix is stored/echoed" is not confirmation.
- **Success shapes:** rate-limit — counter-separation across rotated `;ext=` with one-phone delivery proof. XSS — DOM `window.__x`/`console.log` executes per sink/context (HTML-body / attribute / JS-string), not appears-in-HTML. SQLi — MySQL `SLEEP()`/`error in your SQL syntax`, Postgres `pg_sleep()`/`PG::SyntaxError`, MSSQL `WAITFOR DELAY`/`Incorrect syntax near`, Oracle `dbms_lock.sleep`/`ORA-`, SQLite `randomblob`. SSRF — unique-token DNS/HTTP from the egress IP (blind still confirmed). A suffix stripped/normalised by one component is not a negative for another — the bug IS the cross-component discrepancy.
- **Benign proof (floor):** own phone, low volume — prove the counter-separation TREND and STOP (never complete a brute to a valid OTP, no SMS flooding / payment-cost abuse); injection = one DOM marker (never `alert()`), one bounded sleep or an operator-planted sentinel row (never the real table), one OOB token; stop at the first proof per sink, redact any third-party PII.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: rate-limit / counter-separation alone = Low/Medium; the OTP-bypass→brute→ATO ceiling is High but only the enabling missing-limit is demonstrated (a full brute needs operator approval + a controlled victim account); the injection rung bands on its own class (stored XSS in account B's context High, outbound-only SSRF Medium, timing-only SQLi High-at-most). Provider/app normalisation behaviour is the precondition, never folded into the band.
- **Fallback:** clean deterministic oracle for both rungs (counter-delta + single-destination delivery; DOM marker / per-DBMS timing / OOB token).

**Dedup:** mixed · collapse-by-root-cause for a rate limiter keyed on the raw parameterised string (one fix → count of affected OTP/verify flows) · per-input for each injection sink the suffix reaches (render→XSS, DB lookup→SQLi, `phone-context`→SSRF — each its own fix) · key = {verify/OTP flow × counter-key} for the former, {route-template × sink param} for the latter (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Submit phone numbers with appended tel-URI parameters (e.g. +1555...;ext=1, ;phone-context=attacker, ;isub=...) and observe whether the app accepts and how each component (validation, storage, render, SMS send) handles the suffix
- Test the suffix against plausible sinks only where data flow supports it: XSS (reflected/stored render), SQLi (DB storage/lookup), SSRF (phone-context resolved as host), parser discrepancies, downstream telephony issues
- For OTP: send multiple verification requests rotating the suffix (changing ext values) to the same base number and check whether each parameterized string gets a separate rate-limit counter while the provider delivers all to one phone


## Exploitation
- Rotate tel URI parameter values (e.g. ;ext=1, ;ext=2 ...) so a rate limiter that keys by exact submitted string grants separate OTP attempt counters for a single real destination number (OTP spraying / rate-limit bypass)
- Smuggle an injection payload inside ext/isub/phone-context that passes phone validation but reaches an XSS / SQLi / SSRF sink in a component that handles the raw suffix


## Escalation
- OTP rate-limit bypass -> brute-force the OTP for an account -> account takeover
- Suffix reaching injection sink -> stored/reflected XSS, SQL injection, or SSRF depending on the downstream component


## Bypasses
- Exact-string rate-limit / control bypass via provider-side normalization: app keys on raw parameterized string, provider collapses all variants to one destination


## Payloads
```
+15555550123;ext=1  /  ;ext=2  /  ;ext=3 (rotate for OTP counter bypass)
+15555550123;phone-context=attacker.example
+15555550123;isub=<injection>
+15555550123;ext="><script>...
```


## Notes
- Exploitability depends on the specific app's AND provider's normalization behavior - treat as a parser-discrepancy hunt, test only sinks the data flow makes plausible
- Based on RFC 3966 (tel URI) allowing ext, isub, phone-context parameters
- Technique from NahamCon EU 2022 'RTFR - Read The Bleeping RFC' (securinti)


## Diagrams to review (not in text)
- `../images/image (461).png` — Diagram of tel URI structure: global vs local number plus optional parameters (ext, isub, phone-context) - shows exactly where suffixes attach to a phone string
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (461).png
- `../images/image (941).png` — Table/diagram of example malicious phone-number parameters mapped to target issue classes (XSS, SSRF, OTP rate limits, telephony parsers) - concrete example payload strings
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (941).png
- `../images/image (116).png` — OTP spraying example showing tel URI extension (ext) values being rotated to obtain separate rate-limit counters for one destination number
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (116).png


## Related
- otp-bypass
- rate-limit-bypass
- xss
- sqli
- ssrf
- 2fa-bypass

