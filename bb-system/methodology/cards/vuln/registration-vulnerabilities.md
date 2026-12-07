# Registration & Takeover Vulnerabilities

`pentesting-web/registration-vulnerabilities.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/registration-vulnerabilities.md)

> Account-takeover surface across signup/verification/reset flows: duplicate-registration canonicalization, OTP/magic-link weaknesses, pre-hijacking merges, password-reset poisoning/IDOR/email-parameter abuse, and registration-upsert pre-auth ATO.

## Fire when you see (fingerprints)
- Signup, SSO-link, email/phone-change, password-reset endpoints (harvest from JS/mobile bundles)
- Welcome email containing the chosen password, or 'forgot password' returning current password
- API profile/export/admin responses with a password field (cleartext or reversible/Base64)
- Numeric OTP (4-6 digit) or magic-link verification endpoints
- JSON verify endpoints accepting code arrays or duplicate params
- Registration handler that upserts on existing email (GET returns 'Only POST request is allowed.')


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* signup / SSO-link / `changeemail` / `newpassword` verbs on the `process=` dispatcher. *do:* GET `/en/?showLoginBox=true` to mint `ig-usid`; harvest the create/update-user verbs from JS + mobile bundles (remember: 47 JS verbs ≠ the 7 server-only — absence from a bundle ≠ absent). *expect:* a POST verb that creates or updates a user keyed on email. *→* pass: P1 · fail: no self-service account surface, stop.
- [P0.2] stand up controlled attacker A + victim B (both your research mailboxes); proxy on; mint `ig-usid` per POST; capture a clean signup+verify baseline. `PHPSESSID` is CF-IP-bound and dies in ~2–3 min — re-mint before each rung.

**P1 · Surface mapping**
- [P1.1] signup verb — form-encoded `email`+`password`; oracle = whether an *existing* email updates vs rejects (upsert-ATO primitive).
- [P1.2] `changeemail` verb — unexpired-email-change / trojan-identifier pre-hijack surface.
- [P1.3] Discord OAuth account-link — classic-federated merge / `email_verified=false` IdP-trust surface.
- [P1.4] `prelogin`/`login`/signup error deltas + `edit_user_data`/profile/order-export responses — username-enumeration oracle and CWE-257 password-field read surface.

**P2 · Detection probes**
- [P2.1] *trigger:* uniqueness check on email. *do:* register B's address with canonicalization twists (Gmail dots, `+sub`, case, unicode confusable, trailing space, `victim@a@b` nesting — see Bypasses). *expect:* second account created OR B's record mutated = canonicalization gap. *→* pass: P3 · fail: P2.2.
- [P2.2] *trigger:* enumeration oracle. *do:* submit known-good vs random email to signup/`prelogin`; diff status / message / body-length / timing. *expect:* distinguishable response = user-presence oracle. *→* pass: log for chaining · fail: P2.3.
- [P2.3] *trigger:* numeric OTP / magic-link verify step. *do:* single manual submit of wrong vs expired vs wrong-user code; read the status/message/length oracle (raw page: distinguish wrong/expired/wrong-user). *expect:* oracle distinguishes → guessable. *→* pass: P3 · fail: P2.4. floor: OTP guessing is brute = "automated abuse" OOS — prove the ORACLE with one manual code; do NOT run the ffuf/Turbo Intruder floods in Payloads.
- [P2.4] *trigger:* signup handler shape. *do:* send minimal `{email:B,password:new}` to the signup verb, keys hand-deleted at the wire (`$.param` never omits a key, so a client-side absent-param test is impossible — delete at the wire). *expect:* 200 / record-update instead of "already exists" = upsert-ATO primitive. *→* pass: P3.
- [P2.5] *trigger:* password-field in a read response. *do:* fetch `edit_user_data`/profile/export for A. *expect:* `password` present cleartext / Base64 / reversible = CWE-257. *→* pass: log (standalone lower-sev finding).

**P3 · Confirmation**
- [P3.1] *do:* on controlled B — baseline (B's current creds) vs one-changed-variable (POST signup verb with `B.email` + attacker-chosen password, valid `ig-usid`). *expect:* B's password overwritten and A logs in as B with no token/OTP = pre-auth upsert ATO. Branch: if upsert refuted, run the canonical-twin collision (register `admin `/dotted twin, then reset the real address and check the twin controls B). *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] read → login: with upsert/collision confirmed, authenticate as controlled B. *expect:* full session as B. floor: B is yours — one login proves it, stop; no pivot into real users.
- [P4.2] pre-hijack merge: pre-create/link B via Discord before B registers (classic-federated / unverified-IdP / unexpired email-change). *expect:* attacker retains access after B completes signup/verify. floor: both identities yours.
- [P4.3] OTP race (only if P2.3 oracle landed): submit one valid code in two sessions simultaneously — 2 requests, not a flood. *expect:* attacker account verified while victim flow also succeeds. floor: low-concurrency race, stop at the double-success signal.

**P5 · Escalation & chaining**
- [P5.1] ride to a controlled admin/staff-shaped account if reachable, else cap at customer ATO. Pivots: → `reset-password.md` (same `newpassword` verb; upsert is the shared primitive); → `oauth-to-account-takeover.md` via Discord (pivot: `email_verified=false` trust); → `race-condition.md` (verify race); → `2fa-bypass.md` if TOTP/WebAuthn enrollment is skippable post-upsert. Skip JWT user-id edits — not a JWT estate (forging exhausted 2026-07-19).

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture per rung: baseline creds, full raw req/resp incl. `ig-usid`, the single changed variable, before/after login as B, HAR + video (program prefers video). Run 8-gate. Severity = demonstrated ceiling (controlled-B ATO = High/Crit per CVSS); CWE-257 return is its own lower finding; long-password>200 "DoS" is OOS — do not file. Frame every PoC as manual + low-volume to pre-empt the automated-abuse OOS clause.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory (e.g. "signup verb rejects existing email — upsert refuted-here"). Refutations are first-class; cross-write any reset-flow overlap to `reset-password.md`.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays attacker A's single winning path (only attacker-controlled input changed) and observes an authenticated session as controlled B, or attacker-retained access after B completes signup — e.g. upsert-signup with B's email + attacker password overwrites B's creds and A logs in as B with NO token/OTP (baseline: B bound to B's own creds); logged-out negative control (same request, no `ig-usid`/session → denied). Grounded against the per-role access map (does any role legitimately hold this?). Secondary oracles: a distinguishable username-enumeration response delta; a `password` field returned cleartext/Base64/reversible (CWE-257).
- **Success shapes:** registration-upsert overwrites an existing-email account (200/record-update, not "already exists"); email-canonicalization collision (Gmail dots/`+sub`, case, unicode confusable + soft-hyphen, trailing space, `victim@a@b` nesting); change-email pre-hijack (unexpired change, trojan identifier, confirm-to-old-address); OAuth/SSO merge trusting `email_verified=false`; classic-federated / unexpired-session merge; OTP/magic-link weakness (multi-value smuggling `code=a&code=b` · `{"code":[...]}` · mixed param names · comma/pipe; wrong-vs-expired-vs-wrong-user response oracle; token not invalidated post-success); reset IDOR (edit email/UserID in the change-password body); reset poisoning (`Host`/`X-Forwarded-Host`); weak/leaked reset token; OTP race (same valid code in 2 sessions). A miss on one path is not a negative for the others.
- **Benign proof (floor):** A and B are BOTH your own research accounts/mailboxes — never any path against a real user; prove the ORACLE with ONE manual code (do NOT run the ffuf/Turbo-Intruder OTP floods — automated abuse is OOS); OTP-race at low concurrency (2 requests); land ONE B session or flip ONE binding, capture before/after, then STOP; redact B PII; long-password>200 "DoS" is OOS — do not file.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: pre-auth ATO of controlled B (upsert/collision/pre-hijack) = Critical; cross-account reset/IDOR or a token leak that replays on B = High; username-enumeration and CWE-257 password-recoverable are their own lower (Medium/Low) findings. Victim email known / victim-interaction (OTP-race) recorded as precondition.
- **Fallback:** clean deterministic oracle for the session-resolves-as-B / binding-flip observation; where a path turns on a role boundary (riding to a staff-shaped account), ground the judge in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict.

**Dedup:** mixed · per-input for each takeover mechanism {signup-upsert | canonical-collision | change-email-pre-hijack | OAuth-merge | OTP-race | reset-IDOR/poisoning/weak-token} (each its own fix); collapse-by-root-cause for the systemic sub-findings (CWE-257 password-recoverable → one finding + count; username-enumeration oracle → one) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Duplicate registration: reuse existing username/email with dots, +subaddressing, case, unicode confusables, trailing whitespace, victim@a.com@b.com nesting
- Username enumeration via differing errors/status/timing/autofill/invite flows
- OTP brute: ffuf JSON FUZZ against /api/verify with -fr 'Invalid|Too many attempts'; Turbo Intruder concurrent 6-digit flood
- Multi-value OTP smuggling: code=000000&code=123456, {"code":["000000","123456"]}, otp=..&one_time_code=.., comma/pipe-separated
- Reset token leak via Referer: open reset link, click 3rd-party link, intercept Referer for token
- Registration-upsert: fuzz /parents/application/v4/admin/FUZZ then POST {"email":"victim","password":"New@123"}


## Exploitation
- Registration-as-reset (upsert ATO): POST signup with victim email+new password overwrites victim credentials pre-auth, no token/OTP
- Password reset via email parameter pollution/array/CC/BCC/separator to redirect token to attacker
- IDOR on change-password API: edit email/UserID in POST body to reset victim
- Weak/guessable reset token (timestamp/userid/email-derived, reusable, non-expiring)
- Leaking reset token in server response then use in reset URL
- Username-collision reset (register 'admin ' with whitespace -> reset returns victim's token; CTFd CVE-2020-7245)
- Pre-hijacking: classic-federated merge, unexpired session, trojan identifier, unexpired email-change, non-verifying IdP (email_verified=false)
- ATO via XSS cookie theft, HTTP request smuggling redirect to collaborator, CSRF password change, JWT user-id/signature edit


## Escalation
- Any oracle -> full account takeover demonstrated on controlled test account B
- Pre-hijacking: attacker retains access after victim registers/resets
- OTP race: simultaneous valid-OTP submit yields verified attacker account while victim flow also succeeds
- Contact-discovery presence oracle -> mass enumeration (WhatsApp >100M lookups/hr) -> targeted phishing/SIM-swap


## Bypasses
- Email canonicalization: Gmail dots/subaddressing (v.ic.tim@, victim+1@), case-insensitive local-part, unicode homoglyphs + soft hyphen ­
- Disposable-email blocklist bypass via victim+mailinator@gmail.com subaddressing
- Sequential OTP lockout bypassed by parallel/concurrent guessing + IP/header rotation
- Host header poisoning on verification/reset links to complete on attacker host


## Payloads
```
{"email":"victim@example.com","password":"New@12345"}
email=victim@mail.com&email=hacker@mail.com
{"email":["victim@mail.com","hacker@mail.com"]}
email=victim@mail.com%0A%0Dcc:hacker@mail.com
code=000000&code=123456 ; {"code":["000000","123456"]}
https://example.com/v3/user/password/reset?resetToken=[TOKEN]&email=[MAIL]
username with leading/trailing whitespace: "admin "
```


## Tools
- ffuf (OTP/endpoint fuzzing)
- Burp Turbo Intruder (concurrent OTP flooding, race)
- smuggler.py (request-smuggling ATO detection)
- badsecrets/jwt tooling (adjacent)


## Notes
- Long password (>200) = DoS; test account-creation rate limits
- Password stored recoverably (CWE-257) is a finding if app can return original by any path; temporary random emailed password is weaker separate issue
- Microsoft pre-hijacking research (MSRC May 2022) documents the 5 merge classes
- After reset/email-change verify: all sessions invalidated, pending changes cancelled, linked IdPs re-verified


## Related
- oauth-to-account-takeover.md
- saml-attacks/
- sql-injection/index.html
- reset-password.md
- race-condition.md
- email-injections.md
- 2fa-bypass.md
- rate-limit-bypass.md
- captcha-bypass.md
- phone-number-injections.md
- hacking-jwt-json-web-tokens.md

