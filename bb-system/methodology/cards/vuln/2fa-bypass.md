# 2FA / MFA / OTP Bypass

`pentesting-web/2fa-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/2fa-bypass.md)

> Taxonomy of multi-factor bypasses: direct endpoint/state access, token reuse/cross-account, credentials minted while MFA pending, brute-force and rate-limit evasion, remember-me/OAuth/passkey downgrades, race conditions, password-reset disabling 2FA, and unenforced OIDC step-up (acr/amr/auth_time).

## Fire when you see (fingerprints)
- Post-login/authenticated endpoints reachable before OTP submission
- Remember-me checkbox setting persistent cookie at password step
- OIDC/OAuth with acr_values / max_age in authorization request; acr/amr/auth_time claims in ID token
- WWW-Authenticate: Bearer error="insufficient_user_authentication"
- Client-side flags: "mfaVerified":true, elevated=1 cookie
- /v*/ versioned API paths; subdomains hosting older auth app
- OTP page disclosing phone number; backup codes auto-generated on 2FA enable
- Step-up prompt only before sensitive actions (email change, add payee, export, admin)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm MFA is live on a controlled account — enable TOTP (and WebAuthn) on account A; capture the `prelogin`/`login` verb flow and the exact point the OTP challenge appears · *expect:* password accepted, then a TOTP/WebAuthn gate before authenticated verbs · *→* pass: P1 · fail (no MFA on this account type): class not present, stop.
- [P0.2] proxy on; two owned accounts A (attacker) + B (victim), both MFA-enabled, dedicated research mailbox. Baseline the cookie set (`PHPSESSID`, `auto`, `ig-usid`) before password / after password-pre-OTP / after OTP — `PHPSESSID` is CF-IP-bound and rotates ~2-3 min, so capture fast and re-pull `ig-usid` from `/en/?showLoginBox=true` before each POST.

**P1 · Surface mapping**
- [P1.1] the password→second-factor flow: `prelogin`/`login` and the cookie deltas across the OTP step — which artifact (`PHPSESSID` upgrade vs `auto` issuance) is minted at the password step vs only after OTP.
- [P1.2] sensitive-action verbs that should demand step-up: `changeemail`, `password-reset`, `edit_user_data`, `pay`, `cancel_preorder`, `switchPartner`, `downloadPartnerInvoice`.
- [P1.3] alternate auth paths that may skip the local factor: a social-login/OAuth path, WebAuthn-vs-TOTP fallback selection, account-creation email-verify link, a password-reset auto-login, and older surfaces (a separate staff/admin portal login, a staging host, any `/v*/`).

**P2 · Detection probes**
- [P2.1] *do:* after password accept but BEFORE submitting TOTP (A), replay an authenticated verb (`edit_user_data`, `pay`) with the pre-OTP `PHPSESSID` + fresh `ig-usid`; separately resend carrying a correctly-spelled `Referer` of the post-login page · *expect:* 200 + real account data / action proceeds = server trusts password-state (or Referer), not MFA · *→* pass: P3.1 · fail: next.
- [P2.2] *do:* credential-issuance-while-pending — if the password step (or a Remember-me tick) sets `auto`, load a CLEAN jar with ONLY `auto` (no anon `PHPSESSID`, which suppresses `auto` re-auth) and request an authenticated page/verb · *expect:* session re-materializes without TOTP = token minted pre-MFA · *→* pass: P3.1 · fail: next. (Top lead — `auto` is the rotating remember-me.)
- [P2.3] *do:* cross-account/unused-token — submit A's freshly-generated-but-unused TOTP/recovery code against B's pending login, and transplant A's MFA-completed `PHPSESSID` state into B's pre-auth session · *expect:* B authenticates = code/state not bound to account+session · *→* pass: P3.2 · fail: next.
- [P2.4] *do:* missing-limit oracle at LOW volume on A — submit ~10 wrong TOTP, watch for any counter/lockout, then submit A's KNOWN-valid code while "locked" · *expect:* no throttle at all, OR a 401-lockout yet the valid code still returns 200 (the mokhansec oracle) · *→* pass: P3.2 · **floor: automated brute-force is OOS here (no-automated-abuse) — this is a handful of MANUAL requests to prove the MISSING/weak limit, STOP at the trend; never run a guessing loop. Note resend-resets-limit / infinite-regen / internal-action-unlimited as the same logic flaw, not something to spray.**
- [P2.5] *do:* step-up absence — call each P1.2 sensitive verb with a plain normal-login session · *expect:* action succeeds with no re-auth and no `WWW-Authenticate: ... insufficient_user_authentication` = step-up not enforced · *→* pass: P4 · also fire the sibling downgrades: repeat `login` with a spoofed legacy `User-Agent` (expect FIDO removed, weaker OTP offered) and a full social-login/OAuth login on a TOTP-enabled account (expect no TOTP prompt).

**P3 · Confirmation**
- [P3.1] *do:* deterministic one-variable confirm — baseline (full-MFA session) vs the bypass session (pre-OTP `PHPSESSID` / `auto`-only jar), same authenticated verb, diff status+bytes · *expect:* the bypass session returns the SAME protected data while TOTP was never submitted = MFA not server-enforced. Always validate the resulting cookie/token against a protected resource, not just a redirect.
- [P3.2] *do:* for cross-account/race/oracle hits, re-run against B with only the one changed variable (A's code / concurrent burst / valid-after-lockout) · *expect:* B's protected resource reached; for race, send a small concurrent burst (≤~20) of ONE code and confirm >1 redemption · *floor: low-volume burst only, not a flood.*

**P4 · Exploitation ladder**
- [P4.1] *do:* ride a confirmed pre-OTP / `auto` / cross-account bypass to full authentication of controlled B — read one profile field to prove session validity, then stop · *expect:* authenticated-only data for B returned · *floor: your own B; one record; no third-party accounts.*
- [P4.2] *do:* if step-up is absent (P2.5), chain to a privileged state-change on your own account — `changeemail` to an attacker-controlled research address, then revert · *expect:* email changed with no second factor = ATO primitive · *floor: own account only; revert; no payee/payout action beyond a benign no-op proof.*

**P5 · Escalation & chaining**
- [P5.1] *do:* name the ceiling — MFA-bypass or credential-issued-pre-MFA → persistent authenticated session → full ATO of B; step-up gap → `changeemail` → reset → durable ATO. Chain to `oauth-to-account-takeover.md` (federated social-login downgrade) and `reset-password.md` (does a password-reset auto-login / disable 2FA — note the `user_id↔hash` binding itself is already exhausted) · *pivot: a confirmed pre-MFA token or an unenforced step-up.*
- [P5.2] *do:* backup-code access-control — if 2FA-enable auto-generates backup codes, test whether the no-CSP eval/XSS sink (`?wiz_product=@js:…`, f#13100531) or a CORS misconfig reads them cross-origin · *expect:* codes exfiltrated to your OOB host = XSS→persistent-MFA-bypass chain · *floor: own account, benign token.* Fold any "elevated/`mfaVerified` flag reused on unrelated functions" into `403-and-401-bypasses.md` session-scoped-state reuse.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline full-MFA req/resp + the bypass req/resp with the single changed variable (pre-OTP session / `auto`-only jar / A's code against B), before/after protected-resource reads, raw HTTP each, and a video PoC (many programs prefer video). Run the 7-Question Gate (triage-validation). Severity = demonstrated ceiling: full ATO ONLY if you reached B's authenticated data — not "OTP page reached". Pre-empt the "automated abuse" OOS clause: state every probe was manual + low-volume; never attach Intruder logs.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control per rung (pre-OTP access, `auto`-pre-MFA, cross-account, step-up, downgrade, race, backup-code) with evidence path into this card's results and engagement memory; refutations first-class (e.g. "`auto` suppressed by anon `PHPSESSID` — blocked-by-control").


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the stored bypass from a clean state and observes the bypass session reach an authenticated-only resource (one protected record for your own B, or A pre-OTP) while the second factor was never submitted — baseline is the full-MFA session reaching the SAME resource; the resulting cookie/token is validated against that protected resource, never a mere redirect. Include a logged-out negative control (same request, no session → must be denied). For cross-account rungs: A's unused/used code or transplanted MFA-completed state authenticates B.
- **Success shapes:** pre-OTP `PHPSESSID` serves a protected verb · remember-me `auto` cookie alone (clean jar) re-materialises an authed session · OIDC authorize returns a code exchangeable for tokens before TOTP · previously-used or A-minted unused code accepted (no account/session/purpose binding) · transplanted MFA state authenticates a different pre-auth session · signup email-verify link grants access without 2FA · race: >1 redemption of one single-use code · rate-limit oracle: valid code returns 200 while invalids 401 after lockout (mokhansec) · step-up gap: sensitive verb succeeds with low `acr`/`amr` (no `otp`/`mfa`) or stale `auth_time`, no `WWW-Authenticate: ... insufficient_user_authentication` · downgrade: unsupported `User-Agent` drops FIDO and a weaker method completes. A miss in one shape is not a negative for the others.
- **Benign proof (floor):** reach ONE protected record for your own B (or A pre-OTP), redact, stop; `changeemail` only to a research address then revert; race burst ≤~20 of ONE code; all brute-force probes MANUAL + low-volume (never Intruder logs); never touch a third-party account.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: full ATO / pre-auth takeover of controlled B (Critical) ONLY when B's authenticated data was actually reached — "OTP page reached" is not a bypass.
- **Fallback:** clean deterministic oracle for reach / cross-account / race; the step-up "should have demanded re-auth" judgment is grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict — never a free-form "looks bypassable".

**Dedup:** per-input · key = the bypass mechanism × the normalised auth-state view {pre-OTP-session | `auto`-pre-MFA | cross-account-code/state | step-up-verb | race | downgrade} — each path is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Request post-login endpoint directly; confirm server (not just UI) enforces MFA state — also test correctly-spelled Referer header reliance
- Compare cookies before/after MFA; open clean browser with only the remember-me cookie and request authenticated page
- OAuth-provider: use MFA-pending cookie to run authorization-code flow, check if code exchanges for tokens before MFA (validate token against protected resource, not just redirect)
- Brute-force: check attempt limit, keep intruder open past rate-limit trigger (valid OTP may return 200 while invalids 401), slow brute, resend resets limit, internal actions unlimited, infinite OTP regen
- Race: send same OTP/recovery code concurrently — check atomic validation+consumption
- Step-up: remove/downgrade acr_values & max_age, call sensitive endpoint with normal-login token, use stale auth_time, reuse elevated session for other actions, tamper client-side elevated flag


## Exploitation
- Direct endpoint access / navigation-metadata (Referer) trust bypass
- Token reuse of previously-used code; unused token from attacker account accepted for victim account (missing binding to account/session/purpose/transaction)
- Token exposed in response body
- Email verification link (account creation) grants access without 2FA
- Session manipulation: transplant MFA-completed state into another pre-auth session
- Credentials minted while MFA pending: remember-me persistent cookie usable pre-OTP; OIDC authorize endpoint returns exchangeable code before TOTP (tinyauth GHSA-3q28-qjrv-qr39, phpMyFAQ GHSA-hvj7-4fmg-53cr)
- Password-reset flow that logs user in post-reset bypasses 2FA; reusable reset link; password reset disables 2FA entirely
- OAuth/OIDC compromise: upstream IdP control bypasses local MFA if relying party accepts weaker federated session
- Passkey/FIDO fallback downgrade: unsupported User-Agent removes FIDO, offers weaker OTP method (AiTM reverse proxy spoofs compatibility)
- Remember-me: predictable cookie value; X-Forwarded-For IP impersonation
- Backup-code access-control flaw via CORS misconfig/XSS; OTP construction from predictable/client-supplied data reproducible
- Unenforced step-up: sensitive action succeeds without stronger acr/amr or with expired auth_time; client-side elevated flag tampering


## Escalation
- MFA bypass → full account takeover of controlled test account B
- Credential-issuance-before-MFA → persistent authenticated session / token → ATO
- Step-up bypass → privileged action (email change → further ATO, add payee, data export, admin area)
- Passkey downgrade → weaker-assurance session; compare acr/amr/resource access to prove impact


## Bypasses
- Server trusting Referer/navigation metadata as MFA proof
- Rate-limit keyed only client-side (JS) — replay request directly
- Rate-limit triggers 401 for wrong codes but 200 leaks on valid one even after limit
- Resend code resets rate limit; decoy requests mislead throttling
- acr_values is only a request — remove it / downgrade it if client never verifies returned claims
- Older subdomains / /v*/ API versions lacking current MFA requirement


## Payloads
```
acr_values and max_age removed from authorization request, then login without MFA
Authenticated page requested with only the remember-me cookie in a fresh browser
Concurrent submission of identical OTP/recovery code (race)
X-Forwarded-For: <victim-ip>
Client flag edit: "mfaVerified": true / elevated=1
```


## Tools
- Burp Intruder (keep open past rate-limit; compare response deltas)
- OAuth/OIDC token decoders (inspect acr/amr/auth_time)


## Notes
- Key distinction throughout: credential/token ISSUANCE vs mere access to the OTP page — always validate the resulting cookie/token against a protected resource
- Use two operator-controlled accounts for cross-account/session-transplant tests
- RFC 9470 defines the step-up challenge; OIDC Core requires client to verify acr and auth_time
- SMS resend costs the company but does not itself bypass 2FA


## Related
- pentesting-web/oauth-to-account-takeover.md
- pentesting-web/phone-number-injections.md (OTP rate-limit bypass)
- pentesting-web/403-and-401-bypasses.md (session-scoped authz state reuse)
- network-services-pentesting/pentesting-web/proxmox-ve.md (TFA state confusion)

