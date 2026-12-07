# Account Takeover

`pentesting-web/account-takeover.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/account-takeover.md)

> Catalogue of ATO paths: weak email-change confirmation, Unicode/parser disagreement, token/link reuse, pre-ATO, CORS/CSRF/XSS, predictable SSO bearer cookies, magic-link abuse, QR/cross-device login, response manipulation, session-timeout and trusted-device cookie theft.

## Fire when you see (fingerprints)
- Email-change flow without re-auth / without secondary verification
- Login/reset/invite accepting user-supplied email echoed into mail or IdP callback
- Social/OAuth/OIDC login; federated identity bound to raw input email
- Post-login cookies with 13-digit timestamps, sequential values, trivially-encoded IDs (no MAC)
- SSO ticket + app-tag/source-product cookie; /j_security_check, SAML/OIDC bridge
- Magic-link endpoints: /api/auth/magic-link accepting redirect_url/next/return_to/callback
- QR / device-code login: qrId, device_code, polling/status endpoints, 'approve on phone'
- Auth response reduced to boolean {"success":true/false}
- Trusted-device cookie SameSite=None long-lived (machine_id); batch/chained API with {result=name:$.path}
- Client-side-only idle/absolute session timeout (JS timer redirect)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm ≥1 fingerprint is real here — point at the exact flow: email-change endpoint lacking re-auth, reset/invite echoing a user-supplied email into mail/IdP, OAuth/OIDC bound to raw input email, a post-login cookie with a 13-digit timestamp / sequential / un-MAC'd ID, a magic-link endpoint taking `redirect_url/next/return_to/callback`, or QR/`device_code` login · *expect:* one concrete observable on-target · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] establish controlled attacker A + victim B (both yours); proxy on; capture clean baselines of each candidate flow (reset request, change-email request, login Set-Cookie, magic-link/QR issue). Floor: B is YOUR account — never exercise any path against a real user.

**P1 · Surface mapping**
- [P1.1] Email-change + password-reset + magic-link flows — map each endpoint; note re-auth presence, `redirect_url/next/return_to/callback` params, and whether `Host`/`X-Forwarded-Host` feeds the link emitted into mail.
- [P1.2] OAuth/OIDC/social login + federated identity bound to raw input email; pre-ATO signup surface (register victim's email before OAuth confirm).
- [P1.3] Post-login cookies — session bearer + trusted-device (`machine_id`, SameSite=None, long-lived); record entropy / timestamp / encoding shape and MAC presence; note any batch/chained API with a `{result=name:$.path}` writable sink.
- [P1.4] QR / cross-device / device-code login — `qrId`, `device_code`, approve-on-phone status/polling endpoints; and the SSO bridge (`/j_security_check`, app-tag/source-product cookie).

**P2 · Detection probes**
- [P2.1] *trigger:* change-email lacks re-auth (P1.1) · *do:* from A, change email to B's address; inspect confirmation strength and whether the confirm token is bound to A's session · *expect:* change accepted with no secondary verification, or token not session-bound · *→* pass: P3 · fail: next probe.
- [P2.2] *trigger:* reset/magic-link flow (P1.1) · *do:* request B's reset, then (a) replay the old link in a 2nd browser / after an email change, (b) resend with `Host`/`X-Forwarded-Host` = attacker origin (password-reset poisoning) · *expect:* link still valid on reuse, OR emitted link points at the attacker Host · *→* pass: P3 · fail: next probe.
- [P2.3] *trigger:* post-login/SSO cookie (P1.3) · *do:* collect N login cookies; test for 13-digit timestamp / sequential / trivially-encoded ID without MAC; replay an SSO ticket with a mismatched app-tag to a protected path · *expect:* bearer structure predictable, OR a branch-specific `Set-Cookie` cleanup reveals a reachable cross-product resolver · *→* pass: P3 · fail: next probe.
- [P2.4] *trigger:* magic-link / QR / boolean-auth response (P1.1,P1.4) · *do:* (a) fetch the magic/approve link cookieless like a scanner (`curl -A Mozilla`, see Payloads) — action performed / token burned?; (b) reuse `qrId`/`device_code` from A's browser; (c) flip a boolean auth response `false→true` / status→200 / body→`{"success":true}` · *expect:* action auto-performed without B's click, code reusable/unbound, or client trusts the flipped boolean · *→* pass: P3 · fail: next probe.

**P3 · Confirmation**
- [P3.1] *do:* the deterministic email-takeover confirm — baseline: B bound to B's email; change ONE variable: run only the P2.1/P2.2 winning path from A · *expect:* B's recovery email is now attacker-controlled OR B's reset token lands at the attacker Host — A's action alone flips B's binding · *→* pass: P4.
- [P3.2] *do:* the session-forgery confirm — baseline: A's own valid cookie/`qrId`; change ONE variable: replay the predictable/other-account bearer or reuse B's `qrId`/`device_code` from A's browser · *expect:* the session resolves as B (or forged SSO principal yields protected 200 vs the 302 an anon gets) · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* email bound → trigger reset → land token → set new password → authenticate as B · *expect:* full interactive session as your victim B · stop at one successful login. Floor: controlled account B only; capture then stop — touch no real user.
- [P4.2] *do:* trusted-device/QR path → establish a B session with no password/2FA (stolen `machine_id` copied via the batch JSON-path sink, or unbound QR approval) · *expect:* authenticated B session from A-controlled material · stop at the one proof. Floor: controlled accounts only.

**P5 · Escalation & chaining**
- [P5.1] ride to ceiling: ATO → relaxed 'no email/phone' recovery → add attacker email, OR security-question overwrite (`UPDATE WHERE user_name=?`) on a controlled admin-role test account → inherit admin dashboards. Ceiling = persistent full ATO; claim admin ONLY if demonstrated on an account you control.
- [P5.2] chains to sibling classes (Related): open-redirect/`redirect_url` → OAuth auth-code/token theft (`oauth-to-account-takeover.md`); login-page attribute-only XSS hooking `onkeypress`→`new Image().src` keystroke exfil, or cookie fixation via limited XSS / subdomain takeover (`xss-…/`, `hacking-with-cookies/`); credentialed-CORS ACAO echo → cred/token exfil (`cors-bypass.md`); CSRF → change creds (`csrf-…`); `rate-limit-bypass.md` for the SSO millisecond window. Pivot condition = a reflected redirect param, a credentialed CORS echo, or an XSS sink on the auth origin.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture per confirmed path: clean baseline (A's own request), the single changed variable, the modified request, before/after state of B (email binding / live session), raw req+resp pairs, screenshot/HAR. Redact B's PII as habit. Run the 8-gate — enforce own-account-only (A+B yours), no-destruction, and honest-severity = demonstrated ceiling: full ATO is High/Critical only if you actually logged in as B; do not claim admin without the controlled-admin demo from P5.1.

**P7 · Write-back**
- record each path confirmed / refuted / blocked-by-control with evidence ref to this card's results and engagement memory; note which fingerprint was present. Refutations are first-class (e.g. 'reset token session-bound → reuse refuted'; 'change-email requires step-up → refuted').


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the single winning path from attacker A (only attacker-controlled input changed) and observes either (a) B's recovery email / account binding is now attacker-controlled, or B's reset token is delivered to the attacker `Host` (baseline: B bound to B's email); or (b) a session resolves as B — a forged/predictable/replayed bearer or reused `qrId`/`device_code` returns B's authenticated data (forged SSO principal returns protected `200` where anon gets `302`). Baseline = A's own valid request; logged-out negative control (no session/token → denied).
- **Success shapes:** weak email-change confirmation accepts victim address / confirm token not session-bound · Unicode/collation-vs-mailer disagreement binds the artifact to the attacker address · reset/magic link reused after email-change or from a 2nd browser; pre-ATO signup confirmed · `Host`/`X-Forwarded-Host` poisoning redirects the reset link to attacker origin · predictable low-entropy un-MAC'd SSO bearer replays (200 vs 302); mismatched app-tag forces the cross-product resolver · magic-link cookieless `GET`/`HEAD` performs/burns the action · QR/device-code unbound/reusable/predictable → approval follows the code not the session · response-manipulation: client trusts a flipped boolean (`false→true`, status→200, body→`{"success":true}`) · trusted-device cookie (`machine_id`) copied via a batch `{result=name:$.path}` sink. A miss in one path is not a negative for the others.
- **Benign proof (floor):** A + B are BOTH your own accounts — never exercise any path against a real user; land ONE interactive B session or flip ONE binding, capture before/after, then STOP; redact B's PII; claim admin only with a controlled-admin-role demo.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: full ATO of controlled B = Critical, but ONLY when you actually authenticated as B — "reached the confirm/OTP page" or "token predictable in theory" is not ATO (the predictable-SSO path is victim-IP-bound + rolling-throttled → precondition, do not inflate).
- **Fallback:** clean deterministic oracle for email-binding / session-forgery; where a path depends on a role boundary, ground the judge in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict.

**Dedup:** per-input · key = the ATO path × the normalised flow {email-change | reset/magic-reuse | host-poison | predictable-bearer | QR/device-code | response-manip | trusted-device-batch | session-timeout} — each mechanism is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Change email to victim, examine confirmation strength; test no-secondary-verification on email change
- Register Unicode-confusable email (vićtim@gmail.com) / attack domain part victim@ćompany.com
- Hunt old reset/magic links via gau/wayback/scan.io; test reuse after email change / 2nd browser
- Inspect post-login cookies for low-entropy/timestamp bearer values; test product-specific SSO override
- Send impossible-historical SSO ticket + mismatched app tag to protected path, look for branch-specific Set-Cookie cleanup (safe reachability probe)
- Magic-link: fetch cookieless GET/HEAD like a scanner (curl -A Mozilla) and check if action performed / token burned
- QR: reuse qrId/device_code from 2nd browser; swap session IDs between accounts; brute short identifiers
- Response manipulation: flip false->true, status->200, body->{"success":true}
- Session timeout: replay saved cookie from curl/Repeater after idle/absolute limit and after logout


## Exploitation
- Weak email-change confirmation -> change to victim then confirm
- Unicode normalization / collation-vs-mailer disagreement -> artifact bound to attacker address
- Reset/magic link reuse; pre-account takeover (sign up victim email before OAuth confirm)
- CORS misconfig steal / CSRF to change creds / XSS steal cookies+storage
- Predictable SSO bearer cookie replay (System.currentTimeMillis derived) with staged two-step login replay
- Magic link redirect_url hijack / token in URL stolen by attacker landing page
- Mail-scanner one-click GET auto-approves login/email-change/transfer/invite
- Security-question reset trusting client username (UPDATE WHERE user_name=?) then login via injected answers
- QR/cross-device: unbound session approval, reusable code, predictable/attacker qrId
- Response manipulation client-side boolean auth
- Trusted-device cookie theft via batch API JSON-path copy into writable sink (Facebook Graph batch machine_id)
- Old cookies revalidating after logout/re-login


## Escalation
- Email takeover -> password reset -> full ATO
- Security-question overwrite on admin -> inherit admin $_SESSION dashboards / stream-wrapper RCE features
- Stolen trusted-device cookie -> relaxed 'no email/phone' recovery -> add attacker email w/o password/2FA
- Predictable SSO cookie -> cross-product auth principal -> protected 200 vs 302
- Enumerated usernames -> password spraying FTP/SSH


## Bypasses
- Unicode variant in domain part when IdP ASCII-normalizes but platform doesn't
- Mismatched app-tag cookie forces cross-product SSO resolver branch
- Two-step SSO: first request only stages identity; replay returned auto-submit form to establish principal
- X-Forwarded-For override where proxy-trust lets attacker spoof victim source IP
- Cookieless scanner fetch bypasses need for victim click
- Mobile custom-scheme / Branch deep-link / unverified Universal Link intercepts magic token
- Hidden iframe sends victim's trusted-device cookie for batch leak


## Payloads
```
POST /api/auth/magic-link {"email":"victim@target.tld","redirect_url":"https://attacker.tld/callback"}
GET /protected.do Cookie: CUSTOM_SSO_TICKET=<candidate>; CUSTOM_SSO_APP_TAG_NAME=<other-product>
username=admin_ef01cab31aa&new_answer1=A&new_answer2=B&new_answer3=C (security-question overwrite)
curl -s -I 'https://target.tld/auth/approve?id=<ID>&token=<TOKEN>' (scanner emulation)
Facebook Graph batch: [{...oauth access_token...name:leaker},{post body:message={result=leaker:$.machine_id}}]
Response body -> {"success":true} or {}
```


## Tools
- Burp Suite / Repeater
- gau, wayback, scan.io
- curl (cookieless scanner emulation)
- Rate Limit Bypass techniques (for SSO millisecond window)


## Notes
- CVE-2026-11374 (predictable SSO millisecond cookie) cited as hard-to-exploit (victim-IP-bound, rolling throttle)
- Microsoft Defender Safe Links detonates URLs pre-delivery; RFC 8058 moved unsubscribe to POST for this reason
- OWASP timeouts: idle 2-5min high-value / 15-30min low-risk; absolute 4-8h office use
- DATR/machine_id Facebook batch cookie-steal (ysamm) is the trusted-device example


## Related
- unicode-injection/unicode-normalization.md
- cors-bypass.md
- csrf-cross-site-request-forgery.md
- xss-cross-site-scripting/
- hacking-with-cookies/
- reset-password.md
- oauth-to-account-takeover.md
- rate-limit-bypass.md
- hacking-jwt-json-web-tokens.md#duration
- 403-and-401-bypasses.md#stale-authorization



## Added from completeness review (2026-12-03)
_Primitives the adversarial card-vs-raw review found worth surfacing (the full page is in `knowledge/raw/`):_

- Host Header Injection / Password Reset Poisoning: raw has a dedicated 'Host Header Injection' section (Host, proxy-header, combined-header, resend-link checks via reset-password.md#password-reset-poisoning) as a distinct ATO vector. Card never mentions host-header poisoning at all — not in fingerprints, detection, or exploitation. Add a line: poison Host/X-Forwarded-Host on password-reset to redirect the token link to attacker origin.
- Attribute-only login-page XSS keystroke exfil: raw ref[1] describes a specific decisive primitive — attribute-only reflected payload on a login page hooks document.onkeypress and exfiltrates keystrokes via new Image().src to steal credentials WITHOUT form submission (WAF-evasive). Card collapses all XSS to 'steal cookies+storage', dropping this named workflow a hunter would otherwise test on login forms.
- Cookie fixation via limited XSS / subdomain takeover: raw 'Same Origin + Cookies' section covers fixating cookies (not just stealing them) through a limited XSS or subdomain takeover to compromise the victim account. Card only lists 'old cookies revalidating' and 'XSS steal cookies' — the fixation angle (write/pin a known cookie into victim context) is absent.
