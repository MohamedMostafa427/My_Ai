# Captcha Bypass

`pentesting-web/captcha-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/captcha-bypass.md)

> CAPTCHA is only a rate-abuse control; test whether the server actually binds each solution to the action, session, challenge and expiry — many implementations can be skipped, replayed, or automated.

## Fire when you see (fingerprints)
- A captcha parameter/token in a POST body gating registration, login, reset, comment or purchase
- Captcha value present in page source / cookies
- Math-style or limited-image-set captchas
- Third-party captcha widgets: reCAPTCHA, hCaptcha, DataDome, AWS WAF CAPTCHA, GeeTest, Cloudflare Turnstile


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* locate an ACTUAL captcha — a captcha param/token in a POST body, or a third-party widget (reCAPTCHA/hCaptcha/Turnstile/DataDome/AWS WAF CAPTCHA/GeeTest) — gating one of the gated verbs · *expect:* a captcha field or widget script on register/login/reset/contact/report/pay · *→* pass: P1 · fail: no captcha anywhere → class not present, stop. (Captcha vendor is NOT in the fingerprint record, so presence must be confirmed first; a CF managed-challenge is known to exist elsewhere in the estate.)
- [P0.2] establish controlled attacker+victim accounts; proxy on; capture a baseline SUCCESSFUL submit of the gated `process=` verb with a valid captcha solution (to replay later). Floor: only in-scope accounts/challenges; any external solver is a data processor — no prod PII/tokens/screenshots; do not evade third-party controls outside scope.

**P1 · Surface mapping**
- [P1.1] the exact gated verbs on this verb-dispatcher: register/create-account, login/prelogin, newpassword (reset), changeemail, contact, report, supportThread, pay (purchase/scalping) — note which actually carry the captcha.
- [P1.2] captcha-value exposure: search page source, cookies and JSON for the answer or a reusable/GET-issued token (ig-usid-style read-before-POST pattern).

**P2 · Detection probes**
- [P2.1] *do:* parameter manipulation — (a) hand-DELETE the captcha key at the wire in Burp (NOT via app JS: `$.param` serializes `key=` so the client can never truly omit it); (b) send the captcha `key=` empty · *expect:* the action succeeds without a valid solution = not server-bound · *→* pass: P3.1 · fail: P2.2.
- [P2.2] *do:* verb/format swap — POST→GET, form↔JSON on the `process=` verb · *expect:* the alternate path skips captcha validation.
- [P2.3] *do:* replay/reuse — resubmit a previously valid captcha token; reuse one solution across requests/sessions/the same session ID · *expect:* the second use is accepted = no single-use / expiry binding · *→* pass: P3.1.
- [P2.4] *do (only if P2.1-2.3 fail):* automation-feasibility probe — math captcha = compute; limited image set = MD5-map; chars = Tesseract OCR; audio = STT (card Exploitation/Tools). Feasibility only, low volume · *expect:* the challenge is machine-solvable.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — baseline (valid captcha → success) vs one-changed-variable (captcha omitted / empty / replayed) on a controlled account, ONE request · *expect:* the gated action completes with the captcha defeated = confirmed skip · *→* pass: P4.1. Floor: a single confirming request — do NOT loop.

**P4 · Exploitation ladder**
- [P4.1] *bounded proof:* demonstrate the gated action completes N=2 with the captcha defeated (controlled accounts) — just enough to show repeatability. Floor: do NOT run the actual brute-force / credential-stuffing / scalping — that is the OOS "automated abuse" floor. Impact is argued, not executed.

**P5 · Escalation & chaining**
- [P5.1] name the unlocked abuse as impact (brute force / credential stuffing / account enumeration / spam / key-scalping on the gated flow) and chain to rate-limit-bypass.md — IF the captcha was the only throttle. Pivot condition: test whether a residual limit remains (PHPSESSID is CF-client-IP-bound, remember-me is single-use rotating); captcha-skip + no residual rate limit = the chain lands.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture baseline (valid-captcha success) + modified (defeated-captcha success) + the changed variable + raw req/resp + screenshot/HAR, controlled accounts only, redacted. Run the 8-gate. Honest severity = demonstrated ceiling: captcha-skip alone = low/medium logic; it rises only if it enables a concretely shown in-scope impact — and because the downstream abuse is itself OOS, argue the impact, never execute it. Never attach anything resembling a brute-force run (scope OOS clause).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "server binds token single-use + expiry → refuted") + evidence ref to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays, on a controlled account in ONE request, the gated action with the captcha defeated (parameter omitted at the wire / empty / a replayed-or-cross-session token / verb-or-format swap) and observes the action COMPLETE, where the valid-captcha baseline is the SAME action completing with a fresh solution — the before/after pair proves the solution was never server-bound. Negative control: a request carrying a deliberately wrong/forged captcha must be REJECTED (else the endpoint never validated at all).
- **Success shapes:** captcha param omitted at the wire (not via app JS) → action succeeds · empty `key=` accepted · a previously-valid token replayed / reused across requests/sessions/the same session ID (no single-use or expiry binding) · POST→GET or form↔JSON alternate path skips validation · captcha answer harvested from page source/cookie · a residual limit bound only to IP/session defeated by rotating test-owned session IDs / authorized source IPs, or reset by a normal app flow. A miss in one shape is not a negative for the others.
- **Benign proof (floor):** a SINGLE confirming request (do not loop); at most N=2 to show repeatability — never run the actual brute-force / credential-stuffing / scalping (the OOS automated-abuse floor); controlled accounts only; treat any external solver as a data processor (no prod PII/tokens/screenshots).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: captcha-skip alone = Low/Medium logic; it rises only when it enables a concretely shown in-scope impact — and because the downstream abuse (brute force / stuffing / scalping) is itself OOS here, the impact is argued from the demonstrated skip, never executed. Precondition = a captcha actually gates the verb (presence must be confirmed — vendor not in the fingerprint record), recorded separately.
- **Fallback:** clean deterministic oracle for the skip itself (gated action completes with the captcha defeated vs the valid-captcha baseline); the "was the captcha the only throttle" chain judgment is grounded in the residual-limit map (`PHPSESSID` CF-IP-bound, remember-me single-use) — a three-way verdict, not a free-form "looks bypassable".

**Dedup:** collapse-by-root-cause · key = the captcha-validation weakness (not server-bound / replayable / verb-skippable) × the normalised set of gated verbs it covers — one server-side binding fix, affected verbs counted (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Omit the captcha parameter entirely and resubmit
- Submit the captcha parameter present but empty
- Switch HTTP verb (POST->GET/other) and data format (form<->JSON) to see if captcha validation is skipped on the alternate path
- Search page source and cookies for the captcha value being stored/reused
- Replay a previously successful captcha value; reuse one value across sessions or the same session ID
- Test whether the attempt limit is per-IP or per-session only, and whether normal app flows reset the counter


## Exploitation
- Value extraction and reuse: harvest captcha answer from source/cookie, or replay an old valid token
- Session manipulation: reuse the same solved captcha across requests/sessions
- Automate math captchas by computing the expression
- Image captchas with a limited unique set: enumerate and map each image to its MD5 hash for lookup
- OCR character challenges with Tesseract; audio captchas via speech-to-text
- Rotate test-owned session IDs or authorized source IPs to defeat IP/session-bound limits


## Escalation
- Captcha skip -> unlimited brute force / credential stuffing / account enumeration / spam / scalping on the gated flow


## Bypasses
- Parameter omission
- Empty captcha value
- Captcha token replay / cross-session reuse
- HTTP verb change and content-type swap
- IP + session rotation when limits are bound only to those


## Tools
- Tesseract OCR
- CapSolver (commercial solver API / Chrome+Firefox extensions; reCAPTCHA, DataDome, AWS, GeeTest, Turnstile)
- speech-to-text services for audio captcha


## Notes
- Treat any external solver as a data processor: only test in-scope accounts/challenges and never send sensitive screenshots, tokens or production user data without approval
- Do not evade third-party controls outside agreed scope


## Related
- pentesting-web/rate-limit-bypass.md

