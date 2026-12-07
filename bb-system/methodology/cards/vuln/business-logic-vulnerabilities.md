# Business Logic Vulnerabilities

`pentesting-web/business-logic-vulnerabilities.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/business-logic-vulnerabilities.md)

> Flaws in application rules rather than input parsing — well-formed requests still yield unintended outcomes; this page focuses on OWASP API6:2023 unrestricted automation of sensitive business flows (scalping, mass holds, referral farming).

## Fire when you see (fingerprints)
- High-value flows automatable at scale: purchase/checkout of limited stock, seat/slot reservations, referral-credit redemption, comment posting
- Flows that reward each new account (referral/signup credit)
- Machine-facing APIs (mobile, developer, B2B) that may lack the main UI's protections
- Reservations/holds that lock inventory without payment


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a value-bearing flow is scriptable end-to-end — add a limited-stock key/preorder to cart + checkout, redeem referral credit at `/?igr=…`, or open a reservation/hold — via the public/mobile API with a tester account · *expect:* the flow completes under scripted requests with no human-only step · *→* pass: P1 · fail: no automatable value flow here, class not present, stop.
- [P0.2] establish 2–3 controlled tester identities (attacker set); proxy on; record one clean manual run of the candidate flow as baseline.

**P1 · Surface mapping**
- [P1.1] scarce-value flows: limited-stock/preorder purchase + checkout, plus any reservation/hold that locks inventory unpaid.
- [P1.2] rewarded-identity flows: referral credit (`?igr=gamer-…`), signup/welcome credit, wallet top-up-per-account, review/comment posting.
- [P1.3] machine-facing APIs (mobile "Instant Gaming"/"Instant Gaming News", affiliate payout, any B2B) — enumerate + test separately; OWASP flags these as least-protected.

**P2 · Detection probes**
- [P2.1] *trigger:* flow reachable via raw API · *do:* run it headless/scripted, add-to-cart→checkout within <1s, from a Tor/known-proxy exit · *expect:* completes with none of the OWASP-expected controls firing (no device-fingerprint refusal, no non-human-timing block, no proxy block, no captcha/biometric) · *→* pass: P3 · fail: name the control that fires, note blocked-by-control.
- [P2.2] *trigger:* a flow that credits each new account · *do:* create the tester identities with email aliases, run to the credit step · *expect:* credit lands with no pre-credit verification and aliases not deduped · *→* pass: P3 · fail: verification/alias gate.
- [P2.3] *trigger:* a reservation/hold exists · *do:* open one unpaid hold, measure its TTL and how many a single identity can hold · *expect:* inventory locked unpaid with weak/no auto-release and no per-identity cap · *→* pass: P3 · fail: strict release / low cap.

**P3 · Confirmation**
- [P3.1] *do:* baseline manual run (P0.2) vs an identical run with only the client swapped to automated (headless, no human interaction) · *expect:* identical success + fulfillment, no added challenge → the flow is automatable without the expected control · *→* pass: P4.
- [P3.2] *do:* fire a small bounded burst — 3–5 sequential runs on controlled accounts/tester SKUs only · *expect:* linear success, no throttle or challenge engaging → establishes the missing-limit trend · *→* pass: P4. FLOOR: STOP at the trend line; never scale to real inventory/availability harm (this is the DoS-discipline rung — prove the missing limit, do not degrade the flow).

**P4 · Exploitation ladder**
- [P4.1] *do:* script a single purchase of one limited item to demonstrate the scalping path is open · *expect:* one scripted buy of a scarce SKU succeeds; extrapolate the whole-stock path from the P3.2 trend · FLOOR: one tester item only, do not corner real inventory.
- [P4.2] *do:* redeem referral/signup credit across the 2–3 controlled identities · *expect:* credit accrues per identity with no cap; demonstrate the few, extrapolate · FLOOR: controlled accounts only; do not cash out or move money; open then immediately release any unpaid hold used to show the lock.

**P5 · Escalation & chaining**
- [P5.1] ride to the demonstrated ceiling: state concrete business impact from the trend ("one script farms unlimited referral credit" / "one identity holds N units unpaid") — a small demonstration, never execution at scale.
- [P5.2] chains: per-IP throttle as the sole control → fire from many IPs/locations (see Bypasses; distinct from `rate-limit-bypass.md`); automation touching a mutable price/coupon/gift → `bypass-payment-process.md` / `race-condition.md` (gift double-spend); cheap unlimited identities or sequential IDs → `registration-vulnerabilities.md` / `idor.md`. pivot: name the control bypassed or the mutable asset the automation rides.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline manual run + scripted run (same inputs), the single changed variable (automated client / extra identity), before/after state (credit balance, hold count, stock), raw req/resp of the scripted calls, HAR + screenshot of the trend. Run the 8-gate. Severity = demonstrated ceiling (automation proven at low volume), NOT the imagined full-scale loss.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (name the control that held — timing gate, device fingerprint, captcha, proxy block) + evidence ref to this card's `## Live results` and engagement memory; refutations are first-class — a present anti-automation control here saves the next session from burning the flow.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a provably inconsistent-with-the-business-rule state on controlled accounts, captured before/after — a bounded burst of N scripted/headless runs of the value-bearing flow all complete with NONE of the OWASP-expected controls firing (no headless/device-fingerprint refusal, no non-human-timing block for add-to-cart+checkout <1s, no Tor/known-proxy block, no captcha/biometric), N accruing linearly: N referral/signup credits across N tester identities, OR N unpaid inventory holds locked, OR N scripted scarce-SKU buys. The missing-limit trend, not a one-off success.
- **Success shapes:** scripted limited-stock/preorder checkout (scalping); referral/signup credit farmed across trivially-created identities (no pre-credit verification, aliases not deduped); unpaid reservation/hold with weak TTL / no per-identity cap; scripted comment/review spam; machine-facing APIs (mobile/developer/B2B) tested separately as the least-protected surface.
- **Benign proof (floor):** controlled tester identities + tester SKUs only; measure the before/after state delta (credit balance, hold count, stock) across a small bounded burst (3–5) then STOP at the trend line; open-then-immediately-release any hold; never scale to real inventory/availability harm (No-DoS).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — direct economic/security impact shown on controlled accounts (unlimited referral credit / N units held unpaid, extrapolated from the trend); Medium — limited economic effect; never the imagined full-scale loss. Precondition = a scriptable value-bearing flow with no human-only step, recorded separately.
- **Fallback:** no single crisp oracle → grounded LLM-judge fed ONLY the raw PoC (the bounded-burst req/resp + before/after state), flagged judge-confirmed, grounded in the per-target threat model + the OWASP API6 control checklist (three-way verdict: expected automation-control present = not a bug · a documented control missing = candidate · a flow that should never be automatable = higher concern).

**Dedup:** per-input · key = the value-bearing flow (route-template of the automatable endpoint + the missing OWASP anti-automation control) — each flow needs its own control/fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Script the flow with a tester account (add limited item to cart + checkout, create reservation, redeem referral) to prove automation is possible without running abuse at scale
- Check for controls OWASP expects: device fingerprinting refusing headless clients, human detection (captcha/biometric), non-human timing detection (add-to-cart + purchase within 1 second), Tor/known-proxy blocking
- Check whether new rewarded identities are trivial to create (no pre-credit verification, unlimited email aliases)
- For holds: measure how long a hold lasts unpaid, whether it is released, and how many holds one identity can create
- Test machine-facing APIs (mobile/developer/B2B) separately — often less protected


## Exploitation
- Automate a legitimate but value-bearing flow across many identities/IPs: buy whole stock to resell (scalping); book ~90% of flight seats with no cancellation fee then cancel to force price drop; script registrations to farm referral credit; spam comment flow; reserve all time slots


## Escalation
- Demonstrated automation -> report concrete business impact (e.g. 'one script can hold all seats of a flight') with a small-scale demonstration


## Bypasses
- Running purchase code from many IPs/locations defeats per-IP rate limits (distinct from rate-limit-bypass)


## Notes
- This is OWASP API6:2023, distinct from rate limiting — the action is legitimate; the abuse is unthrottled automation at scale
- Prove automation is possible but do NOT run the abuse at full scale (floor: no business/availability harm)


## Related
- pentesting-web/bypass-payment-process.md
- pentesting-web/race-condition.md
- pentesting-web/mass-assignment-cwe-915.md
- pentesting-web/403-and-401-bypasses.md
- pentesting-web/idor.md
- pentesting-web/registration-vulnerabilities.md
- pentesting-web/reset-password.md
- pentesting-web/2fa-bypass.md
- pentesting-web/rate-limit-bypass.md
- pentesting-web/webhook-security.md
- pentesting-web/application-layer-dos.md

