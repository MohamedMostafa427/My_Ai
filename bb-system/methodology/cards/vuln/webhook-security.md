# Webhook Security (Inbound Webhook Forgery)

`pentesting-web/webhook-security.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/webhook-security.md)

> Inbound webhook receivers that skip or weaken HMAC signature verification let an attacker POST forged, replayed, or field-modified provider events to drive high-impact state changes (mark orders paid, grant access, create users, trigger deploys).

## Fire when you see (fingerprints)
- Public, session-less receiver paths: /webhook, /webhooks/<provider> (e.g. /webhooks/stripe, /webhooks/github), /hooks/, /callback, /ipn, /notify
- Signature headers in traffic/docs: X-Hub-Signature-256 (GitHub), Stripe-Signature (t=,v1=), X-Slack-Signature + X-Slack-Request-Timestamp
- Integration setup pages saying 'add this URL to your provider dashboard'
- Receiver that acts on event JSON (order paid, deployment, user creation)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a public, session-less receiver path and its provider scheme (GitHub `X-Hub-Signature-256` / Stripe `Stripe-Signature: t=,v1=` / Slack `X-Slack-Signature`+timestamp) from setup docs/bundles/traffic · *expect:* a reachable `/webhook`/`/webhooks/<provider>`/`/ipn`/`/callback` that acts on event JSON · *→* pass: P1 · fail: class not present, stop.
- [P0.2] provision a controlled object you own (order/repo/account) and, where possible, a sandbox provider integration to capture one legitimately-signed event; proxy on; baseline a real signed delivery's response + side-effect.

**P1 · Surface mapping**
- [P1.1] enumerate receiver paths from integration setup pages ("add this URL to your dashboard"), JS bundles, API specs, route lists and common paths (/webhook, /webhooks/<provider>, /hooks/, /callback, /ipn, /notify).
- [P1.2] for each receiver, map provider scheme → the state change it drives (order→paid, push→deploy, event→user-create); that triggered action is the severity ceiling.

**P2 · Detection probes**
- [P2.1] *do:* send signature-absent/garbage variants — (a) no signature header, (b) all-zero signature, (c) empty signature header (use the curl variants in Payloads) · *expect:* 2xx AND the side-effect fires (no/optional verification, or header-presence-only) · *→* pass: P3; fail: next probe.
- [P2.2] *do:* change one signed field (amount/status) WITHOUT changing the signature · *expect:* accepted → signature doesn't cover the raw body or isn't checked · *→* pass: P3; fail: next probe.
- [P2.3] *do:* replay a captured legitimately-signed event later and against a different object; for Stripe/Slack timestamped schemes send an event older than tolerance · *expect:* re-processed → no recency/replay check (Stripe tolerance 0 / verifier ignores `t=`) · *→* pass: P3; fail: stop.

**P3 · Confirmation**
- [P3.1] *do:* deterministic side-effect delta on YOUR controlled object — baseline (no webhook) vs the forged/replayed/tampered event · *expect:* an observable state change (order status flips, user appears, deployment queued) the baseline did not cause · *→* pass: P4. A re-serialized body breaking a legit signature is NOT proof — require the side effect.

**P4 · Exploitation ladder**
- [P4.1] *do:* ride the triggered action on the controlled object only — mark-order-paid → grant-access → create-user → trigger-deploy, whichever the receiver drives · *expect:* one benign privileged state change on your own object · *→* pass: P5 · floor: controlled objects only; one-record proof then STOP; operator fires the staged request.

**P5 · Escalation & chaining**
- [P5.1] if the receiver fulfills payment status on an unsettled payment, name the chain to Bypass Payment Process (Related) as the ceiling; pivot condition = a forged event sets a paid/settled flag your account never paid. floor: this moves real money — demonstrate the state flip on your own unsettled test payment and STOP; no further payment abuse without explicit operator approval.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the raw forged request + 2xx response + before/after side-effect (order-status / created-user / deploy screenshot or API read), the one changed field for the tamper case, and the clean baseline. Run the 8-gate; severity = the triggered action's severity, demonstrated, not imagined.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref into this card's `## Live results` and engagement memory; a receiver that correctly rejects all three variants is a first-class refutation worth logging.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays baseline (your controlled object, no webhook) vs one-changed (a forged / replayed / single-field-tampered provider event) and observes a provably inconsistent state the baseline did NOT cause — order status flips to paid, a user appears, a deployment queues — captured before/after on the operator's OWN object. A re-serialized body that merely breaks a legitimate signature is NOT the signal; the side-effect state change is.
- **Success shapes:** acceptance modes that forge provenance — (a) no signature header; (b) wrong/all-zero signature (`X-Hub-Signature-256: sha256=000…0`); (c) empty signature header; one signed field changed (amount/status) with the original signature unchanged → accepted (signature doesn't cover the raw body, or isn't checked); replay of a captured correctly-signed event later / against a different object; timestamped schemes (Stripe `t=,v1=`, Slack `v0:<ts>:<raw body>`) accepting an event older than the 5-min tolerance (Stripe tolerance `0`, or a verifier ignoring `t=`); optional-verification env where an empty/absent secret silently disables the check (GitHub drops the header, Stripe `if endpoint_secret`); non-constant-time `==` comparison (timing). A receiver that correctly rejects all of these is a true negative.
- **Benign proof (floor):** controlled object you own; ONE benign privileged state change (one order flip / one created user / one queued deploy) then STOP; payment-status fulfilment on an unsettled payment moves real money — demonstrate the flip on your OWN unsettled test payment and STOP, no further payment abuse without explicit operator approval.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: the triggered action with direct economic/security impact on controlled accounts (order marked paid / access granted / records modified / user created / deploy started) = High; Critical only if a forged event is shown to reach a systemic financial compromise or full takeover without irreversible harm. Severity = the triggered action's demonstrated reach, not the maximal imagined.
- **Fallback:** clean deterministic oracle (before/after side-effect delta on a controlled object; forgery-acceptance proven by the state change, never by a re-serialized-body signature break).

**Dedup:** per-input · key = each receiver {host + route-template + provider scheme} × the triggered action — each receiver's missing/weak verification is its own fix and its own severity ceiling (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Find receivers in integration setup pages/docs, JS bundles, API specs, route lists and common paths
- Build a valid-looking event from the provider's public event format for an object you own
- Send variants and compare BOTH response and side-effect (order status, deployment, created user): (a) no signature header, (b) wrong/all-zero signature, (c) empty signature header
- Replay a legitimately-signed event (from your own sandbox integration) later and against a different object; for timestamped schemes test an event older than tolerance
- Change one signed field (amount, status) WITHOUT changing the signature — acceptance means signature doesn't cover raw body or isn't checked


## Exploitation
- No verification at all: any request with right JSON shape is processed
- Header-presence-only: any value in X-Hub-Signature-256 / Stripe-Signature accepted
- Optional verification: check runs only when a secret is configured (Stripe 'if endpoint_secret', GitHub omits header when no secret) — empty secret in one env silently disables
- No recency/replay check: replay a captured correctly-signed event (Stripe tolerance 0 or verifier ignoring t=)
- Non-constant-time comparison (== instead of constant-time) — timing side channel


## Escalation
- Severity = severity of the triggered action: fulfill orders / grant account access / modify records / create users / start deployments
- For payment-status fulfillment on unsettled payments, chain to Bypass Payment Process


## Bypasses
- Empty/absent secret disables verification (GitHub drops header; Stripe skips 'if endpoint_secret')
- Stripe tolerance=0 disables recency check enabling replay
- Any-value acceptance when only header presence is checked


## Payloads
```
curl -X POST $URL -H 'X-GitHub-Event: push' -d '{"ref":"refs/heads/main","repository":{"full_name":"tester/test-repo"}}' (no signature)
-H 'X-Hub-Signature-256: sha256=00000...00' (wrong signature)
-H 'X-Hub-Signature-256:' (empty header)
GitHub HMAC test vector: secret 'It\'s a Secret to Everybody', payload 'Hello, World!' => sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17
```


## Notes
- Schemes use HMAC-SHA256 over the RAW request body; Stripe (t=xxx,v1=yyy) and Slack (v0:<timestamp>:<raw body>) also bind a timestamp (default 5-min tolerance)
- Re-serializing JSON usually breaks legitimate verification and is NOT by itself proof of a forgery bypass — demonstrate via side effect
- This page is about RECEIVING webhooks; user-registered outbound-fetch URLs are SSRF instead


## Related
- ssrf-server-side-request-forgery/
- bypass-payment-process.md

