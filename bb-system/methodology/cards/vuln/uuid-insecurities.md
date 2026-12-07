# UUID Insecurities

`pentesting-web/uuid-insecurities.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/uuid-insecurities.md)

> UUIDs provide uniqueness not secrecy; predictable versions (notably time-based v1) and treating a UUID as an access-control token let an attacker guess/brute-force identifiers such as password-reset links.

## Fire when you see (fingerprints)
- Resource/reset/session identifiers in 32-hex 8-4-4-4-12 UUID form in URLs or bodies (e.g. /reset/<uuid>)
- Version nibble (M position, 3rd group 1st char) = 1 indicating time-based UUIDv1
- Two UUIDs issued close in time sharing the node/MAC tail (last group constant)
- UUID used as the sole secret for password reset / object access with no additional authz check


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* find a UUID in a reset/session/object identifier (URL or body, 8-4-4-4-12 hex) and decode the version nibble — the M position, 13th hex digit / 3rd group 1st char (e.g. `...-1a56-...` = v1). *expect:* UUID present, version noted. *→* pass: P1 · fail: no UUID identifiers here → class absent, stop.
- [P0.2] establish TWO controlled attacker accounts (attacker1, attacker2) + one controlled victim; proxy on; capture a clean baseline reset/issue request and the UUID it returns.

**P1 · Surface mapping**
- [P1.1] enumerate every UUID-bearing flow: `/reset/<uuid>`, session cookies, object refs (`/invoice/<uuid>`, `/share/<uuid>`). One line per distinct flow.
- [P1.2] classify each by version (M nibble): v1 = time/clock/MAC-based → sandwich candidate; v3/v5 = MD5/SHA-1(namespace+name) → guess if inputs known; v4 = 122 random bits → test authz-token-misuse only, NOT brute-force.

**P2 · Detection probes**
- [P2.1] *trigger:* v1 UUID issued on reset. *do:* fire reset 3× back-to-back — attacker1, victim, attacker2 — and diff the three UUIDs. *expect:* constant node tail (last group) + monotonic timestamp/clock-seq bits, so the victim's value falls between the two attacker values. *→* pass: P3 · fail: non-monotonic / v4 random → [P2.3] only.
- [P2.2] *trigger:* v3/v5 UUID. *do:* identify the namespace + name inputs (email/username/predictable name), compute the MD5(v3)/SHA-1(v5) candidate. *expect:* computed == issued → predictable. *→* pass: P4.
- [P2.3] *trigger:* any-version UUID is the sole identifier. *do:* with the attacker session request the victim's object by its UUID with no ownership/session tie. *expect:* 200 + victim data → UUID-as-authz (version-independent, IDOR-class). *→* pass: P4 (treat as IDOR).

**P3 · Confirmation**
- [P3.1] *do:* deterministic sandwich — generate the in-range candidate set bracketed by the two attacker UUIDs ([P2.1]) with the `sandwich` tool (Tools/Payloads). *expect:* a small/finite candidate space bracketing the observed values. *→* pass: P4.
- [P3.2] *do:* confirm the reset endpoint lacks rate limiting by replaying a small bounded burst of candidate GETs against YOUR attacker2 reset link. *expect:* no 429/CAPTCHA/block on repeats → range brute force feasible. Floor: probe the limit on your OWN token at low volume; never fire volume at a real user. *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* iterate the bracketed candidates against the controlled-victim reset link (`/reset/<candidate>`) until one resolves to a valid reset form. *expect:* exactly one candidate returns the victim reset page (not 404/expired). Floor: the victim is YOUR account; stop at the first resolving link, operator-fires the burst. *→* pass: P4.2.
- [P4.2] *do:* complete the reset on the controlled victim, set a known password, log in. *expect:* authenticated session as the victim = ATO demonstrated. Floor: controlled-victim only, one proof then stop.

**P5 · Escalation & chaining**
- [P5.1] predictable v1 session UUID → session hijack by riding the same monotonicity to a live session id. Pivot: the session cookie itself is a v1 UUID.
- [P5.2] chains — reset-password.md (host-header/token-delivery flaws widen the window), idor.md (UUID-as-authz from [P2.3]), rate-limit-bypass.md (bypass partial limiting to complete the range).

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the three sandwich UUIDs with timestamps, the generated range, the resolving candidate, before/after login as the controlled victim, raw req/resp + HAR + screenshot; run the 8-gate; severity = demonstrated ceiling (ATO if [P4.2] landed, else predictability-only is lower — do not inflate).

**P7 · Write-back**
- record confirmed / refuted (v4-random, non-monotonic, rate-limited) / blocked-by-control + evidence ref to this card's Live results and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** two operator-controlled identities. (1) Sandwich/predictability: the controlled-victim B's reset UUID is reproduced from a candidate range bracketed only by two attacker-observed UUIDv1 values, the predicted `/reset/<uuid>` resolves to B's valid reset form (not 404/expired), and completing it flips B's auth state (before/after login as B) — with the **negative control** that an UNbracketed random candidate does NOT resolve (proves prediction, not an open endpoint). (2) UUID-as-authz: account A, with only the identifier changed, reads/mutates B's object by its UUID; diff vs A-reads-own, plus a **logged-out replay that must be denied**.
- **Success shapes:** v1 = constant node tail (last group) + monotonic time_low/clock-seq so B's value falls between the two attacker values (sandwich); v3/v5 = computed `MD5`(v3)/`SHA-1`(v5) of a known namespace+name equals the issued UUID; the authz-misuse angle is **version-independent**. True negatives: conforming-CSPRNG v4 used as an identifier behind a separate ownership check (122 random bits — NOT brute-forceable; test authz-misuse only) · non-monotonic issuance · rate-limited/blocked reset burst · M-nibble ≠ 1 with unknown v3/v5 inputs.
- **Benign proof (floor):** the victim is YOUR OWN account; stop at the first resolving reset link / the one B-record read; probe rate-limiting on your OWN token at low volume; operator-fires the bounded candidate burst — never fire volume at a real user.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: full ATO of another principal if the controlled-victim reset completed (Critical); predictability-only (range bracketed, no reset landed) or a single UUID-as-authz record read is lower — do not inflate predictability to ATO without the landed reset.
- **Fallback:** clean deterministic oracle (sandwich candidate resolves + B-login flip; A-on-B read/mutate + logged-out control); where the UUID-as-authz boundary is role-nuanced, an LLM-judge grounded in the per-role access map + threat model (three-way verdict).

**Dedup:** mixed · key = a systemic predictable UUID generator/issuer (one weak generator → one fix, collapse-by-root-cause + count of flows it feeds) vs UUID-as-sole-authz per object+route-template (each its own fix → per-input) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Decode the UUID: the M position (13th hex digit) gives version, N position gives variant
- If version is 1, the value is time/clock/MAC based and partly predictable
- Collect multiple UUIDs issued in quick succession and check whether timestamp/clock-seq bits increase monotonically
- Test whether the UUID alone grants access (no session/ownership check behind it)
- Burp UUID Detector extension flags UUIDs and their version/variant in proxy traffic


## Exploitation
- Sandwich attack: with two attacker-controlled accounts, trigger reset for attacker1, then immediately for victim, then attacker2; the victim's UUIDv1 falls between the two observed attacker UUIDs
- Generate every candidate UUID in the bracketed range and test each reset link until the victim's resolves (requires weak/absent rate limiting)
- Guess v3/v5 if namespace+name inputs are known (MD5/SHA-1 of predictable name)


## Escalation
- Recovered reset UUID -> reset victim password -> full account takeover
- Predictable session UUID -> session hijack


## Bypasses
- Absence of rate limiting / blocking lets the in-range brute force complete quickly


## Payloads
```
https://www.acme.com/reset/<generated-UUID-in-range>
```


## Tools
- sandwich (Lupin-Holmes) — generates candidates between two observed UUIDv1 values
- Burp Suite UUID Detector BApp


## Notes
- UUIDv4 carries 122 random bits; guessing risk depends on generator quality and token lifetime, not the format alone — a conforming CSPRNG v4 is not brute-forceable
- UUIDv2 is a DCE Security variant not in RFC 9562
- A random UUID must never replace an access-control check


## Related
- pentesting-web/reset-password.md
- pentesting-web/idor.md
- pentesting-web/rate-limit-bypass.md

