# Race Conditions (TOCTOU / hidden substates)

`pentesting-web/race-condition.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/race-condition.md)

> Concurrent requests hitting a non-atomic state transition let an attacker overrun limits or slip into brief unintended substates (double-spend, limit bypass, confirmation bypass, 2FA/OAuth persistence).

## Fire when you see (fingerprints)
- Endpoints that limit action count: discount/gift-card redemption, product rating, cash withdraw/transfer, CAPTCHA reuse, anti-bruteforce rate limits
- Multi-step async flows: validate -> snapshot -> enqueue job -> finalize-in-worker; 'accepted but not fully committed' responses
- Separate 'apply discount'/'add credit' and 'place order' endpoints instead of one atomic transaction; totals recalculated by a different service than the one authorizing payment
- Idempotency-Key / X-Request-ID headers present (anti-pattern: lookup key -> act -> store key)
- Email/OTP issuance vs profile/email change; OAuth authorization_code / refresh-token redemption; invite/referral/credit create-vs-reuse
- Account confirmation flows with a token written in a second DB write (token momentarily null); 2FA where session is created before enforce_mfa is set


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* identify a non-atomic state transition — count-limited action (gift-card/coupon redeem, rating, withdraw/transfer, CAPTCHA reuse), multi-step async ("accepted but not committed"), split apply-discount vs place-order, `Idempotency-Key` header, confirm-token second-write, 2FA session-before-`enforce_mfa`, OAuth code/refresh redemption · *expect:* the exact transition + the shared identifier it keys on · *→* pass: P1 · fail: no non-atomic transition, stop.
- [P0.2] controlled attacker+victim accounts (both yours); proxy on; baseline one clean single request through the flow; note HTTP/1.1 vs H2 vs H3 and any per-session serialization.

**P1 · Surface mapping**
- [P1.1] limit-overrun surfaces keyed on your account: single/N-use gift-card/coupon redeem, once-per-user rating, balance withdraw/transfer, CAPTCHA/anti-bruteforce reuse.
- [P1.2] hidden-substate surfaces: checkout snapshot vs concurrent cart/credit mutation, account-confirm null-token window, 2FA pre-`enforce_mfa` window, OAuth `authorization_code`/refresh redemption, email-change vs verify.
- [P1.3] transport capability: confirm single-packet (H2 `Engine.BURP2`) / last-byte sync (H1.1) / QUIC last-frame (H3); note `SETTINGS_MAX_CONCURRENT_STREAMS` cap (Apache 100 · Nginx 128 · Go 250) and PHP per-session locking → use a distinct session token per request if serialized.

**P2 · Detection probes**
- [P2.1] *do:* parallel-group baseline — fire the same count-limited request 50x in one single-packet group (Turbo Intruder `gate`/`openGate`, or Repeater send-group-parallel; see Payloads) · *expect:* >1 "won" (≥2 successes where 1 is allowed) · floor: controlled account, stop at the overrun signal — do not drain real balances · *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* timing-oracle probe — if raced responses are identical, build two near-identical requests (only one hits the branch), release with the same primitive, alternate order across attempts · *expect:* TIMING delta; Turbo Intruder negative timestamps = server replied before request fully sent = proven overlap · *→* pass: P3 · fail: next.
- [P2.3] *do:* token-generation probe — request two reset/OTP tokens simultaneously · *expect:* identical tokens = timestamp-seeded generation flaw · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* overlap confirm — verify frame coalescing in Wireshark (H3: log QUIC secrets with `-l`) · *expect:* <1ms arrival spread / single-datagram FIN frames = genuine server-side overlap, not client pipelining · floor: if H3 and 2-10 reqs fail, push higher concurrency / multiple QUIC connections before calling it safe · *→* pass: P4.
- [P3.2] *do:* deterministic overrun confirm — serial baseline (exactly 1 success, rest rejected) vs parallel group with same body+auth context+object id, concurrency the ONLY changed variable · *expect:* ≥2 successes · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] limit-overrun → economic proof on your own account — redeem your single-use gift card/coupon twice, or rate once-per-user twice · *expect:* duplicated effect (credit applied 2x) on your account · floor: own test artifacts only, stop at the 2x proof — NO real-money transfer/withdraw, NO draining shared pools.
- [P4.2] checkout snapshot / balance-masking — start `/checkout` while concurrently mutating cart/gift-card/store-credit so a stale snapshot commits · *expect:* overdraw or free/underpriced item in your own order · floor: do NOT complete real payment capture — stop at the stale-snapshot order-create proof (bypass-payment-process is reference-only).
- [P4.3] confirmation-bypass substate — right after register, flood empty-token confirmations (`token=`, `token[]=`; see Payloads) during the null-token window, inserting a delay request between the two targets · *expect:* account confirmed without the emailed token.

**P5 · Escalation & chaining**
- [P5.1] ride to ATO — cookie-based two-email change (verify + change simultaneously so one email's token is sent to the other) → takeover of your controlled victim; OR 2FA-window race (session before `enforce_mfa`) → MFA bypass. Pivot: a confirmed substate window on an identity flow → reset-password.md, 2fa-bypass.md.
- [P5.2] OAuth eternal persistence — race `authorization_code` redemption to mint multiple AT/RT pairs; abuse one refresh token for several that survive consent withdrawal · *expect:* tokens still valid after revoke on your controlled OAuth app · pivot: revocation deletes only one raced pair → oauth-to-account-takeover.md.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: serial baseline (1 success) + parallel group (N successes) + the changed variable (concurrency; same body/auth/id) + before/after state (balance/credit/confirm status) + raw req/resp + Wireshark coalescing capture or Turbo negative timestamps + screenshot/HAR. Run the 8-gate. Severity = demonstrated ceiling (own-account 2x-overrun ranks below demonstrated economic/ATO impact); single-packet doesn't apply to static files; warm connections first.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. per-session locking serialized the batch → blocked; sharded backend never contended the same state → refuted) + evidence ref to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays a **serial baseline (exactly 1 success, rest rejected) vs a parallel group with the same body + auth context + object id — concurrency the ONLY changed variable** — and observes a **provably inconsistent state on controlled accounts**: ≥2 successes where 1 is allowed (limit-overrun), a stale-snapshot / double-spend state, or identical tokens from simultaneous issuance — captured before/after on the authoritative server-side state, plus genuine **overlap proof** (Turbo Intruder negative timestamps, or Wireshark single-datagram / <1ms coalescing) so client pipelining is excluded.
- **Success shapes:** limit-overrun (gift-card/coupon redeem, once-per-user rating, balance withdraw/transfer, CAPTCHA / rate-limit reuse) → ≥2 wins; hidden-substate (checkout snapshot vs cart/credit mutation → overdraw/free item; account-confirm null-token window via `token=`/`token[]=`; 2FA session-before-`enforce_mfa`; OAuth `authorization_code`/refresh redemption → extra AT/RT surviving revoke); timestamp-seeded tokens identical. Transport: H2 single-packet (`Engine.BURP2` gate/openGate), H1.1 last-byte sync, H3 QUIC last-frame; respect `SETTINGS_MAX_CONCURRENT_STREAMS` caps (Apache 100 · Nginx 128 · Go 250) and PHP per-session locking (distinct session token per request). All-identical raced bodies with NO timing delta over many attempts = a true negative (serialized / sharded, not contended).
- **Benign proof (floor):** controlled / own test artifacts only — stop at the 2x-overrun or stale-snapshot order-create proof; NO real-money transfer/withdraw, NO draining shared pools, do NOT complete real payment capture (bypass-payment-process is reference-only). Confirmation / email-change / OAuth races run against your own controlled victim, one redacted record.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: own-account 2x limit-overrun with no economic effect = Medium; direct economic impact (overdraw, free/underpriced goods, unlimited credit) on controlled accounts = High; confirmation-bypass / email-change / 2FA / OAuth race chained to takeover of a controlled account = Critical.
- **Fallback:** clean deterministic oracle (serial-1 vs parallel-N state diff + overlap proof).

**Dedup:** per-input · key = each non-atomic state transition (host + route-template + the shared identifier it keys on) is its own finding — one fix per transition (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send a group in parallel and compare which requests 'won'; for limit-overrun duplicate the same request 50x
- If all raced responses are identical, build two near-identical requests (only one hits the suspected branch), release with same sync primitive, alternate order across many attempts, and compare TIMING deltas not just bodies
- Turbo Intruder negative timestamps indicate server responded before request fully sent = proven overlap
- Time-sensitive token test: request two password-reset tokens simultaneously; identical tokens reveal timestamp-based generation flaw
- Verify single-packet coalescing in Wireshark (log QUIC secrets with -l for HTTP/3); failing with 2-10 requests does NOT prove an H3 target safe — push much higher concurrency / multiple QUIC connections


## Exploitation
- HTTP/2 single-packet attack: send 20-30 requests' frames over one TCP connection, release final frames together (Turbo Intruder Engine.BURP2, gate/openGate)
- HTTP/1.1 last-byte sync: send headers+body minus final byte, pause 100ms, disable TCP_NODELAY (Nagle batching), ping to warm, then flush withheld bytes together
- HTTP/3 last-frame sync (QUIC): coalesce multiple stream-final DATA (FIN) frames into one UDP datagram (H3SpaceX / h2spacex); GET-style uses fake DATA frames or tiny Content-Length body
- Limit-overrun/TOCTOU: redeem gift card / reuse coupon / rate product / overdraw balance / reuse CAPTCHA / bypass rate limit multiple times
- Hidden substate: target server-side persistent storage, operations that alter existing data, keyed on same identifier (username/reset token); minimize to ~2 requests
- Checkout snapshot/balance masking: start /checkout while concurrently mutating cart/gift-card/store-credit/coupon so a stale snapshot commits -> overdraw or free items
- Confirmation bypass / partial construction: register account then flood empty-token confirmations (token=, token[]=) during the window the confirm token is null
- Cookie-based two-email change (GitLab): verify + change email simultaneously so verification token of one email is sent to the other -> takeover
- 2FA bypass: race the window where session exists but enforce_mfa not yet set
- OAuth eternal persistence: race authorization_code redemption to mint multiple AT/RT pairs (revocation deletes only one); abuse a valid refresh token to generate several AT/RT that survive consent withdrawal
- WebSocket races: send WS messages in parallel (WS_RaceCondition_PoC; WebSocket Turbo Intruder THREADED engine, multiple WS connections)


## Escalation
- Confirm a timing signal first, then convert it into a full race exploit (see timing-attacks.md)
- Chain limit-overrun into economic impact (balance overdraw, free items, unlimited credit)
- Chain confirmation bypass / email-change race into account takeover (reset-password and OAuth flows)


## Bypasses
- Session-based locking (PHP serializes requests per session): use a different session token per request
- Shared-nothing/sharded back-ends (front-end hashes on cookie/IP/tenant/object id): keep the SAME auth context and SAME object identifiers across the whole batch so requests contend on the same state
- Idempotency-Key does not guarantee safety: race same body+same key, same key+slightly different body, same action over alternate endpoints/API versions
- Rate/resource limit delays: flood dummy requests to induce a server-side delay that actually helps the single-packet attack land
- Single-packet 1500-byte limit extended to TCP 65535-byte window via IP-layer fragmentation (first-sequence-sync) — sent out of order to delay reassembly (~10k requests in 166ms)
- SETTINGS_MAX_CONCURRENT_STREAMS caps (Apache 100, Nginx 128, Go 250; NodeJS/nghttp2 unlimited) — spread race across multiple H2/H3 connections when capped


## Payloads
```
Turbo Intruder single-packet: engine.queue(target.req, password, gate='race1') then engine.openGate('race1')
Turbo Intruder multi-endpoint: queue registration req then 50 confirmation reqs per attempt, open gate per attempt
Empty-token confirmation bypass: token= , token[]= , or other null variations
QuicDraw: quicdraw https://target/apply -d '{"coupon":"SAVE"}' -H 'cookie: ...' -tr 20 -l /tmp/sslkeys.log
Raw BF Turbo Intruder: concurrentConnections=5, requestsPerConnection=1, pipeline=False, queue session variants gate='race1'
```


## Tools
- Burp Turbo Intruder (race-single-packet-attack.py; Engine.BURP2 for HTTP/2, Engine.THREADED/Engine.BURP for HTTP/1.1)
- Burp Repeater 'Send group in parallel'
- PacketSprinter (Burp, HTTP/2 single-packet)
- h2spacex / H2OnTlsConnection (python)
- H3SpaceX (Go, HTTP/3 last-frame sync)
- QuicDraw(H3) (CLI: -tr replay, -w FUZZ wordlist, -l sslkeys.log)
- first-sequence-sync (Ry0taK)
- WS_RaceCondition_PoC
- WebSocket Turbo Intruder (BApp Store)
- python asyncio + httpx
- Wireshark (verify frame coalescing)


## Notes
- Goal is <1ms spread of arrival at the vulnerable state transition
- Single-packet attack does not apply to static files
- Preemptive connection warming (inconsequential requests) normalizes timing; add warming requests at start of a parallel group
- Insert extra requests between the two target requests to delay processing in a 2-substate step
- Original research: PortSwigger 'Smashing the State Machine'


## Related
- timing-attacks.md
- reset-password.md
- oauth-to-account-takeover.md
- 2fa-bypass.md
- bypass-payment-process.md (approval/capture/delayed-settlement confusion)
- logic-flaws insufficient-workflow-validation lab

