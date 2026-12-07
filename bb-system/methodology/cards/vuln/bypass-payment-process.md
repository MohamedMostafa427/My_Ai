# Bypass Payment Process

`pentesting-web/bypass-payment-process.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/bypass-payment-process.md)

> Business-logic attacks against checkout/payment flows — tampering amounts, abusing stale pricing state, approval-vs-capture confusion, numeric edge cases, and forged webhooks — to obtain goods for less or nothing.

## Fire when you see (fingerprints)
- Checkout/payment flow with parameters named Success, Referrer, Callback, status, amount, currency, quantity, productId, discount, shipping
- Payment-provider redirect URLs of shape example.com/payment/MD5HASH or carrying hash=/sign=/checksum=
- Stripe integration (checkout.session.completed event, payment_status, PaymentIntent requires_capture, amount_received)
- PayPal integration (CHECKOUT.ORDER.APPROVED, PAYMENT.CAPTURE.PENDING vs PAYMENT.CAPTURE.COMPLETED)
- Server-to-server webhook/callback endpoint that marks orders paid
- Cart that exposes cart revision, quote ID, promotion ID, or checkout-session ID
- Cookies storing payment status or paid/unpaid flags


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a checkout/payment flow carrying the card's fingerprints — price-controlling params (amount/currency/quantity/productId/discount/shipping) in cart/checkout requests, a provider redirect (Transactial/Stripe/PayPal), a server-to-server webhook that marks orders paid, a signed `…/payment/MD5HASH` URL, or a payment-status cookie · *expect:* ≥1 fingerprint present · *→* pass: P1 · fail: no payment flow here, stop.
- [P0.2] two controlled accounts (attacker A + victim B); proxy on; use SANDBOX or explicitly-authorized reversible orders only; capture clean baseline of the full flow. FLOOR: no real-money abuse — sandbox/tester payments only; a gateway approval or browser return is NOT proof of a charge.

**P1 · Surface mapping**
- [P1.1] full transaction state machine: cart → checkout session → provider redirect → webhook/callback → fulfillment → refund → cancellation; one intercepted request per transition.
- [P1.2] price-controlling fields + exposed state IDs per request: amount/currency/quantity/productId/discount/shipping/tax/subtotal/total, Success/Referrer/Callback/status, plus cart-revision/quote/promotion/checkout-session IDs (stale-state candidates).
- [P1.3] money-movement + signed surfaces: `/en/redeem/` gift-card, wallet credit, refund, affiliate payout (numeric-edge/arbitrage candidates); payment URLs of shape `…/payment/MD5HASH` or carrying `hash=`/`sign=`/`checksum=`.

**P2 · Detection probes**
- [P2.1] *trigger:* checkout/order request carries a total or a payment-status cookie/flag · *do:* lower amount/total only; separately flip a client-side paid/status `false`→`true` or a payment-status cookie · *expect:* server honors the client amount (gateway total reflects it), or a client-side flip marks the order paid · *→* pass: P3 · fail: server recomputes / ignores client flag, note.
- [P2.2] *trigger:* exposed quote/session/cart-revision ID · *do:* mutate cart via an accepted action (qty/coupon/item swap), then re-request checkout reusing the PRIOR identifier without editing any price field · *expect:* old identifier still valid → stale state-A pricing applied to state B · *→* pass: P3 · fail: identifier rebuilt/rejected.
- [P2.3] *trigger:* numeric cart/wallet field · *do:* send a negative quantity (per Payloads); also try param removal (drop discount/currency) for an insecure fallback · *expect:* subtotal drops / negative line accepted / fallback to zero or base currency · *→* pass: P3 · fail: rejected. FLOOR: tester cart, verify server-side total only; never settle real negative money movement.
- [P2.4] *trigger:* signed URL or S2S webhook endpoint · *do:* change amount and drop/garble `hash=`/`sign=`; and POST a minimal unsigned 'payment succeeded' event to the callback · *expect:* server still honors the altered URL (sig optional) or touches the tester order on the unsigned event · *→* pass: P3 · fail: signature enforced. FLOOR: tester order only.

**P3 · Confirmation**
- [P3.1] *do:* baseline checkout (correct authoritative total recorded at gateway/order) vs one-changed-variable (lowered amount OR stale quote) carried THROUGH order creation + the payment request · *expect:* the authoritative order/gateway total equals the lowered amount, not recomputed → server-side price manipulation · *→* pass: P4.
- [P3.2] *do:* complete buyer approval on a delayed/authorize-only method, inspect the merchant BEFORE capture (Stripe `payment_status=unpaid` / PaymentIntent `requires_capture`; PayPal `CHECKOUT.ORDER.APPROVED`/`PAYMENT.CAPTURE.PENDING`) · *expect:* server order = paid/fulfilled while `amount_received`=0 / uncaptured · *→* pass: P4. FLOOR: reversible/sandbox order.
- [P3.3] *do:* baseline (no order change) vs a forged/replayed 'succeeded' webhook (missing/wrong signature, or replay an old signed event — per Payloads) · *expect:* order flips to paid with no genuine capture · *→* pass: P4. FLOOR: tester order only.

**P4 · Exploitation ladder**
- [P4.1] *do:* carry the lowered/stale total OR ride capture-confusion to one sandbox/authorized-reversible order and confirm the real FULFILLMENT action fires (key reveal / download / entitlement) · *expect:* entitlement released for < legit price, or retained with nothing captured · FLOOR: one reversible/tester order, reverse/cancel immediately; a success page ≠ proof — verify fulfillment + server-side amount + both balances.
- [P4.2] *do:* on tester wallet/refund/transfer, demonstrate one benign cycle of negative / rounding / currency-arbitrage (per Payloads) · *expect:* tester A balance shifts the wrong way without B dropping, or a refund-currency delta nets profit — on TESTER balances only · FLOOR: controlled accounts, verify server-side both balances, STOP at the one-cycle proof; never cycle for real value.

**P5 · Escalation & chaining**
- [P5.1] ride to the ceiling: trace the reduced total all the way through fulfillment (never stop at preview/rendered amount); state the honest ceiling — discounted goods, free goods (zero capture), or net-positive money movement — to what actually fulfilled.
- [P5.2] chains: concurrent cart/coupon/gift changes → `race-condition.md#checkout-snapshot--balance-masking` (double-spend); writable price/billing fields → `mass-assignment-cwe-915.md#4-high-value-abuse-patterns`; recomputable signature → `web-api-pentesting.md#request-and-parameter-signatures`; webhook forgery → `webhook-security.md`; replayable/cross-account checkout token → session substitution (owned accounts only). pivot: name the mutable field / stale ID / unsigned event / replayable token that opens the chain.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline req/resp (correct total) + modified req/resp (lowered/stale/uncaptured/forged), the single changed variable, before/after order status + both tester balances + gateway `amount_received`/capture status, raw callbacks, screenshot/HAR of the fulfillment action. Run the 8-gate. Severity = demonstrated ceiling (goods obtained / money moved on tester accounts), NOT a browser-rendered total.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. final-stage recompute held, signature enforced, client flag ignored) + evidence ref to this card's `## Live results` and engagement memory; refutations first-class — a recompute-at-capture or signed-webhook result kills a whole sub-class for next session.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a provably inconsistent payment state on controlled/sandbox accounts, captured before/after — the AUTHORITATIVE server-side/gateway amount equals the lowered or stale total (not recomputed), OR the order flips to paid/fulfilled while the gateway shows `amount_received`=0 / uncaptured, OR a tester balance shifts the wrong way without the counterparty dropping — verified server-side (gateway total + both tester balances + capture status), never a browser-rendered total or a success page.
- **Success shapes:** (a) client amount/quantity/discount honored at the gateway; (b) stale state-A pricing applied after an accepted transition to state B (old quote/session/cart-revision ID still valid); (c) capture confusion — Stripe `payment_status=unpaid` / PaymentIntent `requires_capture` / `amount_received`=0, PayPal `CHECKOUT.ORDER.APPROVED`/`PAYMENT.CAPTURE.PENDING` vs `…COMPLETED`; (d) numeric edges — negative quantity in `POST /cart`, negative transfer `-1000`, integer overflow past `2147483647`/`4294967295` into negative, rounding asymmetry, currency arbitrage; (e) forged/unsigned/replayed webhook flips the order paid; (f) recomputable/optional `hash=`/`sign=`/`checksum=` on a `…/payment/MD5HASH` URL.
- **Benign proof (floor):** one sandbox/authorized-reversible order carried through to the real FULFILLMENT action (key reveal / download / entitlement), or one tester-balance cycle; verify server-side amount + both balances + `amount_received`; reverse/cancel immediately; STOP at the one proof — no real-money abuse.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — goods obtained for < price or free (zero capture), or net-positive money movement on controlled accounts; Medium — limited effect (final stage recomputes the authoritative amount); never a browser-rendered total. Precondition = a controlled/sandbox order + the mutable field / stale ID / unsigned event, recorded separately.
- **Fallback:** clean deterministic oracle (authoritative server-side amount + both tester balances + capture status, before/after).

**Dedup:** per-input · key = the checkout transition/field (host + route-template + the mutated price field / stale identifier / webhook event / numeric sink) — each is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Map the full transaction state machine: cart -> checkout session -> provider redirect -> webhook/callback -> fulfillment -> refund -> cancellation; intercept every request in an owned test account
- Test checkout as a SEQUENCE of state transitions, not isolated requests: create valid pricing state, mutate cart via an accepted action, re-request checkout WITHOUT editing any price field, compare server-generated total
- After each cart mutation verify productId, quantity, currency, subtotal, discount, shipping, tax, total all describe the SAME current cart state; an older quote/session/cart-revision ID still valid after a dependent mutation is a stale-state signal
- Independently inspect payment URLs in a separate browser profile: does possession alone authorize, does it expire, is it bound to correct user+order
- Check whether a hash/signature can be recomputed after changing amount/order, or is optional


## Exploitation
- Parameter manipulation: alter Success/Referrer/Callback plus amount, currency, quantity, product/order ID, discount, shipping; a client-side false->true must never mark an order paid
- Parameter removal: drop expected params to trigger insecure fallback/default behavior
- Stale pricing state abuse: backend builds derived pricing object for cart state A, accepts transition to state B, reuses state-A pricing -> attacker-beneficial total (repeat around quantity, item replace/remove, coupons, bundles, shipping methods, subscription options, promotion activation/deactivation)
- Approval/capture/delayed-settlement confusion: merchant grants full order on an EARLIER state (approved/authorized) than actual capture; let payment fail or stay uncaptured, check if access persists; for partial captures compare amount actually captured vs goods fulfilled
- Numeric edge cases: negative amounts/quantities, integer overflow by repeated add, rounding asymmetry, currency arbitrage (see payloads)
- Cookie tampering: modify payment-status/auth values stored in cookies
- Session hijacking: test replay and cross-account substitution of checkout/payment tokens (owned accounts only)
- Response tampering: modify browser-visible response to simulate success (presentation only; real flaw if fulfillment follows); replay/reorder/duplicate/omit callbacks to test idempotency
- Webhook forgery: send forged 'payment succeeded' event with no signature, wrong signature, or replay an old signed event


## Escalation
- Do not stop at a checkout preview or browser-rendered amount — trace the reduced server-side total through order creation and the payment request/callback
- If final stage recalculates authoritative amount -> limited impact; if it accepts and fulfills the stale/lower amount -> server-side price manipulation (full impact)
- Confirm real fulfillment action (download, entitlement use, booking confirmation, shipment) — a success page alone is not evidence


## Payloads
```
Negative quantity in POST /cart to lower order total (PortSwigger high-level logic lab)
Negative transfer amount e.g. -1000 passes a 'lower than balance' check and moves money the wrong way; also test negative delivery fees
Integer overflow: add same item repeatedly past per-request limit (e.g. 99) until total wraps past 2147483647 / 4294967295 into large negative, then trim into available credit range
Rounding: amounts with more decimals than the currency supports; compare both debit and credit balances
Currency arbitrage: pay in one currency, request refund in another to profit on conversion-rate delta
Forged webhook: 'payment succeeded' event with missing/wrong signature or replayed signed event
```


## Tools
- Intercepting proxy (Burp) to intercept/modify requests and responses and replay callbacks
- Merchant sandbox / explicitly authorized reversible orders for capture-confusion tests


## Notes
- Floor discipline: test only with sandbox payments or tester accounts; check server-side result each time (gateway total, both tester balances, refund amount); no abuse of real payment systems
- A successful browser return or gateway approval is NOT proof of a completed charge
- Even when the server computes the price, it still trusts the numbers you send (quantities, transfer/refund amounts, fees)


## Related
- race-condition.md#checkout-snapshot--balance-masking (concurrent cart changes / credit redemption)
- mass-assignment-cwe-915.md#4-high-value-abuse-patterns (writable billing fields)
- web-api-pentesting.md#request-and-parameter-signatures (hash/sign/checksum)
- webhook-security.md (webhook forgery)

