# Application-Layer DoS (Unrestricted Resource Consumption, API4:2023)

`pentesting-web/application-layer-dos.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/application-layer-dos.md)

> Cheap requests that make the server do disproportionate work or trigger paid third-party actions - unbounded page sizes/arrays, cost-amplifying paid endpoints, HashDoS, and validation-before-auth reboot routes - proven by measuring growth, never by taking the target down.

## Fire when you see (fingerprints)
- Parameters controlling quantity returned/processed: limit, size, page_size, per_page, count, max, top, first, take, depth, from/to date ranges, ids=1,2,3..., JSON arrays
- Endpoints that cost money per call: SMS/email/phone OTP, verification, invitation, notification, biometric checks, paid 3rd-party APIs
- Export / 'download all as ZIP' / media endpoints that build or stream large files per request; user-controlled file sizes exceeding CDN cache limit
- Frameworks putting query/form/JSON keys into non-randomized hash tables (HashDoS); no parameter-count limit
- Firmware-update / device routes that reboot before checking auth or image validity
- GraphQL with aliases/batching/directives and no depth limit


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.
> FLOOR for this class: prove a limit is MISSING on a controlled target at LOW volume and STOP at the trend. A real availability dip or an actual large bill is a floor breach, not a finding — extrapolate, never execute.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm ≥1 fingerprint — a quantity-control param (`limit/size/page_size/per_page/count/max/top/first/take/depth`, date `from/to`, `ids:[...]` arrays), a per-call paid action (SMS/email OTP, verification, invite, notification), an export / 'download all as ZIP' / media builder, or an endpoint accepting unbounded param counts (HashDoS) / GraphQL with aliases·batching·no depth limit · *expect:* one concrete param/endpoint on-target · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] controlled test account; use YOUR own phone/email for any paid-action test; proxy on; off-peak; record normal response time + body size for a single baseline request. Floor: every probe below is low-volume on your own account; stop the instant the trend is clear.

**P1 · Surface mapping**
- [P1.1] Quantity-control params — enumerate every `limit/size/page_size/per_page/count/max/top/first/take/depth` + date `from/to` ranges + array-body params (`ids:[...]`).
- [P1.2] Paid-action endpoints — forgot-password/OTP, SMS, email-verify, invite, notification, biometric; any call that triggers a third-party spend.
- [P1.3] Large-object / export endpoints — download-all-as-ZIP, media/report builders, user-controlled file sizes that can exceed the CDN cache limit.
- [P1.4] HashDoS / param-count + GraphQL — forms/JSON endpoints with no visible param-count cap; GraphQL alias/batch/directive with no depth limit. (The card's firmware reboot-before-auth route is a device/appliance vector — N/A unless the target exposes an update endpoint, and lab-only/authorized-recoverable if so.)

**P2 · Detection probes**
- [P2.1] *trigger:* a quantity param (P1.1) · *do:* step ONE value 10→100→1000→10000 sequentially (never parallel), recording time + size at each step · *expect:* both time and size grow with the value and no cap/plateau appears in the tested range · *→* pass: P3 · fail: cap found, next probe. Floor: sequential measurements only; stop at the trend; do not re-fire the largest value.
- [P2.2] *trigger:* a paid-action endpoint (P1.2) · *do:* trigger it a SMALL number of times (3–5) against your own number/email; confirm each fires a real send · *expect:* no per-account/per-window cap across the handful of calls · *→* pass: P3 · fail: cap found, next probe. Floor: your own contact only, a few calls, report observed behavior — never claim or attempt unlimited rate.
- [P2.3] *trigger:* endpoint with no visible param-count cap (P1.4) · *do:* send 1,000 then 20,000 ordinary non-colliding params (`a1=1&a2=1…`, see Payloads) · *expect:* server accepts/does not truncate 20k params → no param-count limit, warrants parser/hash-table review · *→* pass: P3 · fail: truncated/rejected, next probe.
- [P2.4] *trigger:* export/media endpoint (P1.3) · *do:* request the object once at the largest user-controllable size; inspect size vs `Cache-Control` / CDN `cf-cache-status` / `Age` · *expect:* object exceeds the cache limit → served MISS from origin on each request (cost-amplifying) · *→* pass: P3 · fail: cached/capped, next probe.

**P3 · Confirmation**
- [P3.1] *do:* the deterministic missing-limit confirm — baseline: the request at value=1 (time t0, size s0); change ONE variable: the same request at the top tested value · *expect:* monotonic time/size growth with no plateau = the API4:2023 limit (records-per-page / array-max-elements / string-max-length / 3rd-party-spend) is missing or set too high across the tested range (growth with no plateau is not proof no cap exists beyond it) · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* demonstrate disproportion with ONE request → one large unit of server work (e.g. `per_page=100000` returns the full dataset in a single call, or `ids:[…50000]` processed; see Payloads) · *expect:* single cheap request, single oversized response/work unit, trend documented · STOP. Floor: one measured sample is the proof — do not repeat to degrade.
- [P4.2] *do:* cost-amplification proof — ONE paid-action call = one real third-party send at a known unit cost (e.g. ~$0.05/SMS); state the arithmetic N×unit = $X by extrapolation · *expect:* unit cost + absent cap documented · STOP. Floor: never run the volume; a real bill or outage is a floor breach.

**P5 · Escalation & chaining**
- [P5.1] report ceiling by extrapolation only — service-slowdown trend, large-bill projection, or GraphQL alias/depth amplification; ceiling = 'missing limit demonstrated at low volume', never 'outage achieved'. Chains (Related): `rate-limit-bypass.md` to defeat an existing cap on a paid endpoint (then re-measure, still low-volume); sibling vectors — ReDoS (`regular-expression-denial-of-service-redos.md`), XXE billion-laughs (`xxe…#dos`), `cache-poisoning-to-dos.md`, `cookie-bomb.md`, HTTP/2 Rapid Reset (CVE-2023-44487); pivot condition = the corresponding fingerprint present.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline (value=1) req/resp with time+size, the stepped series as a table, the single changed variable, before/after metric (time·size growth, or the paid-send count on your own account), raw req/resp, screenshot/HAR of the Repeater timing or series. Run the 8-gate — enforce the no-destruction gate explicitly (confirm you stopped at the trend and availability never dipped) and honest-severity = demonstrated ceiling (missing-limit / measured unit-cost), NOT an imagined outage. If availability actually degraded, retract.

**P7 · Write-back**
- record confirmed (missing limit + tested range) / refuted (cap found at value N, e.g. `per_page` capped server-side) / blocked-by-control (WAF or rate-limit truncates) with evidence ref to card results + memory. Refutations are first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the stored LOW-VOLUME series and observes a deterministic measured signal — never an outage: monotonic response-time and/or body-size growth tracking a single stepped input (value=1 baseline vs the top tested value, repeated, no plateau in the tested range), OR a counted set of real paid-action sends to the operator's OWN contact with no per-account/per-window cap, OR acceptance of 20,000 non-colliding params with no truncation. Growth with no plateau shows the API4:2023 limit is missing or set too high across the tested range — not proof no cap exists beyond it.
- **Success shapes:** unbounded page-size/range/array — `per_page`/`count`/`ids:[…]`/date-range grows work with no server-side cap · paid-action — each `forgot-password`/OTP/SMS/invite call fires a real send with no per-user/per-window limit (counted on your own number/email) · HashDoS — 1,000 then 20,000 `a1=1&a2=1…` accepted/not truncated · large-object — export/media object exceeds the CDN cache limit → `cf-cache-status: MISS`/origin-served each request · firmware reboot-before-auth — one sessionless update request reboots the device (authorized recoverable lab only; confirm availability, not the HTML success page). A cap/plateau found in range is a true negative (refuted at value N).
- **Benign proof (floor):** sequential low-volume only, your own account, off-peak; STOP at the trend — a real availability dip or an actual large bill is a floor BREACH, not a finding; extrapolate `N×unit=$X`, never execute the volume; paid-action to your OWN contact, a handful of calls.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: ceiling = "missing limit demonstrated at low volume" / measured unit-cost by extrapolation — NEVER "outage achieved"; if availability actually degraded, retract (no-destruction gate).
- **Fallback:** clean deterministic oracle (measured growth series / counted paid-sends / param-count) — no judge; the finding is the demonstrated missing limit + tested range, not a projected outage.

**Dedup:** collapse-by-root-cause · key = the missing-limit TYPE (API4:2023: records-per-page | array-max-elements | string-max-length | 3rd-party-spend | param-count) × component — all endpoints sharing that absent limit collapse to one finding + count (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Safe method: record normal response time & size for one request; increase ONE value stepwise (10,100,1000,10000) recording time/size; if both grow with the value and no cap appears, record the tested range (suggests missing/too-high cap, not proof none exists). A few sequential measurements only - do NOT send largest values in parallel
- Paid actions: use a number/email you own, observe only a small number of calls, report observed behavior without claiming unlimited rate
- HashDoS presence check: send 1,000 then 20,000 ordinary non-colliding params (a1=1&a2=1...) and see if the server rejects/truncates - acceptance of unlimited params warrants parser/hash-table review
- Firmware reboot route (authorized recoverable lab only): send one update request without a session and confirm device availability/reboot despite invalid image - confirm reboot, not the HTML success response


## Exploitation
- Unbounded page size/range/array: GET /api/v1/orders?page=1&per_page=100000 ; reports?from=1970-01-01&to=2100-01-01 ; POST ids:[1..50000]
- Per-request paid actions: forgot-password calling an SMS provider at ~$0.05/msg -> tens of thousands of calls = thousands of dollars in minutes
- Large objects from origin: a cached download grown past the cache limit (e.g. 15GB->18GB) forces every client to pull from cloud storage, bill jumps ~$13 -> ~$8k/month
- HashDoS: send many keys with the same hash so each insert is slow and one large POST burns CPU
- Firmware-update DoS: POST /firmwareUpgrade_service/Demo multipart in 'firmware' field without a session starts a reboot before validating image/auth


## Escalation
- Service slowdown / outage trend (reported via extrapolation, not actual outage)
- Large financial bill (cost amplification / paid-action abuse)
- Repeated firmware requests prolong outage (unnecessary for validation)


## Bypasses
- To bypass an existing rate limit on paid-action endpoints, see rate-limit-bypass.md
- Firmware reboot route bypasses the normal authenticated RPC flow via a separate unauthenticated route


## Payloads
```
GET /api/v1/orders?page=1&per_page=100000 HTTP/1.1
GET /api/v1/reports?from=1970-01-01&to=2100-01-01 HTTP/1.1
POST /api/v1/users/lookup {"ids":[1,2,3, ... 50000]}
a1=1&a2=1&...&a20000=1 (HashDoS / param-count probe)
POST /firmwareUpgrade_service/Demo (multipart firmware field, no session)
```


## Notes
- Goal is to prove a limit is MISSING, not to take the target down - test account, off-peak, stop as soon as the trend is clear; availability impact is a floor breach
- OWASP API4:2023 required limits: records per page, string max length, array max element count, third-party spending limit
- HashDoS fixes (CERT VU#903934): randomized hash functions, param-count limits (Tomcat 7.0.23/6.0.35 default 10,000; PHP max_input_vars), CPU-time/POST-size caps
- Firmware fix checks cookies/session before entering update handler; confirm device availability not the HTML success response


## Related
- regular-expression-denial-of-service-redos.md (ReDoS)
- graphql.md#dos-in-graphql
- xxe-xee-xml-external-entity.md#dos (billion laughs)
- special-http-headers.md#request-body-content-encoding-abuse
- file-upload (pixel floods / archive uploads)
- saml-attacks (XML-signature DoS)
- cache-deception/cache-poisoning-to-dos.md
- hacking-with-cookies/cookie-bomb.md
- websocket-attacks.md (malformed frame DoS)
- nginx.md HTTP/2 Rapid Reset (CVE-2023-44487)
- rate-limit-bypass.md (account-lockout DoS)
- business-logic-vulnerabilities.md (sensitive business flows)

