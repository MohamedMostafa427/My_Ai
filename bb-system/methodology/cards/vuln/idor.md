# IDOR / BOLA (Insecure Direct Object Reference)

`pentesting-web/idor.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/idor.md)

> An endpoint accepts a user-controllable identifier used directly to access an object without verifying the caller is authorized, enabling horizontal/vertical escalation, mass-data exfiltration, token theft and account takeover.

## Fire when you see (fingerprints)
- Object-referencing params: path /api/user/1234, /files/<uuid>; query ?id=42, ?invoice=2024-00001; body {"user_id":321,"order_id":987}; headers/cookies X-Client-ID: 4711
- Sequential/predictable identifiers (if id=64185742, 64185741 likely exists)
- Download endpoints like /download.php?id=<int>, /view.php?username=&file=
- Multi-ID endpoints (chat_users[0]/[1]) checking only that you are logged in
- Composite IDs encoding owner+object in one client-controlled value
- Search/autocomplete/analytics endpoints backed by a secondary index
- Short IDs merely encoded (ASCII→hex/Base64) used as bearer tokens (QR/wristband)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* object-referencing params (path /api/user/1234 or /files/<uuid>; query ?id=42, ?invoice=2024-00001; body {"user_id":321,"order_id":987}; header/cookie X-Client-ID:4711). *do:* point at the exact client-controlled identifier. *expect:* server returns/mutates an object keyed directly on that value. *→* pass: P1 · fail: no client-controlled object ref, stop.
- [P0.2] two controlled accounts A (attacker) + B (victim), both yours; record A's and B's object ids; proxy on; baseline A reading A's own object (authorized 200).

**P1 · Surface mapping**
- [P1.1] read endpoints (GET /download.php?id=<int>, /files/<uuid>, /view.php?username=&file=).
- [P1.2] write/state endpoints (PUT/PATCH/DELETE /api/lead/{id}, profile/order/settings updates).
- [P1.3] multi-ID / composite / indexed surfaces (chat_users[0]/[1], composite owner+object ids, search/autocomplete/analytics backed by a secondary index, short IDs merely ASCII→hex/Base64-encoded used as bearer tokens — QR/wristband).

**P2 · Detection probes**
- [P2.1] *do:* swap-id probe — with A's session/cookie unchanged, change ONLY the id to B's object. *expect:* no authz error; B's data returned/accepted. *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* error-response oracle calibration — compare 'User not found' vs 'File does not exist' vs validation-error with a known-positive and known-negative (card Detection). *expect:* distinguishable oracle (cleanest 200-with-item vs 204; else count/length/error/timing). *→* pass: P3 (enumeration oracle live) · fail: P2.3.
- [P2.3] *do:* composite-ID identity-confusion probe — swap ONLY the owner component of a composite id (Zimbra EWS FindItem pattern). *expect:* downstream authz runs as the object owner, not the caller. *→* pass: P3 · fail: class refuted on these surfaces.

**P3 · Confirmation**
- [P3.1] *do:* deterministic confirm — A reads (or writes) B's object with ONLY the id changed and A's token held constant; diff against the A-reads-own baseline. *expect:* B's PII/record returned, or B's record provably mutated. *→* pass: P4. floor: ONE record is the proof.

**P4 · Exploitation ladder** (stop each rung at benign/one-record proof)
- [P4.1] *do:* horizontal read — retrieve ONE of B's records (PII + any embedded JWT/session token); for encoded-bearer surfaces, decode then request a neighbor (e.g. to_hex('C-285-100') then GET /memories/api?id=<hex>, per Payloads) to show cosmetic encoding adds no entropy. *expect:* B's single record / token. floor: one redacted record, then STOP — no sweep against real users.
- [P4.2] *do:* horizontal write/delete — update or delete B's object (PUT /api/lead {"lead_id":<B>} with A's cookie, per Payloads). *expect:* B's object changed under A. floor: your own B only; benign, reversible change.
- [P4.3] *do:* controlled-sweep pattern proof — tiny bounded ffuf id-sweep across YOUR OWN two accounts' id range only (ffuf -fr 'File Not Found', per Payloads) and prove claimed rate-limiting absent by re-running the identical config (card Bypasses). *expect:* sequential ids resolve + identical throughput on rerun = enumerable + no limit. floor: never enumerate real users; stop at pattern proof (cite McHire-class mass-breach as impact, do not reproduce it).

**P5 · Escalation & chaining**
- [P5.1] *do:* vertical — low-priv A reaches an admin-only object/function by id. *expect:* privileged data/action returned to A. pivot: admin object id guessable/leaked.
- [P5.2] *do:* ATO chain — use a leaked id/token to drive password-reset or token theft of B (card Escalation; Related: ATO, stale-authorization). *expect:* B's account actioned from A. pivot: response embeds reset token / session; IDOR+default-admin-creds is reference-only (do not brute real creds). floor: your own B account.
- [P5.3] *do:* search-index substring oracle — constrain the query to one accessible object so object-presence = membership test, then extract a hidden indexed field char-by-char from a distinctive marker (@ or ://), bidirectional, keeping the object filter fixed (card Notes; GET /api/search?query=... pattern in Payloads). *expect:* hidden field substring recovered. floor: extract the minimal proof substring, not the whole corpus.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: A-reads-own baseline + A-reads/writes-B modified + the single changed variable (the id) + before/after of B's object for a write + raw req/resp + screenshot/HAR with B's PII redacted (one record). Run the 8-gate; severity = demonstrated ceiling (one-record read vs write vs vertical/ATO), not the imagined mass breach.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence path to this card's `## Live results` and engagement memory; note endpoint, id shape (sequential / composite / encoded), and whether writes were reachable — refutations first-class (an endpoint that enforces object authz stops re-testing it).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the request with account A's session held constant and ONLY the object identifier changed to account B's object (both operator-controlled), and observes B's record returned or B's object provably mutated — diffed against the A-reads-own baseline; judged against the per-role access map (does this break a DOCUMENTED boundary, or is it access A legitimately holds?); with a logged-out negative control (identical request, no session → MUST be denied).
- **Success shapes:** horizontal read — B's PII/record/embedded JWT-or-session token returned where the baseline returned only A's · horizontal write/delete — B's object changed under A's token (before/after diff) · vertical — low-priv A reaches an admin-only object/action by id · composite-ID identity confusion — swapping ONLY the owner component runs downstream authz as the object owner (Zimbra EWS `FindItem` shape) · encoded-bearer surface — decode (ASCII-hex/Base64) then request a neighbor resolves with no session binding · enumeration oracle — 200-with-item vs 204/404, else count/length/error/timing delta, calibrated on a known-positive and known-negative. A generic "not found"/validation error IDENTICAL for owned and foreign ids is a true negative.
- **Benign proof (floor):** ONE redacted B-record, then STOP — no sweep of real users; writes only on your OWN B, benign and reversible (revert after); enumeration proven as a bounded pattern across your own two ids only — never enumerate real users (cite McHire-class breach as impact, do not reproduce it).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: cross-account read/write of one user object = High; vertical / privileged-action / token-or-reset ATO chain on controlled accounts = Critical; own-data quirk or cross-account read of a non-sensitive field only = Low–Medium.
- **Fallback:** clean deterministic oracle (A-vs-B diff on the one changed id); the "breaks a documented boundary" judgment grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict (matches-role / breaks-boundary / no-role-should-reach).

**Dedup:** per-input · key = {route-template × object class} with the id normalised to `{id}` — each endpoint/object that misses object-level authz is its own finding and fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Use an authenticated low-privilege session; change ONLY the ID keeping the same token/cookie — absence of an authz error signals IDOR
- Prefer GET/PUT/PATCH/DELETE endpoints that read or update data
- Manual tamper in Burp Repeater (change lead_id/object id)
- Explore hidden/alternate flows that expose extra APIs
- Error-response oracle: compare 'User not found' vs 'File does not exist' vs validation error to enumerate users/files
- Calibrate search oracle with known-positive and known-negative terms; 200-with-item vs 204-no-item is cleanest, but count/length/error/timing also work


## Exploitation
- Decrement/increment numeric ID to retrieve other users' records (PII + embedded JWT/session token)
- ffuf download-ID sweep with valid cookie + -fr 'File Not Found' to filter 404 templates
- Combinatorial dual-ID fuzz (ffuf -w seq:NUM1 -w seq:NUM2) + jq to drop symmetric (A,B)/(B,A) duplicates
- Username-param fuzz holding benign filename, filter on 'User not found' to find valid users, then request their files directly
- Composite-ID identity confusion: owner component both selects object AND initializes authz context (Zimbra EWS FindItem) — downstream checks run as object owner not caller
- Search-index blind substring oracle: constrain query to one accessible object so object presence = membership test for attacker text in hidden indexed field; bidirectional extend() from a distinctive marker (@ or ://) prepending/appending alphabet chars, backtracking on multiple hits
- Encoded-ID bearer brute: Burp Intruder Pitchfork/ClusterBomb with payload-processing ASCII-hex prefix/suffix rule + grep-match on valid-response markers


## Escalation
- Horizontal: read/update/delete other users' data
- Vertical: low-priv user reaches admin-only functionality
- Mass-data breach when IDs sequential (e.g. McHire ~64M applicant records)
- Account takeover via stolen token / password reset of other users
- IDOR + default admin creds (123456:123456) → company-wide critical breach


## Bypasses
- Encoding (ASCII→hex/Base64) adds no entropy — short IDs stay enumerable despite cosmetic encoding
- Claimed rate-limiting proven absent by rerunning identical Intruder config and seeing identical throughput/hit-rate
- Normalizing 200/204 responses only obscures the oracle signal, does not fix the authz failure


## Payloads
```
PUT /api/lead/cem-xhr {"lead_id":64185741} with another account's cookie
ffuf -u 'http://host/download.php?id=FUZZ' -H 'Cookie: PHPSESSID=..' -w <(seq 0 6000) -fr 'File Not Found'
ffuf -u 'http://t/chat.php?chat_users[0]=NUM1&chat_users[1]=NUM2' -w <(seq 1 62):NUM1 -w <(seq 1 62):NUM2 -ac
GET /api/search?query={candidate}%20AND%20((workspaceId=1%20AND%20ITEM_DETAILS:ITEM_ID=23)) with low-priv session
to_hex('C-285-100')=='432d3238352d313030' then GET /memories/api?id=<hex>
```


## Tools
- Burp Suite: Repeater, Intruder (Pitchfork/ClusterBomb, payload-processing encode rules), extensions Authorize, Auto Repeater, Turbo Intruder
- OWASP ZAP: Auth Matrix, Forced Browse
- ffuf + jq
- curl loop
- GitHub: bwapp-idor-scanner, Blindy (bulk IDOR)


## Notes
- One object proves the pattern — capture one redacted record then stop (floor: no mass enumeration against real users).
- A substring oracle does NOT identify position zero; every char anywhere in the hidden value tests positive — start from a distinctive marker and extend both directions.
- Keep the object filter fixed during oracle extraction or unrelated docs cause false positives; don't blindly keep the first successful extension (multiple branches possible).
- Fix: object- and field-level authz BEFORE query evaluation; unguessable UUIDv4/ULID; central RBAC/ABAC middleware; rate-limit + log enumeration.


## Related
- session-scoped authorization state reuse (403-and-401-bypasses)
- stale authorization after role/membership/key changes
- API identity-context confusion (web-api-pentesting)
- mass-assignment
- OWASP A01 Broken Access Control

