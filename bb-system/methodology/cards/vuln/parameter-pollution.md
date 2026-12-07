# HTTP Parameter Pollution & JSON Injection

`pentesting-web/parameter-pollution.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/parameter-pollution.md)

> Duplicate or malformed HTTP parameters and JSON keys are resolved differently by front-end vs back-end (or edge vs app), letting an attacker override values, smuggle parameters into internal APIs, or bypass validation and authorization.

## Fire when you see (fingerprints)
- Security-sensitive actions keyed on a single param: ?from=, ?email=, ?api_key=, ?otp=, reset tokens, 2FA settings
- Backends that build server-side requests to internal APIs from user input (SSPP / PostgREST/Supabase /rest/v1/)
- Known stack parsing quirks (PHP+Apache last-wins, Flask/Go first-wins, Spring/Express concatenate)
- JSON APIs parsed by different libraries front-end vs back-end (GoJay, json-iterator, GSON, simdjson)
- Rails endpoints accepting JSON arrays as root value (exposes synthetic _json param)
- Client-side links/forms that reflect a parameter value into a generated URL


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a fingerprint — a security-sensitive action keyed on a single param (`?email=`, reset token, `?otp=`, `?api_key=`, `from/to/amount`), OR a backend that builds internal-API URLs from input (SSPP / PostgREST `/rest/v1/`), OR a JSON API with distinct front/back parsers, OR a reflected param landing in a generated link/form. *expect:* at least one such shape. *→* pass: P1 · fail: class not present, stop.
- [P0.2] controlled attacker+victim accounts; proxy on; fingerprint stack (Wappalyzer/headers) to predict precedence (ref Notes table: PHP-Apache/Django last-wins · Flask/Go/Ruby-WEBrick first · Express/Spring concatenate); baseline the candidate request.

**P1 · Surface mapping**
- [P1.1] List security-sensitive single-param actions — password/email reset, OTP delivery, email change, api_key rotation, money (`from/to/amount`), coupon. One line each.
- [P1.2] List SSPP candidates — endpoints whose behavior implies a backend-built internal request (search proxies, PostgREST/Supabase `/rest/v1/`).
- [P1.3] List JSON APIs where front-end validation and back-end consumption may use different parsers; flag any Rails endpoint taking a JSON-array root (`_json`).
- [P1.4] List reflected params landing in generated links/forms (client-side HPP) — share / wishlist / referral URLs.

**P2 · Detection probes**
- [P2.1] *do:* duplicate each param `a=1&a=2` in query, then in body (ref Payloads). *expect:* classify first-wins / last-wins / concat / error per tier — a front-vs-back disagreement is the gold signal. *→* pass: P3 · fail: next.
- [P2.2] *do:* client-side HPP — inject `%26HPP_TEST` into a reflected param. *expect:* decoded `&HPP_TEST` / `&amp;HPP_TEST` inside a generated link or form action. *→* pass: P3 · fail: next.
- [P2.3] *do:* SSPP — add `%26injected=…` and `%23` (truncate) to a param feeding an internal call (ref Payloads `name=peter%26name=carlos&back=/home`). *expect:* downstream reflects the extra/truncated param (`publicProfile=true`, or PostgREST `select=` / filter / order / embed). *→* pass: P3 · fail: next.
- [P2.4] *do:* JSON duplicate key `{"test":"user","test":"admin"}` + collision variants (raw CR `\x0d`, lone surrogate `\ud800`, trailing `"`, mid-string backslash) (ref Payloads). *expect:* front validates one value, back persists the other — `obj["test"]` differs across tiers. *→* pass: P3 · fail: class refuted here.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — baseline (single param/key) vs one-changed (duplicate with attacker value in the winning position); toggle it. *expect:* the attacker-controlled occurrence is the one honored at the sink, reproducibly (start with a benign field to prove the override reaches server state). *→* pass: P4. floor: your own two accounts only.

**P4 · Exploitation ladder**
- [P4.1] *do:* OTP/email hijack across YOUR controlled accounts — duplicate `email` so the OTP/reset generates for victim-you but delivers to attacker-you. *expect:* attacker inbox receives the victim's OTP/reset token. floor: both inboxes yours; stop at one captured token.
- [P4.2] *do:* api_key takeover — append a second `api_key` on your own account. *expect:* last-wins sets the key server-side to the attacker value. floor: own account.
- [P4.3] *do:* (money) `from=self&to=self2&amount=<min>&from=victim` — show the parser honors the injected `from` at the validation/preview step. *expect:* the wrong account is selected in the preview/confirm response. floor: STOP before completing a fraudulent transfer — NO payment abuse; preview-level proof, or a minimal transfer strictly between your own accounts.

**P5 · Escalation & chaining**
- [P5.1] Ride to ceiling on controlled data: reset/2FA/api_key override → account takeover (your victim acct); SSPP injected `publicProfile=true` / PostgREST `select=` → read private fields / privesc; JSON interop bypass (`{"role":"administrator\ud800"}`) → privesc where validator≠consumer.
- [P5.2] Sibling chains (Related): `supabase-postgrest` (SSPP into `/rest/v1/` → full filter/column/embed/order control), `json-xml-yaml-hacking.md` (deeper parser desync — comment truncation, numeric ambiguity), PortSwigger server-side-parameter-pollution. Pivot: an injected param reaches an internal API you never call directly.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: baseline (single param) + modified (duplicated/collided) req/resp + the changed variable + before/after at the sink (which value was honored) + for OTP the attacker-inbox capture (redacted) + raw req/resp + screenshot/HAR. Run the 8-gate. Severity = ceiling: benign override = Low/Med; OTP/reset/api_key→controlled-ATO = High/Critical; SSPP private-field read scored on the data; money only as high as demonstrated WITHOUT abuse. Don't claim ATO unless the controlled takeover landed.

**P7 · Write-back**
- Record confirmed / refuted / blocked (both tiers first-wins consistently = no desync = refuted) + the per-tier precedence observed (reusable intel) + evidence ref to this card's `## Live results` and engagement memory. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a reproducible front-vs-back (or validator-vs-consumer) DISAGREEMENT on a replay — baseline single param/key passes validation, but the duplicated/collided occurrence carrying the attacker value is the one HONORED at the sink; toggle it and the honored value flips deterministically, captured before/after on two controlled accounts. ATO rungs: the controlled takeover lands (attacker-you receives victim-you's OTP/reset token; a second `api_key` sets the key server-side to the attacker value). SSPP: the injected parameter reaches the internal API and returns data/behavior the direct call does not.
- **Success shapes:** HPP query/body duplicate classified per tier — last-wins (PHP+Apache · Django), first-wins (Flask/Werkzeug · Go · Ruby-WEBrick, also splits on `;`), concatenation (Express/Node · Spring MVC, `name[]` recognized) — the front≠back disagreement is the gold signal; client-side HPP — injected `%26HPP_TEST` decodes to `&HPP_TEST`/`&amp;HPP_TEST` in a generated link/form action; SSPP — `%26injected=` / `%23` truncation surfaces downstream (`publicProfile=true`, or PostgREST `select=`/filter/embed/order control); JSON duplicate-key `{"test":"user","test":"admin"}` and key-collision (raw `\x0d` CR · lone surrogate `\ud800` · trailing `"` · mid-string `\`) where `obj["test"]` differs across tiers (`toString`≠deserialized); Rails JSON-array root exposing `_json` consumed past a check. A single tier honoring both occurrences consistently (no desync) refutes.
- **Benign proof (floor):** two controlled accounts only (attacker-you + victim-you); prove the override reaches server state with a BENIGN field first; capture ONE OTP/reset token in your own second inbox then stop; SSPP = read ONE private field then stop; money = STOP at the preview/confirm showing the wrong account honored — NO completed fraudulent transfer (or a minimal transfer strictly between your own accounts).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: benign override reaching server state = Low/Medium; OTP/reset/api_key override → demonstrated controlled-account takeover = High/Critical; SSPP private-field read scored on the data exposed; money only as high as demonstrated WITHOUT payment abuse. Precondition = the distinct front/back parsers (or per-tier precedence) that must disagree + any auth/role requirement.
- **Fallback:** clean deterministic oracle (the honored value flips reproducibly; the ATO/SSPP effect observed on controlled accounts); where the question is whether honoring the injected value crosses an authorization boundary, the judge is grounded in the per-role access map (`methodology/COVERAGE-MODEL.md`) — three-way verdict.

**Dedup:** per-input · key = {sensitive flow/endpoint route-template × polluted param-or-key × the tier-pair that disagrees} — each flow (reset / OTP / api_key / money, each SSPP endpoint, each JSON interop point) needs its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Duplicate each param in query/body (a=1&a=2) and observe concatenation vs first vs last vs error
- Client-side HPP: inject URL-encoded & as %26HPP_TEST into a reflected param, look for decoded &HPP_TEST / &HPP_TEST in output links/forms
- SSPP probes: add %26 (extra param), %23 (truncate downstream query), or duplicate to override
- JSON duplicate keys {"test":"user","test":"admin"} and compare which value each tier uses
- JSON key-collision chars: raw \x0d, lone surrogate \ud800, trailing ", backslash escapes — see if backend keeps a second key
- Fingerprint stack with Wappalyzer to predict precedence


## Exploitation
- Override transaction/recipient: ?from=A&to=B&amount=X&from=C charges wrong account
- OTP/email hijack: duplicate email param — first used to generate OTP, last used to deliver it to attacker address
- API-key takeover: append second api_key param; last-wins server updates key to attacker value
- SSPP into internal API: name=peter%26name=carlos&back=/home -> downstream /users/search?name=peter&name=carlos&publicProfile=true
- PostgREST pollution: injected params become filters/column selects/embeds/order on Supabase backend
- JSON key-collision to bypass value restrictions: {"role":"administrator\ud800"} / {"role":"administrator\"\"} — front validates one value, back uses the other
- JSON comment truncation {"test":2,"extra":/*,"test":1*/} splits parsers; numeric representation ambiguity (huge int -> 0 / 9.99e95) for parser desync
- Rails _json juggling: {"id":123,"_json":[456,789]} to create unexpected param shape bypassing a check consumed later


## Escalation
- Param override on reset/2FA/api-key flows -> account takeover
- SSPP -> read private fields / escalate privilege via injected publicProfile=true-style params
- JSON interop bypass of authz check -> privilege escalation when validator and consumer disagree


## Bypasses
- PHP ignores everything after %00 in a param name; name[] treated as array; last-wins
- Ruby/WEBrick splits on both & and ;, first-wins, no name[]
- JSON front/back key-collision (raw CR, unpaired surrogate, duplicate quote, mid-string backslash) to smuggle backend value past front-end validation
- Comment-based JSON key hiding exploiting non-standard comment-tolerant parsers


## Payloads
```
https://victim/send/?from=accountA&to=accountB&amount=10000&from=accountC
GET /userSearch?name=peter%26name=carlos&back=/home
%26HPP_TEST
{"test": 1, "test": 2}
{"role": "administrator\ud800"}
obj = {"description":"x","test":2,"extra":/*, "test":1, "extra2": */}
{"id":123,"_json":[456,789]}
```


## Tools
- Burp Suite (duplicate/craft params)
- Wappalyzer (stack fingerprint)


## Notes
- Precedence by stack (from HPP-in-2024): PHP/Apache last; Flask/Werkzeug first; Django last; Go first (no name[]); Express/NodeJS concatenate (name[] recognized); Spring MVC concatenates & recognizes name[]; Ruby WEBrick first & splits on ;
- HTTP spec does not define multi-param semantics — behavior is per-implementation
- Front may trust first JSON occurrence while back uses second (deserialize vs serialize inconsistency: obj["test"]==1 but toString==2)


## Related
- json-xml-yaml-hacking.md
- supabase-postgrest.md#query-string-pollution-in-backend-built-postgrest-urls
- PortSwigger server-side-parameter-pollution

