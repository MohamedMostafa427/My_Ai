# 403 & 401 Bypasses

`pentesting-web/403-and-401-bypasses.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/403-and-401-bypasses.md)

> A grab-bag of verb/header/path/parameter manipulations plus protocol and authorization-state tricks to reach resources an access-control layer returns 403/401 for, exploiting parser/normalization mismatches and stale/second-order authorization.

## Fire when you see (fingerprints)
- Endpoint returns 403 Forbidden or 401 Unauthorized
- Resource sits behind a proxy/CDN enforcing path or auth rules separate from backend
- Go net/http service (ServeMux CONNECT path canonicalization quirk)
- ASP.NET Core app (UseStaticFiles before UseAuthorization)
- Batched RPC endpoints (e.g. DWR, allowScriptTagRemoting marker)
- Session boolean verification flags; JWT/refresh/API-key/PAT credentials; share/invite links
- Ruby routing stacks (secret.json 200)
- Basic/Digest/NTLM auth challenge


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a real 401/403 boundary — a separate staff/admin portal (`<admin-host>`) returns an admin-panel **401**, the self-hosted GitLab registry 401s, and specific `www` verbs deny cross-population · *expect:* a status that denies access to data you can name · *→* pass: P1 · fail: no boundary, stop.
- [P0.2] proxy on; controlled A+B (+ a partner account if testing `switchPartner`). Baseline each gated request anon vs authed, diffing STATUS AND BYTES (a 200 login page ≠ access). Note `PHPSESSID` is CF-IP-bound and dies ~2-3 min; origin-direct auth 302s.

**P1 · Surface mapping**
- [P1.1] the 401 walls: the staff/admin portal (`<admin-host>`) ACP + the server-only auth verb family (an ACP-login verb set, zero JS overlap), GitLab registry, a staging host.
- [P1.2] the CF→origin split: Cloudflare fronts every apex; 6 known origin IPs behind it → edge-ACL vs origin-ACL divergence is the core surface (CF path-confusion against the ACP is already **exhausted/hardened** — do NOT re-fire raw path-encoding there).
- [P1.3] privileged objects/verbs + stale/second-order authz: `switchPartner&userId` (standing BOLA), `downloadPartnerInvoice`, staff `ff.js` directory (f34 cross-pop leak), partner-downgrade and `auto`/`PHPSESSID` replay windows, and any session boolean that authorizes one object then another.

**P2 · Detection probes**
- [P2.1] *do:* HTTP method fuzz (GET/HEAD/POST/PUT/DELETE/OPTIONS/TRACE/PATCH + `X-HTTP-Method-Override: PUT`) on a gated verb/path · *expect:* a 200 / `HEAD` with `Content-Length`>0 where GET was 403 = verb reaches info · *→* pass: P3 · fail: next. (Exact-match `process=` dispatch makes method-routing low-yield — one pass, don't belabor.)
- [P2.2] *do:* IP/provenance + path-override headers on the gated endpoint — `X-Forwarded-For` / `True-Client-IP` / `X-Originating-IP` / `Host: localhost` and `X-Original-URL: /acp` · `X-Rewrite-URL` (use card Payloads) · *expect:* 200 or changed body where the clean request denied = backend trusts a header CF didn't strip · *→* pass: P3 · fail: next. (Ties to the hop-by-hop card — the target's session is CF-IP-bound, so XFF trust is plausible.)
- [P2.3] *do:* protocol/edge divergence — repeat the gated request over HTTP/1.0/1.1/2 and direct-to-origin (one of the 6 IPs with `Host:` set) vs through-CF · *expect:* inconsistent auth/normalization, or origin serving what CF denied, byte-diffed · *→* pass: P3 · fail: next · *floor: origin-direct is in scope (target-owned) but keep volume minimal; do not brute the origins.*
- [P2.4] *do:* parameter/HPP manipulation (form-encoded, not JSON) — `userId`/`user_id` pollution `=A&=B`, drop the key entirely at the wire (recall `$.param` never omits a key, so this is a hand-crafted test), reorder, add `&isAdmin=true`, boundary ids · *expect:* cross-user/object data or a privilege flip · *→* pass: P3 · fail: next. (Skip JSON type-juggling `{"id":[111]}` and `/v3→/v1` swaps — stack is form-encoded verb-dispatch, not JSON REST.)
- [P2.5] *do:* stale / second-order authz — (a) downgrade/remove B's partner membership as A-admin (or log-out-everywhere), then replay B's captured session/`auto`; (b) pass an authz check for an object you own, then reuse that session boolean against an object you don't · *expect:* continued privileged read after revocation, or a foreign object reached = ASVS 8.3.2 stale-authz / second-order IDOR · *→* pass: P3. *(Stack-N/A, do not spend cases: Go `CONNECT` ServeMux, ASP.NET `UseStaticFiles`-before-auth, Archibus/DWR thread-local — the target is PHP/nginx/Vue.)*

**P3 · Confirmation**
- [P3.1] *do:* the deterministic confirm — baseline clean gated request vs the one-changed-variable bypass (one header/method/param/origin), diff status AND bytes · *expect:* the bypass returns the private payload the baseline denied, byte-distinct from any login/placeholder page.
- [P3.2] *do:* prove it crosses an authz boundary — the data belongs to another user/population (a staff `ff.js` entry from a customer session, or B's object), not your own · *expect:* one foreign record, then STOP · *floor: stop-on-third-party-PII after one redacted record.*

**P4 · Exploitation ladder**
- [P4.1] *do:* read one gated object/admin path to prove access (one record), redact, stop · *expect:* privileged read confirmed · *floor: one record; no bulk pull; no exfiltration.*
- [P4.2] *do:* if scope + method allow, demonstrate a privileged WRITE/action benignly (e.g. `switchPartner&userId` to an owned partner id, or a no-op state change) · *expect:* action accepted cross-boundary · *floor: owned objects only; state-changing methods only where scope permits; revert.*

**P5 · Escalation & chaining**
- [P5.1] *do:* ride to the ceiling — cross-population customer→staff read (reference f34 `ff.js`), or continued privileged reads/writes after revocation via self-contained `auto`/session (map to `oauth-to-account-takeover.md#refresh-token-rotation` lifecycle, NOT JWT — JWT forging is exhausted here).
- [P5.2] *do:* name chains — `abusing-hop-by-hop-headers.md` (strip the XFF the ACL trusts), `special-http-headers.md`, `http-request-smuggling/` (proxy-enforced restriction), and `2fa-bypass.md` / `reset-password.md` session-scoped-state reuse as the pivot when a boolean set here elevates there · *pivot: an authz decision that depends on a client-controllable header/param/state.*

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: clean gated req/resp (baseline), the bypass req/resp with the single changed variable highlighted, before/after, raw HTTP both sides, screenshot/HAR (sanitize cookies), video. Run the 7-Question Gate — a different response across methods/paths is only an INDICATOR; confirm it crossed an authz boundary before claiming severity. Severity = demonstrated ceiling (anon-read-of-private-object vs full admin).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control per angle (method, IP-header, origin-direct, HPP, stale-authz) with evidence ref into this card's results + engagement memory; carry refutations forward (e.g. "CF path-confusion on ACP — blocked-by-control, do not re-fire").


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the one-changed-variable bypass (one header / method / path-encoding / param / origin) and observes the private payload the clean baseline request was DENIED — diffed on status AND bytes, byte-distinct from any login/placeholder page — AND confirms it crosses an authz boundary (the data belongs to another user/population, judged against the per-role access map), with a logged-out negative control (no session → denied).
- **Success shapes:** 200, or HEAD with `Content-Length`>0, where GET was 403 · origin-direct (one of the 6 IPs, `Host` set) serves what CF denied · `X-Original-URL`/`X-Rewrite-URL` or a trusted IP/provenance header (XFF / True-Client-IP / `Host: localhost`) flips the decision · path mutation reaches it (`/%2e/`, `/%252e/`, `/%ef%bc%8f`, case-swap, trailing `/`, `/.;/`, `//;//`, `/secret.json`) · HPP / param flip (`user_id=A&user_id=B`, `&isAdmin=true`, boundary ids) returns cross-user data · protocol-version divergence (1.0/1.1/2) yields inconsistent auth · second-order state-reuse: a session boolean set for an owned object authorizes a foreign object · stale-authz: B's captured session/token/key keeps privileged read/write after A revokes/downgrades. Reject a 200 login/placeholder page as a true negative.
- **Benign proof (floor):** one foreign record then STOP (stop-on-third-party-PII, redact); privileged WRITE only on owned objects where scope permits, then revert; origin-direct volume minimal, no brute-forcing the origins.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: anon / cross-user read of a private object = High; reaching a privileged admin action / full admin = Critical; a method/path response delta alone is only an indicator (Info) until it crosses a boundary.
- **Fallback:** clean deterministic oracle (status + byte diff); the "crosses a documented boundary" judgment grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict (matches-role / breaks-boundary / no-role-should-reach).

**Dedup:** mixed — collapse-by-root-cause for the request-manipulation / normalization bypass (one proxy/ACL-placement fix; count the gated paths it reaches) · per-input for the second-order / stale-authz object reach (per object) · key = {normalization-primitive × gated route-template} for the former, {route-template × object-id / session-boolean} for the latter (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Compare responses across methods (GET/HEAD/POST/PUT/DELETE/CONNECT/OPTIONS/TRACE/PATCH + invented) — a 200 HEAD with Content-Length means the verb can access info
- Diff status AND bytes (an HTTP 200 login page is not proof of access)
- Request a private file anonymously vs authenticated and compare bytes
- Compare HTTP/1.0, HTTP/1.1, HTTP/2 behavior for inconsistent auth/normalization
- Confirm any discrepancy actually crosses an authorization boundary before reporting


## Exploitation
- HTTP verb/method fuzzing; X-HTTP-Method-Override: PUT to re-route; TRACE to reveal proxy-added headers
- Go ServeMux: CONNECT target not run through cleanPath canonicalization (curl --path-as-is -X CONNECT http://host/../flag)
- Host header change / arbitrary value / remove Host header
- Proxy-origin / client-IP headers (X-Forwarded-For, X-Originating-IP, X-Remote-IP/Addr, X-ProxyUser-Ip, True-Client-IP, Cluster-Client-IP, Client-IP, Forwarded-For, Host: localhost)
- Path-override headers: X-Original-URL / X-Rewrite-URL: /admin/console
- Path fuzzing: /%2e/path, /%252e/path (double-encode), Unicode /%ef%bc%8fpath, case swap /SECRET, trailing /secret/, /secret/., //secret//, /./secret/.., /;/secret, /.;/secret, //;//secret, /secret.json
- API bypasses: version swap /v3->/v1, JSON type juggling {"id":[111]} / {"id":{"id":111}}, JSON & query parameter pollution of user_id
- Parameter manipulation: increment id, add &isAdmin=true, remove/reorder params, boundary values (-234, 0, 99999999)
- HTTP request smuggling / hop-by-hop header abuse where proxy enforces restriction
- Session-scoped authorization state reuse (second-order IDOR): a session boolean set by passing a check for one resource authorizes a different user/object
- Thread-local identity leakage across batched RPC calls (Archibus DWR: pre-auth method loads privileged ContextStore used by later method in same batch)
- Stale authorization after role/membership/key change: replay B's session/JWT/refresh/API-key/PAT/WebSocket/share-link after A removes/downgrades B
- ASP.NET Core static files served before authorization (UseStaticFiles before UseAuthorization / wwwroot / extra PhysicalFileProvider)


## Escalation
- Reach protected admin/console paths and privileged API objects
- Continued privileged reads/writes after revocation (stale-authz data exposure, delayed writes with self-contained tokens)
- Anonymous read of private/uploaded files (ASP.NET Core static-file ordering)
- Cross-user/object access via second-order state reuse or thread-local identity leak


## Bypasses
- Canonicalization/routing after the ACL decision (path encoding, Go CONNECT)
- Proxy enforces restriction while backend applies different rules (smuggling, hop-by-hop)
- Percent-encoded ordinary characters decoded later by routing
- Self-contained tokens (JWT/refresh) trusted until exp despite revoked permissions
- Static-file middleware ahead of auth middleware
- Archive.org / direct IP / CNAME / protocol swap to reach the file another way


## Payloads
```
curl --path-as-is -X CONNECT http://host/../flag
X-Original-URL: /admin/console   /   X-Rewrite-URL: /admin/console
/%2e/path  ·  /%252e/path  ·  /%ef%bc%8fpath
site.com/.;/secret  ·  site.com//;//secret  ·  site.com/secret.json
{"id":[111]}  ·  {"id":{"id":111}}  ·  user_id=ATTACKER_ID&user_id=VICTIM_ID
?id=124&isAdmin=true
X-HTTP-Method-Override: PUT
Common creds: admin/admin, admin/password, root/toor, test/test, guest/guest
```


## Tools
- byp4xx (lobuhi)
- bypass-403 (iamj0ker)
- forbiddenpass (gotr00t0day)
- 403 Bypasser (Burp BApp)
- Forbidden Buster (Sn1r)
- NoMoreForbidden (akinerk)
- fuzzhttpbypass (carlospolop)
- curl --path-as-is
- SecLists Unicode.txt and User-Agents fuzz list


## Notes
- Only use state-changing methods when scope permits.
- Stale-authorization maps to OWASP ASVS 5.0 8.3.2 (authorization-decision changes must apply immediately); token lifetime alone doesn't eliminate the issue.
- A different response across methods/paths is only an indicator — confirm it crosses an authz boundary.
- MapStaticAssets endpoints in .NET 9+ are subject to endpoint authorization; check for ShortCircuit()/anonymous metadata.


## Related
- special-http-headers.md
- abusing-hop-by-hop-headers.md
- proxy-waf-protections-bypass.md#percent-encoded-ordinary-characters
- http-request-smuggling/
- hacking-jwt-json-web-tokens.md#duration
- oauth-to-account-takeover.md#refresh-token-rotation-and-reuse-detection
- reset-password.md
- soap-jax-ws-threadlocal-auth-bypass.md
- debug-and-admin-endpoints.md

