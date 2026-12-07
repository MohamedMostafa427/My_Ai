# Mass Assignment (CWE-915) / BOPLA

`pentesting-web/mass-assignment-cwe-915.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/mass-assignment-cwe-915.md)

> APIs that bind user JSON directly onto models without a field allow-list let any user set privileged properties (roles/isAdmin, ownerId/tenantId, price/credit, backend processing flags) to escalate privilege, pivot tenants, tamper with business logic, or chain to RCE/SSRF.

## Fire when you see (fingerprints)
- Self-service create/update endpoints: PUT/PATCH /api/users/{id}, PATCH /me, PUT /profile, PUT /api/orders/{id}, POST /api/checkout
- GraphQL mutations updateProfile/editUser/saveCart/completeCheckout
- Response echoes server-managed fields (roles, status, isAdmin, permissions, ownerId, tenantId) not sent in request
- Same object returned by both read and update route but UI edits only a subset
- Backend serializer accepts unknown fields without rejecting; validation errors leak hidden property names/types
- Auto-binding frameworks: Rails, Laravel/Eloquent, Django ModelForm fields='__all__', Spring/Jackson, ASP.NET model binding, Express/Mongoose findByIdAndUpdate(req.body), Sequelize, Go structs, FastAPI/Pydantic


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the fingerprint — self-service write verbs (`edit_user_data`, `changeemail`, `newpassword`, `pay`, `switchPartner`) whose response echoes server-managed fields (userId, partner/owner, status, verified) you did not send; same object shape on read and write · *expect:* the write response ⊇ the UI-editable subset (leaks schema) · *→* pass: P1 · fail: no auto-bound write sink, stop.
- [P0.2] establish two owned customer accounts A+B (+ an owned partner context if the partner surface is reachable); proxy on; operator fires; CSRF `ig-usid` fetched per POST; PHPSESSID kept fresh. Baseline: `edit_user_data` with only safe fields — capture the **full** response schema.

**P1 · Surface mapping**
- [P1.1] Enumerate write verbs + full response schema (schema leak): `edit_user_data`, `changeemail`, `newpassword`, `pay`, `switchPartner&userId`, `cancel_preorder`, `downloadPartnerInvoice`.
- [P1.2] Diff read (GET) object vs write body per verb — flag fields present in the read/echo but absent from the UI form: `role|status|verified|isAdmin|ownerId|partnerId|userId|credit|price|discount|approved`.
- [P1.3] Mine hidden keys from the Vue bundle: `strings app.*.js | grep -iE 'role|admin|status|partner|owner|credit|verified|discount'`. (No REST swagger/OpenAPI on this estate; GraphQL introspection only if a GraphQL endpoint exists → else N/A.)

**P2 · Detection probes**
- [P2.1] Privileged-field bind — *do:* replay the safe baseline + add one server field, form-encoded: `role=admin` / `isAdmin=true` / `verified=1` / `status=…` (card Payloads) · *expect:* the response persists/echoes the injected field · *→* pass: P3 · fail: P2.2.
- [P2.2] Error oracle — *do:* send a known server field with the **wrong type** (`role[]=x`, `userId=notanint`) · *expect:* a validation/type error that **names** the field ⇒ the server tried to bind it ⇒ the key is real · *→* pass: P3 (now you know the exact key/type) · fail: P2.3.
- [P2.3] Key-filter bypass — *do:* if the flat key is stripped, retry nested/array/alt-casing + alternate verbs: `{"profile":{"partnerId":<B>}}`, `Role`, JSON Merge-Patch, Content-Type JSON vs form · *expect:* a variant persists where the flat key was dropped · *→* pass: P3 · fail: P2.4.
- [P2.4] Create-vs-edit asymmetry — *do:* send the privileged field on a create/register/invite flow (card Bypasses: edit rejects, create accepts) · *expect:* accepted on create · *→* pass: P3 · fail: class not present.

**P3 · Confirmation**
- [P3.1] Deterministic persist + realize — baseline (safe-only) vs one-changed-variable (privileged field added); re-GET the object: *expect:* the injected value is the **only** delta and it stuck. Then realize it — on this **non-JWT** estate the new privilege takes effect after a **session refresh** (re-login / `auto` re-auth), not a token refresh; *expect:* the privileged UI/endpoint is now authorized for A.

**P4 · Exploitation ladder**
- [P4.1] Role escalation — reach one admin-only endpoint/read as A off the bound role. Stop at one privileged-read proof.
- [P4.2] Tenant/ownership pivot — set `ownerId|partnerId|userId=<B's 8-digit id>` on a write verb (rides the standing `switchPartner&userId` BOLA lead) · *expect:* the object (cart/invoice/ticket) moves to B, or A reads B's object. **Floor:** both accounts yours; one redacted record proves it, then stop — no third-party data.
- [P4.3] Business-flow tampering — echo `price|discount|credit|refundAmount|approved` into `pay`/checkout on a **controlled** order · *expect:* server accepts the attacker value (price lowered / approved flipped). **Floor:** NO payment abuse — demonstrate the inconsistent *state* on your own order and **stop before money moves**; never complete a fraudulent purchase or refund.

**P5 · Escalation & chaining**
- [P5.1] Backend-processing field → SSRF/RCE — bind `webhookUrl|filePath|templateId|conversionParams|exportFormat`; pivot condition: a bound field reaches a fetch/exec sink → chain to ssrf.md / command-injection. **Floor:** OOB DNS with a unique non-sensitive token, benign marker, no exfil, no metadata-cred pull.
- [P5.2] Read-side chain — the P1 schema leak is the BOLA / excessive-data-exposure map; chain to idor.md / web-api-pentesting excessive-data-exposure (card *Related*); pivot: a writable owner/tenant key + an id-addressable read.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: safe baseline req/resp, the injected-field req/resp, the single key changed, before/after re-GET of the object, the session-refresh that realized the privilege, raw HTTP + screenshot/HAR + video PoC. Run the 8-gate (Reproducible · Deterministic · In-scope · Security-relevant · Evidenced · Non-speculative · Honestly-assessed). Severity = demonstrated ceiling: persisted field = low; realized admin/role = high; cross-tenant write or economic state-change = higher. Confound check: a field that *echoes* but does not *persist* (re-GET to confirm) and `ig-usid` CSRF errors.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control + evidence path to this card's `## Live results` (+ `status`) and engagement memory; log the exact keys that bound vs were stripped per verb (refutations first-class — a verb proven to use strong-params/allow-list saves the next session).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the one-changed-variable write (safe baseline vs baseline + ONE privileged field) and, on a fresh re-GET of the object, observes the injected value is the ONLY delta and it PERSISTED (not merely echoed in the write response) — AND the bound property is REALIZED: A reaches a capability the per-role access map denies A (admin-only read/action after a session/claim refresh), or the object moved owner/tenant, or an economic field changed state on a controlled order. A logged-out negative control (same write, no session) must be denied. Echo-without-persist (re-GET reverts) is a true negative.
- **Success shapes:** privilege/trust flag bound → persists → A authorized for an admin-only endpoint after realize (non-JWT estate: re-login / `auto` re-auth; JWT: logout-login / token refresh) — `role`/`roles` (scalar OR array-of-objects `[{"id":1,"name":"ADMIN"}]`)/`isAdmin`/`permissions`/`verified`/`emailVerified`/`kycStatus`; ownership/tenant pivot `ownerId`/`organizationId`/`tenantId`/`accountId`/`userId` → object moves to B or A reads B's; business-logic knob `price`/`discount`/`credit`/`refundAmount`/`approved`/`status` persisted at the attacker value on a controlled order; key-filter-bypass variants still count (nested `{"profile":{"organizationId":7}}`, array, alt-casing `Role`, PATCH / JSON Merge Patch / GraphQL mutation, a create/register/invite flow accepting what edit rejects); a named-field type error (`role[]=x`) is a bindable-key indicator only, not persist-confirmation; a backend-processing field (`templateId`/`conversionParams`/`exportFormat`/`webhookUrl`/`filePath`) that reaches a fetch/exec sink confirms via the chained class's oracle (SSRF OOB token / RCE marker), never the echo.
- **Benign proof (floor):** one privileged read, or one record moved to your own B, or one inconsistent state captured before/after on your own order — then STOP; no admin action beyond a single privileged-read proof; NO payment abuse (show the state, stop before money moves); tenant pivot = one redacted record, no third-party data; backend-field chain = OOB DNS with a unique non-sensitive token only.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: a field that persists but grants no reachable capability = Low; realized role/admin escalation or cross-tenant write of a user object = High; cross-tenant privileged action / full admin, or an economic state-change with direct impact on controlled accounts = Critical.
- **Fallback:** clean deterministic oracle (re-GET persist + realized capability); the authz/business-logic facet grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict (matches-role / breaks-boundary / no-role-should-reach).

**Dedup:** per-input · key = {write route-template × bound privileged field} — each bindable field/endpoint needs its own allow-list fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Baseline update with only safe fields, capture full JSON response structure (leaks schema)
- Repeat update including a crafted privileged field; if response persists it → mass assignment
- If key rejected, retry via nested objects, arrays, alternate casing, PATCH / JSON Merge Patch / GraphQL mutations
- Diff GET response vs POST/PUT/PATCH body for discount/credit/role/status/internal fields to replay in write
- Fetch /swagger.json, /v2/api-docs, /openapi.json, GraphQL introspection for hidden input fields
- Error oracle: send unexpected key with wrong type to see if server tried to bind it
- CLI schema diff: curl … | jq -r 'paths(scalars)|map(tostring)|join(".")'|sort -u ; strings app.*.js | grep -iE 'role|admin|isAdmin|permission|status|tenant|owner|discount|credit'


## Exploitation
- Role escalation: include roles/isAdmin/permissions in your own user update, then re-auth/refresh token to realize privileged session
- Tenant/ownership pivot: set ownerId/organizationId/accountId/tenantId to move session, cart, invoice, API key, or ticket into another tenant → BOLA/IDOR write primitive
- Business-flow tampering: echo back credit/chosen_discount/price/coupon/refundAmount/approved in write → free purchases, over-refunds, approval bypass
- Backend-processing fields: set templateId/conversionParams/exportFormat/webhookUrl/filePath → downstream command injection, SSRF, arbitrary workflow
- Try create flows too (POST /register, /users, invite) — some reject role on edit but accept on creation
- Nested payloads: {"profile":{"organizationId":7}}, {"order":{"owner":{"id":7}}}, {"user":{"team":{"id":1}}}


## Escalation
- Mass assignment → role=admin privilege escalation → admin UI/endpoints
- → cross-tenant BOLA via ownerId/organizationId reassignment
- → RCE/SSRF via backend processing option (classic: video object internal conversion param reaching a shell command)
- → financial impact (free goods, over-refund) via checkout/billing field binding


## Bypasses
- Edit route rejects role but create/register/invite route accepts it
- Nested objects/arrays/alternate casing bypass naive key filters
- Partial-update verbs (PATCH / JSON Merge Patch / GraphQL) hit alternate handlers lacking the UI-form protection


## Payloads
```
PUT /api/users/12934 {"id":12934,"email":"...","roles":[{"id":1,"description":"ADMIN role","name":"ADMIN"}]}
role / roles / isAdmin / permissions / verified / emailVerified / kycStatus
ownerId / organizationId / tenantId / accountId / userId
price / discount / credit / balance / limit / refundAmount / status
templateId / conversionParams / exportFormat / webhookUrl / filePath
GraphQL: __type(name:"UpdateUserInput"){inputFields{name}}
```


## Tools
- curl + jq (schema diffing)
- strings + grep (bundle role/field mining)
- GraphQL introspection
- Swagger/OpenAPI doc fetch


## Notes
- Broken Access Control (OWASP A01:2021); now OWASP API3:2023 BOPLA (merged API6:2019 Mass Assignment + API3:2019 Excessive Data Exposure)
- Writable fields often appear first in responses; the read side = excessive data exposure
- JWT-claim roles usually need logout/login or token refresh to take effect
- Secure pattern = explicit DTO/allow-list (Rails strong params, Laravel $fillable, Django explicit fields, Spring DTO, Go json:"-" + DisallowUnknownFields, Pydantic extra:forbid)


## Related
- pentesting-web/idor.md
- pentesting-web/web-api-pentesting.md#excessive-data-exposure-in-api-responses-api32023-read-side
- network-services-pentesting/pentesting-web/nodejs-express.md

