# GraphQL Security Testing

`pentesting-web/graphql.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/graphql.md)

> GraphQL endpoints frequently ship without authorization in resolvers, with introspection, batching, aliases and federation internals exposed, enabling IDOR/BOLA, auth bypass, data dumping, brute-force amplification, CSRF and DoS.

## Fire when you see (fingerprints)
- Endpoint paths: /graphql, /graphiql, /graphql.php, /graphql/console, /api/graphql, /graphql/api, /graphql/graphql, /api
- Universal query `query{__typename}` returns `{"data":{"__typename":"Query"}}`
- POST requests with Content-Type: application/json containing operationName/variables/query keys
- Error envelopes with `errors` array and messages like `Field 'x' not found on type 'Y'` or `Did you mean 'openPR'?`
- Engine fingerprints: Apollo `Directive "@deprecated" may not be used on QUERY.`; GraphQL Ruby `'@deprecated' can't be applied to queries`
- Apollo Federation subgraph markers: root fields `_service { sdl }` and `_entities(representations:...)`, types with `@key(fields:...)`
- Relay-style root field `node(id: ID!)` and opaque global IDs like `/books/1`
- extensions.persistedQuery with sha256Hash (APQ); PersistedQueryNotFound error
- scalar Upload / multipart/form-data mutations (uploadAvatar, createMediaItem, import*)
- graphql-ws WebSocket subprotocol on wss://.../graphql


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* hit candidate paths (`/graphql`,`/graphiql`,`/api/graphql`,`/graphql.php`,`/graphql/console`,`/v1/graphql`,`/api`) with `query{__typename}` · *expect:* `{"data":{"__typename":"Query"}}` · *→* pass: P1 · fail: not GraphQL here, stop.
- [P0.2] two controlled accounts A + B; proxy on; baseline an authenticated query AND a mutation for each; note cookie `SameSite` + CSRF-token behavior for the P5 CSRF rungs.

**P1 · Surface mapping**
- [P1.1] fingerprint the engine (graphw00f / InQL) via error strings — Apollo `Directive "@deprecated" may not be used on QUERY.`, GraphQL-Ruby `'@deprecated' can't be applied to queries` — and check the version against known CVEs. One line.
- [P1.2] map transports + features present: GET support, form-urlencoded accept, multipart `Upload`, APQ (`extensions.persistedQuery`), `graphql-ws` WS, Relay `node(id:)`, Apollo Federation (`_service`,`_entities`,`@key`).

**P2 · Detection probes**
- [P2.1] *do:* `query={__schema{types{name,fields{name}}}}` then the full IntrospectionQuery (delete onOperation/onFragment/onField directives if it errors) · *expect:* schema returned → map queries/mutations/types · *→* pass: P3 · fail (disabled): P2.2.
- [P2.2] *trigger:* introspection blocked · *do:* error-harvest (`{thisdefinitelydoesnotexist}`, InQL type-mismatch probes) + clairvoyance/GraphQuail to rebuild from `Did you mean 'openPR'?` suggestions; try the regex bypass (space/newline/comma after `__schema`) and the `graphql-ws` transport; if Federation markers exist, `{"query":"query{_service{sdl}}"}` dumps full SDL even with introspection off (→ a directly-reached subgraph, not the router) · *expect:* field/type names leak · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* confirm a sensitive queryable object — baseline `query={user(uid:<A>){username}}` returns A; probe field names by rejection (`user(uid:1){noExists}` → a suggestion error naming valid fields like `password`,`email`,`token`) · *expect:* a resolver that returns user objects including sensitive fields · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] BOLA rung: *do:* under A's session change the variable to B's id — `query={user(uid:<B>){username,email}}` · *expect:* B's data under A's token → authZ not enforced in the resolver · floor: one record, redact, stop.
- [P4.2] empty-filter dump: *do:* `query={theusers(description:""){username,password}}` · *expect:* multiple rows returned · floor: STOP at the first row/count — prove the dump with ONE redacted row, never pull the table.
- [P4.3] alternate-resolver authZ bypass: *trigger:* a direct field is denied but Relay/Federation is present · *do:* (a) `query{node(id:"/books/<B>"){ ... on Book{title} }}`; (b) `_entities(representations:[{__typename:"User",id:"<B>"}]){... on User{id email}}` (Payloads) · *expect:* the protected object/entity returned via the alternate path → router/primary-resolver enforcement skipped · floor: one record, redact.
- [P4.4] mutation IDOR → ATO: *do:* A calls `updateProfile`/username on B's id, B being YOUR controlled victim · *expect:* B's record changed · floor: both accounts yours; restore B afterward; this is the account-takeover ceiling.
- [P4.5] auth-bypass chain: *do:* append a second operation (e.g. `register`) after `forgotPassword` in one document (Payloads) · *expect:* the second op executes unauthenticated.

**P5 · Escalation & chaining**
- [P5.1] CSRF: *trigger:* GET executes ops or form-urlencoded is accepted · *do:* a real cross-origin BROWSER PoC using the target's actual cookie (GET-mutation test in Payloads), verify a FRESH side effect then RESTORE the test record · *expect:* the mutation lands cross-site · floor: prove in a browser with the real cookie/SameSite, not a CLI request; spec says mutations MUST be rejected over GET — test that; chain to the `csrf` card.
- [P5.2] resolver-injection pivot: with the schema mapped, feed InQL auto-variables to Repeater and test SQLi/NoSQLi/SSRF through resolver args; WPGraphQL `createMediaItem` `filePath` SSRF→RCE (CVE-2023-23684); CSWSH on cookie-auth `graphql-ws` → the `websocket` card. Name the pivot, stop at one proof.
- [P5.3] rate-limit bypass (brute amplification): *do:* pack CONTROLLED credential pairs via aliases (`isValidDiscount`/`isValidDiscount2`...) or a JSON-array login batch in ONE HTTP request · *expect:* many attempts in one request, no per-attempt limit → external rate monitors evaded · floor: your own creds only, low count to PROVE the missing control — not a real brute-force run.
- [P5.4] DoS (missing-limit, low volume): *do:* on a CONTROLLED target send a SMALL multiplier probe — alias overloading, array batching, directive overloading, @defer fan-out, or Field Duplication (same field repeated without aliases; see the card's completeness-review note), referencing Payloads · *expect:* response time/cost scales with the multiplier → missing depth/cost/alias cap · floor: STOP at the trend — tiny N, never degrade availability; no ReDoS-at-scale.

**P6 · Validation (8-gate) & evidence**
- [P6.1] per rung capture: baseline (A on own) vs modified (B's id = the ONE variable) req/resp, before/after + the restore request for any mutation, the introspection/SDL dump, OAST for resolver-SSRF, a browser HAR + cookie-redacted screenshot for CSRF, and a timing table (NOT a crash) for DoS. Run the 8-gate. Severity = demonstrated ceiling: read BOLA = IDOR; mutation IDOR = ATO; a GET-mutation needs real browser-CSRF proof (HTTP 200 / clean envelope alone is NOT proof); DoS = a missing-limit trend, not an outage.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (introspection off AND no error suggestions, resolver authZ enforced, mutations rejected over GET, graphql-armor caps active) + evidence ref to this card's `## Live results` and engagement memory; refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** under A's session, change only the object identifier and receive or mutate B's object — baseline (A reads A's own) vs one-changed-variable (B's `uid`/`id`/representation) — with a logged-out negative control (same op, no session → denied). The alternate-resolver rung confirms only when the protected object/fields return via `node(id:)` or `_entities(...)` while the direct field denies the SAME principal (a working `node`/`_service` alone is expected behavior, not a finding). Mutation-IDOR confirms by B's record changing (before/after). CSRF/GET-mutation: a real cross-origin browser request with the target's actual cookie yields a FRESH, restored side effect — HTTP `200`/clean envelope is NOT proof. DoS: a cost/latency TREND scaling with a small multiplier, never an outage.
- **Success shapes:** read-BOLA (`user(uid:<B>){email}`), empty-filter dump (`theusers(description:""){...}` → first row proves it), mutation-IDOR→ATO (`updateProfile` on B), auth-bypass chain (`register` appended after `forgotPassword`), alternate resolver (`node(id:"/books/<B>")`, `_entities(representations:[{__typename:"User",id:"<B>"}])`), Federation `_service{sdl}` (directly-reached subgraph, works with introspection off). CSRF: POST `application/json`, form-urlencoded, GET-query, multipart `Upload` (all preflight-free). DoS multipliers: alias overloading, array batching, directive overloading (`@include` repeated), `@defer` fan-out, Field Duplication (same field, no aliases). Engine fingerprints: Apollo `Directive "@deprecated" may not be used on QUERY.`; GraphQL-Ruby `'@deprecated' can't be applied to queries`. Schema leaked via error-suggestions with introspection off is not a negative.
- **Benign proof (floor):** two controlled accounts; one redacted B-record then stop (first row/count proves a dump — never pull the table); both accounts yours for mutation-IDOR, restore B after; CSRF proven in a browser with your own cookie, side effect restored; DoS at tiny N (the trend only, never degrade availability); own creds only for the rate-limit/batching proof.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: read-BOLA = High; mutation-IDOR = High→Critical (account takeover on controlled accounts); alternate-resolver / auth-bypass reaching privileged data = High→Critical; CSRF state-change = Medium (needs browser proof); DoS = missing-limit trend (Low/Medium, not an outage); resolver SQLi/SSRF pivots band via its own card. Precondition (auth vs unauth; introspection on/off) recorded separately.
- **Fallback:** clean deterministic oracle for read-back / mutation before-after / browser-CSRF side effect / DoS timing table; the authz rungs (BOLA, alternate-resolver, auth-bypass) are grounded in the per-role access map + threat model (three-way verdict) — a `200` envelope is never the authz verdict.

**Dedup:** mixed · introspection-enabled / `_service` SDL disclosure / missing DoS caps (depth·alias·cost) / missing-CSRF-token posture each collapse by root cause to one endpoint finding + count; each BOLA object · mutation-IDOR · mass-assigned field · resolver-injection param stays per-input (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send `query{__typename}` to confirm endpoint
- Introspection: `query={__schema{types{name,fields{name}}}}` and full IntrospectionQuery (delete onOperation/onFragment/onField directives if it fails)
- Trigger errors: `?query={__schema}`, `?query={}`, `?query={thisdefinitelydoesnotexist}` to harvest schema hints
- graphw00f to fingerprint engine; InQL v6.1+ engine fingerprinter + error-based schema bruteforcer (type-mismatch probes leak real types like [Episode!])
- clairvoyance / GraphQuail to reconstruct schema when introspection disabled (from error suggestions / observed traffic)
- Search JS source in DevTools: `file:* mutation`, `file:* query` for preloaded operations
- Check version against known CVEs after fingerprinting engine


## Exploitation
- Broken authorization: endpoints check authN but not authZ; modify query variables (e.g. uid brute force `query={user(uid:1){user,password}}`) to read other users' data
- Empty-string search dump: `query={theusers(description:""){username,password}}` dumps all rows
- Mutation IDOR -> account takeover by changing other account's username/data via updateProfile
- Auth bypass by chaining queries: append a second operation (e.g. register) after forgotPassword in one document
- Relay node(id:) alternate resolver bypass: direct `book(id:)` denied but `node(id:){... on Book{...}}` returns protected object
- Apollo Federation: query subgraph directly to skip router enforcement - `_service{sdl}` dumps full SDL (works even when introspection disabled), `_entities(representations:[{__typename:"User",id:"1"}]){... on User{id email}}` fetches arbitrary entities mimicking the router
- Multipart Upload abuse: variable reuse (same $f in two args) for double-read/memory pressure; orphan/excess file parts for disk/RAM exhaustion


## Escalation
- CSRF: GraphQL over POST often also accepts form-urlencoded (no preflight); GET sometimes executes queries/mutations without CSRF token; multipart upload is a simple request so cross-origin without preflight
- Cross-site WebSocket hijacking (CSWSH) against cookie-auth GraphQL
- XS-Search to exfiltrate content using victim credentials
- SQLi/NoSQLi/SSRF through resolver arguments once schema mapped (InQL auto-variable-generation feeds Repeater/Intruder)
- WPGraphQL createMediaItem filePath SSRF->RCE (CVE-2023-23684): write PHP for code execution
- Subgraph extensions tracing leaks service names, implementation details, timings


## Bypasses
- Introspection filter bypass: insert space/newline/comma after `__schema` keyword to defeat regex blocks
- Switch method: GET or POST x-www-form-urlencoded if restrictions apply only to JSON POST
- WebSocket (graphql-ws) to bypass WAF and leak schema
- APQ is NOT a safelist: send hash, on PersistedQueryNotFound resend with full `query` string - server executes and caches it; hash-only GET path may dodge WAF rules
- Rate-limit bypass via aliases: many aliased operations (isValidDiscount brute force) or batching credential pairs in one HTTP request to evade external rate monitors
- Incremental delivery @defer/@stream splits response into chunks to bypass body-size WAF rules that only inspect first chunk


## Payloads
```
Introspection: `query={__schema{types{name,fields{name,args{name,description,type{name,kind,ofType{name,kind}}}}}}}`
Auth bypass chain appending `register` after `forgotPassword` in one operation
node() BOLA: `query ViaNode { node(id:"/books/1"){ id ... on Book { title } } }`
Federation SDL: `{"query":"query{_service{sdl}}"}`; entities: `_entities(representations:[{__typename:"User",id:"1"}]){... on User{id email}}`
APQ probe: extensions.persistedQuery{version:1,sha256Hash:...} then retry with full query on PersistedQueryNotFound
Alias brute force: isValidDiscount with isValidDiscount2/3 aliases in one request
Batching auth brute: JSON array of login mutations with different creds
Alias overloading DoS: 100x `aliasN:__typename`
Array batching DoS: `[{query:...},{query:...},...]`
Directive overloading DoS: `{__typename @include(if:true) @include(if:true)...}`
@defer amplification generating ~2000 deferred fields
Upload variable reuse curl: operations with a/b:uploadAvatar(file:$f), map {"0":["variables.f"]}
GET mutation test: `curl -G .../graphql --data-urlencode 'query=mutation{updateTestRecord(id:"1",value:"probe"){id}}'`
```


## Tools
- graphw00f (engine fingerprint)
- graphql-cop (misconfig checks incl GET-mutation, alias/batch/directive overloading)
- batchql
- GraphCrawler
- InQL / GQLSpection (Burp ext + CLI, auto query gen, schema bruteforce, engine fingerprint)
- clairvoyance (schema recovery without introspection)
- GraphQuail (Burp ext builds schema from traffic)
- GraphQLmap (CLI injection automation)
- graphql-path-enum
- GraphQL Voyager / graphiql / Altair (GUI clients)
- graphql-threat-matrix
- graphql-wordlist (Escape-Technologies)
- graphql-armor (defensive middleware)


## Notes
- GraphQL provides no authN/authZ itself - must be enforced in resolvers
- GraphQL-over-HTTP: servers MUST support POST, MAY support GET, and MUST reject mutations over GET (test this)
- Cookies without SameSite are treated as Lax - only sent on top-level GET navigations, so prove browser CSRF with target's real cookie/CSRF behavior, not just a CLI request
- For GET-mutation/CSRF proof, verify a fresh side effect and restore test-record state; HTTP 200 / error-free envelope alone is not proof
- InQL auto-variable defaults: String->exampleString, Int->42, Float->3.14, Boolean->true, ID->123, ENUM->first value
- Recent CVEs: CVE-2024-47614 async-graphql directive DoS (<7.0.10); CVE-2024-40094 graphql-java ENF depth bypass; CVE-2023-23684 WPGraphQL SSRF->RCE; CVE-2025-32031 Apollo Gateway fragment fan-out DoS (<2.10.1)
- _service field not in composed supergraph, so a public endpoint answering _service{sdl} is a directly-reached subgraph, not the router


## Diagrams to review (not in text)
- `../images/Screenshot from 2021-03-13 18-17-48.png` — Screenshot: introspection view where queryType 'Query' exposes a queryable field 'flags' (an object type). Look at which root fields are directly queryable.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/Screenshot from 2021-03-13 18-17-48.png
- `../images/Screenshot from 2021-03-13 18-22-57 (1).png` — Screenshot: definition of the Flags object showing it contains 'name' and 'value' fields. Look for the object's field list.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/Screenshot from 2021-03-13 18-22-57 (1).png
- `../images/image (958).png` — Screenshot: example where the object to query is a primitive type (string), queried directly as query={hiddenFlags}. Look at the primitive-type field shape.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (958).png
- `../images/image (880).png` — Screenshot: example extracting saved usernames and passwords from user/users objects that need no argument. Look at which fields were pulled.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (880).png
- `../images/image (1042).png` — Screenshot: error returned when querying user/users without the required argument. Shows the error that reveals an argument is needed.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1042).png
- `../images/image (90).png` — Screenshot: successful IDOR result of query={user(uid:1){user,password}} returning a username and password via uid brute force. Look at the returned credential data.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (90).png
- `../images/image (707).png` — Screenshot: error from query={user(uid:1){noExists}} revealing valid field names by rejection. Look at the field-suggestion error text.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (707).png
- `../images/Screenshot from 2021-03-13 18-26-27 (1).png` — Screenshot: introspection showing MutationType 'Mutation' containing mutation names like addPerson. Look for the declared mutations list.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/Screenshot from 2021-03-13 18-26-27 (1).png
- `../images/image (1081).png` — Screenshot: batching brute-force request with 3 email/password pairs in one HTTP request. Look at how multiple credential pairs are packed via aliases/batch.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1081).png
- `../images/image (119) (1).png` — Screenshot: batching brute-force response where 1st and 3rd returned null/error but 2nd returned a valid auth session token. Look at which batched entry succeeded and the token.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (119) (1).png
- `../images/GraphQLAuthBypassMethod.PNG` — Screenshot: auth bypass by appending a 'register' query after a 'forgotPassword' operation, with a user variable, to register a new user. Look at the combined operation structure.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/GraphQLAuthBypassMethod.PNG


## Related
- pentesting-web/idor.md (BOLA/object-level authz)
- pentesting-web/csrf-cross-site-request-forgery.md
- pentesting-web/websocket-attacks.md (CSWSH)
- pentesting-web/xs-search/index.html
- pentesting-web/application-layer-dos.md



## Added from completeness review (2026-12-03)
_Primitives the adversarial card-vs-raw review found worth surfacing (the full page is in `knowledge/raw/`):_

- Field Duplication DoS: raw lists this as a DISTINCT primitive (same field, e.g. __typename, repeated hundreds of times WITHOUT aliases, forcing redundant resolution). Card lists Alias Overloading, Array Batching, Directive Overloading and @defer, but omits Field Duplication entirely. Card should add it as a fourth non-alias DoS payload (graphql-cop check).
