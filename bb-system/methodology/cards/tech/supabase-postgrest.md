# Supabase & PostgREST Injection and RPC Authorization Testing

`network-services-pentesting/pentesting-web/supabase-postgrest.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/supabase-postgrest.md)

> PostgREST exposes a PostgreSQL schema as a REST API that translates URL query strings into SQL; injection into app-built PostgREST filters (raw .or()/.filter() strings and backend URL concatenation) builds row oracles and broadens predicates, and SECURITY DEFINER / service_role RPC calls can cross RLS/tenant boundaries.

## Fire when you see (fingerprints)
- requests to /rest/v1/ (Supabase Data API at https://<project_ref>.supabase.co/rest/v1/)
- JSON error objects with code/message/details/hint, codes PGRST1xx (request), PGRST2xx (schema cache), PGRST3xx (JWT)
- a PGRST code in the response of an app that is not PostgREST itself (input reaches a PostgREST query)
- supabase-js query builders in JavaScript (.from().select().or()/.filter()/.not())
- filter syntax column=operator.value, or=(...), select=, order=, limit=, embedding select=*,related(*)
- apikey header + Authorization: Bearer <jwt>


## Detection
- Confirm injection with an invalid term producing a PGRST1xx parse error
- For backend-built URLs: check whether an input value is appended without URL encoding; an extra query param or a parse error distinguishes raw concatenation (a literal %26 in the final URL is not a separator)
- Build an oracle on a non-returned column: secret.like.a* matches only when the hidden value starts with that prefix, leaking it char by char
- For RPC: compare a function result against direct access to the same data using anon, user A and user B; a successful response alone does not prove a gap — confirm returned data / state change


## Exploitation
- Raw filter-string injection: .or(`title.ilike.*${q}*,...`) — , ( ) . in q change the logical-expression structure
- Operator injection in .filter(column, operator, value): replace eq with neq/gt/not.is/like to match unintended rows
- Query-string pollution in backend-built URLs: unencoded & adds new parameters (server-side parameter pollution with powerful params)
- &select=*,users(*) changes selected columns / embeds related rows; &secret=like.a* oracle; &order=/&limit= change returned rows
- RPC: call /rpc/<fn> (GET for read-only, POST with JSON args); SECURITY DEFINER runs with owner privileges and can cross the caller's RLS boundary


## Escalation
- Oracle extraction of hidden columns char-by-char
- Cross-tenant data read when backend calls PostgREST with a service_role / secret key (bypasses RLS) and returns the response directly, leaving app-level filters as the only tenant boundary
- SECURITY DEFINER RPC mutating function: change owner/target identifier so user B affects user A's record


## Bypasses
- Unencoded & injects additional AND-combined filters (cannot remove a backend-always-added filter, but adds oracle/select/order params)
- Operator-position injection turns intended eq into broad matches (gt.0, not.is.null match every row)


## Payloads
```
supabase.from('items').select('*').or(`title.ilike.*${q}*,description.ilike.*${q}*`)
GET /people?or=(age.lt.18,age.gt.21)
GET /films?select=title,directors(id,last_name)
&select=*,users(*)
&secret=like.a*
curl -i "https://<project_ref>.supabase.co/rest/v1/rpc/<read_function>?record_id=<test_id>" -H "apikey: <anon_key>" -H "Authorization: Bearer <user_jwt>"
```


## Tools
- supabase-js
- curl with apikey + Authorization: Bearer headers
- OpenAPI table/function listing (Supabase OpenAPI enumeration)


## Notes
- Extra filters are always AND-combined and DB privileges + RLS still apply, so a new term broadens a predicate only when the restriction is built in the same raw expression
- service_role / secret key request bypasses RLS; a user access token applies that user's RLS policies
- anon-key access, missing RLS and OpenAPI table listing are covered in HackTricks Cloud Supabase Security
- Repeat RPC tests with the same role the application actually uses


## Related
- pentesting-web/parameter-pollution.md
- network-services-pentesting/pentesting-postgresql.md
- HackTricks Cloud - Supabase Security
