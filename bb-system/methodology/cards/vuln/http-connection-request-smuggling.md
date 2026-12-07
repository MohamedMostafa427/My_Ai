# HTTP Connection-State Request Smuggling (first-request routing/validation)

`pentesting-web/http-connection-request-smuggling.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-connection-request-smuggling.md)

> A connection-state/routing flaw (not a CL.TE/TE.CL parser desync) where a front-end validates Host/:authority or picks a back-end pool only on the FIRST request of a TCP/TLS connection, then reuses that same connection for later requests with a different Host - an SSRF-like primitive to internal vhosts, admin panels and alternate tenants.

## Fire when you see (fingerprints)
- Reverse proxy / CDN / API gateway routing by Host (HTTP/1.1) or :authority (HTTP/2)
- Second request on a reused socket with a different Host returns a response that belongs to a DIFFERENT (internal) origin than a fresh-connection control
- Shared edge infra: multiple hostnames on one CDN/WAF/service-mesh, wildcard certs, Alt-Svc / HTTP/3 endpoints
- 421 Misdirected Request returned on a coalesced/reused connection (sign the server noticed but refused - good lead that validation is otherwise per-connection)
- Front-end forwards Upgrade: h2c and tunnels bytes after 101 Switching Protocols
- HTTP/2 supported even when not advertised (hidden h2, testable via ALPN override)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* front-end routes by Host/`:authority` and may validate/route per-connection, not per-request. *do:* confirm the edge fronts multiple in-scope hostnames on shared infra + h2 (incl. hidden h2 via ALPN override) + wildcard/multi-SAN cert. *expect:* shared edge, h2 up, and ideally `421 Misdirected Request` on a coalesced/reused cross-authority request (good lead — edge noticed but refused). *→* pass: P1 · fail: per-request revalidation everywhere, stop.
- [P0.2] controlled session; proxy on; Burp with **Allow HTTP/2 ALPN override** enabled; ALWAYS keep a fresh-connection control ready (ordinary pipelining/reuse = false positives).

**P1 · Surface mapping**
- [P1.1] enumerate allowed (public) authorities vs internal-only targets reachable only behind the edge: a staff/admin portal (edge-gated, returns 401), its staging host, a back-office entry point, and sibling corporate hosts (self-hosted GitLab / orchestration / BI dashboards) — these gated hosts are the SSRF-like payoff if first-request validation leaks them.
- [P1.2] inventory routing seams: hosts sharing the edge/cert, `alt-svc`/h3 advertisements, and any front-end that forwards `Upgrade: h2c` or tunnels bytes after `101`.

**P2 · Detection probes**
- [P2.1] *do:* HTTP/1.1 manual pipeline — two requests, one socket, via `openssl s_client`; 1st Host allowed (a public host), 2nd Host internal (a staff/admin host / back-office) (printf/openssl payload in Payloads). *expect:* 2nd response belongs to the internal origin. *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* HTTP/2 in Burp Repeater — send to the allowed `:authority`, reuse the SAME tab/connection, change ONLY `:authority` (or path) to the internal host. *expect:* routing/authz differs only on the reused connection. *→* pass: P3 · fail: P2.3.
- [P2.3] *do:* run HTTP Request Smuggler's **connection-state probe** (Tools) across the host pairs; also test `Upgrade: h2c` + `HTTP2-Settings` (Payloads) for tunnelling past the edge ACL. *expect:* probe flags a connection-state discrepancy, or `101` then raw cleartext h2 reaches the internal service. *→* pass: P3 · fail: no connection-state flaw.

**P3 · Confirmation**
- [P3.1] *do:* THE mandatory control — replay the exact 2nd request on a brand-new connection and compare origin / headers / status. *expect:* the internal-origin / privileged response appears ONLY on the reused connection; the fresh connection returns the public origin or `421`. *→* pass: connection-state smuggle real, P4. (Without this control it is just connection reuse — not a finding.)

**P4 · Exploitation ladder**
- [P4.1] *First-request Validation:* after the allowed 1st request, send an admin route (e.g. `/admin`) with the internal Host on the same socket. *expect:* the admin-portal `401` gate is bypassed → internal/admin/debug route returns 200. **Floor: prove reachability with ONE benign request; stop at a single redacted record proving internal access — no enumeration sweep (no-automated-abuse), no data pull.**
- [P4.2] *First-request Routing:* pin the pool with the 1st request, then change Host on later requests to reach an alternate tenant/internal vhost regardless of Host. *expect:* later requests follow the pinned upstream. **Floor: one-record proof, controlled target only.**
- [P4.3] *h2c tunnelling:* `Upgrade: h2c` (Payloads); after `101` speak raw h2 to the internal service. *expect:* front-end ACL bypassed, internal service responds. **Floor: benign GET only; stop at the ACL-bypass proof.**

**P5 · Escalation & chaining**
- [P5.1] internal vhost enumeration → admin panels / preview/staging envs (a staging host; self-hosted GitLab / orchestration / BI dashboards on sibling corporate hosts); ceiling = demonstrated internal reach with one proof record. **Floor: no brute-force vhost spray (no-automated-abuse) — surgical, hypothesis-driven requests only.**
- [P5.2] combine with Host-header attacks — password-reset poisoning / cache poisoning on the reached internal/alternate vhost (PortSwigger Host-header; Related). Pivot condition: a Host-reflecting reset or cache path on the internal origin. Note: if the public app's password-reset binding + web-cache-deception are already known-exhausted/remediated, target the INTERNAL vhost, not the public app. Second primitive: `request-smuggling-in-http-2-downgrades.md` to poison a shared back-end connection.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: reused-connection raw req/resp showing the internal origin, the fresh-connection control (changed variable = connection reuse), before/after gate status (401→200), `421` where refused, HAR + screenshot. Run the 8-gate. Severity = demonstrated ceiling (internal-vhost read vs admin action vs tenant crossover) — reachability alone vs a sensitive action matters.

**P7 · Write-back**
- record confirmed / refuted ("edge revalidates `:authority` per stream — returns 421") / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory; refutations are first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** after an allowed first request, a second request on the SAME socket carrying a different `Host`/`:authority` (internal/gated authority) returns a response from that different (internal) origin, or flips a gate (an admin-portal `401`→`200`) — AND the MANDATORY fresh-connection control replaying the exact second request returns the public origin or `421`. The internal/privileged response must appear ONLY on the reused connection; without the control it is just connection reuse, not a finding.
- **Success shapes:** First-request Validation (gated route `401`/`403`→`200` with internal content on reuse); First-request Routing (later requests follow the pinned upstream regardless of `Host`); `h2c` upgrade tunnelling (after `101`, raw cleartext HTTP/2 reaches the internal service past the edge ACL). Test HTTP/1.1 (openssl pipeline), HTTP/2 (Burp ALPN override, incl. hidden h2) and HTTP/3 separately. `421` on the fresh/hardened path is the control working (blocked-by-control if it appears only on reuse); the internal response ALSO appearing on a fresh connection = ordinary reuse → refute.
- **Benign proof (floor):** ONE benign GET proving internal reachability / the gate flip; stop at a single redacted record proving internal access; no vhost brute-force or enumeration sweep (no-automated-abuse); controlled target only.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — an internal admin/debug surface reached that returns privileged data, or a full Host-allowlist/auth bypass; High — an internal-only vhost/route reached with a meaningful response (reachability proven, no sensitive action). Precondition = shared edge routing by `Host`/`:authority` + per-connection (not per-request/stream) validation + mandatory connection reuse, recorded separately.
- **Fallback:** clean deterministic oracle.

**Dedup:** collapse-by-root-cause · key = the front-end / routing seam whose per-connection routing+authz decision is cached (one "re-validate per request/stream" fix) — count the internal authorities/routes reached; this is NOT a CL/TE parser bug so it does not split per gadget (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- ALWAYS confirm against a fresh-connection control request - ordinary pipelining/reuse causes false positives
- HTTP/1.1 manual probe: pipeline two requests on one socket via openssl s_client, first Host allowed, second Host internal, see if 2nd response belongs to internal host
- HTTP/2 in Burp Repeater: enable Allow HTTP/2 ALPN override, send to allowed authority, reuse SAME tab/connection and change only :authority or path, then repeat 2nd request on a fresh connection as control
- A genuine issue shows a routing/authorization difference that exists ONLY on the reused connection
- Use HTTP Request Smuggler's connection-state probe


## Exploitation
- First-request Validation: Host whitelist enforced only on first request -> later requests on same connection reach internal-only vhosts/admin/debug routes
- First-request Routing: entire back-end connection pinned to a pool by the first request; later requests follow regardless of Host change
- Browser-powered abuse (2022-2025): victim opens attacker origin that terminates on the shared edge as the target; attacker causes victim browser to request the target (img/fetch/redirect); browser reuses/coalesces the existing HTTP/2 or HTTP/3 connection; if edge validated only the first request, the later request is routed/authorized with stale connection state
- h2c upgrade tunnelling: send Upgrade: h2c; after 101 the proxy stops inspecting and tunnels raw cleartext HTTP/2 to the internal service, bypassing front-end ACLs


## Escalation
- Internal virtual-host enumeration; reach admin panels / preview environments
- Combine with Host-header attacks: password-reset poisoning, cache poisoning on an internal/alternate vhost, vhost brute forcing
- Chain with client-side desync / browser-assisted queue poisoning
- HTTP/2-downgrade gadgets as a second primitive to poison a shared back-end connection


## Bypasses
- No CL/TE ambiguity required - the dangerous behavior is the routing/authz decision being cached per connection
- Bypasses edge Host allowlists and front-end ACLs
- HTTP/2 ORIGIN frames expand which authorities are reusable, so 'same IP' is no longer required for coalescing


## Payloads
```
GET / HTTP/1.1\r\nHost: public.example\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal-only.example (two requests, one connection)
printf 'GET / HTTP/1.1\r\nHost: public.example\r\nConnection: keep-alive\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal.example\r\nConnection: close\r\n\r\n' | openssl s_client -quiet -connect target:443
GET / HTTP/1.1\r\nHost: public.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA
```


## Tools
- HTTP Request Smuggler (Burp) - connection-state probes, hidden-HTTP/2, browser-powered desync, parser-discrepancy detection
- http2smugl - HTTP/2->HTTP/1.1 downgrade smuggling
- smugglefuzz - Go downgrade smuggling scanner with customizable gadget lists
- h2cSmuggler - Upgrade: h2c ACL-bypass tunnelling


## Notes
- Reuse is mandatory: if the client/browser opens a new connection for the 2nd request the attack dies
- Coalescing preconditions: presented cert valid for both attacker and target hostname; same edge/overlapping IP set for classic H2; shared CDN/gateway/WAF/mesh/Alt-Svc
- Mitigations: re-validate Host/:authority on every request AND every HTTP/2 stream; separate internal/external certs & origin sets; return 421 on non-authoritative reused connection; strip/hard-code Upgrade: h2c at the edge


## Related
- http-request-smuggling/README.md (classic CL.TE/TE.CL desync)
- http-request-smuggling/request-smuggling-in-http-2-downgrades.md
- http-request-smuggling/browser-http-request-smuggling.md
- PortSwigger Host header attacks

