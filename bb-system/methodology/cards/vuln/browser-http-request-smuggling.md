# Browser HTTP Request Smuggling (Client-Side Desync)

`pentesting-web/http-request-smuggling/browser-http-request-smuggling.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-request-smuggling/browser-http-request-smuggling.md)

> Browser-powered desynchronization uses a victim's own browser to place a misframed request on a persistent connection so a later request is parsed out of sync, constrained to browser-emittable syntax.

## Fire when you see (fingerprints)
- Server/intermediary reuses HTTP/1.1 or HTTP/2 connections across requests
- Endpoints that reflect input, cache responses, or reuse connections
- Reachable via browser navigation, Fetch, or form submission (no custom headers needed)
- Front-end path or method controls present that could be bypassed
- Connection-locked or otherwise stateful server behaviour


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm connection reuse + a candidate desync gadget on an in-scope host — in Burp/proxy send two requests on ONE connection to a Cloudflare-fronted `*.<target>` host, and a POST to a path likely to ignore its body (static asset / redirect / `/`). *expect:* socket kept alive (`Connection: keep-alive`, same connection) AND a body-ignoring endpoint exists. *→* pass: P1 · fail: every response `Connection: close`, or HTTP/2-only with no reuse → client-side desync not reachable, stop.
- [P0.2] controlled test account + your OWN browser as the sole "victim"; proxy on; pick ONE controlled path for the poisoned follow-up (your own `/404marker`). Low-volume only — this class rides a shared front-end, so every request must be justified and non-degrading (No-DoS floor).

**P1 · Surface mapping**
- [P1.1] Front-ends in scope that reuse connections — Cloudflare edge on `*.<target>`; distinct origins `<admin-host>` / a sibling corporate host (own FE, not CF). One line each: which speak HTTP/1.1 to the BE or permit browser↔FE reuse.
- [P1.2] Desync-gadget + sink candidates — endpoints that respond WITHOUT reading the body (301/302 redirects, static assets, `/` landing) and the escalation sinks (input-reflecting / cacheable endpoints).

**P2 · Detection probes**
- [P2.1] *trigger:* keep-alive confirmed on a host. *do:* client-side-desync probe — `fetch(url,{method:'POST',body:'GET /404marker HTTP/1.1\r\nFoo: bar',mode:'no-cors',credentials:'include'})` then navigate the same origin (body-shaping primitive from Payloads; browser-emittable syntax ONLY — no CL/TE/LWS tricks per Notes). *expect:* the follow-up navigation returns the `/404marker` response = the socket was desynced. *→* pass: P3 · fail: normal response, next.
- [P2.2] *trigger:* P2.1 showed a possible desync. *do:* rule out HTTP pipelining — repeat the exact test WITHOUT connection reuse (fresh connection per request) and, for HTTP/2, apply the nested-response technique. *expect:* effect vanishes without reuse → real server-side desync (vs persists → pipelining artifact, not a bug). *→* pass: P3 · fail: pipelining only, refute.

**P3 · Confirmation**
- [P3.1] *do:* deterministic baseline-vs-one-variable — same connection, benign body vs the misframing body; repeat 2–3× at low volume. *expect:* the misframing body (and only it) reproducibly poisons the next request on that socket. *→* pass: P4. *floor:* keep it on your OWN socket/browser; never fire into a shared cache key.

**P4 · Exploitation ladder**
- [P4.1] *self-capture:* desync your OWN browser so your next request is prefixed — demonstrate control over the follow-up's path/response in your own session. *floor:* self-only; stop at the one-record proof; the "capture a victim's request" rung is OOS — it collects third-party PII.
- [P4.2] *FE-control bypass:* use the misframe to reach a path/method the Cloudflare front-end blocks (Bypasses: FE path/method controls) and confirm the BE served it. *floor:* read-only confirm on a controlled path; no state change on shared infra.

**P5 · Escalation & chaining**
- [P5.1] *ceiling + chains:* name the demonstrated ceiling (FE-control bypass / disclosure of FE-injected headers) and the pivots — cache-poisoning → `web cache poisoning`; `HTTP/2 downgrade smuggling`; if custom headers later become possible, classic `CL.TE/TE.CL FE/BE smuggling`. *floor — hard:* any cache-poisoning PoC MUST use a self-owned cache key + benign marker and STOP at the trend; never persist a payload in a shared cache that serves third parties, never degrade availability (No-DoS). Operator fires; one benign proof then stop.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the two-requests-on-one-connection raw req/resp, the fetch-no-cors probe + poisoned follow-up, the without-reuse control run (pipelining rule-out), HAR/screenshot. Run the 8-gate; severity = demonstrated ceiling (self-desync + FE-control-bypass = High; probe-only trend with no reproduced follow-up = Info — do not inflate).

**P7 · Write-back**
- record confirmed / refuted (e.g., "`Connection: close` everywhere — no reuse" or "pipelining artifact, not desync") / blocked-by-control + evidence ref to this card's `## Live results` + engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on a single REUSED connection, the misframing body (browser-emittable syntax only) makes the victim's OWN next request parse out of sync — the follow-up navigation returns the response the injected prefix dictated (the controlled `/404marker` response) — AND the effect VANISHES when the same test is repeated without connection reuse (fresh connection per request), ruling out an HTTP pipelining artifact. Reproduced 2–3× at low volume.
- **Success shapes:** HTTP/1.1 keep-alive desync via `fetch(url,{method:'POST',body:'GET /404marker HTTP/1.1\r\n…',mode:'no-cors',credentials:'include'})` + a same-origin navigation; HTTP/2 confirmed via the nested-response technique; primitives limited to browser-sendable syntax (path confusion, query-string injection, form-encoded body shaping) — classic LWS / duplicate `Transfer-Encoding` / invalid `Content-Length` obfuscations are NOT emittable, so their absence is not a negative. The without-reuse control is mandatory: persists without reuse = pipelining → refute.
- **Benign proof (floor):** your OWN browser/socket as the sole victim; one controlled `/404marker` follow-up; low volume, every request justified; never fire into a shared cache key, never degrade the shared front-end (No-DoS).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — self-desync + a proven front-end path/method-control bypass (BE served a FE-blocked path) or disclosure of FE-injected headers; Info — probe-only trend with no reproduced follow-up (do not inflate). Precondition = connection reuse + a body-ignoring desync gadget on the host, recorded separately.
- **Fallback:** clean deterministic oracle (reused-connection follow-up carries the injected prefix; vanishes on a fresh-connection control).

**Dedup:** per-input · key = host + front-end + the desync gadget (the body-ignoring route-template that frames the follow-up) — each FE/gadget parsing discrepancy is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm connection reuse: the crafted request must share the same HTTP/1.1 or HTTP/2 connection as a later victim request
- Distinguish real server-side desync from HTTP pipelining artifacts — repeat the test WITHOUT connection reuse
- Where applicable use the HTTP/2 nested-response technique to confirm
- Probe endpoints that reflect input / cache / reuse connections


## Exploitation
- Use only syntax a browser can emit via navigation, Fetch, or form submission
- Prefer primitives needing no custom headers: path confusion, query-string injection, body shaping through form-encoded POST
- Place a misframed request on a persistent connection so the subsequent request is interpreted out of sync
- Leverage connection-locked / stateful server behaviour to increase impact


## Escalation
- Cache poisoning
- Disclosure of front-end-injected headers
- Bypass of front-end path or method controls


## Bypasses
- Front-end path controls
- Front-end method controls


## Payloads
```
form-encoded POST body shaping to misframe a request
path-confusion and query-string-injection primitives (no custom headers)
```


## Notes
- Payload is constrained to browser-sendable syntax — classic obfuscations do NOT work from browser JS: unusual linear whitespace (LWS), duplicate Transfer-Encoding fields, and invalid Content-Length generally cannot be emitted
- Differs from classic FE/BE smuggling, which allows arbitrary header obfuscation


## Related
- Classic front-end/back-end HTTP request smuggling (CL.TE / TE.CL)
- Web cache poisoning
- HTTP/2 downgrade smuggling
