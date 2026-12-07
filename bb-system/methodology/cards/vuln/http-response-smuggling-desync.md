# HTTP Response Smuggling / Desync

`pentesting-web/http-response-smuggling-desync.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-response-smuggling-desync.md)

> By sending two complete requests through a desync-vulnerable proxy, an attacker desynchronizes the proxy's response queue to steal a victim's response (e.g. Set-Cookie) or inject attacker-controlled responses to victims, enabling XSS, cache poisoning and web cache deception.

## Fire when you see (fingerprints)
- Front-end proxy / CDN in front of a backend (response-queue maintainer)
- HTTP/1.1 pipelining supported; HTTP/2->HTTP/1 downgrade path
- An endpoint reflecting a request value in the response body
- HEAD responses that carry Content-Length but no body
- TRACE reachable at backend (even if edge blocks it)
- CGI / FastCGI / uWSGI gateway converting backend output to HTTP
- Underlying HTTP request smuggling (CL.TE / TE.CL / H2.CL / H2.TE) present


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* FE/CDN response-queue maintainer + HTTP/1.1 pipelining or H2→H1 downgrade AND an underlying request-smuggling primitive already confirmed (card Detection: confirm the primitive first). *do:* point at the landed CL.TE/TE.CL/H2.CL/H2.TE primitive from http-request-smuggling.md, plus a reflecting endpoint OR a HEAD-with-Content-Length OR backend-reachable TRACE. *expect:* primitive present + at least one response-gadget. *→* pass: P1 · fail: no primitive → class not reachable, pivot back to http-request-smuggling.md, stop.
- [P0.2] two controlled sockets (attacker + your own victim); proxy on with reuse controls explicit; stage for operator to fire; baseline the response-queue ordering/timing.

**P1 · Surface mapping**
- [P1.1] reflecting endpoints (request value echoed in body) — needed for capture + response-splitting.
- [P1.2] HEAD responses carrying Content-Length but no body; backend-reachable TRACE (even if edge blocks it); CGI/FastCGI/uWSGI gateways and response-rewriting intermediaries (2024-25 response TE.CL / dechunk-vs-length / response-order gadgets); plus cacheable URLs for poison/deception.

**P2 · Detection probes**
- [P2.1] *do:* slow-request requirement probe — smuggle a time-consuming request so the attacker connection closes before it is processed. *expect:* desync lands; a smuggled response answered immediately is discarded as an error (raw note) = not exploitable that way. *→* pass: P3 · fail: tune delay / next gadget.
- [P2.2] *do:* pipelining-artifact discriminator — if a candidate PoC only works with requestsPerConnection>1 / Repeater single-socket groups, re-test with connection reuse DISABLED. *expect:* effect survives reuse-off = real server-side queue poison (else you only desynced your client). *→* pass: P3 · fail: refuted (client-side only).

**P3 · Confirmation**
- [P3.1] *do:* two-complete-requests desync (not 1.5 like request smuggling) — send 2 full requests; observe the response queue offset by one so the victim's response returns to the attacker socket, reproduced with your own victim. *expect:* unambiguous queue offset. *→* pass: P4.
- [P3.2] *do:* H2-downgrade confirm — retry the primitive over the downgrade path. *expect:* a nested HTTP/1 response inside a single response = real parser discrepancy. *→* pass: P4.

**P4 · Exploitation ladder** (stop each rung at benign/one-record proof)
- [P4.1] *do:* steal victim response — attacker request issued so the victim's legit response is answered before it, returning the victim's response (incl. Set-Cookie) to the attacker socket. *expect:* your victim session's Set-Cookie/body on the attacker socket. floor: your own victim only; a real user's Set-Cookie landing = third-party → STOP immediately.
- [P4.2] *do:* capture victim request — final POST with reflected param + large Content-Length (use the payload in Payloads) so the next request appends after it. *expect:* your victim's request reflected back. floor: controlled-victim-only, same STOP rule.
- [P4.3] *do:* HEAD content-confusion — smuggle HEAD (sets Content-Type/Length, no body) then control the body so the victim receives attacker bytes without the page being XSS-vulnerable. *expect:* benign `alert(document.domain)` executes in your victim context. floor: benign marker on your own victim.

**P5 · Escalation & chaining**
- [P5.1] *do:* TRACE reflection gadget — smuggle HEAD then `TRACE /` with attacker headers + padding (Payloads); edge-blocked TRACE still reaches backend; ride to response-splitting = a 100% attacker-crafted response when HEAD Content-Length matches the reflected size. *expect:* fully crafted nested response in the queue. pivot: known HEAD CL + reflecting endpoint.
- [P5.2] *do:* cache poisoning / web cache deception off the injected response — attacker-only cache key, benign marker (card Escalation + Related). *expect:* your crafted response stored/served on your key; or one redacted victim-private record cached as deception proof. floor: no shared-cache poisoning, no caching real victims' data beyond one redacted proof; distributing tens of injected responses (DoS) is REFERENCE-ONLY — show the single-injection trend and stop.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: the underlying request-smuggling primitive evidence + the 2-request desync + timing proof (slow request) + the reuse-disabled re-test + H2-downgrade nested-response screenshot + victim before/after on its own socket + raw sockets/HAR. Run the 8-gate; severity = demonstrated ceiling (response-steal of your own victim's Set-Cookie demonstrates the mechanism — rate it at the proven cross-user impact, not the imagined fleet-wide one).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence path to this card's `## Live results` and engagement memory; note the gadget used (HEAD / TRACE / reflecting-endpoint / CGI-response) and whether reuse-off survived — refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the 2-complete-request desync (with the smuggled request slow enough that the attacker connection closes before it is processed) and observes a cross-socket response effect against the operator's OWN victim — the victim's legitimate response (incl. `Set-Cookie`) returns on the ATTACKER socket (response stealing), OR the victim receives attacker-controlled body bytes so a benign DOM marker executes in the victim context (content confusion), OR a 100% attacker-crafted response lands in the queue (response splitting) — AND the effect SURVIVES with connection reuse DISABLED (fresh connection per request), ruling out a client-side pipelining artifact. Reproduced 2–3× at low volume.
- **Success shapes:** HEAD content-confusion (HEAD sets Content-Type/Length, body filled by the next injected response) · TRACE reflection gadget (edge-blocked TRACE still reaches the backend; downgraded start-line + injected proxy headers reflected as the HEAD body) · reflecting-endpoint response-splitting where reflected size == the known HEAD Content-Length · H2→H1 downgrade confirmed by a nested HTTP/1 response inside one response · 2024-25 response TE.CL / dechunk-vs-length, response-order (wrong-request mapping), and CGI/FastCGI/uWSGI header-leak gadgets. A PoC that needs `requestsPerConnection>1` / a single-socket Repeater group and VANISHES without reuse is a client desync only → refute, not a negative for the other shapes.
- **Benign proof (floor):** your OWN socket + your OWN victim session as the sole parties; one controlled `/marker` follow-up or your own victim's `Set-Cookie` on the attacker socket, then STOP; any REAL user's `Set-Cookie`/response landing = third-party → STOP immediately; content-confusion uses a benign `document.domain` DOM marker, never `alert()`; cache proof on your OWN key only — no shared-cache poisoning; distributing tens of injected responses (DoS) is reference-only — show the single-injection trend and stop.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: cross-user response theft (victim `Set-Cookie`/session) or content-confusion XSS executing in a controlled victim's context = High; a fully attacker-crafted response forced into a SHARED cache key reaching other users would be Critical but is floor-capped to your own key; a reuse-only client desync with no server-side queue poison = refuted (Info). Precondition = a confirmed underlying request-smuggling primitive + a response gadget (HEAD/TRACE/reflecting-endpoint/CGI), recorded separately.
- **Fallback:** clean deterministic oracle (victim response on the attacker socket, or attacker bytes in the victim context; vanishes on a fresh-connection control).

**Dedup:** per-input · key = host + FE↔BE pair + the response-desync discrepancy/gadget (HEAD-CL / TRACE-reflection / response-TE.CL / response-order / CGI-response) — each distinct response-queue parsing discrepancy is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm an underlying request-smuggling primitive first
- Require a time-consuming smuggled request so the attacker's connection ends before it is processed (timing confirms real desync)
- Distinguish real server-side response-queue poisoning from client-side pipelining/connection-reuse artifacts: re-test with connection reuse disabled
- If PoC only works with requestsPerConnection>1 / Repeater groups over one socket, you've only desynced your client
- Retry over an HTTP/2 downgrade path and look for a nested HTTP/1 response inside a single response (real parser discrepancy)


## Exploitation
- Send 2 complete requests to desync the response queue (not 1.5 like request smuggling)
- Capture other users' requests: smuggle a final POST with a reflected parameter and large Content-Length so the victim's request appends after it and its response returns to the attacker
- Steal victim response (including Set-Cookie) when legit response is answered before the attacker's next request
- Multiple nested injections: one payload injects tens of responses desynchronising tens of users (also a DoS)
- HEAD desync: inject HEAD so the proxy expects a body length but backend sends only headers; the body is filled by the next (yellow) injected response
- Content confusion: control the body of the response the victim receives (HEAD sets Content-Type/Length) to cause XSS without the page being XSS-vulnerable
- TRACE as a reflection gadget: smuggle HEAD then TRACE with attacker headers; TRACE reflects the request (incl. proxy-added headers, downgraded start-line) as the HEAD response's missing body
- Response splitting: find a reflecting endpoint + known HEAD Content-Length to make the proxy emit a 100% attacker-crafted response
- Cache poisoning / web cache deception off the injected response


## Escalation
- Steal victim Set-Cookie / session from their response
- XSS in victim context without a vulnerable page (content confusion)
- Cache poisoning of arbitrary URLs with malicious response (attacker as the 'victim' controlling the cached URL)
- Web cache deception: cache victim's private information
- DoS by distributing tens of injected responses


## Bypasses
- Edge-blocked TRACE still reachable at backend via smuggling (hidden from front-end/WAF)
- HTTP/2->HTTP/1 downgrade reflects downgraded request line + injected proxy headers in TRACE body


## Payloads
```
GET / HTTP/1.1\r\nHost: target\r\nContent-Length: 150\r\n\r\nHEAD / HTTP/1.1\r\nHost: target\r\n\r\nTRACE / HTTP/1.1\r\nHost: target\r\nX-Pad: ...padding...\r\nX: <script>alert(1)</script>
```


## Tools
- Burp HTTP Request Smuggler (probe desync, chain to response stealing / cache poisoning)
- Gray-box differential fuzzing (finds request/response/CGI-response discrepancies from source)


## Notes
- Smuggled request must be slow to process so the attacker's own connection closes before the response is produced; otherwise the smuggled response is discarded as an error.
- 2024-2025: also test response TE.CL / dechunk-vs-length mismatches, response-order (wrong-request mapping) bugs, and CGI/FastCGI/uWSGI header leakage — not just HEAD-only tricks.
- Worth testing legacy methods (HEAD, TRACE) and response-rewriting intermediaries even when request-side smuggling checks look clean.


## Diagrams to review (not in text)
- `../images/image (1020).png` — Flow diagram showing attacker sends a request, the legit response meant for the victim is answered before the attacker's request, so the victim's response (with Set-Cookie) is delivered to the attacker. Look at the request/response ordering arrows.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1020).png
- `../images/image (719).png` — Second panel of the same response-stealing flow (attacker receives victim's response). Look at exact queue positions of blue/yellow messages.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (719).png
- `../images/image (1053).png` — Diagram: attacker payload ends with a final POST carrying a reflected parameter and a large Content-Length. Look at where the reflected param sits relative to the Content-Length boundary.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1053).png
- `../images/image (794).png` — Diagram: after the initial (blue) request is processed and the sleepy (yellow) one is in flight, the victim's next request is appended in the queue just after the reflected parameter. Look at the concatenation point.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (794).png
- `../images/image (1107).png` — Diagram: injected HEAD request structure in the smuggled payload. Look at the HEAD placement among the stacked requests.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1107).png
- `../images/image (999).png` — Diagram: after the blue response returns to the attacker, the victim's request is introduced into the queue behind the HEAD. Look at ordering.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (999).png
- `../images/image (735).png` — Diagram: victim receives the HEAD response (Content-Length set, no body) so the proxy waits and fills the body from the yellow injected response. Look at how the HEAD Content-Length maps to the following body bytes.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (735).png
- `../images/image (688).png` — Diagram: content-confusion request whose crafted HEAD Content-Type/Content-Length + body yields XSS in the victim. Look at the exact header/body the attacker sets.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (688).png
- `../images/image (614).png` — Diagram: cache-poisoning malicious request carrying the XSS payload. Look at the request layout targeting a cacheable URL.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (614).png
- `../images/image (566).png` — Diagram: malicious response delivered to the victim including the header that instructs the cache to store it. Look at which caching header is present.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (566).png
- `../images/image (991).png` — Diagram: web cache deception variant where victim information gets cached. Look at how the victim's private response is routed into the cache.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (991).png
- `../images/image (911).png` — Diagram: response-splitting exploit payload combining reflecting endpoint with a known HEAD Content-Length. Look at the byte boundaries producing a fully attacker-crafted response.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (911).png
- `../images/image (737).png` — Diagram: after the first request returns to the attacker, the victim's request is added into the queue (response-splitting step). Look at ordering.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (737).png
- `../images/image (356).png` — Diagram: victim receives HEAD response + the reflected content of the second request, sized to the HEAD Content-Length, forming a valid crafted response for the next victim. Look at the length-matching between reflected data and HEAD Content-Length.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (356).png


## Related
- http-request-smuggling/README.md
- http-request-smuggling/browser-http-request-smuggling.md
- Cache Poisoning / Web Cache Deception
- PortSwigger TRACE desync attack

