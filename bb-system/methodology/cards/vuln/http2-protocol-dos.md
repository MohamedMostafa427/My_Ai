# HTTP/2 Protocol-Level DoS (CONTINUATION Flood, MadeYouReset)

`pentesting-web/http2-protocol-dos.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http2-protocol-dos.md)

> Framing-level HTTP/2 DoS: CONTINUATION frames that never set END_HEADERS exhaust CPU/memory, and MadeYouReset tricks the server into sending RST_STREAM to keep unbounded requests in flight - no application bug needed.

## Fire when you see (fingerprints)
- Target speaks HTTP/2: ALPN h2 over TLS, or h2c with prior knowledge on cleartext ports
- curl -sI --http2 https://target -o /dev/null -w '%{http_version}' prints 2
- Front-end reverse proxy / load balancer / app server identified via Server / Via headers and error pages
- Requests never completing / not appearing in access log


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* target must speak HTTP/2. *do:* `curl -sI --http2 https://<host> -o /dev/null -w '%{http_version}\n'`. *expect:* prints `2` (ALPN `h2`), or `h2c` on a cleartext port. *→* pass: P1 · fail: no h2, class not present, stop.
- [P0.2] **Floor (hard): scope.md forbids DoS/DDoS + automated abuse → active flooding is OUT OF SCOPE and unreportable here.** Default mode = passive version-evidence only; proxy on. Any active framing probe requires explicit DoS-in-scope sign-off AND an operator-stood-up non-prod replica — never the live CDN/WAF edge or the production origins.

**P1 · Surface mapping**
- [P1.1] the h2 terminator for in-scope hosts is typically a CDN/WAF edge — often an early CONTINUATION/Rapid-Reset patcher, so the edge is the likely-mitigated front line; map which hostnames terminate on the edge vs any origin-direct h2 listener.
- [P1.2] origin-direct h2: origins may run their own server (e.g. nginx) on hosting-provider IPs but be edge-gated (the session cookie is bound to the edge IP, so origin-direct requests → 302); note any host advertising `h2`/`h3`/`alt-svc` independent of the edge.

**P2 · Detection probes**
- [P2.1] *do (passive, floor-safe):* fingerprint front-end product+version via `Server`/`Via`/`alt-svc`/error pages and match against CERT **VU#421644** (CONTINUATION) and **VU#767506** (MadeYouReset) affected ranges. *expect:* an affected version banner. *→* pass: version-evidence lead (report-capable without traffic per the raw page) · fail: vendor-patched → blocked-by-control.
- [P2.2] *do (active, replica-only, floor-gated):* bounded CONTINUATION probe — one `HEADERS` without `END_HEADERS` + a *small fixed* count of `CONTINUATION` frames, increased gradually (use `cont_probe.py` in Payloads). *expect (susceptible):* server keeps buffering, no cap, no `GOAWAY`. *expect (mitigated):* `GOAWAY` + `ENHANCE_YOUR_CALM` (0x0b) or connection close. *→* pass: P3 · fail: limit enforced. **Floor: replica only; a few accepted frames is NORMAL, not proof; stop at the first sign of unbounded buffering — never continue toward exhaustion.**

**P3 · Confirmation**
- [P3.1] *do (replica-only):* MadeYouReset checker `./MadeYouReset -mode=checker …` (Payloads) — the one changed variable is server-sent-reset-still-processed vs a mitigated baseline; measure latency of normal requests on a *parallel* connection as the trend signal. *expect (susceptible):* every reset stream still gets a response, no `GOAWAY`, and parallel latency trends up at low volume. *expect (mitigated):* `GOAWAY`/`ENHANCE_YOUR_CALM`. *→* pass: missing-limit confirmed at the trend. **Floor: STOP at the trend line — do not scale volume to actually degrade availability.**

**P4 · Exploitation ladder**
- N/A — exploiting this class = escalating volume until availability degrades, which the floor and scope.md (DoS OOS) forbid; the plan halts at the P3 missing-limit trend. Single-connection CPU/OOM/crash potential stays reference-only (see Exploitation).

**P5 · Escalation & chaining**
- [P5.1] do NOT chain into real impact. Pivot laterally to framing-abuse siblings that are NOT pure DoS: `request-smuggling-in-http-2-downgrades.md` and `h2c-smuggling.md` (Related) — a downgrade/h2c desync is a reportable routing primitive where this DoS card is not. Pivot condition: hidden h2 or h2c forwarding observed at the edge.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: `http_version` proof, version banner vs the exact CERT advisory range, replica probe raw frames (`GOAWAY`/no-`GOAWAY`), the parallel-latency trend, baseline-vs-probe. Run the 8-gate — gate hard on "reportable here?": on prod it is OOS, so the only honest output against the target is version-correlation. Severity = demonstrated ceiling (usually blocked-by-control at the CDN/WAF edge / version-evidence only).

**P7 · Write-back**
- record confirmed-on-replica / blocked-by-control (the CDN/WAF edge enforces `GOAWAY`+`ENHANCE_YOUR_CALM`) / version-remediated + evidence ref to this card's `## Live results` and engagement memory; a blocked-by-control note is first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on an operator-stood-up NON-PROD replica only, the clean-context validator replays the bounded probe and observes a deterministic missing-limit signal — the server keeps buffering an unbounded CONTINUATION header-block (no cap, no `GOAWAY`), OR every MadeYouReset server-reset stream still gets a response with no `GOAWAY` while parallel-connection latency trends up at low volume — never an outage. A capped/`GOAWAY` reaction is a true negative. On PROD (DoS out of scope) the only honest output is version-correlation against the CERT advisory, which stays `unreached`/`blocked-by-control`, never `confirmed`.
- **Success shapes:** CONTINUATION flood — one `HEADERS` without `END_HEADERS` + a small, gradually increased count of `CONTINUATION` frames accepted with no header-block limit and no `GOAWAY` (CERT VU#421644) · MadeYouReset — each primitive (`WINDOW_UPDATE` 0-increment→PROTOCOL_ERROR, window>2^31-1→FLOW_CONTROL_ERROR, `PRIORITY` len≠5→FRAME_SIZE_ERROR, self-dependent `PRIORITY`→PROTOCOL_ERROR, `HEADERS`/`DATA` after `END_STREAM`→STREAM_CLOSED) draws a server-sent `RST_STREAM`, the stream still gets a response, no `GOAWAY` (CERT VU#767506). Mitigated = `GOAWAY` (ideally `ENHANCE_YOUR_CALM` 0x0b) or connection close; a small accepted burst without `GOAWAY` is NOT proof.
- **Benign proof (floor):** replica only, single connection, small fixed counts; STOP at the first sign of unbounded buffering / the latency trend line — never scale volume toward exhaustion; a real availability dip is a floor BREACH, not a finding; against the live CDN/WAF edge / production origins run passive version-evidence only.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: ceiling = "missing CONTINUATION/RST_STREAM limit demonstrated at low volume on a replica" — NEVER "outage achieved"; on prod the CDN/WAF edge enforces `GOAWAY`+`ENHANCE_YOUR_CALM` → `blocked-by-control`, and a version/fingerprint match alone is `unreached`. If availability actually degraded, retract (no-destruction gate).
- **Fallback:** clean deterministic oracle (frame-limit reaction: unbounded buffering / reset-still-processed + latency trend vs a `GOAWAY` baseline) — no judge; the finding is the demonstrated missing limit + affected-version correlation, not a projected outage.

**Dedup:** collapse-by-root-cause · key = the missing-limit TYPE (CONTINUATION header-block frame-count/size cap absent [VU#421644] | server-sent `RST_STREAM` rate cap absent [VU#767506]) × front-end product/version — all hosts on that product sharing the absent limit collapse to one finding + the affected-version count (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm h2/h2c; identify front-end product+version (version evidence vs vendor advisories may suffice without attack traffic)
- Bounded CONTINUATION probe: one HEADERS without END_HEADERS then a small fixed number of CONTINUATION frames, increase count gradually (a server waiting for the rest of the header block for a few frames is normal)
- MadeYouReset tool checker mode: opens one connection per primitive, sends N streams, waits for resets; primitive passes if every stream gets a response and no GOAWAY
- Read reaction: GOAWAY (ideally with ENHANCE_YOUR_CALM code 0x0b) or closed connection may indicate enforced limits; a small accepted burst without GOAWAY is NOT proof


## Exploitation
- CONTINUATION Flood: open request, keep sending CONTINUATION frames that never set END_HEADERS -> server HPACK-decodes/buffers an endless header block
- Impact: CPU exhaustion (HPACK decode of Huffman headers even if discarded), OOM (decoded headers appended to list without limit), or crashes (race on connection close mid-header-block)
- MadeYouReset: send valid request (HEADERS+END_STREAM) then a frame illegal for that stream forcing a server stream error; reset stream no longer counts toward SETTINGS_MAX_CONCURRENT_STREAMS while backend keeps processing


## Escalation
- Single connection can exhaust CPU/memory or crash the front-end process
- Correlate checker result with affected-version evidence and controlled performance measurement against an unaffected baseline before reporting


## Bypasses
- MadeYouReset defeats Rapid Reset mitigations that only count client-sent RST_STREAM frames (these resets are server-sent)
- CONTINUATION flood leaves no access-log entry since the request never completes; often a single TCP connection crashes the server
- Rapid Reset controls alone do not establish whether CONTINUATION flood or MadeYouReset are mitigated


## Payloads
```
WINDOW_UPDATE with 0 increment -> PROTOCOL_ERROR
WINDOW_UPDATE growing window above 2^31-1 -> FLOW_CONTROL_ERROR
PRIORITY with length != 5 -> FRAME_SIZE_ERROR
PRIORITY making stream depend on itself -> PROTOCOL_ERROR
HEADERS or DATA after END_STREAM (half-closed remote) -> STREAM_CLOSED
./MadeYouReset -mode=checker -url=https://target -client-type=all -requests=10 -batch-size=1 -verbose
python3 cont_probe.py <host> <port> <frames> [h2c]  (hyperframe + hpack bounded probe)
```


## Tools
- MadeYouReset (github.com/galbarnahum/MadeYouReset)
- hyperframe + hpack (Python probe)
- curl
- smuggler.py / h2csmuggler (related framing abuses)


## Notes
- DoS tests - run only when DoS testing is explicitly in scope, against a non-prod replica, very small volumes
- CERT VU#421644 (CONTINUATION), CERT VU#767506 (MadeYouReset); CERT/CC recommends limiting rate of server-sent RST_STREAM and closing abusive connections with GOAWAY + ENHANCE_YOUR_CALM
- Rapid Reset / CVE-2023-44487 and nginx settings covered on the nginx page, not here


## Related
- nginx.md (http2 rapid reset resilience CVE-2023-44487)
- request-smuggling-in-http-2-downgrades.md
- h2c-smuggling.md
