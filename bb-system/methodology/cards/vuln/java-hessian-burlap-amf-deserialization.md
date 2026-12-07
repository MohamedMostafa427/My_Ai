# Java Hessian, Burlap & AMF Deserialization

`pentesting-web/deserialization/java-hessian-burlap-amf-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-hessian-burlap-amf-deserialization.md)

> Non-native Java object formats (Hessian/Burlap binary+XML RPC, AMF Flash/Flex remoting) rebuild attacker object graphs from the POST body without readObject(), letting marshalsec gadget chains reach JNDI/JRMP and RCE.

## Fire when you see (fingerprints)
- Content-Type: application/x-hessian request/response
- 500 error with com.caucho.hessian stack frames
- Error string: 'HessianServiceExporter only supports POST requests' (non-POST to exporter)
- Error: "Expected 'H'/'C' (Hessian 2.0) or 'c' (Hessian 1.0) in hessian input"
- Spring Remoting HessianServiceExporter / HessianServiceExporter endpoints
- Caucho Resin, TomEE/OpenEJB, Alibaba Citrus servers
- AMF: Content-Type: application/x-amf POST
- BlazeDS AMF channel URL /{context.root}/messagebroker/amf
- ColdFusion AMF gateway /flex2gateway/amf
- Service/channel URLs embedded in .swf, desktop/mobile clients, JS, Spring config
- GraniteDS, Flamingo, WebORB, Red5, Adobe ColdFusion (AMF stacks)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* point at a concrete fingerprint — `Content-Type: application/x-hessian` or `application/x-amf`; 500 with `com.caucho.hessian` frames; `HessianServiceExporter only supports POST requests`; BlazeDS `/{context.root}/messagebroker/amf` or ColdFusion `/flex2gateway/amf`; service/channel URLs in `.swf`/JS/Spring config · *expect:* ≥1 Hessian/Burlap/AMF endpoint · *→* pass: P1 · fail: stop (native `rO0` blob → DNS/GadgetProbe card).
- [P0.2] controlled session if the endpoint is authed (your own accounts); proxy on; stand up attacker-controlled `marshalsec.jndi.LDAPRefServer` + JRMP listener + OAST host; baseline a benign call.

**P1 · Surface mapping**
- [P1.1] Hessian/Burlap: locate Spring `HessianServiceExporter`, Caucho Resin servlets, TomEE/OpenEJB, Alibaba Citrus endpoints; note `application/x-hessian`.
- [P1.2] AMF: locate BlazeDS `/messagebroker/amf`, ColdFusion `/flex2gateway/amf`, GraniteDS/Flamingo/WebORB/Red5 endpoints; extract the configurable channel URLs from `.swf`/desktop/mobile clients and JS.
- [P1.3] fingerprint version band: BlazeDS <4.7.3 (pre-`ClassDeserializationValidator` allowlist, XML-deser still enabled) is the interesting target; 4.7.3+ is likely blocked-by-control.

**P2 · Detection probes**
- [P2.1] *trigger:* suspected Spring Hessian exporter · *do:* send a non-POST (GET) to the endpoint · *expect:* `HessianServiceExporter only supports POST requests` = Hessian exporter confirmed · *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* POST `application/x-hessian` with a body NOT starting with `H`/`C`/`c` · *expect:* 500 naming `com.caucho.hessian` + `Expected 'H'/'C' (Hessian 2.0) or 'c' (Hessian 1.0) in hessian input` = Hessian endpoint confirmed · *→* pass: P3.
- [P2.3] *trigger:* suspected AMF channel · *do:* POST a harmless `CommandMessage` operation `5` (CLIENT_PING_OPERATION), `Content-Type: application/x-amf` (see Payloads) · *expect:* a valid AMF acknowledge (vs a browser GET, which is not processed / only redirects if `redirect-url` is set) = live AMF channel · *→* pass: P3.
- [P2.4] *do:* OOB confirm — send a marshalsec object whose `UnicastRef`/JNDI points at your LDAP/DNS host (or URLDNS-over-JRMP), redirector serving a benign reference · *expect:* inbound LDAP/DNS/JRMP connection = a gadget actually ran / `ObjectInputStream` reached, WITHOUT running commands · *→* pass: P3 · floor: OOB-only at this rung, no command exec.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — baseline (benign ping / valid Hessian call) vs one-changed-variable (same call carrying the marshalsec object with JNDI→your `LDAPRefServer`) · *expect:* the gadget variant produces an inbound LDAP/JRMP hit the benign baseline does not · *→* pass: P4 · floor: redirector answers with a benign reference first, not an RCE class.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* confirmed Hessian/Burlap · *do:* marshalsec `Hessian`/`Burlap` marshaller, object placed as a Hessian call arg via `Hessian2Output.call` (2.0 call starts `C`), gadget from the card's list (`SpringPartiallyComparableAdvisorHolder`, `SpringAbstractBeanFactoryPointcutAdvisor`, `Rome`, `XBean`, `Resin`) · *expect:* JNDI lookup to your `LDAPRefServer` · *→* pass: P4.3.
- [P4.2] *trigger:* confirmed AMF · *do:* marshalsec `BlazeDSAMF3`/`BlazeDSAMFX` with `UnicastRef`→your JRMP listener (gadgets: `UnicastRef` JDK-only, `C3P0WrapperConnPool`, `SpringPropertyPathFactory`; NOT `JdbcRowSetImpl` — RowSet handled specially); ColdFusion: ColdFusionPwn wraps a ysoserial chain into an AMF packet POSTed to `/flex2gateway/amf` (CVE-2017-3066) · *expect:* JRMP connection to your listener · *→* pass: P4.3.
- [P4.3] *do:* OPERATOR-FIRES — JRMP/LDAP redirector answers with one benign-command ysoserial chain (`nslookup <uniq>.oast` / `id`→OAST) · *expect:* OAST callback = demonstrated RCE (Critical) · *→* pass: P5 · floor: operator approval; benign non-destructive command; one proof then STOP; RCE is JDK+local-gadget dependent — don't brute chains destructively.

**P5 · Escalation & chaining**
- [P5.1] chain: AMFX XML variant → XXE (Related: xxe-xee-xml-external-entity) — pivot if the endpoint parses AMFX; one benign file-read proof then stop.
- [P5.2] chain: the JNDI lookup → remote class-load / Log4Shell-style RCE (Related: jndi-java-naming…log4shell); URLDNS-over-JRMP ties back to the DNS/GadgetProbe card as the no-exec OOB oracle. Pivot: inbound JNDI/JRMP confirmed in P3/P4.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline vs gadget request, the changed body, inbound LDAP/JRMP/DNS log with timestamp + unique marker, redirector logs, P4.3 benign-command callback, raw req/resp, HAR/screenshot; run the 8-gate; severity = demonstrated ceiling — OOB-callback-only = *unsafe-unmarshalling-proven*, RCE only if P4.3 benign exec landed.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (BlazeDS ≥4.7.3 allowlist, non-vulnerable version, JNDI/JRMP egress block) + evidence ref to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** an inbound OOB connection from the target proves unsafe unmarshalling WITHOUT running commands — baseline = a benign call (valid Hessian call / AMF `CommandMessage` op `5` ping) yields no inbound; the one changed variable — the SAME call carrying a marshalsec object whose `UnicastRef`/JNDI points at your `marshalsec.jndi.LDAPRefServer` / JRMP listener (redirector serving a benign reference first) — produces an inbound LDAP/JRMP/DNS hit the baseline did not = a gadget ran / `ObjectInputStream` was reached. URLDNS-over-JRMP is the no-exec variant. Blind still confirmed.
- **Success shapes:** endpoint confirm — Spring Hessian non-POST → `HessianServiceExporter only supports POST requests`; a body not starting `H`/`C`/`c` → 500 `com.caucho.hessian` + `Expected 'H'/'C' (Hessian 2.0) or 'c' (Hessian 1.0) in hessian input`; live AMF channel → a valid AMF acknowledge to op `5`. Per-format gadget OOB — Hessian/Burlap (`SpringPartiallyComparableAdvisorHolder`, `SpringAbstractBeanFactoryPointcutAdvisor`, `Rome`, `XBean`, `Resin`); BlazeDS AMF (`UnicastRef` JDK-only, `C3P0WrapperConnPool`, `SpringPropertyPathFactory` — NOT `JdbcRowSetImpl`); AMFX→XXE variant; ColdFusion ColdFusionPwn (CVE-2017-3066). inbound LDAP/JRMP/DNS = unsafe-unmarshalling proven; per-OS exec output once a chain lands. BlazeDS ≥4.7.3 allowlist / XML-deser-disabled = blocked-by-control, not a negative for older siblings.
- **Benign proof (floor):** OOB-only at the confirm rung — the redirector serves a benign reference / URLDNS, no command exec; command gadget chains ONLY with operator approval — one benign `id`/OOB token then STOP; RCE is JDK+local-gadget dependent, never brute chains destructively (DoS).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — RCE on the unmarshalling host via JNDI→remote-class-load / JRMP→`ObjectInputStream`. inbound-OOB-only = unsafe-unmarshalling-proven (High reachability); `unreached` for exec until a benign command callback lands.
- **Fallback:** clean deterministic oracle (inbound LDAP/JRMP/DNS OOB callback, absent on the benign baseline).

**Dedup:** per-input · key = each Hessian/Burlap/AMF endpoint (host + route-template + format: hessian/burlap/amf3/amfx) that unmarshals a request body is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Spring Hessian exporter answers non-POST with 'HessianServiceExporter only supports POST requests'
- Send body not starting with H/C/c → 500 naming com.caucho.hessian = Hessian endpoint confirmed
- AMF: a non-AMF browser GET is not processed (only redirects if redirect-url configured)
- Send harmless CommandMessage operation 5 (CLIENT_PING_OPERATION) to probe AMF channel
- Extract service/channel URLs from .swf clients (channel URLs are configurable)
- OOB confirmation: incoming LDAP/DNS connection proves a gadget ran; URLDNS over JRMP confirms ObjectInputStream without running commands


## Exploitation
- Hessian/Burlap: nested properties unmarshalled with arbitrary types (Serializable check only on marshal, not unmarshal); objects built via sun.misc.Unsafe so gadgets fire via hashCode()/equals() during map rebuild
- Generate payload with marshalsec Hessian or Burlap marshaller, run marshalsec.jndi.LDAPRefServer on attacker host, place object as Hessian call argument via Hessian2Output.call(method,args) (Hessian 2.0 call starts with 'C')
- AMF three bug classes (Code White VU#307983): (1) XXE parsing AMFX XML variant; (2) bean-style creation — any class with public default ctor instantiated and public setters called with attacker values; (3) escalation to Java serialization via Externalizable — sun.rmi.server.UnicastRef opens JRMP to attacker whose reply is read with ObjectInputStream → ysoserial chains apply
- ColdFusion: Code White ColdFusionPwn wraps a ysoserial chain into an AMF packet POSTed to /flex2gateway/amf (CVE-2017-3066)
- Other BlazeDS: marshalsec BlazeDSAMF3 / BlazeDSAMFX marshaller with UnicastRef pointing at attacker JRMP listener


## Escalation
- JNDI lookup → remote class load → RCE (JDK & local-gadget dependent; see JNDI exploitation constraints)
- JRMP listener answers UnicastRef connection with a ysoserial chain → full RCE


## Bypasses
- Hessian/Burlap bypass Serializable restriction because the interface check runs only at marshalling time
- AMF Externalizable path escalates a restricted bean-creation format back into full native ObjectInputStream deserialization


## Payloads
```
Hessian/Burlap gadgets: SpringPartiallyComparableAdvisorHolder, SpringAbstractBeanFactoryPointcutAdvisor, Rome, XBean, Resin
BlazeDS gadgets: UnicastRef (JDK only), C3P0WrapperConnPool, SpringPropertyPathFactory (JdbcRowSetImpl does NOT work — RowSet handled specially)
AMF probe: CommandMessage operation 5 (CLIENT_PING_OPERATION)
```


## Tools
- marshalsec (Hessian, Burlap, BlazeDSAMF3, BlazeDSAMFX marshallers + marshalsec.jndi.LDAPRefServer)
- ysoserial
- Code White ColdFusionPwn
- JRMP listener


## Notes
- BlazeDS 4.7.3+ enables ClassDeserializationValidator allowlist and disables XML deserialization by default — target older versions
- Whether JNDI/JRMP turns into RCE depends on JDK version and available local gadgets


## Related
- JNDI injection / Log4Shell (jndi-java-naming-and-directory-interface-and-log4shell.md)
- XXE (xxe-xee-xml-external-entity.md)
- Java DNS deserialization / URLDNS GadgetProbe
- ysoserial native Java deserialization
