# Java JSF ViewState Deserialization

`pentesting-web/deserialization/java-jsf-viewstate-.faces-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-jsf-viewstate-.faces-deserialization.md)

> A JSF application that stores view state client-side in javax.faces.ViewState without effective integrity protection lets an attacker submit a malicious serialized object graph that reaches classpath gadget classes and executes code during server-side deserialization.

## Fire when you see (fingerprints)
- Hidden form field named `javax.faces.ViewState` in HTML responses
- ViewState value that base64-decodes to a Java serialized object (magic bytes `rO0` / `\xac\xed`)
- `.faces`, `.xhtml`, `.jsf`, or `.jsp` URL extensions / Faces Servlet mappings
- `faces.ViewState` or `com.sun.faces`/MyFaces artifacts (Mojarra, Apache MyFaces)
- `javax.faces` or `jakarta.faces` references, JSF-specific error pages/stack traces
- Client-side state saving configured (STATE_SAVING_METHOD=client)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* point at a concrete fingerprint — hidden field `javax.faces.ViewState` in an HTML response; `.faces`/`.xhtml`/`.jsf`/`.jsp` mappings or a Faces Servlet; `com.sun.faces` (Mojarra) / Apache MyFaces artifacts; `javax.faces`/`jakarta.faces` refs or JSF stack traces · *expect:* a form carrying `javax.faces.ViewState` · *→* pass: P1 · fail: not JSF — stop.
- [P0.2] controlled session (ViewState is session-bound — use your own); proxy on; baseline-capture a full form POST including the ViewState value.

**P1 · Surface mapping**
- [P1.1] enumerate every form/endpoint emitting `javax.faces.ViewState`; note extension and whether the POST echoes a fresh ViewState.
- [P1.2] determine implementation (Mojarra `com.sun.faces` vs Apache MyFaces) and state-saving mode (`STATE_SAVING_METHOD` client vs server) from markers/behaviour — client-side saving is the exploitable precondition.

**P2 · Detection probes**
- [P2.1] *trigger:* a ViewState value · *do:* base64-decode it · *expect:* a raw Java serialized stream (starts `rO0AB` / `\xac\xed`) = client-side state saving WITHOUT encryption = directly exploitable surface · *→* pass: P3 (unprotected path) · fail: P2.2.
- [P2.2] *trigger:* ViewState decodes to opaque/non-serialized bytes · *do:* assess protection — entropy/length/MAC suffix, and whether a single flipped byte is rejected · *expect:* protected (signed/encrypted) ViewState = needs key recovery · *→* P2.3.
- [P2.3] *do:* hunt exposed config for the MAC/encryption key — `web.xml`, `faces-config.xml`, leaked secret keys, source/backup disclosure · *expect:* recoverable key material (the Arkham/HTB scenario) · *→* pass: P3 (forge path) · fail: protected + no key = likely not exploitable, stop.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — submit a baseline valid ViewState vs a minimally-mutated serialized ViewState (benign/truncated object graph) · *expect:* server deserializes the client-supplied state (distinct deserialization error / behaviour vs a clean integrity-rejection response) = client state is trusted · *→* pass: P4 · floor: benign object first, no gadget yet.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* unprotected client state (P2.1) · *do:* set `javax.faces.ViewState` = base64 of a ysoserial URLDNS/benign probe first (OAST hostname), then a classpath-appropriate gadget object (see Payloads) · *expect:* URLDNS OAST callback = server-side deserialization of your graph; gadget then reaches a classpath chain · *→* pass: P4.3.
- [P4.2] *trigger:* protected-but-key-recovered (P2.3) · *do:* reproduce a cryptographically-valid (signed/encrypted) ViewState carrying the payload using the recovered key · *expect:* forged ViewState accepted (no integrity rejection) and deserialized · *→* pass: P4.3.
- [P4.3] *do:* OPERATOR-FIRES — one benign RCE proof (ysoserial chain, command `nslookup <uniq>.oast` / `id`→OAST) · *expect:* OAST callback = demonstrated RCE on the JSF server (Critical) · *→* pass: P5 · floor: operator approval; benign non-destructive command; one proof then STOP.

**P5 · Escalation & chaining**
- [P5.1] ceiling: RCE on the JSF server, gated by implementation + state-saving mode + crypto + available classpath gadgets; honest-severity = the benign proof landed, not the imagined worst case.
- [P5.2] chain: fingerprint the classpath through the SAME ViewState sink with GadgetProbe (Related: java-dns-deserialization-and-gadgetprobe) BEFORE firing a full chain — pick a viable gadget, avoid blind-fire. Pivot: P4.1 URLDNS callback confirms the sink deserializes.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline ViewState, modified ViewState, the changed variable (decoded diff), integrity accept/reject before vs after, OAST callback log, exposed-config evidence on the key-recovery path, raw req/resp, screenshot/HAR; run the 8-gate; severity = demonstrated ceiling — URLDNS-callback-only = *deserialization-proven*, RCE only if P4.3 landed; name the disclosure source if the key-recovery path was used.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (encrypted+MAC with no recoverable key, server-side state saving) + evidence ref to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** server-side deserialization of the client-supplied ViewState, proven out-of-band. Unprotected path — set `javax.faces.ViewState` to the base64 of a ysoserial `URLDNS` object carrying a unique OAST hostname → DNS callback = the server deserialized your graph (not merely echoed it). Key-recovered path — a cryptographically-valid (signed/encrypted, recovered-key) ViewState carrying the URLDNS object is ACCEPTED (no integrity rejection) AND the callback fires, versus a clean integrity-reject baseline. Blind still confirmed.
- **Success shapes:** ViewState base64-decodes to a raw Java serialized stream (`rO0AB`/`\xac\xed`) = client state-saving without encryption (directly exploitable); per-impl — Mojarra `com.sun.faces` vs Apache MyFaces; `STATE_SAVING_METHOD=client` is the precondition; integrity accept-vs-reject diff on the forge path; URLDNS DNS callback (deserialization proven); per-gadget-lib OOB + per-OS exec output once a chain fires. Protected+MAC/encrypted with NO recoverable key = blocked-by-control, not a negative.
- **Benign proof (floor):** URLDNS/benign object first (side-effect-free) before any gadget; the key-recovery path uses only exposed config you were authorized to read — name the disclosure source; command gadget chains ONLY with operator approval — one benign `id`/OOB token then STOP.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — RCE on the JSF server as its identity; gated by implementation + state-saving mode + crypto + available classpath gadgets (recorded as precondition, never folded into the band). URLDNS-only = deserialization-proven (High reachability); `unreached` for exec until a gadget fires.
- **Fallback:** clean deterministic oracle (URLDNS OAST callback; integrity accept/reject diff on the forge path).

**Dedup:** per-input · key = each form/endpoint emitting `javax.faces.ViewState` (host + route-template) whose client state is deserialized is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Locate the `javax.faces.ViewState` parameter in forms and inspect its value
- Base64-decode the ViewState; a raw Java serialized stream (starts with `rO0AB`) indicates client-side state saving without encryption
- Determine JSF implementation (Mojarra vs MyFaces) and its state-saving / crypto configuration
- Check whether the ViewState is cryptographically protected (signed/encrypted) or accepted unauthenticated
- Hunt for exposed configuration material (web.xml, faces-config, secret keys) that reveals the MAC/encryption key used to protect ViewState


## Exploitation
- Craft a malicious serialized Java object graph targeting gadget classes present on the server classpath
- Submit the crafted object as the javax.faces.ViewState value so it is deserialized server-side, reaching a gadget chain -> RCE
- Where ViewState is protected but the signing/encryption key is recoverable from exposed config, reproduce a validly-protected ViewState carrying the gadget payload (the Arkham/HTB scenario)


## Escalation
- Deserialization gadget chain -> remote code execution on the JSF server
- RCE severity gated by JSF implementation, state-saving mode, crypto protection, and available classpath gadgets


## Bypasses
- Recover the ViewState MAC/encryption key from exposed configuration material to forge a cryptographically-valid (signed/encrypted) ViewState, defeating integrity protection


## Payloads
```
javax.faces.ViewState=<base64 of ysoserial-generated serialized gadget object>
```


## Tools
- ysoserial (generate Java deserialization gadget payloads)


## Notes
- Exploitability is conditional: depends on JSF implementation, state-saving configuration (client vs server), presence/absence of crypto protection, and gadgets on the classpath
- Reference [1]: alphabot.com 'Misconfigured JSF ViewStates can lead to severe RCE vulnerabilities' - affected configs and mitigations
- Reference [2]: 0xRick Arkham HackTheBox writeup - practical case where exposed config let a protected ViewState be reproduced


## Related
- pentesting-web/deserialization (Java deserialization / ysoserial gadget chains)
