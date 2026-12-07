# Java Deserialization via ObjectInputStream.readObject

`pentesting-web/deserialization/basic-java-deserialization-objectinputstream-readobject.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/basic-java-deserialization-objectinputstream-readobject.md)

> Native Java deserialization where ObjectInputStream.readObject reconstructs an attacker-controlled object graph and implicitly invokes readObject/readResolve/validateObject/readExternal, reaching gadget chains (Commons-Collections, Spring, Groovy, Rome, SnakeYAML) for RCE.

## Fire when you see (fingerprints)
- Endpoints/components accepting serialized Java object graphs (.ser blobs, base64 beginning rO0AB / hex aced0005)
- Classes implementing java.io.Serializable/Externalizable with a private readObject() that calls other methods
- Broker/queue consumers deserializing headers (Spring-Kafka with checkDeserExWhen* flags)
- Clients deserializing server responses (Aerospike Java client)
- RestrictedObjectInputStream / weak allow-list filters (pac4j-core)
- Vulnerable gadget libraries on classpath: Commons-Collections, Spring, Groovy, Rome, SnakeYAML


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.
> FLOOR for this class: RCE is the ceiling but confirm it with a side-effect-free OOB probe (URLDNS) then a benign beacon / one read-only command — never destructive payloads, persistence, lateral movement, or exfil beyond a proof token. Operator fires.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a stream reaching `ObjectInputStream.readObject` with attacker-influenced bytes — serialized blobs (base64 `rO0AB`, hex `aced0005`, `.ser`), `Content-Type: application/x-java-serialized-object`, broker/queue consumers deserializing headers, clients deserializing server responses, or a weak allow-list filter (`RestrictedObjectInputStream`) · *expect:* one such sink on-target (include 'trusted' components injecting bytes, not only user uploads) · *→* pass: P1 · fail: no readObject reachable → class not present, stop.
- [P0.2] controlled session; proxy on; stand up a DNS listener you own; baseline the candidate request carrying the serialized blob (or the trusted-component path that injects the bytes).

**P1 · Surface mapping**
- [P1.1] Direct sinks — params/bodies/cookies/headers carrying `rO0AB`/`aced0005`/`.ser` that reach `readObject`.
- [P1.2] Trust-boundary sinks — broker/queue consumers deserializing headers (Spring-Kafka `checkDeserExWhen*`), clients deserializing server responses (Aerospike), weak allow-list filters (pac4j-core `RestrictedObjectInputStream`). Note vulnerable gadget libs on classpath (Commons-Collections/Spring/Groovy/Rome/SnakeYAML).

**P2 · Detection probes**
- [P2.1] *trigger:* a candidate serialized sink (P1.x) · *do:* send a ysoserial `URLDNS` payload carrying a unique subdomain on your DNS listener (see Payloads) · *expect:* a DNS lookup arrives at your listener = bytes reached `ObjectInputStream.readObject` (deserialization happens), independent of any gadget lib · *→* pass: P3 · fail: no lookup → sink not reached, next probe. Floor: URLDNS is side-effect-free — always the first probe.
- [P2.2] *trigger:* URLDNS fired (P2.1) · *do:* run GadgetInspector against target jars if obtainable, else try library-specific ysoserial chains (CommonsCollections/Spring/Groovy/Rome/SnakeYAML) with a benign OOB command; optionally a JRMP probe · *expect:* an OOB callback from a specific chain = that gadget is on the classpath and reachable · *→* pass: P3 · fail: all chains silent, next probe.

**P3 · Confirmation**
- [P3.1] *do:* the deterministic OOB-exec confirm — send the winning gadget chain whose command is a benign callback to your listener (unique token), baselined against a truncated/garbage blob · *expect:* an OOB hit on the gadget payload ONLY = a deserialization-time callback (`readObject`/`readResolve`/`validateObject`/`readExternal`) invoked attacker code (RCE-capable) · *→* pass: P4. Floor: benign beacon only; operator fires; no shell/file-write/persistence.

**P4 · Exploitation ladder**
- [P4.1] *do:* single benign-command proof — one read-only command (`id`/`hostname`) exfil'd over the same OOB channel · *expect:* command output / callback proving code-exec on the deserializing JVM as the app identity · STOP. Floor: one read-only command, no persistence/lateral/exfil beyond the proof token.

**P5 · Escalation & chaining**
- [P5.1] name ceiling + chains — pivot to JNDI/LDAP/RMI sinks with marshalsec when the gadget leads there (ref `java-dns-deserialization-and-gadgetprobe.md`); trust-boundary pivot: poison a broker topic / server response so a consumer/client reaches `readObject` (CVE-2023-34040 Spring-Kafka, CVE-2023-36480 Aerospike); chain to the .NET-deserialization sibling card on a mixed stack. Ceiling = demonstrated RCE on the deserializing JVM; claim no more than you proved. Floor: marshalsec/JNDI exploitation server = benign-beacon/study only unless lab-authorized.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline (garbage blob → no callback) vs the URLDNS/gadget payload (callback with unique token), the raw request, the DNS/HTTP listener log, timestamp correlation, the exact ysoserial command + gadget name, screenshot/HAR. Run the 8-gate — URLDNS proves reachability (not yet impact); raise severity only to demonstrated exec. Honest-severity = demonstrated exec identity. Root cause: unfiltered `readObject` + gadget lib on classpath.

**P7 · Write-back**
- record confirmed (sink + gadget + OOB proof) / refuted (URLDNS silent = unreachable; JEP 290 filter/allow-list blocks the chain) / blocked-by-control (`jdk.serialFilter` maxbytes/maxdepth/allow-list limits) with evidence ref to card results + memory. A URLDNS-silent sink is a first-class refutation.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** two-stage OOB — (1) a `URLDNS` payload with a unique subdomain produces a DNS lookup at the operator listener = bytes reached `ObjectInputStream.readObject` (reachability, gadget-independent); (2) a gadget-chain payload whose command is a unique-token callback produces an OOB hit on the gadget ONLY (absent on a truncated/garbage blob) = deserialization-time code exec. Blind still confirmed.
- **Success shapes:** URLDNS DNS callback (reachability); per-gadget-lib OOB — Commons-Collections / Spring / Groovy / Rome / SnakeYAML — plus JRMP and marshalsec JNDI/LDAP/RMI pivots; trust-boundary sinks confirm identically (Spring-Kafka header CVE-2023-34040, Aerospike client-response CVE-2023-36480, pac4j `RestrictedObjectInputStream`). Per-OS exec output: Linux `uid=`/`gid=`/`hostname`, Windows `whoami`/`NT AUTHORITY`.
- **Benign proof (floor):** URLDNS first (side-effect-free) for reachability; one gadget OOB token for exec; then at most one read-only command (`id`/`hostname`). No shell, no file-write, no persistence/lateral/exfil beyond the token.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — RCE on the deserializing JVM as the app identity. A URLDNS-only hit is reachability, not impact: `unreached` for exec until a gadget fires.
- **Fallback:** clean deterministic oracle (OOB callback).

**Dedup:** per-input · key = each stream/sink reaching `readObject` (host + route-template + param/header/topic) is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Identify any stream reaching ObjectInputStream.readObject with attacker-influenced bytes (not only user uploads - also 'trusted' components injecting bytes)
- Use ysoserial URLDNS/JRMP probes for low-noise reachability (DNS callback) before full gadget research
- Use GadgetInspector against target jars to find application-specific gadget chains
- Java 17 jdk.Deserialization Flight Recorder event shows where ObjectInputStream is used and whether filters apply
- Review readObject for anti-patterns: overridable/interface method calls, reflection/class-loading/JNDI/expression eval, iterating attacker collections (triggers hashCode/equals/comparators/transformers), ObjectInputValidation callbacks


## Exploitation
- Supply a serialized object graph whose deserialization-time callbacks (readObject/readResolve/validateObject/readExternal) invoke attacker-controlled code
- Only one reachable gadget needed; chain through library classes to Runtime.exec / JNDI lookup / reflection
- Classic PoC: Person.readObject() calls pet.eat() where Dog.eat() runs Runtime.getRuntime().exec("calc")
- Pivot to JNDI/LDAP/RMI sinks with marshalsec when gadget leads there


## Escalation
- Deserialization callback -> arbitrary code execution (RCE) on the deserializing JVM
- Trust-boundary pivot: compromise a 'trusted' broker topic / server response so a consumer/client reaches readObject (CVE-2023-34040 Spring-Kafka, CVE-2023-36480 Aerospike)


## Bypasses
- 'Restricted' ObjectInputStream allow-lists often still broad enough for gadgets (CVE-2023-25581 pac4j-core RestrictedObjectInputStream)
- private readObject() only controls dispatch semantics - it does NOT make deserialization safe
- No-arg constructor of first non-serializable superclass still runs; records use canonical constructor


## Payloads
```
private void readObject(ObjectInputStream stream){ pet=(Animal)stream.readObject(); pet.eat(); }  // pet.eat() -> Runtime.getRuntime().exec("calc")
ysoserial CommonsCollections / Spring / Groovy / Rome / SnakeYAML gadget chains
-Djdk.serialFilter="com.example.dto.*;java.base/*;maxdepth=5;maxrefs=1000;maxbytes=16384;!*"  (defensive)
```


## Tools
- ysoserial (gadget validation, URLDNS/RCE probes)
- marshalsec (JNDI/LDAP/RMI sink pivots)
- GadgetInspector (application-specific gadget discovery from target jars)
- jdk.Deserialization JFR event (Java 17+)


## Notes
- Implicitly-invoked methods during deserialization: readObject (private), readResolve, validateObject (ObjectInputValidation), readExternal (Externalizable); constructors/field initializers of serializable classes NOT run
- Dangerous trust boundary is often not 'user uploads blob' but a trusted component injecting bytes into a stream reaching readObject
- Mitigations: JEP 290 serialization filtering with allow-list+limits, per-stream ObjectInputFilter, JEP 415 context-specific filter factories, keep readObject boring (only defaultReadObject+invariant checks), remove native serialization entirely
- Aerospike fix removed Java serialization support rather than filtering it


## Related
- pentesting-web/deserialization/java-dns-deserialization-and-gadgetprobe.md
- ysoserial gadget chains
