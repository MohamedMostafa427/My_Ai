# CommonsCollections1 Java Transformer Gadget Chain (Runtime.exec / Thread.sleep)

`pentesting-web/deserialization/java-transformers-to-rutime-exec-payload.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-transformers-to-rutime-exec-payload.md)

> Explains how the Apache Commons Collections ChainedTransformer + LazyMap gadget turns a Java deserialization sink into arbitrary Runtime.exec() RCE (or a Thread.sleep time-delay oracle).

## Fire when you see (fingerprints)
- Java app accepting serialized objects (base64 blobs beginning rO0AB / 0xAC 0xED 0x00 0x05)
- Apache Commons Collections 3.1 on the classpath (commons-collections jar)
- ViewState, RMI, JMX, JNDI, HTTP body/cookie carrying Java serialized data
- InvokerTransformer / ConstantTransformer / LazyMap / ChainedTransformer / AnnotationInvocationHandler classes present


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a Java serialized-object entry point — a param/cookie/body/ViewState field that round-trips a blob starting `rO0AB` (base64) or raw `AC ED 00 05` · *expect:* the field accepts/echoes a serialized Java object · *→* pass: P0.2 · fail: no Java deser sink here, stop. This is a WEAPONIZATION card — it rides a deserialization sink found elsewhere, not a standalone discovery surface.
- [P0.2] evidence Apache Commons Collections 3.1 on the classpath (error/stack leak naming `InvokerTransformer`/`LazyMap`/`ChainedTransformer`, dependency fingerprint, or the behavioral confirm in P2); proxy on; controlled account; baseline the deser request.

**P1 · Surface mapping**
- [P1.1] enumerate every serialized-data sink shape on target: JSF ViewState, RMI/JMX/JNDI registries, HTTP body/cookie/header carrying `rO0`/`0xACED`. One line per distinct sink.

**P2 · Detection probes**
- [P2.1] *do:* send the **Thread.sleep(7000L)** CC1 variant (ConstantTransformer(Thread.class) → getMethod `sleep` → invoke `7000L` — see Payloads) · *expect:* response latency jumps ~7s over baseline · *→* pass: P3 · fail: no delay ⇒ CC1 gadget absent/patched; try an alternate Commons gadget (deadcode.me) or the next sink. Floor: ONE low-volume request — a 7s sleep is a blind oracle, NOT a DoS; never loop or scale it.
- [P2.2] *do:* if timing is noisy, send a CC1 variant whose command is a DNS/OOB canary (`nslookup <interactsh>`) · *expect:* OOB callback confirms the code-path without relying on latency · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* baseline (benign blob / sleep 0) vs sleep-`7000L`, repeat 2-3x at low volume · *expect:* the ~7s delta appears ONLY on the sleep payload, consistently — proves the ChainedTransformer chain executes controlled code · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* swap `Thread.sleep` for a benign OOB command via ysoserial CommonsCollections1 (`curl`/`nslookup <canary>`) · *expect:* OOB callback = `Runtime.exec` as the service account confirmed · *→* pass: P4.2. Floor: operator-fires; benign command only; one callback, stop.
- [P4.2] *do:* single benign local proof (`id`/`hostname`/`whoami`), recovered via a readable sink if output is blind · *expect:* the service-account identity in output · *→* RCE demonstrated. Floor: no destructive command, no persistence, single proof then stop.

**P5 · Escalation & chaining**
- [P5.1] name the service account (`whoami`) and map blast radius by observation only. This gadget is the INNER payload for other sinks — pivot: it weaponizes the JNDI/LDAP serialized-object route (`trustSerialData=true` + CC on classpath) and the SignedObject inner-gadget slot. Reference Related (Java deserialization, ysoserial gadget chains) and the sibling JNDI/Log4Shell card.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline-vs-sleep latency table (the one changed variable = sleep on/off), OOB callback log, benign-command output, raw req/resp, the exact ysoserial command used; screenshot/HAR. Run 8-gate. Severity = **RCE (service account)** once a benign command lands; if only the timing oracle fired, cap at **blind-deserialization confirmed**. Honest ceiling only.

**P7 · Write-back**
- record confirmed (RCE / timing-only) / refuted (no delay, gadget absent) / blocked-by-control (JEP 290 / ObjectInputFilter rejected the chain) + evidence ref to this card's results and engagement memory; refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays a benign baseline blob vs the CC1 gadget on the SAME deser sink. Confirm order: (1) a repeatable ~7s latency delta from the `Thread.sleep(7000L)` CC1 variant (ConstantTransformer(`Thread.class`)→`getMethod` `sleep`→`invoke` `null,7000L`), present ONLY on the sleep payload and absent on baseline, ≥2–3 reps — proves the `ChainedTransformer` chain executes controlled code; (2) for exec, a unique-token OOB callback from the target egress fired by a CC1 `Runtime.exec` gadget, OR benign read-only command output. In-band output is not required — blind sinks confirm via the sleep delta or the OOB hit.
- **Success shapes:** timing = the dose-responsive sleep delta (vary `7000L` to re-confirm it is the gadget, not jitter); OOB = `nslookup`/`curl <unique>.<oob>` as the exec command → DNS/HTTP callback; per-OS command output — Linux `uid=`/`gid=` (from `id`), `hostname`; Windows `whoami`→`DOMAIN\user`, `NT AUTHORITY\…`, and the raw page's own `calc.exe`-class Windows exec context. If CC1 is absent/patched but the delta/OOB fires via an alternate Commons gadget (deadcode.me CC2–CC7) that is still a confirm, not a negative; a JEP 290 / `ObjectInputFilter` rejection of the chain = blocked-by-control, not refuted for the sink.
- **Benign proof (floor):** ONE low-volume `Thread.sleep(7000L)` request — a blind oracle, never looped or scaled (no DoS); then one benign OOB token or one read-only command (`id`/`whoami`/`hostname`). Operator-fired for the exec rung; single proof, then stop — no destructive command, no shell, no persistence.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — RCE as the service account once an OOB callback or per-OS command output lands; if only the sleep timing oracle fired, cap at **blind-deserialization confirmed** (exec `unreached` until a command/OOB lands). This is a weaponization payload — severity is owned by the host sink it rides, never by the gadget.
- **Fallback:** clean deterministic oracle (sleep timing delta + unique-token OOB callback / per-OS command output).

**Dedup:** per-input · key = each deserialization sink this gadget is fired at (host + route-template + the serialized-blob carrier: ViewState / RMI-JMX-JNDI registry / body / cookie / header) — the gadget is the inner payload, the sink is the finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send the Thread.sleep variant (ConstantTransformer(Thread.class)->getMethod sleep->invoke 7000L) and measure response delay to confirm a blind/vulnerable endpoint
- Identify serialized Java object entry points (magic bytes AC ED 00 05 / base64 rO0)


## Exploitation
- Build a ChainedTransformer array of transformers: (1) ConstantTransformer(Runtime.class), (2) InvokerTransformer getMethod->getRuntime, (3) InvokerTransformer invoke(null) to obtain Runtime instance, (4) InvokerTransformer exec(command)
- Decorate a HashMap with LazyMap.decorate(map, chainedTransformer); the factory stores the chain
- Trigger with lazyMap.get('anything') -> LazyMap.get calls factory.transform -> walks each transformer feeding output to next, equivalent to ((Runtime)Runtime.class.getMethod("getRuntime").invoke(null)).exec(cmd)
- ysoserial CommonsCollections1 wraps the decorated map in AnnotationInvocationHandler so deserialization itself reaches the map and fires the chain


## Escalation
- Swap exec command for arbitrary OS command -> full RCE as the service account
- Use Thread.sleep gadget as a safe blind confirmation before weaponizing


## Payloads
```
String[] command = {"calc.exe"}; ConstantTransformer(Runtime.class) + InvokerTransformer(getMethod/getRuntime) + InvokerTransformer(invoke) + InvokerTransformer(exec,command) -> ChainedTransformer -> LazyMap.decorate -> get()
Thread.sleep variant: ConstantTransformer(Thread.class) + InvokerTransformer(getMethod,sleep,Long.TYPE) + InvokerTransformer(invoke,null,7000L)
```


## Tools
- ysoserial (frohoff) - CommonsCollections1 payload generator


## Notes
- The gadget code alone only builds the chain; the real deserialization trigger is AnnotationInvocationHandler in ysoserial
- More blind-deserialization Commons gadgets at deadcode.me blog (2016)


## Related
- Java deserialization
- ysoserial gadget chains
