# Java Servlet-Filter Memory Shells

`network-services-pentesting/pentesting-web/java-servlet-filter-memory-shells.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/java-servlet-filter-memory-shells.md)

> A post-exploitation technique: register an attacker-controlled Servlet Filter in-memory so its doFilter inspects a chosen header and serves shell traffic, with no JSP/WAR dropped to disk.

## Fire when you see (fingerprints)
- Java web app running in Tomcat or Jetty servlet container
- Existing code-load/registration primitive already achieved (filter is NOT initial access)
- Jetty/Tomcat filter chain present (javax.servlet.Filter on Tomcat<=9, jakarta.servlet.Filter on Tomcat>=10)
- PaperCut MF (CVE-2026-82078 / CVE-2026-81578) reported context
- Requests triggering behaviour based on a specific/magic HTTP header value rather than a URL path
- Fileless web shell with no JSP/WAR artifact on disk


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.
>
> NOTE: this is a post-exploitation *persistence/execution* technique, NOT initial access — it rides an already-confirmed code-load primitive (e.g. a deserialization RCE from a sibling card). On a live third-party host it is reference-only; actual registration is demonstrated on a controlled/own instance for the report's impact narrative.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a prior code-load/registration primitive already exists on THIS target (e.g. a confirmed Java-deser RCE) AND identify the servlet container · *expect:* a working load primitive + container known (`javax.servlet.Filter` on Tomcat≤9 / older Jetty; `jakarta.servlet.Filter` on Tomcat≥10) · *→* pass: P1 · fail: no primitive = this is persistence not access — stop and go land the primitive first.
- [P0.2] use a controlled/own test instance for any actual filter registration; proxy on; baseline the current filter-chain behaviour · floor: NEVER register a persistent shell on a live third-party host — that is a backdoor, outside the floor; there it is reference-only.

**P1 · Surface mapping**
- [P1.1] identify the container filter-chain API namespace (javax vs jakarta) and whether the load primitive reaches filter-registration APIs — package access for `MethodHandles.lookup().defineClass` in the target package, since a wrong-namespace or wrong-package class won't implement the expected interface.

**P2 · Detection probes**
- [P2.1] *trigger:* suspicion of an EXISTING in-memory shell · *do:* enumerate registered filters — look for one at the START of the chain the app did not ship with, behaviour keyed on a magic HTTP header value (not a URL path), and an in-memory class with no matching on-disk `.class`/`.jsp` · *expect:* an anomalous head-of-chain filter / header-triggered behaviour = existing memory shell · *→* this is a compromise indicator — flag to the program per policy, do not interact beyond confirming.
- [P2.2] *trigger:* own confirmed RCE on the controlled instance · *do:* test whether `MethodHandles.lookup().defineClass(bytes)` + `Class.forName(name)` can define AND initialize a trivial no-op class in the lookup's package · *expect:* class defines and its static initializer runs (defineClass alone does NOT initialize) = loading primitive viable for a filter stage · *→* pass: P3 · floor: trivial no-op class, controlled instance only.

**P3 · Confirmation**
- [P3.1] *do:* on the controlled instance, register a benign filter at chain head whose `doFilter` returns a fixed marker ONLY when the chosen magic header is present, else `chain.doFilter` passes through · *expect:* request WITH the magic header → marker response; request WITHOUT → normal app response = the in-memory filter demonstrably intercepts before later filters/resources · *→* pass: P4 · floor: benign marker only, controlled instance.

**P4 · Exploitation ladder**
- [P4.1] *do:* stage the two-step load exactly as the PaperCut case — first-stage filter assembles the second class from numbered `.bin` chunks → `defineClass(bytes)` → `Class.forName()` runs the static initializer; then delete loader + chunks · *expect:* the second stage stays live in memory after loader/chunk deletion = fileless, forensic-resistant persistence demonstrated · *→* pass: P5 · floor: controlled instance ONLY — this is the impact demo for the report, never an action on a third-party host.

**P5 · Escalation & chaining**
- [P5.1] chain: this card is the persistence/impact tail of an RCE finding — Related: Java deserialization RCE as the loading primitive (DNS/GadgetProbe, Hessian/AMF, or JSF ViewState cards), and PaperCut MF CVE-2026-82078 / CVE-2026-81578 as the reference context. Pivot condition: a confirmed RCE primitive from one of those cards. Report severity derives from the RCE primitive; the memory shell demonstrates fileless persistent post-exploitation impact — do not double-count it as a separate access bug.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture (ALL from the controlled instance): filter-chain enumeration before, the registered-filter behaviour (magic-header req → marker vs normal req → passthrough), proof the in-memory stage survives loader/`.bin` deletion, container + API namespace, raw req/resp, screenshot; run the 8-gate; severity = demonstrated ceiling of the UNDERLYING primitive (RCE) with memory-shell persistence as impact narrative — the filter alone is not an access finding, do not inflate.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (wrong-namespace class won't implement the interface; no package access for the lookup = blocked) + evidence ref to this card's `## Live results` and engagement memory. A foreign shell found in P2.1 is an incident — flag per program policy, first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** CONTROLLED/OWN INSTANCE ONLY — this is a post-exploitation persistence tail, not initial access. Register a benign Filter at the chain head whose `doFilter` returns a fixed marker ONLY when the chosen magic header is present, else `chain.doFilter` passes through → request WITH the magic header = marker response, request WITHOUT = normal app response (the deterministic intercept signal); plus the fileless proof — the second stage loaded via `MethodHandles.lookup().defineClass(bytes)` + `Class.forName()` (static initializer runs; `defineClass` alone does not initialize) stays live after the loader + numbered `.bin` chunks are deleted. It rides an already-confirmed code-load/RCE primitive from a sibling card.
- **Success shapes:** magic-header→marker vs no-header→passthrough; the in-memory stage surviving loader/`.bin` deletion; per-namespace load — `javax.servlet.Filter` (Tomcat ≤9 / older Jetty) vs `jakarta.servlet.Filter` (Tomcat ≥10); `defineClass` requires the lookup's package + package access + JVM-compatible bytecode (wrong namespace/package = blocked-by-control). A FOREIGN head-of-chain filter the app did not ship (header-keyed, in-memory class with no on-disk `.class`/`.jsp`) = a compromise indicator → incident, flag per program policy, do not interact beyond confirming — never our finding.
- **Benign proof (floor):** controlled/own instance ONLY — NEVER register a persistent shell on a live third-party host (that is a backdoor, outside the floor; there it is reference-only); benign fixed marker only (no shell handling); a trivial no-op class for the load-primitive check.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: derives from the UNDERLYING code-load/RCE primitive (Critical when that primitive is RCE) — the memory shell demonstrates fileless, forensic-resistant persistence as impact narrative; the filter alone is NOT an access finding, do not inflate or double-count.
- **Fallback:** clean deterministic oracle on the controlled instance (magic-header marker vs passthrough + survival-after-deletion).

**Dedup:** collapse-by-root-cause · key = folds into the underlying code-load/RCE finding it rides (host + the loading-primitive finding) — reported once with that primitive, never as a standalone persistence finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Look for a filter registered at the START of the filter chain that it did not ship with
- Behaviour keyed on a chosen request header seen before later filters/app resources run
- Loaded in-memory class with no corresponding on-disk .class/.jsp (loader + .bin chunks may already be deleted)


## Exploitation
- Requires an existing way to load/register attacker code in the running app; the filter itself is persistence/execution, not a bypass
- doFilter inspects a chosen header; matching requests get shell handling, others pass down the chain via chain.doFilter
- Place the filter before other filters so it sees requests before later filters and app resources
- Register at the start of a Jetty (or Tomcat) filter chain — as the in-memory second stage did in the PaperCut case


## Escalation
- Staged class loading: first-stage filter assembles a second class from numbered .bin chunks
- Pass assembled bytes to MethodHandles.lookup().defineClass(bytes)
- Call Class.forName() to initialize the defined class and run its static initializer (defineClass alone does NOT initialize)
- Deleting loader + chunks after init does not remove the already-loaded in-memory stage (forensic-resistant persistence)


## Bypasses
- Fileless: no JSP/WAR on disk to find
- Cleans up loader and .bin chunks post-init while the live in-memory stage survives


## Payloads
```
MethodHandles.lookup().defineClass(bytes) then Class.forName(name) to trigger static initializer
```


## Tools
- MethodHandles.Lookup.defineClass
- Class.forName


## Notes
- defined class must be in the lookup class's package; lookup must have package access; bytecode must match the running JVM
- Servlet API namespace must match container: Tomcat<=9 / older Jetty = javax.servlet.Filter; Tomcat>=10 = jakarta.servlet.Filter; wrong-namespace class will not implement the expected interface unless converted
- Not an initial-access bypass — depends on a prior code-load primitive


## Related
- JSP/WAR web shells
- Java deserialization RCE (as the loading primitive)
- PaperCut MF CVE-2026-82078 / CVE-2026-81578
