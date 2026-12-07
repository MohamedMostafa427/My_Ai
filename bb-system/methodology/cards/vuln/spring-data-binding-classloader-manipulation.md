# Spring Data Binding ClassLoader Manipulation (Spring4Shell / CVE-2022-22965)

`network-services-pentesting/pentesting-web/spring-data-binding-classloader-manipulation.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/spring-data-binding-classloader-manipulation.md)

> Spring MVC/WebFlux data binding lets query/form parameters walk the Java object graph via nested property paths into java.lang.Class and the servlet ClassLoader, enabling write-a-webshell RCE on Tomcat-backed deployments.

## Fire when you see (fingerprints)
- Spring MVC/WebFlux app with controller methods taking @ModelAttribute or plain POJO args bound from query string / x-www-form-urlencoded (not pure @RequestBody JSON)
- Spring Framework < 5.3.18 or < 5.2.20
- Running on JDK 9+ (Class.getModule() present) — JDK 8 is not exploitable via this path
- Deployed as a WAR on standalone Tomcat/Payara/Glassfish (Tomcat <=10.0.19/9.0.61/8.5.77); embedded-Tomcat Spring Boot executable JAR (LaunchedURLClassLoader) is NOT exploitable by the public chain
- Forms/search/controller routes that accept dotted param names like account.name


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm fingerprints — Spring MVC/WebFlux binding query/form params to `@ModelAttribute`/POJO (NOT pure `@RequestBody` JSON); routes accepting dotted names like `account.name`; Spring < 5.3.18 / < 5.2.20; JDK 9+ (`Class.getModule()` present); deployed as a WAR on standalone Tomcat/Payara/Glassfish. Point at a form/search/controller route + version banner. *expect:* model-binding route + vulnerable-stack indicators. *→* pass: P1 · fail-hard: JDK 8, embedded-Tomcat Boot fat-JAR (LaunchedURLClassLoader), or pure-JSON binding → public chain not exploitable; still probe reachability but cap the ceiling, note & largely stop.
- [P0.2] controlled target/account; proxy on; baseline each candidate route's normal response — flag any route whose normal response is already 400 (skip it for the oracle).

**P1 · Surface mapping**
- [P1.1] enumerate every form/search/controller route that binds params into an object (dotted param names, `@ModelAttribute`) — one line each; test each via BOTH query string and `x-www-form-urlencoded` body (only model-binding handlers are affected).
- [P1.2] fingerprint Spring + container (Tomcat ≤10.0.19/9.0.61/8.5.77) + JDK (Class.getModule = JDK9+) from banners/errors to set the exploitability ceiling.

**P2 · Detection probes**
- [P2.1] *do:* append `class.module.classLoader.DefaultAssertionStatus=nonsense` (boolean-only ClassLoader prop, invalid value) to a model-binding route via query string. *expect:* HTTP 400 (binder reached ClassLoader, conversion failed). *→* pass: P2.3 · fail: non-400 does NOT prove safe — repeat on every route.
- [P2.2] *do:* send the same probe as an `application/x-www-form-urlencoded` POST body. *expect:* 400. *→* pass: P3 · fail: try remaining routes/encodings.
- [P2.3] *do:* false-positive control — send harmless `aaa=bbb` on the same request. *expect:* NOT 400 (and this route's normal response wasn't already 400). *→* pass: the 400 is attributable to the ClassLoader binding, P3 · fail: baseline-400 route, discard.

**P3 · Confirmation**
- [P3.1] *do:* baseline (`aaa=bbb` → normal) vs one-changed-variable (`class.module.classLoader.DefaultAssertionStatus=nonsense` → 400) on the same route + encoding. *expect:* deterministic normal↔400 flip solely from the ClassLoader property. *→* pass: binder-reaches-ClassLoader confirmed, P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* confirm the JDK9 bypass is live — bind a second `class.module.classLoader.*` sub-property and observe binder traversal (400/behavioral delta), proving the CVE-2010-1622 classLoader/protectionDomain hiding is bypassed. *expect:* traversal beyond `DefaultAssertionStatus`. *floor:* read-only property poke; NO file write.
- [P4.2] *do:* FULL RCE via the AccessLogValve chain (see Payloads). *floor:* ⛔ DESTRUCTIVE/PERSISTENT — rewrites whole-Tomcat logging config and drops a file on disk, and the `class.module.classLoader` param names sit in access logs for forensics. Requires explicit operator approval; controlled target ONLY; use a uniquely-named benign JSP that prints a static marker (no command exec); capture valve config before, RESTORE config + delete the JSP after, record cleanup. Never use this as a detection step. If approval is withheld, STOP at P4.1 and report at the reachability-demonstrated ceiling.

**P5 · Escalation & chaining**
- [P5.1] arbitrary file write → JSP web shell → RCE as the service account (ceiling: RCE). *pivot:* the valve chain landed on a writable web root. Test routes carrying a custom `@InitBinder` `disallowedFields` explicitly — they can stay exposed even after the global `WebDataBinder.setDisallowedFields()` workaround. Related: mass-assignment-cwe-915 (same data-binding root cause) on sibling stacks.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture baseline req/resp (`aaa=bbb` → normal), modified req/resp (ClassLoader prop → 400), the single changed param, route + encoding, and version banners. For the RCE rung (only if operator-approved AND executed): before/after valve config, the benign JSP write + its static-marker response, and cleanup proof. Run the 8-gate; severity = demonstrated ceiling — reachability-confirmed (binder→ClassLoader) is the honest ceiling unless the valve chain was actually, safely demonstrated; never claim RCE from a 400 alone.

**P7 · Write-back**
- record confirmed (reachable / RCE) / refuted (JDK8, embedded-Tomcat fat-JAR, non-model-binding route) / blocked-by-control (workaround or ClassLoader-type drop present) + evidence ref to this card's results and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** the SAFE deterministic signal is a `400` when `class.module.classLoader.DefaultAssertionStatus=nonsense` (a boolean-only ClassLoader property given an invalid value) is bound on a model-binding route — the binder reached the ClassLoader and failed conversion — confirmed against two controls: a harmless `aaa=bbb` on the same request that does NOT 400, and the route's normal response not already being 400. RCE rung (ceiling): a unique-token OOB callback, or a uniquely-named benign JSP printing a STATIC marker (no command exec) served back.
- **Success shapes:** the `400`-flip reproduced via BOTH query string and `application/x-www-form-urlencoded` body (model-binding handlers only — a non-400 is NOT proof of safe; repeat every form/search/controller route); a second `class.module.classLoader.*` sub-property traversing (JDK9 `getModule()` bypass live); RCE marker — a benign static-marker JSP written via the AccessLogValve chain (Linux/Windows web root). JDK 8, embedded-Tomcat fat-JAR (`LaunchedURLClassLoader`), and pure-`@RequestBody` JSON are **true negatives** (public chain not exploitable), not refutations of the probe.
- **Benign proof (floor):** the `400` reachability oracle is the honest stopping point. The AccessLogValve/JSP rung is ⛔ DESTRUCTIVE/PERSISTENT (rewrites whole-Tomcat logging config, drops a file, param names sit in access logs) — operator-fires only, controlled target only, static-marker JSP (no exec), capture valve config before and RESTORE + delete after; never a detection step.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: reachability-confirmed (binder→ClassLoader `400`) is the honest ceiling = High (precondition: unauth, but a vulnerable Spring/Tomcat/JDK9 stack is required); arbitrary-file-write→JSP webshell→RCE as the service account = Critical, only if the chain was actually and safely demonstrated — never claim RCE from a `400` alone.
- **Fallback:** clean deterministic oracle (the `400`-flip + the two negative controls; OOB / static-marker JSP for the RCE rung).

**Dedup:** per-input · key = each model-binding route-template × the ClassLoader-reaching param (both encodings) — a route with a custom `@InitBinder disallowedFields` survives the global workaround and never collapses into a sibling's fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Safe probe: bind a boolean-only ClassLoader property with an invalid value and look for HTTP 400 (binder reached ClassLoader and failed conversion)
- GET /app/endpoint?class.module.classLoader.DefaultAssertionStatus=nonsense -> 400 = reachable
- Also send same probe as application/x-www-form-urlencoded POST body
- Reduce false positives: confirm a harmless param (aaa=bbb) on the same request does NOT also return 400, and skip pages whose normal response is already 400
- Non-400 does not prove safe — only model-binding handlers are affected; repeat on every form/search/controller route via both query string and form body


## Exploitation
- Nested property path: param account.name => getAccount().setName(...); every dot walks one getter deeper
- class. prefix leaves the form object into java.lang.Class (every object has getClass())
- Pre-fix bypass of CVE-2010-1622 block: CachedIntrospectionResults only hid classLoader+protectionDomain; use JDK9 Class.getModule().getClassLoader() => class.module.classLoader.* reaches ClassLoader
- Public Tomcat chain: rewrite AccessLogValve (first pipeline valve) config so the access log becomes a JSP under web root; set directory/prefix/suffix/fileDateFormat for filename and pattern for JSP content sourced from request headers; next request writes the web shell


## Escalation
- Arbitrary file write on disk -> JSP web shell -> RCE in web server context
- Depending on container privilege, RCE can run as the service account


## Bypasses
- JDK9 Class.getModule().getClassLoader() bypasses the CVE-2010-1622 classLoader/protectionDomain hiding
- Controller with its own @InitBinder disallowedFields overrides the global WebDataBinder.setDisallowedFields() workaround, so routes with custom binders stay exposed even after the vendor workaround


## Payloads
```
class.module.classLoader.DefaultAssertionStatus=nonsense
class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp&...first.directory=<web-root>&...first.prefix=<name>&...first.fileDateFormat=&...first.pattern=<log-pattern>
```


## Tools
- ZAP active scan rule Spring4ShellScanRule.java
- Burp Repeater (manual nested-property probing)


## Notes
- Do NOT use the AccessLogValve chain as a detection step — it changes whole-Tomcat logging config and drops an attacker file on disk; the class.module.classLoader param names are trivially visible in access logs for forensics
- Vendor workaround for old versions: WebDataBinder.setDisallowedFields() with class.*, Class.*, *.class.*, *.Class.*
- Fix only allows the name variants of Class and drops any property whose type is ClassLoader or ProtectionDomain


## Related
- mass-assignment-cwe-915
- class-pollution-pythons-prototype-pollution (Python)
- ruby-class-pollution
