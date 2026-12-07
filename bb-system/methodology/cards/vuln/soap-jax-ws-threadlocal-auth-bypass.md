# SOAP/JAX-WS ThreadLocal Authentication Bypass

`pentesting-web/soap-jax-ws-threadlocal-auth-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/soap-jax-ws-threadlocal-auth-bypass.md)

> Middleware that caches the authenticated Subject/Principal in a static ThreadLocal and only refreshes it when a proprietary SOAP header is present lets header-less requests inherit a prior privileged identity on a recycled worker thread.

## Fire when you see (fingerprints)
- SOAP/JAX-WS endpoints on WebLogic / JBoss / GlassFish (worker-thread recycling app servers)
- Proprietary/custom SOAP auth header (e.g. mySubjectHeader) rather than standard WS-Security
- Endpoints that block ?wsdl but still accept POSTed SOAP bodies
- EAR/WAR/EJB artifacts with handler chains (e.g. LoginHandlerChain.xml), @WebService annotations
- Handler code storing identity in a static ThreadLocal (e.g. SubjectHolder.setSubject())
- HID ActivID/IASP 8.6–8.7 (HID-PSA-2025-002); paths like /ac-iasp-backend-jaxws/UserManager, /aiconsole, /ssp


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the fingerprints — SOAP/JAX-WS on WebLogic/JBoss/GlassFish (thread-recycling), a proprietary SOAP auth header (e.g. `mySubjectHeader`) rather than WS-Security, endpoints that reject `?wsdl` but accept POSTed SOAP, a handler storing identity in a static ThreadLocal (`SubjectHolder.setSubject()`); HID ActivID/IASP 8.6–8.7 paths `/ac-iasp-backend-jaxws/UserManager`, `/aiconsole`, `/ssp` · *expect:* a JAX-WS endpoint + custom-header auth on a recycling server · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] controlled target (ideally lab/grey-box) + two controlled identities (one that can legitimately authenticate to prime threads, one unauth attacker); proxy on; baseline the normal response codes.

**P1 · Surface mapping**
- [P1.1] enumerate reverse-proxy/routing rules for hidden SOAP trees that reject `?wsdl` but accept POSTs. One line per endpoint.
- [P1.2] if EAR/WAR/EJB available: `unzip *.ear`, inspect `application.xml`/`web.xml`/`@WebService`/handler chains (`LoginHandlerChain.xml`) → recover handler class, SOAP header QName, backing EJB names; import recovered WSDL with Burp Wsdler for baseline envelopes.
- [P1.3] in handler source, locate the ThreadLocal keeper (`SubjectHolder.setSubject()`) that is never cleared on a missing/malformed header.

**P2 · Detection probes**
- [P2.1] *trigger:* a privileged SOAP op identified · *do:* send a valid request WITH the proprietary header · *expect:* learn the normal 200 shape and the invalid-token error · *→* pass: P2.2.
- [P2.2] *trigger:* same op · *do:* resend the identical well-formed SOAP body OMITTING the header, namespaces intact so the handler exits cleanly (see Payloads) · *expect:* mostly an auth error, but an occasional privileged 200 = stale Subject reuse · *→* pass: P3 · fail: no reuse observed.

**P3 · Confirmation**
- [P3.1] *trigger:* grey-box/controlled instance · *do:* attach JDWP (or JFR/BTrace) and watch `SubjectHolder.getSubject()` before/after a header-less call · *expect:* a header-less request observed executing with a prior admin `Subject` (not null, not its own) · *→* pass: P4.
- [P3.2] *trigger:* black-box · *do:* prime auth context (controlled admin logs into `/aiconsole` or spam `/ssp`), then send the header-less READ op with bounded Keep-Alive parallelism · *expect:* a header-less call returns data only an authenticated Subject should see · *→* pass: P4. *floor:* flood/high-parallelism is DoS-adjacent — keep volume bounded on the controlled target and STOP at the first inheritance proof; never sustain against production.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* inheritance confirmed · *do:* header-less READ — `findUserIds`/`getUsers` (see Payloads) · *expect:* user data returned to an unauth caller = auth bypass (read) · *→* pass: P4.2. *floor:* stop at ONE record; if it is third-party PII, one redacted record proves it, STOP.
- [P4.2] *trigger:* read proven, operator approval obtained, controlled/lab instance · *do:* ONE write — `createUser` (and/or `importCredential`) for a clearly-marked throwaway identity · *expect:* rogue user created = privileged action · *→* pass: P5. *floor:* DESTRUCTIVE/persistence — operator-fires only, controlled instance only, create one test user then remove it; never on production.

**P5 · Escalation & chaining**
- [P5.1] *trigger:* createUser/importCredential works · *do:* name the ceiling — unauth → inherited admin Subject → rogue administrator → full appliance/identity-system compromise (HID in-field PoC: `getUsers` → `createUser`+`importCredential`) · *expect:* demonstrated admin takeover on the controlled instance · *floor:* stop at the single proof; do not pivot into connected identity systems.
- [P5.2] *trigger:* this is an auth-bypass primitive · *do:* chain the inherited Subject to the broader web methodology (Related `pentesting-web/README.md`) for other EJB-backed JAX-WS ops it unlocks · pivot: additional privileged operations reachable with the stale Subject.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: with-header baseline + header-less modified request, the single changed variable (header present/absent), before/after privileged responses, JDWP/JFR Subject dump, raw req/resp + HAR; run the 8-gate. Severity = demonstrated ceiling (header-less read of protected data < demonstrated admin-create on a controlled instance). Note the probabilistic nature (thread reuse) and report the observed hit condition.

**P7 · Write-back**
- record confirmed / refuted (threads cleared properly / patched) / blocked-by-control with the evidence path to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator sends a well-formed SOAP body **omitting** the proprietary auth header and observes it execute with a prior privileged `Subject` — grey-box: JDWP/JFR/BTrace shows `SubjectHolder.getSubject()` returning a non-null admin Subject (not the caller's own) on the header-less call; black-box: the unauthenticated header-less call returns data / performs an action only an authenticated Subject should reach. Diffed against three controls: the with-header baseline (normal authorized shape), a **cold/unprimed-thread** header-less call that is DENIED (proves stale-Subject reuse, not a universally-open endpoint), and a logged-out control.
- **Success shapes:** header-less READ returns privileged data (`findUserIds`/`getUsers`) after priming (`/ssp`/`/aiconsole` admin traffic) with bounded Keep-Alive parallelism; the JDWP Subject dump showing inheritance directly; write rung (operator-fired, controlled instance) — unauthenticated `createUser`/`importCredential` succeeds. Probabilistic (worker-thread reuse): record the observed hit condition, not a single lucky response.
- **Benign proof (floor):** stop at ONE header-less privileged READ (one record; third-party PII → one redacted record, STOP); the write rung is DESTRUCTIVE/persistence — operator-fires only, controlled/lab instance only, create one clearly-marked throwaway identity then remove it; never on production.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: header-less (unauth) read of another principal's protected data = High; demonstrated unauth admin-create / credential-import on a controlled instance = Critical. Precondition recorded separately: no auth, but worker-thread priming/recycling is the prerequisite.
- **Fallback:** clean deterministic oracle (JDWP Subject dump, or privileged-response-to-unauth diffed against the cold-thread + logged-out controls); the "no role should reach this unauthenticated" judgment grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict.

**Dedup:** collapse-by-root-cause · key = the handler's uncleared `ThreadLocal` keeper (`SubjectHolder`) × the set of EJB-backed JAX-WS operations it exposes — one handler fix (clear on missing/malformed header) collapses all affected ops to one finding + a count (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Enumerate reverse-proxy/routing rules for hidden SOAP trees that reject ?wsdl but accept POSTs
- Unpack EAR/WAR/EJB (unzip *.ear); inspect application.xml, web.xml, @WebService annotations, handler chains for the handler class, SOAP header QName, backing EJB names
- Brute-force ServiceName?wsdl paths or import recovered WSDL with Burp Wsdler to generate baseline envelopes
- Review handler sources for ThreadLocal keepers (SubjectHolder.setSubject()) never cleared when the auth header is missing/malformed
- Validate by attaching JDWP debugger (or JFR/BTrace) to watch SubjectHolder.getSubject() contents before/after each call and confirm a header-less request inherited a prior admin Subject


## Exploitation
- Send a valid request WITH the proprietary header to learn normal response codes and invalid-token errors
- Resend the same well-formed SOAP body OMITTING the header, respecting required namespaces so the handler exits cleanly
- Loop the header-less request; when it lands on a thread that previously executed a privileged action, the reused Subject unlocks protected operations (user/credential managers)
- Prime many threads with authenticated context first (spam /ssp, or log into /aiconsole as admin in another tab), then flood header-less SOAP bodies with high parallelism + Keep-Alive to maximize thread-reuse probability


## Escalation
- Unauthenticated → inherited admin Subject → createUser + importCredential to plant a rogue administrator (HID in-field PoC: getUsers to leak, then createUser/importCredential)
- Full appliance/identity-system compromise via credential managers


## Payloads
```
POST /ac-iasp-backend-jaxws/UserManager with <soapenv:Header/> (empty) and <jax:findUserIds><arg0></arg0><arg1>spl*</arg1></jax:findUserIds> body — no auth header
```


## Tools
- Burp Suite Wsdler
- JDWP (-agentlib:jdwp=transport=dt_socket,server=y,address=5005,suspend=n)
- JFR
- BTrace


## Notes
- Root cause: handler only calls SubjectHolder.setSubject() when custom header present; never clears on absent/malformed header, so previous request's context survives on the pooled thread
- Reliability depends on worker-thread reuse — concurrency and connection keep-alive increase hit rate
- 2025 real-world instance: Synacktiv HID ActivID/IASP, advisory HID-PSA-2025-002


## Related
- network-services-pentesting/pentesting-web/README.md (80,443 web methodology)

