# Login Bypass

`pentesting-web/login-bypass/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/login-bypass/README.md)

> Techniques to defeat login/authentication checks: parameter tricks, injection-based auth bypass, execution-after-redirect, client-side-only auth, shared-handler internal-flag trust, and bcrypt 72-byte truncation.

## Fire when you see (fingerprints)
- Login form / login API accepting user & pwd params
- Node.js/Express backend with mysqljs/mysql (object-to-SQL)
- ASP.NET pages: __VIEWSTATE, 'Object moved' redirect body, Response.Redirect(url,false)+CompleteRequest()
- PHP apps using header('Location:') without exit; module= dispatch params
- CWP / Control Web Panel on port 2083; /cgi-mod/index.cgi (Barracuda ESG)
- WebObjects apps: /WebObjects/*.woa, x-webobjects-session-id, XSRF-TOKEN (SolarWinds WHD)
- SPA bundles referencing authRequired, beforeEach, isUserLoggedIn, localStorage token, role/groups/is_active/PluginId/TimeoutStatus
- Long username/email login (>=52 chars) -> bcrypt combined-key truncation (Okta AD/LDAP delega auth)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm the login fingerprint — a PHP/nginx verb-dispatcher taking login / pre-login / staff-admin-login verbs, form-encoded user+pwd, a per-request CSRF token (`<csrf-token>`) fetched from a GET before each POST, an edge-bound session cookie (e.g. PHPSESSID), app-specific session markers · *expect:* the login verb accepts user+pwd and returns an auth-state delta (Set-Cookie / redirect / JSON) · *→* pass: P1 · fail: no auth sink here, stop. Note: ASP.NET `__VIEWSTATE`/`Object moved` EAR, CWP:2083 and WebObjects branches are **absent on a PHP-only estate → N/A** unless a legacy `.asp`/CWP vhost surfaces in the wildcard scope.
- [P0.2] establish two owned accounts (attacker A + victim B); proxy on; operator fires. `$.param` never drops a key (null/''→`key=`), so param-omission probes must be **hand-deleted at the wire** in Repeater, not via the app JS. PHPSESSID dies in ~2–3 min → refresh session + `<csrf-token>` per probe. Capture clean baselines: a correct login and a wrong-password response.

**P1 · Surface mapping**
- [P1.1] Enumerate auth-family verbs at the dispatcher: login, pre-login, a staff/admin-login verb (on a separate staff/admin portal — archive the authorizing scope/ticket as safe-harbor basis first), password-validation, password-reset, email-change; note which take user/pwd/identifier and which gate on session.
- [P1.2] Map Vue-bundle client-side guards: `authRequired` / route `beforeEach` / `isUserLoggedIn` / `localStorage|sessionStorage` token / `role|is_active|groups` flags that unlock UI — client-side-only-auth candidates.
- [P1.3] Map redirect-after-login and any protected handler that emits `header('Location:')` without `exit` — PHP-EAR candidates; note which still render/act after the 302.

**P2 · Detection probes**
- [P2.1] Injection auth-bypass — *trigger:* a verb building a WHERE from user/pwd · *do:* classic auth-bypass strings into user/pwd (SQL `' or 1=1-- -`, XPath `' or '1'='1`, LDAP `*)(&`; card Payloads + sibling cards) · *expect:* authenticated response / post-login redirect / session issued without valid creds · *→* pass: P3 (+route to the matching sibling card) · fail: P2.2. **Floor:** a bypass may log you in *as a real first/admin user* — stop at the "session issued" signal; do **not** browse that account.
- [P2.2] PHP param-shape confusion — *do:* wire-edit `user[]=A&pwd=b`, `user=A&pwd[]=b`, `user[]=A&pwd[]=b`; then Content-Type JSON `{"user":"A","pwd":true}` / nested `{"password":{"password":1}}`; then hand-delete `pwd` entirely · *expect:* auth success / type-confusion delta / 500 vs the wrong-pw baseline · *→* pass: P3 · fail: P2.3. **Floor:** A's own username only.
- [P2.3] PHP EAR — *trigger:* a P1.3 handler that 302s when unauthenticated · *do:* `curl -kisS --max-redirs 0 <handler>`; grep `Location:` / `Content-Length:` / body markers vs a known-clean 302 · *expect:* protected HTML / hidden form fields / action result present in the body **after** the redirect (raw signal: body length ≫ a bare "Object moved"/empty 302) · *→* pass: P3 · fail: P2.4. **Floor:** GET/read only at this rung — do not fire state-changing handlers yet.
- [P2.4] bcrypt 72-byte truncation — *trigger:* a login identifier (email/username) ≥52 **bytes** accepted on a no-MFA path · *do:* (i) benign check — set A's password >72 bytes, log in with only its first 72 bytes; (ii) on a ≥52-byte-identifier account, seed the cache with one correct login then submit a *wrong* password · *expect:* (i) success ⇒ silent truncation; (ii) wrong password accepted for the long identifier · *→* pass: P3 · fail: P2.5. **Floor:** owned accounts only; count bytes not chars.
- [P2.5] Client-side-only auth — *do:* forge the Vue guard's source (`sessionStorage.setItem("userInfo",JSON.stringify({}))`, flip `isUserLoggedIn`), then call the protected API directly · *expect:* UI unlocks **and** the server honors the direct call (not just a cosmetic unlock) · *→* pass: P3 · fail: class absent.

**P3 · Confirmation**
- [P3.1] Deterministic auth-state flip — for whichever P2 angle passed, send baseline (valid creds / clean request) vs the single-changed-variable malicious request back-to-back; *expect:* identical downstream authorized state (same Set-Cookie session class / same protected body) from the malicious one — one variable is the only difference.
- [P3.2] EAR action-replay (only if P2.3 passed) — replay the *exposed form/action* directly rather than rendering untrusted response HTML; *expect:* the action's server-side effect occurs unauthenticated. **Floor:** pick a reversible/benign action; a `200`+`success:"true"` on e.g. a password-change probe is a *probe, not proof* — pair it with one harmless state-changing param to confirm a real write.

**P4 · Exploitation ladder**
- [P4.1] Realize the session — from the confirmed bypass obtain an authenticated session and reach one privileged/authed-only read as proof (stop at one record).
- [P4.2] Privileged action — perform one server-accepted state change the bypass unlocks (an authed-only write) on a controlled account · *expect:* server applies it. **Floor:** controlled accounts only, reversible action, stop at the single proof; no money movement, no other-user data.

**P5 · Escalation & chaining**
- [P5.1] Chain the injection branch to its sibling class — sql-login-bypass / nosql-injection / xpath-injection / ldap-injection (card *Related*); pivot condition: the auth WHERE is injectable → ride to data read within the SQLi floor.
- [P5.2] EAR → config/write → upload — if a protected write/config/upload handler runs post-redirect, chain to file-upload (webshell) / open-redirect (token theft via an alterable post-login destination) per card *Escalation/Related*; pivot condition: a writable handler or attacker-controlled redirect target. **Floor:** OOB/benign-marker proof only; no shell beyond `id`/`whoami`.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture per confirmed angle: clean baseline req/resp, the modified req/resp, the exact single variable changed, before/after auth state, raw HTTP, screenshot + **video PoC** (program prefers video). Run the 8-gate — Reproducible · Deterministic · In-scope · Security-relevant · Evidenced · Non-speculative · Honestly-assessed. Severity = demonstrated ceiling (session issued = auth bypass; + privileged action = higher), never imagined. Rule out confounds: a wrong/empty `<csrf-token>` CSRF error and a 2–3 min PHPSESSID expiry masquerading as a "bypass".

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control + evidence path to this card's `## Live results` (update `status`) and to engagement memory; refutations are first-class (which verb rejected which param-shape, which EAR handlers correctly `exit`). Note any sibling-card route opened.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** baseline (valid creds / clean request) vs the single-changed-variable malicious request produce identical downstream authorized state (same Set-Cookie session class / same protected body / same post-login redirect) from the malicious one, AND a logged-out negative control — the same request with no session / no valid creds — is denied; injection branches additionally satisfy the sibling-class oracle (SQLi timing-or-sentinel per-DBMS, NoSQL `$ne`/`$gt` boolean).
- **Success shapes:** SQLi/NoSQL/XPath/LDAP → session issued / post-login redirect without valid creds (+ the sibling oracle's signal); PHP param-shape (`user[]=`/`pwd[]=`, JSON bool/nested) → auth success or a type-confusion delta vs the wrong-password baseline; Node mysqljs object injection → chained comparison evaluates true (valid username still required); EAR (ASP.NET `Response.Redirect(url,false)`+`CompleteRequest()` / PHP `header('Location:')` sans `exit`) → protected HTML / action result present in the body AFTER the 302 (body length ≫ a bare "Object moved"/empty 302), and the replayed action's server-side effect occurs unauthenticated; whole-URL substring exemption → adding the exempt marker (`index.php`) to a protected endpoint's query flips the auth result; client-side-only SPA → UI unlocks AND the server honours the direct API call (not a cosmetic unlock); bcrypt 72-byte truncation → a wrong password accepted for a long combined-key identifier (seeded cache, no MFA), or the password's first 72 bytes authenticate.
- **Benign proof (floor):** owned accounts only (attacker A + victim B); stop at the "session issued" signal — do NOT browse a real account a bypass logs you into; EAR read rung is GET/read-only, and a `200`+`success:"true"` on a password-change probe is a probe, not proof (pair it with one harmless state-changing param); rule out confounds (wrong/empty `<csrf-token>` CSRF error, 2–3 min PHPSESSID expiry); operator-fires.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — full auth bypass / pre-auth takeover of another principal (a session issued as another/privileged principal without valid creds); a bypass that only yields your own session or a probe-level signal bands down per demonstrated reach.
- **Fallback:** injection branches → the sibling class's clean deterministic oracle; the auth-state flip itself is deterministic (identical authorized state + denied logged-out control); EAR / logic / client-side branches with no clean oracle → LLM-judge on raw PoC+response only, flagged judge-confirmed, grounded in the per-role access map + threat model (three-way verdict).

**Dedup:** mixed · key = per-input (host + route-template of each auth verb/handler + the single changed variable), each its own fix, for injection / param-shape / EAR-per-handler; collapse-by-root-cause (whole app → one finding + count) for a systemic shared-handler internal-flag or client-side-only-auth defect (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Omit params / send only 1; access restricted pages directly; read HTML comments
- Change Content-Type to JSON, send booleans; try JSON body with GET request
- PHP comparison: user[]=a&pwd=b, user=a&pwd[]=b, user[]=a&pwd[]=b
- Node object parsing: password[password]=1 or {"password":{"password":1}}
- EAR check: curl -kisS --max-redirs 0 target.aspx; grep Location/__VIEWSTATE/'Object moved'/Content-Length vs normal redirect
- PHP EAR: request module that runs file-scope include despite 302
- Whole-URL substring exemption: add exempt filename (index.php) in query of protected endpoint
- bcrypt truncation: login once with correct pw to seed cache, then wrong pw with long identifier via cached/fallback path


## Exploitation
- SQL / NoSQL / XPath / LDAP injection authentication bypass
- Node mysqljs object injection producing chained comparison evaluating true (need valid username)
- Execution After Redirect (CWE-698) in ASP.NET and PHP: protected handler runs despite 30x
- Whole-URL substring login exemption (strpos on raw URL incl query string)
- Failed password-change action that still runs later module dispatch (Barracuda ESG)
- Stateful component selection via /ajax/ query whitelist bypass (SolarWinds WHD -> LoginPref)
- Client-controlled internal-call flag skips credential check in shared API handler (AhsayCBS)
- Client-side-only SPA auth: forge storage/JSON/response fields, call API directly
- bcrypt 72-byte truncation of combined userId+username+password cache key -> any password matches


## Escalation
- EAR -> config access -> writable IIS webroot -> upload shell.aspx (archive extraction restores extension)
- EAR config write + privileged loopback API -> RCE
- Component-route bypass -> AjaxProxy -> Java JSON-RPC deserialization
- Password-change probe + backup-upload handler -> config write -> Perl backtick command injection
- SPA auth bypass -> unlock UI / privileged write actions server accepts


## Bypasses
- JSON content-type + boolean values; GET-with-JSON-body when POST rejected
- Array/object params to confuse PHP/Node comparison
- Do not follow redirects (--max-redirs 0) to observe protected body after 302
- sandbox="allow-forms allow-scripts" without allow-top-navigation defeats frame-busting (ref clickjacking)
- stringifyObjects:true mitigates mysqljs - absence indicates vuln


## Payloads
```
user[]=a&pwd=b
password[password]=1 / {"password":{"password":1}}
XPath: ' or '1'='1 , ' or 1]%00 , 'or contains(name,'adm') or'
LDAP: * , *)(& , *))%00 , admin)(!(&(|
curl -ski --max-redirs 0 'https://target:2083/<acct>/index.php?module=phpini_editor&acc=addlabelphpiniadv' --data-urlencode 'hfilename=x ; id > /tmp/cwp-proof ; echo'
/helpdesk/WebObjects/Helpdesk.woa/wo/test.wo/<wosid>/1.0?badparam=/ajax/&wopage=LoginPref
POST /cgi-mod/index.cgi user=admin&new_password=one&retype_password=two
sessionStorage.setItem("userInfo", JSON.stringify({}))
```


## Tools
- HTLogin (github.com/akinerkisa/HTLogin)
- Cewl (dictionary gen)
- Burp Suite
- curl --max-redirs 0 / --path-as-is
- watchTowr ShareFile CVE-2026-2699 detector


## Notes
- CVEs referenced: ShareFile CVE-2026-2699/2701, NetAlertX CVE-2024-46506, SolarWinds WHD CVE-2025-40551, AhsayCBS CVE-2026-105133/105134, Barracuda ESG CVE-2026-116606/111560
- autocomplete disabling valid value is 'off' not 'false'; use current-password/new-password/one-time-code
- Okta advisory: username >=52 chars + populated cache + no MFA = any-password auth


## Related
- sql-login-bypass.md
- nosql-injection.md
- xpath-injection.md
- ldap-injection.md
- open-redirect.md
- file-upload/README.md (zip/tar auto-decompress)
- iis-internet-information-services.md (writable webroot)
- web-api-pentesting.md
- hacking-with-cookies (session puzzling)
- proxmox-ve.md

