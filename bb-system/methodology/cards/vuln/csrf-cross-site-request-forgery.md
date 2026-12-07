# Cross-Site Request Forgery (CSRF) and bypasses

`pentesting-web/csrf-cross-site-request-forgery.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/csrf-cross-site-request-forgery.md)

> Force a victim's authenticated browser to issue state-changing requests, and defeat weak token/SameSite/Origin defences including modern client-side CSRF (CSPT2CSRF) and browser-to-localhost abuse.

## Fire when you see (fingerprints)
- State-changing POST/GET actions (change email/password, role, settings) with no per-session unpredictable token
- CSRF token absent, empty-accepted (csrf=), reused from a global pool, or duplicated in a cookie (double-submit)
- Session cookies without SameSite, or SameSite=Lax relying on GET not being state-changing
- Method-override support: _method param, X-HTTP-Method / X-HTTP-Method-Override / X-Method-Override headers (Laravel/Symfony/Express)
- Endpoint reads params from $_REQUEST (accepts both GET and POST)
- SPA frontends building fetch()/XHR paths from URL params/fragments/postMessage/localStorage/uploaded JSON
- Local HTTP APIs bound to 127.0.0.1/localhost/0.0.0.0 (desktop agents, updaters, dev servers, wallets)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* pick one state-changer (account email-change, password-change, social-login/OAuth link/unlink, coupon/gift-card/wallet redeem) and inspect it in Burp — the session `Set-Cookie` `SameSite` attr (e.g. the session cookie / `PHPSESSID`), the form's hidden `_token`/`csrf` field, and whether the handler reads `$_REQUEST` · *expect:* token absent / empty-accepted / global-pool / double-submit-cookie, OR session cookie `SameSite` unset-or-Lax · *→* pass: P1 · fail: every state-change carries a session-bound token + `SameSite=Strict` + exact-Origin check → only CSPT2CSRF/localhost angles remain, else stop.
- [P0.2] establish controlled attacker A + victim B accounts on the target; proxy on; `Copy as fetch` a clean baseline of each candidate request; record cookie names + SameSite from `Set-Cookie`.

**P1 · Surface mapping**
- [P1.1] Account state-changers on `auth.`/account settings — email-change, password-change (step-up present?), social-login/OAuth account-link/unlink (is `state` present + validated?). ATO sinks.
- [P1.2] Payment-adjacent + stored sinks — coupon/gift-card/wallet redeem, affiliate payout config (the affiliate/referral param), review/rich-text post (stored-CSRF via `<img src=GET-endpoint>`).
- [P1.3] SPA fetch/XHR paths on the app's SPA/Nuxt frontends built from URL/fragment/postMessage/localStorage (CSPT2CSRF candidates); method-override reachability (`_method`, `X-HTTP-Method-Override` — PHP/Symfony).

**P2 · Detection probes**
- [P2.1] *do:* token matrix — (a) delete the token param entirely, (b) send `csrf=` empty, (c) swap A's token onto B's request (global pool), (d) if double-submit, change body token but keep cookie · *expect:* 200 + state change on any variant · *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* replay the POST action as GET with token omitted (`$_REQUEST`), then as POST with `_method=PUT/DELETE` / `X-HTTP-Method-Override` · *expect:* handler executes without a valid token · *→* pass: P3 · fail: P2.3.
- [P2.3] *do:* Origin/Referer + SameSite tests — send bad/absent Origin; try regex-evasion hosts (`example.com.mal.net`, `mal.net?x=example.com`); for SameSite-unset, fire a top-level cross-site POST within 2 min of login (Lax-allowing-unsafe) · *expect:* request accepted cross-site · *→* pass: P3 · fail: P2.4.
- [P2.4] *do:* instrument fetch/XHR (eval-villain); grep JS for `../`/`%2e%2e`/encoded slashes where an attacker-controlled path feeds a GET→POST sink · *expect:* a path param steers a second authed request · *→* pass: P3 (CSPT2CSRF) · fail: class not present on this surface.

**P3 · Confirmation**
- [P3.1] *do:* host a cross-origin auto-submit PoC (Burp "Generate CSRF PoC"), load it in B's logged-in browser, operator-fires once · *expect:* the exact side effect lands in B's account (email changed / coupon applied) with no token — baseline-blocked vs PoC-succeeds is the proof · *→* pass: P4.
- [P3.2] *do:* (CSPT2CSRF) baseline path vs one-changed `../`-traversal path, same session · *expect:* only the mutated path reaches the second POST/PUT/DELETE sink · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] email-change CSRF on B → request password reset to the new address → ATO. *expect:* B's login email flips from the forged cross-site request. floor: stop at the email-changed proof on your OWN victim B; never touch a real user.
- [P4.2] stored-CSRF — persist `<img src=…/GET-state-change>` in a review; view as B. *expect:* B's browser fires the state change on render. floor: target your own second account only.

**P5 · Escalation & chaining**
- [P5.1] social-login/OAuth account-link CSRF (missing/rebindable `state`) → victim's account links to the attacker's OAuth identity; or login-CSRF forces B into attacker's account → authed **stored XSS** steals session (Related: xss-cross-site-scripting). Pivot: link/unlink or login succeeds cross-site. floor: the card's fetch-token login brute-force variant is automated abuse — out of bounds here.
- [P5.2] CSPT2CSRF GET→POST → privileged action (promote/role) or wallet/payout change (Related: client-side-path-traversal, cors-bypass). floor: payment/payout rungs stop at the config-change proof — never move money; the localhost-agent rung is N/A unless a target desktop app/updater binds 127.0.0.1.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture per finding: baseline request (blocked / with-token) + the cross-site PoC HTML + the changed variable (token removed / Origin cross-site) + before/after account state of B + raw req/resp + screenshot/HAR of the side effect. Run the 8-gate (cross-session reproducible? token truly session-unbound? real impact?). Severity = demonstrated ceiling (email-change ATO = High/Crit; logout/newsletter CSRF = Low).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "`SameSite=Strict` + session-bound token killed classic CSRF; CSPT2CSRF live on /xhr") + evidence ref to this card's `## Live results` and engagement memory; refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator loads the cross-origin PoC in victim B's authenticated browser and observes the exact state change land in B's account (before/after diff: email flipped, coupon applied, role changed) from a request carrying NO valid session-bound token. Two controls are mandatory: the IDENTICAL action WITH a valid session-bound token / exact-Origin check is DENIED (baseline), and a LOGGED-OUT replay of the same request is DENIED (proves ambient credentials actioned it, not an open endpoint). For CSPT2CSRF the signal is the mutated `../` path reaching a DIFFERENT second authed POST/PUT/DELETE sink vs the byte-identical benign path.
- **Success shapes:** classic form/img/XHR state-change (token absent / empty `csrf=` / global-pool / double-submit not session-bound); POST→GET via `$_REQUEST` with token omitted; method-override (`_method` / `X-HTTP-Method-Override`) reaching a non-POST handler; HEAD routed through the GET handler; SameSite-unset Lax-allowing-unsafe top-level POST within the ~2-min window; same-site sibling-origin request carrying `SameSite=Strict`; client-side-redirect same-site gadget; CSPT2CSRF GET→POST and upload-gadget JSON (`{"aaa":"WEBP","_id":"../../../../admin/users/promote"}`); login-CSRF. A session-bound token OR exact-Origin check that blocks every variant is a true negative.
- **Benign proof (floor):** operator-controlled victim B only; stop at the one state-changed proof (email changed / coupon applied) — never touch a real user; payment/payout rungs stop at the config-change, never move money; the localhost-agent rung is `unreached` unless an in-scope binary binds `127.0.0.1`.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: logout/newsletter CSRF = Low; a state-changing action = Medium; email/password-change → ATO or a privileged CSPT2CSRF action = High/Critical — demonstrated ceiling only.
- **Fallback:** clean deterministic oracle (before/after B-state + with-token baseline + logged-out negative control); where the forced action's authorization is role-nuanced (CSPT2CSRF → privileged verb), a judge grounded in the per-role access map + threat model (three-way verdict).

**Dedup:** mixed · key = a systemic missing CSRF defense (no session-bound token / `SameSite` app-wide → one framework-level fix, collapse-by-root-cause + count of affected state-changers) vs a per-endpoint token-validation flaw or CSPT2CSRF path-building sink (each its own fix → per-input) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Capture request in Burp, inspect CSRF protections; use browser 'Copy as fetch' to review
- Blind CSRF: observe side effects via a separate authenticated session, audit trail or OOB callback
- Token tests: remove the token parameter entirely; send empty value; send same-length-different token; swap another user's token (global pool)
- Method-conditioned bypass: resend POST action as GET omitting token
- SameSite/Lax-allowing-unsafe window: establish fresh session, immediately submit top-level cross-site POST, repeat after 2 min, compare captured Cookie headers
- CSPT2CSRF hunting: instrument fetch/XHR, grep for ../ %2e%2e/ encoded slashes / attacker-controlled paths feeding a GET->POST sink
- Localhost probe: auto-submitting form or no-cors fetch to 127.0.0.1:PORT, confirm side effect in service/audit logs; count OPTIONS with a real/headless browser


## Exploitation
- Auto-submitting HTML form (GET or POST) with history.pushState to hide navigation
- Form POST via hidden iframe (no page reload); onfocus/onerror/img autosubmit variants
- Content-Type downgrade to avoid preflight: application/x-www-form-urlencoded, multipart/form-data, text/plain (enctype=text/plain to smuggle JSON)
- Ajax/XHR with withCredentials=true / fetch credentials:include mode:no-cors
- Steal CSRF token via XSS or dangling-markup, or read via same-origin iframe (contentDocument) then submit
- GET-based CSRF via HTML tags (img/iframe/script/link/video/bgsound/CSS url())
- Stored CSRF: persist <img src=vulnerable-GET-endpoint> in rich-text so every viewer fires it
- Login CSRF chained with stored XSS: force victim into attacker account, then authed stored XSS steals session
- multipart/form-data file-upload CSRF (blob with php payload)
- CSRF login brute-force (fetch token per attempt, X-Forwarded-For rotation)
- Socket.IO CSRF (io() connect + emit)


## Escalation
- Change email/password -> account takeover
- Login CSRF -> forced auth into attacker account -> authed stored XSS -> token/session theft -> privilege escalation
- CSPT2CSRF: user-controlled GET sink -> second authenticated POST/PUT/DELETE sink (e.g. promote user)
- Browser-to-localhost CSRF -> command/device-control route on loopback service -> local code/command execution (e.g. OpenCode upgrade RCE)


## Bypasses
- POST->GET: endpoint only validates token on POST; reissue as GET via $_REQUEST, no token
- Missing token param accepted (remove param, not just value); empty token csrf= accepted; token not tied to session (global pool)
- Method override: send POST with _method=PUT/DELETE or X-HTTP-Method-Override to reach non-POST handlers that skip CSRF
- HEAD routed through GET handler (Oak and others) to bypass GET limits
- Custom-header token: try without header; try same-length different token
- Same-site sibling origin: XSS/upload/subdomain-takeover on uploads.example.com -> request to app.example.com is same-site, carries SameSite=Strict cookie
- Client-side redirect gadget: /redirect?next=/account/delete assigns input to location => same-site cookie sent (server 30x does NOT)
- Lax-allowing-unsafe: SameSite-unset cookie rides a recent (<2min) top-level cross-site POST
- Double-submit cookie defeated by CRLF/cookie-injection setting the CSRF cookie (img onerror then submit) - fails if token bound to session
- Referer/Origin regex bypass: http://mal.net?orig=http://example.com (ends with trusted), http://example.com.mal.net (starts with trusted); suppress Referer with <meta name=referrer content=never>; force query into Referer with pushState + content=unsafe-url
- Fetch Metadata that only blocks Sec-Fetch-Site: cross-site is defeated by same-site sibling (labelled same-site); exact Origin check or session-bound token still blocks
- JSON preflight avoidance: Content-Type: text/plain; application/json, or SWF


## Payloads
```
POST /admin/users/role with body username=guest&role=admin&csrf= (empty token accepted)
GET /index.php?...&widgetInfoList=[{...}] (POST->GET token bypass)
username=admin&_method=DELETE (method override)
<form action=https://app.example.com/account/email ...><input name=email value=attacker@...></form> + auto submit (same-site sibling)
<img src="https://example.com/account/settings?newEmail=attacker@example.com"> (stored GET CSRF)
{"aaa":"WEBP","_id":"../../../../admin/users/promote"} (upload gadget CSPT2CSRF)
<img src="https://example.com/?search=term%0d%0aSet-Cookie:%20csrf=TOKEN" onerror="document.forms[0].submit()"> (CRLF double-submit)
fetch('http://127.0.0.1:PORT/ROUTE',{method:'POST',mode:'no-cors',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({...})})
```


## Tools
- Burp Suite Pro (Generate CSRF PoC)
- XSRFProbe
- csrf-poc-generator (merttasci)
- eval-villain (instrument fetch/XHR for CSPT2CSRF)
- CSPTBurpExtension (doyensec)
- YesWeHack Dojo labs


## Notes
- If CSRF token is bound to the session cookie, cookie-set/double-submit attacks fail (you'd attack yourself)
- Keep requests CORS-safelisted so no OPTIONS preflight blocks the state change; response can stay opaque
- Local Network Access (Chrome) may prompt for public-to-local fetch/subframe; a top-level form navigation is a different, often unblocked, case
- Do NOT switch localhost probe to Content-Type: application/json (triggers preflight, kills the request)
- Apply CSRF protection to login flows too


## Related
- pentesting-web/client-side-path-traversal
- pentesting-web/cors-bypass
- pentesting-web/hacking-with-cookies (SameSite)
- pentesting-web/xss-cross-site-scripting
- pentesting-web/dangling-markup-html-scriptless-injection
- pentesting-web/domain-subdomain-takeover
- pentesting-web/ssrf-server-side-request-forgery/url-format-bypass
- pentesting-web/dependency-confusion
- pentesting-web/xs-search (Fetch Metadata testing)

