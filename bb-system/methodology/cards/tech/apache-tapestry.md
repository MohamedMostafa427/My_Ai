# Apache Tapestry Complex-Direct Component Authorization Mismatch

`network-services-pentesting/pentesting-web/apache-tapestry.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/apache-tapestry.md)

> Tapestry 3's 'complex direct' service lets a request render a public page while triggering a component owned by a restricted/admin page, bypassing object-level authorization when only the render page is authorized (as in the PaperCut zero-day chain).

## Fire when you see (fingerprints)
- Apache Tapestry 3 app routing via the direct engine service
- URL/param shape service=direct/<state>/<render-page>/<component-page>/<component-path>
- Tapestry form markers like $Form, $QuickFind.$Form, quickFindForm in component paths
- PaperCut NG/MF (uses Tapestry; CVE-2026-82077/82078/81578); setup pages (BaseSetupPage, SetupAdmin/SetupOrgType/SetupUserSource/SetupVerify), ConfigEditor, UserList components


## Detection
- Capture a legitimate direct-component request; preserve method, body, hidden form state and component path
- Keep the restricted component page/action constant while substituting the render page with ones reachable without a session (Error, Exception, login, landing, Home)
- Compare BOTH response and server-side effect — an error response does NOT prove the component was not triggered (treat as an authz test, not a login-bypass test)
- First context segment is often not security-sensitive and accepts values other than 1


## Exploitation
- Complex-direct request: framework activates the render page, resolves the component from the separately-supplied component page, then triggers it — apps that authorize only the render page are bypassed
- PaperCut: POST /app?service=direct/1/Error/ConfigEditor/quickFindForm etc. reaches privileged ConfigEditor while rendering public Error
- Completed-setup bypass: make public Home the render page with the setup form on the component page; Tapestry validates Home but never calls the setup page's pageValidate, reopening the admin setup workflow (change admin password, set org type, user source, confirm)


## Escalation
- Reopen administrator setup workflow -> change admin password -> authenticated access
- Reach privileged config component -> abuse full DB-execution primitive (attacker-controlled driver class, JDBC URL, query text) -> bundled Derby driver CALL into foreignViews makes Derby open an H2 JDBC URL -> H2 INIT creates a JavaScript/Nashorn-backed trigger -> OS process / RCE
- Post-auth, chain Scan-to-Fax executable-selection flaw for command execution


## Bypasses
- Denylist of render-page names (Error, Exception) remains bypassable if Home or another public page still reaches the component
- Equivalent route encodings and alternate unauthenticated render pages bypass incomplete patches


## Payloads
```
POST /app?service=direct/1/Error/ConfigEditor/quickFindForm
POST /app?service=direct/1/Error/ConfigEditor/$Form
POST /app?service=direct/1/Error/UserList/$QuickFind.$Form
POST /app?service=direct/1/Home/SetupAdmin/$Form (then SetupOrgType/SetupUserSource/SetupVerify $Form in order)
```


## Notes
- Durable fix: authorize the component action and its owning page independently of the page chosen for rendering
- Patch-bypass testing: re-run the restricted component request with EVERY unauthenticated render page and equivalent encodings — do not validate a fix only with the original PoC page
- Audit rule: enumerate every JDBC driver on the classpath and test whether one engine bridges into another engine's init/alias/procedure/trigger/scripting/class-loading features


## Related
- login-bypass
- command-injection#relative-path-traversal-in-executable-selection
- h2-java-sql-database
