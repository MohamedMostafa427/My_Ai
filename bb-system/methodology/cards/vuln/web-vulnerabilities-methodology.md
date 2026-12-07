# Web Vulnerabilities Methodology (master checklist)

`pentesting-web/web-vulnerabilities-methodology.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/web-vulnerabilities-methodology.md)

> A routing checklist that maps every observable web attack surface — proxies, user input, forms/WebSockets, headers, auth bypasses, structured formats, files, identity, servers, frameworks, CMS, APIs and supply chain — to the specific vulnerability class and HackTricks page to test.

## Fire when you see (fingerprints)
- Intermediary proxies / CDN in front of origin (Cloudflare, Akamai, Fastly, Varnish) → smuggling, cache poison/deception, hop-by-hop, ESI
- Any user input reflected in response → reflected-value injection family
- Search fields hitting a backend datastore → injection family (SQL/NoSQL/LDAP/XPath/ORM/RSQL/ReDoS)
- WebSockets, auto-submitting forms, postMessage handlers present
- HTTP headers like X-Forwarded-Host, CSP, CORS, Set-Cookie, WWW-Authenticate; Referer/Referrer-Policy
- Exposed /install/ /setup/ /init/ /admin/install /setup/setupadministrator.action or readable /config/database.php
- Structured-data endpoints: serialized objects, JWT (3 base64url segments), XML/JSON/YAML, GraphQL, gRPC-Web, SOAP
- File upload / file-generation (PDF, reports) features
- OAuth/SAML/Passkey(WebAuthn) flows; QR/device-code cross-device login
- Server/middleware banners: Apache, Nginx, IIS, Tomcat, Spring Actuators, Werkzeug/WSGI, PUT/WebDAV
- Framework artifacts in bundles/*.map: Next-Action, createServerReference, queryHash/persistedQuery, grpc-web, tRPC router names, feature flags, role strings
- CMS/SaaS fingerprints: WordPress, Joomla, Drupal, Moodle, Prestashop, Jira, Grafana, Rocket.Chat, Zabbix, SharePoint, Sitecore
- Firebase/S3/GCS buckets, Imagemagick, Artifactory; loopback JSON-RPC agent on a local port


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* crawl the target and match observed headers/params/bundle strings/banners against the "Fire when you see" rows · *expect:* ≥1 row matches a real artifact (CDN banner, reflected param, datastore search, WS/form/postMessage, server/CMS banner) · *→* pass: P1 · fail: no web surface, stop.
- [P0.2] controlled attacker+victim accounts provisioned; proxy on; capture clean authed + unauthed baseline (sitemap, response headers, cookie flags, full bundle/asset list).

**P1 · Surface mapping** — route each observed shape to its dedicated Related card (this card is the router; the sub-card carries the kill chain)
- [P1.1] Edge/proxy/CDN banner (CF/Akamai/Fastly/Varnish) → http-request-smuggling / cache-deception / hop-by-hop / ESI.
- [P1.2] Every param reflected to body/header/redirect → web-vulns-list shotgun, then xss / crlf / ssti / open-redirect / ssrf.
- [P1.3] Datastore-backed search/filter params → sql-injection / nosql / ldap / xpath / ORM / RSQL / ReDoS.
- [P1.4] Forms / WebSockets / postMessage handlers → csrf / websocket-attacks / postmessage.
- [P1.5] Structured-format + identity + file surfaces (serialized blobs, JWT 3-seg, XML/JSON/YAML, GraphQL, gRPC-Web, SOAP; OAuth/SAML/passkey/QR-device-code; upload/report-gen) → deserialization / jwt / xxe / graphql / oauth / saml / file-upload.
- [P1.6] Server/framework/CMS banners (Spring Actuator, Werkzeug, PUT/WebDAV, WP/Joomla/Drupal/Moodle/Jira/Grafana/SharePoint/Sitecore) + installer leftovers + front-end bundles/source-maps → per-stack exploit cards; treat installer leftovers and leaked server actions/role strings as takeover / low-priv-replay primitives, not infoleak.

**P2 · Detection probes** — the triage probes this index page owns (sub-class probes live in the routed cards)
- [P2.1] *do:* pull every bundle + `*.map` and grep (use the `rg` one-liner in Payloads) · *expect:* leaked Server Actions / persisted-query hashes / tRPC-gRPC paths / admin routes / role strings · *→* pass: feed P4.1 replay; fail: next probe.
- [P2.2] *do:* fuzz installer/reconfig leftovers (wordlist tokens in Payloads) with ffuf/dirsearch · *expect:* 200/redirect on /install /setup /wizard /init /setupadministrator.action or readable config/database.php · *→* pass: P4.1 installer rung; fail: next probe.
- [P2.3] *do:* fire the reflected polyglot shotgun at each P1.2 sink (hand off to web-vulns-list) · *expect:* any class canary delta vs baseline · *→* pass: that class's card; fail: next probe.
- [P2.4] *do:* observe emitted localhost-WS IPC frames + scan launcher high-port range via onopen; for passkeys replay QR/device-code approvals · *expect:* cloneable method/name/args frames, or a stale/cross-device approval accepted · *→* pass: P4 / websocket-attacks / ato · fail: next probe. floor: Chrome 147+ LNA prompts before a public page hits local WS — verify browser/permission state first.

**P3 · Confirmation**
- [P3.1] *do:* for every matched surface, open its Related card and run that card's P0 trigger-confirm on this target (baseline vs one-changed-variable, as that card defines) · *expect:* the sub-class's own susceptibility signal reproduces here · *→* pass: that card's P4 ladder; fail: mark surface refuted for this target in write-back.

**P4 · Exploitation ladder** — the primitives this page owns directly (delegated classes escalate inside their own cards)
- [P4.1] *do:* replay a leaked server-action/role-string as a low-priv account, and point a discovered installer wizard at an attacker-controlled DB · *expect:* privileged action executes under low priv, or installer creates an admin / discloses state · *→* pass: P5 · floor: controlled/staging instance only — never re-run an installer that wipes or mutates a production datastore (destructive, reference-only); read lock-file/setupComplete state first, don't flip it on prod.
- [P4.2] *do:* from a confirmed reflection, register a service worker (importScripts) for origin-wide persistence, or exercise the File System Access API to read/overwrite a user-approved directory · *expect:* persisted JS runs on later loads, or a file in the approved dir reads/writes back · *→* pass: P5 · floor: controlled browser profile + genuine user gesture only; one-file read proof, no mass overwrite.

**P5 · Escalation & chaining**
- [P5.1] name the cross-layer chain and hand to the Related card: edge/middleware misconfig → higher-impact app bug; verification-in-one-workflow → session-scoped authz reuse → 403/401 bypass (403-and-401-bypasses); supply-chain / predictable-UUID / timing as initial foothold (dependency-confusion). Pivot condition = the lower-layer primitive already confirmed in P3/P4.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture, per routed finding: baseline + modified request/response, the one changed variable, before/after state, the routed card's proof artifact, screenshot/HAR. Run the 8-gate inside each sub-card; severity = the demonstrated ceiling of the routed class, never the index's imagined worst case. This card never produces a finding by itself — only routed, on-target confirmations.

**P7 · Write-back**
- record per surface: confirmed / refuted / blocked-by-control + evidence ref, into this card's `## Live results` and engagement memory; refutations are first-class (a dead surface here saves the next session). Note which Related card carried each chain.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** this index confirms nothing on its own — for any ROUTED surface the oracle is the one in the matched Related sub-card's own `## Validator`, observed on-target (P6.1). For the two primitives this page owns directly: (a) installer/reinit abuse — a provably inconsistent privileged state on a controlled/staging instance (an admin account created, or a server-side `setupComplete`/lock flipped, or the wizard bootstrapping against an attacker-controlled DB), captured before/after; (b) client-side persistence — a registered service worker's `importScripts()` runs a benign DOM marker on a later load, or the File System Access API reads/writes back a benign sentinel in a user-approved directory.
- **Success shapes:** routed finding = the sub-class's own success-set reproduces here (never asserted from the index); installer = admin-created / state-disclosed / wizard connects to the external DB; service-worker = marker executes on a subsequent navigation (origin-wide persistence); FSA = `handle.getFile().text()` returns a benign sentinel, or `createWritable()` writes one back, after a genuine user gesture in a Chromium secure context. True negatives: a fingerprint/banner match with no on-target reachability is `unreached`, never a pass (`FINDING-LIFECYCLE §1`); Chrome 147+ LNA prompt denies the localhost-WS reach; no user gesture → FSA pickers unavailable.
- **Benign proof (floor):** controlled/staging instance only — NEVER re-run an installer that wipes or mutates a production datastore (read the lock/`setupComplete` state, don't flip it on prod); controlled browser profile + genuine user gesture; one-file read proof, no mass overwrite; no persistence beyond what proves the primitive.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: the demonstrated ceiling of the routed class, never the index's imagined worst case; the index-owned primitives top out at production reinit → admin creation / persistent dashboard access (Critical) or origin-wide SW persistence / approved-dir read-write (High).
- **Fallback:** clean deterministic oracle for the index-owned primitives (before/after privileged-state change · marker executes · sentinel file read/written); routed classes inherit their sub-card's fallback — and for access-control/business-logic routes, an LLM-judge grounded in the per-role access map + threat model (three-way verdict).

**Dedup:** mixed · key = deferred to each routed card's own policy; for the index-owned primitives, per-input (per installer/reinit endpoint, per origin's service-worker/FSA sink), while systemic missing hardening across the app collapses-by-root-cause + count (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Walk the checklist section by section against the target's observed surface; confirm each major vuln class and component has been reviewed
- Download front-end bundles and *.map before assuming a route/action is unreachable — grep for leaked server actions, persisted-query hashes, admin routes, role strings
- Fuzz for installer/reconfig leftovers: ffuf/dirsearch with install, setup, wizard, init, upgrade, db, config, admin wordlists
- For reflected values, run the pocs-and-polygloths polyglots to quickly test several classes at once
- For localhost WebSocket IPC: observe emitted frames to clone type/name/args, scan launcher port range, confirm by protocol banner (mind Chrome 147 LNA prompt)
- For passkeys: treat QR/device-code/wallet approvals like reset tokens — test replay, stale approvals, session swapping, cross-device ceremony binding


## Exploitation
- Proxy layer: hop-by-hop header abuse, cache poisoning/deception, HTTP request/response smuggling & desync, H2C smuggling, ESI/SSI injection, XSLT SSI, Cloudflare uncovering, WAF bypass
- Reflected input: CSTI, command injection, CRLF, dangling markup, LFI/path traversal, open redirect, prototype-pollution→XSS, SSRF, SSTI, reverse tab-nabbing, XSS, service-worker abuse, WASM pivots, XSSI, XS-Search
- Search/datastore: SQLi, NoSQLi, LDAP, XPath, ORM, RSQL injection, ReDoS
- Forms/WS/postMessage: CSRF, cross-site WebSocket hijacking (+localhost IPC create→privileged-action chaining, JVM-flag OnOutOfMemoryError RCE), phone-number/OTP normalization, postMessage vulns
- Installer abuse: point wizard at attacker-controlled DB → admin creation / state disclosure / DoS; check session survival after DB restore
- Structured objects: deserialization, email header injection, JWT attacks, JSON/XML/YAML hacking, XXE, GraphQL, gRPC-Web, SOAP/JAX-WS ThreadLocal auth bypass, inbound webhook forgery
- Files: file upload, formula/CSV injection, PDF injection, server-side XSS
- Identity: OAuth→ATO, SAML attacks, passkey/WebAuthn workflow confusion
- Server/framework/CMS: exploit known per-stack primitives (Spring Actuators, Werkzeug debug console, PUT/WebDAV, framework gadgets, CMS known-exploits)
- File System Access API: enumerate/read/overwrite user-approved directory (browser-native ransomware primitive) in Chromium secure context after user gesture


## Escalation
- Edge/middleware misconfig unlocks higher-impact app-layer bugs
- Reflection bug in an SPA → origin-wide persistence via service-worker registration/importScripts, or WASM memory corruption → DOM XSS
- Installer/reinitialization → admin creation and persistent dashboard access when sessions/IDs are not rotated
- Supply-chain/identifier abuse (dependency confusion, predictable UUIDs, timing) as initial foothold before traditional bugs
- Verification-in-one-workflow-unlocks-another → session-scoped authorization state reuse (403/401 bypass)


## Bypasses
- 403/401 authorization bypasses; login bypass; rate-limit & captcha bypass; 2FA/OTP bypass
- Session-scoped authorization state reuse where one workflow's verification unlocks another resource
- Parameter pollution; Unicode normalization; proxy/WAF protections bypass
- Setup/lock-file (setupComplete) flip or bypass to re-run installers in production
- Local Network Access (Chrome 147+) considerations before relying on localhost port discovery


## Payloads
```
rg -n 'sourceMappingURL|createServerReference|Next-Action|queryHash|persistedQuery|grpc-web|protobuf|new WebSocket\(|postMessage\(' ./static ./dist ./_next ./assets
for await (const [name, handle] of dirHandle.entries()) { ... } ; handle.getFile().text() ; createWritable() (File System Access API)
create*→*Launch* JSON-RPC pair over localhost WebSocket; AdditionalJavaArguments: -XX:MaxMetaspaceSize=<tiny> -XX:OnOutOfMemoryError="<cmd>"
Installer fuzz wordlist tokens: install, setup, wizard, init, upgrade, db, config, admin
```


## Tools
- ffuf, dirsearch, wfuzz for content/installer/path discovery
- rg over ./static ./dist ./_next ./assets for sourceMappingURL|createServerReference|Next-Action|queryHash|persistedQuery|grpc-web|protobuf|new WebSocket(|postMessage(
- Burp Suite Intruder + Session Switcher for identity-differential authorization testing
- Burp Collaborator / OAST for blind SSRF & WebSocket callbacks
- Third-Party Tools and Resources catalog of web scanners/extensions; Code Review Tooling


## Notes
- This is an index/checklist page — each checkbox links to a dedicated technique page that must be read for actual exploitation detail.
- Always pull bundles+source maps first: modern builds leak Next.js Server Actions, persisted-query hashes, tRPC/gRPC paths, feature flags and role strings ideal for low-priv authorization replay.
- Installer/recovery leftovers (/install, /setup, setupadministrator.action, config/database.php) are takeover primitives, not low-value info leaks.
- Passkeys are origin-bound: attack the workflow (replay, stale/cross-device approval, session swap), not the credential secret.
- CSWSH to loopback IPC depends on browser reachability — verify Chrome version/LNA, secure context, SameSite/third-party-cookie, managed policy first.
- References cover: CurseForge WS→RCE, threat-actor admin-login installer abuse, service-worker DOM clobbering, Dashlane passkey clickjacking, browser-only ransomware via File System Access API.


## Related
- xss-cross-site-scripting/index.html
- ssrf-server-side-request-forgery
- ssti-server-side-template-injection
- sql-injection
- nosql-injection.md
- csrf-cross-site-request-forgery.md
- websocket-attacks.md
- postmessage-vulnerabilities
- cache-deception
- http-request-smuggling
- hacking-jwt-json-web-tokens.md
- xxe-xee-xml-external-entity.md
- graphql.md
- oauth-to-account-takeover.md
- saml-attacks
- 403-and-401-bypasses.md
- 2fa-bypass.md
- registration-vulnerabilities.md
- reset-password.md
- idor.md
- mass-assignment-cwe-915.md
- parameter-pollution.md
- dependency-confusion.md
- file-upload
- abusing-service-workers.md
- wasm-linear-memory-template-overwrite-xss.md
- nextjs.md
- code-review-tools.md
- sensitive-information-exfiltration.md
- burp-suite.md
- third-party-tools-and-resources.md
- pocs-and-polygloths-cheatsheet

