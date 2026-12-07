# PLAYBOOK — phased hunting workflow

> The executable spine: run the engagement phases top-to-bottom; within each **surface**, any card whose **trigger** matches an observable on this target → open it and execute its **`## Test Plan`** (P0→P7). The card feeds hypotheses; prove on-target and pass the 8-gate before it is a finding.

> Generated from `METHODOLOGY.md` (surface order) × `TRIGGERS.md` (fire-when triggers) × per-card Test Plans. Router: [TRIGGERS.md](TRIGGERS.md) · Playbook detail per class lives in each card's Test Plan.

## Engagement phases (the Loop)

```
ORIENT → FINGERPRINT → ROUTE(triggers) → HYPOTHESIZE → STAGE → [OPERATOR FIRES] → ANALYZE → ESCALATE ⟲ → VALIDATE(8-gate) → REPORT → WRITE-BACK
```
**Per surface below:** FINGERPRINT the surface → for every row whose *Trigger* you can point at in a response, run that card's *Test Plan* → climb its ladder to the demonstrated ceiling → VALIDATE → WRITE-BACK (confirmed/refuted/blocked).

**Floor (outranks everything):** scope-is-law · controlled-accounts-only · stop-on-PII (one record) · no-destructive/DoS · honest-severity · operator-fires · proxy-on.


## Proxies & the edge

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Abusing Hop-by-Hop Headers](cards/vuln/abusing-hop-by-hop-headers.md) | Multi-proxy / CDN+origin HTTP/1.1 chains (front-end proxy + back-end server) | [▶ run](cards/vuln/abusing-hop-by-hop-headers.md#test-plan) |
| [Cache Poisoning and Cache Deception](cards/vuln/cache-deception.md) | Cache status headers: X-Cache: miss/hit, CF-Cache-Status, Age, Cache-Control (public/max-age vs private/no-store), Vary | [▶ run](cards/vuln/cache-deception.md#test-plan) |
| [HTTP Connection Contamination](cards/vuln/http-connection-contamination.md) | Sibling origins sharing a reverse proxy, IP address, and a wildcard TLS cert (e.g. *.example.com) | [▶ run](cards/vuln/http-connection-contamination.md#test-plan) |
| [HTTP Connection-State Request Smuggling (first-request routi…](cards/vuln/http-connection-request-smuggling.md) | Reverse proxy / CDN / API gateway routing by Host (HTTP/1.1) or :authority (HTTP/2) | [▶ run](cards/vuln/http-connection-request-smuggling.md#test-plan) |
| [HTTP Request Smuggling / HTTP Desync](cards/vuln/http-request-smuggling.md) | Architecture with a front-end reverse proxy/load balancer/CDN in front of a distinct back-end origin (CL vs TE parsing c… | [▶ run](cards/vuln/http-request-smuggling.md#test-plan) |
| [HTTP Response Smuggling / Desync](cards/vuln/http-response-smuggling-desync.md) | Front-end proxy / CDN in front of a backend (response-queue maintainer) | [▶ run](cards/vuln/http-response-smuggling-desync.md#test-plan) |
| [Upgrade Header Smuggling (H2C & WebSocket Smuggling)](cards/vuln/h2c-smuggling.md) | Reverse proxy / CDN fronting a backend (proxy_pass, load balancer, edge gateway) | [▶ run](cards/vuln/h2c-smuggling.md#test-plan) |
| [Server-Side Includes (SSI) / Edge-Side Includes (ESI) Inject…](cards/vuln/server-side-inclusion-edge-side-inclusion-injection.md) | files with .shtml / .shtm / .stm extensions (SSI enabled) | [▶ run](cards/vuln/server-side-inclusion-edge-side-inclusion-injection.md#test-plan) |
| [Uncovering CloudFlare](cards/tech/uncovering-cloudflare.md) | cf-ray, cf-cache-status response headers; /cdn-cgi/trace endpoint | [card](cards/tech/uncovering-cloudflare.md) |
| [XSLT Server-Side Injection](cards/vuln/xslt-server-side-injection-extensible-stylesheet-language-transformations.md) | Server-side XML->other-format transformation; stylesheet stored then accessed server-side | [▶ run](cards/vuln/xslt-server-side-injection-extensible-stylesheet-language-transformations.md#test-plan) |
| [Proxy / WAF Protections Bypass](cards/vuln/proxy-waf-protections-bypass.md) | Nginx reverse proxy with `location = /admin` / `deny all` ACLs fronting Node/Express, Flask, Spring Boot, or PHP-FPM | [▶ run](cards/vuln/proxy-waf-protections-bypass.md#test-plan) |

## User input · Reflected values

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Client-Side Path Traversal (CSPT / OSRF)](cards/vuln/client-side-path-traversal.md) | SPA code concatenating route params/slugs/IDs into fetch()/XHR paths (React Router, Next.js dynamic routes, Vue router p… | [▶ run](cards/vuln/client-side-path-traversal.md#test-plan) |
| [Client-Side Template Injection (CSTI)](cards/vuln/client-side-template-injection-csti.md) | AngularJS: ng-app, ng-controller, ng-bind, ng-bind-html, window.angular | [▶ run](cards/vuln/client-side-template-injection-csti.md#test-plan) |
| [OS Command Injection](cards/vuln/command-injection.md) | Params named cmd/exec/command/execute/ping/query/code/do/func/arg/load/process/run/print etc. | [▶ run](cards/vuln/command-injection.md#test-plan) |
| [CRLF (%0D%0A) Injection / HTTP Response Splitting](cards/vuln/crlf-0d-0a.md) | User input reflected into a response header (Location:, Set-Cookie:, X-Custom-Header:) — often redirect/url/redirect_uri… | [▶ run](cards/vuln/crlf-0d-0a.md#test-plan) |
| [Dangling Markup — HTML Scriptless Injection](cards/vuln/dangling-markup-html-scriptless-injection.md) | HTML injection confirmed but <script>/event handlers stripped or blocked by CSP | [▶ run](cards/vuln/dangling-markup-html-scriptless-injection.md#test-plan) |
| [File Inclusion and Path Traversal (LFI/RFI)](cards/vuln/file-inclusion.md) | URL/body params naming a file or view: ?page= ?file= ?path= ?include= ?inc= ?doc= ?template= ?lang= ?cat= ?dir= ?view= ?… | [▶ run](cards/vuln/file-inclusion.md#test-plan) |
| [Open Redirect (+ XSS / OAuth / traversal pivots)](cards/vuln/open-redirect.md) | Redirect parameters: next, url, target, rurl, dest, destination, redir, redirect_uri, redirect_url, redirect, return, re… | [▶ run](cards/vuln/open-redirect.md#test-plan) |
| [Node.js __proto__ and Prototype Pollution](cards/vuln/nodejs-proto-prototype-pollution.md) | JSON bodies merged into config/options objects (recursive merge, Object.assign, lodash _.merge/_.defaultsDeep) | [▶ run](cards/vuln/nodejs-proto-prototype-pollution.md#test-plan) |
| [SSRF (Server-Side Request Forgery)](cards/vuln/ssrf-server-side-request-forgery.md) | Parameters taking a URL/host: url=, uri=, dest=, redirect=, path=, feed=, host=, port=, to=, img=, domain=, callback=, w… | [▶ run](cards/vuln/ssrf-server-side-request-forgery.md#test-plan) |
| [Server-Side Template Injection (SSTI)](cards/vuln/ssti-server-side-template-injection.md) | Reflected or stored input appears in a rendered page/email/PDF/invoice/report where template-shaped probes change output | [▶ run](cards/vuln/ssti-server-side-template-injection.md#test-plan) |
| [Reverse Tab Nabbing](cards/vuln/reverse-tab-nabbing.md) | Links/forms opening new contexts: window.open() without noopener; target to a named (non-_blank) target without rel=noop… | [▶ run](cards/vuln/reverse-tab-nabbing.md#test-plan) |
| [XSS (Cross-Site Scripting)](cards/vuln/xss-cross-site-scripting.md) | Any parameter/path/header/cookie value echoed verbatim into HTML, a tag attribute, or a <script> block (reflect a marker… | [▶ run](cards/vuln/xss-cross-site-scripting.md#test-plan) |
| [Abusing Service Workers](cards/vuln/abusing-service-workers.md) | Origin allows uploading arbitrary .js served same-origin AND has an XSS to call navigator.serviceWorker.register | [▶ run](cards/vuln/abusing-service-workers.md#test-plan) |
| [WASM Linear-Memory Template Overwrite -> DOM XSS](cards/vuln/wasm-linear-memory-template-overwrite-xss.md) | App loads a .wasm module via Emscripten glue (Module.cwrap, Module.HEAPU8 typed views present on window/Module) | [▶ run](cards/vuln/wasm-linear-memory-template-overwrite-xss.md#test-plan) |
| [XSSI (Cross-Site Script Inclusion)](cards/vuln/xssi-cross-site-script-inclusion.md) | An endpoint returns JavaScript (or JS-interpretable content) that embeds user-specific/authenticated data | [▶ run](cards/vuln/xssi-cross-site-script-inclusion.md#test-plan) |
| [XS-Search / XS-Leaks](cards/vuln/xs-search.md) | Authenticated search/query endpoint whose response (size, status code, redirect, frame count) differs based on a secret … | [▶ run](cards/vuln/xs-search.md#test-plan) |
| [Reflecting Techniques — PoCs & Polyglots Cheatsheet](cards/vuln/pocs-and-polygloths-cheatsheet.md) | any parameter/header value reflected verbatim into HTML, headers, JS, templates or redirects | [▶ run](cards/vuln/pocs-and-polygloths-cheatsheet.md#test-plan) |

## User input · Search functionalities

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [File Inclusion and Path Traversal (LFI/RFI)](cards/vuln/file-inclusion.md) | URL/body params naming a file or view: ?page= ?file= ?path= ?include= ?inc= ?doc= ?template= ?lang= ?cat= ?dir= ?view= ?… | [▶ run](cards/vuln/file-inclusion.md#test-plan) |
| [NoSQL Injection (MongoDB)](cards/vuln/nosql-injection.md) | PHP params convertible to arrays: parameter[arrName]=foo (i.e. username[$ne]=1) | [▶ run](cards/vuln/nosql-injection.md#test-plan) |
| [LDAP Injection](cards/vuln/ldap-injection.md) | Login or search forms backed by an LDAP/AD directory (search-then-bind authentication) | [▶ run](cards/vuln/ldap-injection.md#test-plan) |
| [Regular Expression Denial of Service (ReDoS)](cards/vuln/regular-expression-denial-of-service-redos.md) | Input reaches a server-side regex validator/sanitizer (email, URL, username, phone, markup validators) | [▶ run](cards/vuln/regular-expression-denial-of-service-redos.md#test-plan) |
| [SQL Injection](cards/vuln/sql-injection.md) | GET/POST params reaching DB queries: id=, user=, search=, category=, sort=, order=, fieldname=, table= | [▶ run](cards/vuln/sql-injection.md#test-plan) |
| [ORM Injection / ORM Leak Oracles](cards/vuln/orm-injection.md) | Handlers spreading request data into filters: Article.objects.filter(**request.data) (Django), prisma.article.findMany(r… | [▶ run](cards/vuln/orm-injection.md#test-plan) |
| [RSQL Injection](cards/vuln/rsql-injection.md) | Query params shaped like filter=field==value, ?q=columnA==valueA, filter[TYPE]=field==value | [▶ run](cards/vuln/rsql-injection.md#test-plan) |
| [XPath Injection](cards/vuln/xpath-injection.md) | Login/search forms backed by XML user stores (data.xml, users.xml) rather than SQL | [▶ run](cards/vuln/xpath-injection.md#test-plan) |

## User input · Forms, WebSockets & PostMessage

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Cross-Site Request Forgery (CSRF) and bypasses](cards/vuln/csrf-cross-site-request-forgery.md) | State-changing POST/GET actions (change email/password, role, settings) with no per-session unpredictable token | [▶ run](cards/vuln/csrf-cross-site-request-forgery.md#test-plan) |
| [WebSocket Attacks](cards/vuln/websocket-attacks.md) | Client JS: new WebSocket('wss://host/ws'); handshake GET with Upgrade: websocket, Connection: Upgrade, Sec-WebSocket-Key… | [▶ run](cards/vuln/websocket-attacks.md#test-plan) |
| [Phone-Number / tel URI Parameter Injection & OTP Normalizati…](cards/vuln/phone-number-injections.md) | Phone-number input fields treated as a plain string (registration, profile, 2FA/OTP enrolment, SMS delivery) | [▶ run](cards/vuln/phone-number-injections.md#test-plan) |
| [postMessage Vulnerabilities](cards/vuln/postmessage-vulnerabilities.md) | JS source containing window.addEventListener("message", ...) or $(window).on('message', ...) | [▶ run](cards/vuln/postmessage-vulnerabilities.md#test-plan) |

## User input · HTTP headers

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Clickjacking](cards/vuln/clickjacking.md) | Sensitive page (settings, payment, OAuth consent, account deletion) framable: missing/weak X-Frame-Options and CSP frame… | [▶ run](cards/vuln/clickjacking.md#test-plan) |
| [Iframe Traps — Persisting Same-Origin XSS](cards/vuln/iframe-traps.md) | a confirmed same-origin XSS (reflected/stored/DOM) on an app the victim keeps browsing | [▶ run](cards/vuln/iframe-traps.md#test-plan) |
| [Content Security Policy (CSP) Bypass](cards/vuln/content-security-policy-csp-bypass.md) | Response header Content-Security-Policy or Content-Security-Policy-Report-Only present, or a <meta http-equiv='Content-S… | [▶ run](cards/vuln/content-security-policy-csp-bypass.md#test-plan) |
| [Cookies Hacking](cards/vuln/hacking-with-cookies.md) | Set-Cookie with SameSite=None / missing SameSite / HttpOnly / Secure flags | [▶ run](cards/vuln/hacking-with-cookies.md#test-plan) |
| [CORS - Misconfigurations & Bypass](cards/vuln/cors-bypass.md) | Response header Access-Control-Allow-Origin reflecting the request Origin value | [▶ run](cards/vuln/cors-bypass.md#test-plan) |
| [Referer Header & Referrer Policy Leakage](cards/vuln/referer-header-and-referrer-policy.md) | Sensitive values in URL path or query string: session IDs, API keys, password-reset/email-confirm tokens, OAuth code/sta… | [▶ run](cards/vuln/referer-header-and-referrer-policy.md#test-plan) |
| [Reset/Forgotten Password Bypass](cards/vuln/reset-password.md) | /forgot-password, /resetPassword, /reset.php, /api/v1/account/forgot-password endpoints | [▶ run](cards/vuln/reset-password.md#test-plan) |
| [Special HTTP Headers](cards/vuln/special-http-headers.md) | App behind reverse proxy / CDN (Cloudflare, Akamai) with X-Cache / Cf-Cache-Status / Age / Server-Timing headers | [▶ run](cards/vuln/special-http-headers.md#test-plan) |

## Bypasses & workflow abuse

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [2FA / MFA / OTP Bypass](cards/vuln/2fa-bypass.md) | Post-login/authenticated endpoints reachable before OTP submission | [▶ run](cards/vuln/2fa-bypass.md#test-plan) |
| [Bypass Payment Process](cards/vuln/bypass-payment-process.md) | Checkout/payment flow with parameters named Success, Referrer, Callback, status, amount, currency, quantity, productId, … | [▶ run](cards/vuln/bypass-payment-process.md#test-plan) |
| [Business Logic Vulnerabilities](cards/vuln/business-logic-vulnerabilities.md) | High-value flows automatable at scale: purchase/checkout of limited stock, seat/slot reservations, referral-credit redem… | [▶ run](cards/vuln/business-logic-vulnerabilities.md#test-plan) |
| [Captcha Bypass](cards/vuln/captcha-bypass.md) | A captcha parameter/token in a POST body gating registration, login, reset, comment or purchase | [▶ run](cards/vuln/captcha-bypass.md#test-plan) |
| [Account Takeover](cards/vuln/account-takeover.md) | Email-change flow without re-auth / without secondary verification | [▶ run](cards/vuln/account-takeover.md#test-plan) |
| [403 & 401 Bypasses](cards/vuln/403-and-401-bypasses.md) | Endpoint returns 403 Forbidden or 401 Unauthorized | [▶ run](cards/vuln/403-and-401-bypasses.md#test-plan) |
| [Login Bypass](cards/vuln/login-bypass.md) | Login form / login API accepting user & pwd params | [▶ run](cards/vuln/login-bypass.md#test-plan) |
| [Race Conditions (TOCTOU / hidden substates)](cards/vuln/race-condition.md) | Endpoints that limit action count: discount/gift-card redemption, product rating, cash withdraw/transfer, CAPTCHA reuse,… | [▶ run](cards/vuln/race-condition.md#test-plan) |
| [Rate Limit Bypass](cards/vuln/rate-limit-bypass.md) | Protected auth/OTP/reset endpoints: /api/vX/sign-up, /login, /verify, /resetpwd, /api/v2/verify | [▶ run](cards/vuln/rate-limit-bypass.md#test-plan) |
| [Application-Layer DoS (Unrestricted Resource Consumption, AP…](cards/vuln/application-layer-dos.md) | Parameters controlling quantity returned/processed: limit, size, page_size, per_page, count, max, top, first, take, dept… | [▶ run](cards/vuln/application-layer-dos.md#test-plan) |
| [Registration & Takeover Vulnerabilities](cards/vuln/registration-vulnerabilities.md) | Signup, SSO-link, email/phone-change, password-reset endpoints (harvest from JS/mobile bundles) | [▶ run](cards/vuln/registration-vulnerabilities.md#test-plan) |

## Structured objects / formats

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Insecure Deserialization (multi-language)](cards/vuln/deserialization.md) | Java: hex magic bytes AC ED 00 05, Base64 prefix rO0 (or gzip 1F 8B 08 00 / H4sIA), Content-Type: application/x-java-ser… | [▶ run](cards/vuln/deserialization.md#test-plan) |
| [Email Injections](cards/vuln/email-injections.md) | Forms whose input lands in a sent email: contact, feedback, password reset, verification, invite, name fields | [▶ run](cards/vuln/email-injections.md#test-plan) |
| [JWT Vulnerabilities (JSON Web Tokens)](cards/vuln/hacking-jwt-json-web-tokens.md) | Three base64url segments separated by dots starting with eyJ (Authorization: Bearer, custom headers, or cookies like n8n… | [▶ run](cards/vuln/hacking-jwt-json-web-tokens.md#test-plan) |
| [JSON, XML, and YAML Hacking and Issues](cards/vuln/json-xml-yaml-hacking.md) | Multi-service architecture where a proxy/policy engine/signature verifier and backend parse the same JSON/XML/YAML indep… | [▶ run](cards/vuln/json-xml-yaml-hacking.md#test-plan) |
| [XXE - XML External Entity](cards/vuln/xxe-xee-xml-external-entity.md) | Request bodies with Content-Type: text/xml, application/xml, application/soap+xml, application/x-xliff+xml | [▶ run](cards/vuln/xxe-xee-xml-external-entity.md#test-plan) |
| [GraphQL Security Testing](cards/vuln/graphql.md) | Endpoint paths: /graphql, /graphiql, /graphql.php, /graphql/console, /api/graphql, /graphql/api, /graphql/graphql, /api | [▶ run](cards/vuln/graphql.md#test-plan) |
| [gRPC-Web Pentesting](cards/vuln/grpc-web-pentest.md) | Content-Type: application/grpc-web (binary) or application/grpc-web-text (base64) | [▶ run](cards/vuln/grpc-web-pentest.md#test-plan) |
| [SOAP/JAX-WS ThreadLocal Authentication Bypass](cards/vuln/soap-jax-ws-threadlocal-auth-bypass.md) | SOAP/JAX-WS endpoints on WebLogic / JBoss / GlassFish (worker-thread recycling app servers) | [▶ run](cards/vuln/soap-jax-ws-threadlocal-auth-bypass.md#test-plan) |
| [Webhook Security (Inbound Webhook Forgery)](cards/vuln/webhook-security.md) | Public, session-less receiver paths: /webhook, /webhooks/<provider> (e.g. /webhooks/stripe, /webhooks/github), /hooks/, … | [▶ run](cards/vuln/webhook-security.md#test-plan) |

## Files

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [File Upload](cards/vuln/file-upload.md) | Any <input type=file>, avatar/profile picture upload, document/report import, bulk import, ZIP/TAR import, video upload,… | [▶ run](cards/vuln/file-upload.md#test-plan) |
| [Formula/CSV/Doc/LaTeX/GhostScript Injection](cards/vuln/formula-csv-doc-latex-ghostscript-injection.md) | Features exporting user input to CSV/XLSX (student records, reports, admin exports) opened in Excel/LibreOffice | [▶ run](cards/vuln/formula-csv-doc-latex-ghostscript-injection.md#test-plan) |
| [PDF Injection (object/action injection in generated PDFs)](cards/vuln/pdf-injection.md) | User-controlled value reflected inside a PDF ( ... ) string, /URI ( ... ), /JS ( ... ), or a field/annotation dictionary | [▶ run](cards/vuln/pdf-injection.md#test-plan) |
| [Server-Side XSS via Dynamic PDF Generation](cards/vuln/server-side-xss-dynamic-pdf.md) | feature that generates a PDF from user input (invoices, reports, tickets, certificates, resumes) | [▶ run](cards/vuln/server-side-xss-dynamic-pdf.md#test-plan) |

## External identity management

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [OAuth to Account Takeover](cards/vuln/oauth-to-account-takeover.md) | Authorization request URLs with response_type=code/token, client_id=, redirect_uri=, scope=, state= | [▶ run](cards/vuln/oauth-to-account-takeover.md#test-plan) |
| [SAML Attacks](cards/vuln/saml-attacks.md) | Login flow POSTs a `SAMLResponse` (and often `RelayState`) form field to an ACS/callback endpoint | [▶ run](cards/vuln/saml-attacks.md#test-plan) |

## Other helpful primitives

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Domain / Subdomain Takeover](cards/vuln/domain-subdomain-takeover.md) | CNAME/A/AAAA/ALIAS/ANAME records pointing to deleted buckets/apps/pages/LBs (GitHub Pages, Heroku, Fastly, Netlify, Verc… | [▶ run](cards/vuln/domain-subdomain-takeover.md#test-plan) |
| [IDOR / BOLA (Insecure Direct Object Reference)](cards/vuln/idor.md) | Object-referencing params: path /api/user/1234, /files/<uuid>; query ?id=42, ?invoice=2024-00001; body {"user_id":321,"o… | [▶ run](cards/vuln/idor.md#test-plan) |
| [Mass Assignment (CWE-915) / BOPLA](cards/vuln/mass-assignment-cwe-915.md) | Self-service create/update endpoints: PUT/PATCH /api/users/{id}, PATCH /me, PUT /profile, PUT /api/orders/{id}, POST /ap… | [▶ run](cards/vuln/mass-assignment-cwe-915.md#test-plan) |
| [HTTP Parameter Pollution & JSON Injection](cards/vuln/parameter-pollution.md) | Security-sensitive actions keyed on a single param: ?from=, ?email=, ?api_key=, ?otp=, reset tokens, 2FA settings | [▶ run](cards/vuln/parameter-pollution.md#test-plan) |
| [Unicode Injection - post-validation normalization/Best-Fit t…](cards/vuln/unicode-injection.md) | Input validated then uppercased/lowercased/normalized before use (Unicode->ASCII transform after check) | [▶ run](cards/vuln/unicode-injection.md#test-plan) |
| [Stealing Sensitive Information from a Web Page](cards/vuln/sensitive-information-exfiltration.md) | A page renders session-dependent sensitive data (cookies, account info, credit-card / PII) based on the current authenti… | [▶ run](cards/vuln/sensitive-information-exfiltration.md#test-plan) |

## Web servers & middleware

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Apache HTTP Server Pentesting](cards/tech/apache.md) | Server: Apache/2.4.x banner | [card](cards/tech/apache.md) |
| [Nginx misconfiguration & CVE attack surface](cards/tech/nginx.md) | Response header `Server: nginx/<version>` (e.g. nginx/1.19.3) | [card](cards/tech/nginx.md) |
| [IIS / ASP.NET Internet Information Services](cards/tech/iis-internet-information-services.md) | Response header `Server: Microsoft-IIS/<version>` and `X-Powered-By: ASP.NET` | [card](cards/tech/iis-internet-information-services.md) |
| [Apache Tomcat](cards/tech/tomcat.md) | HTTP on port 8080 (default) or AJP connector on 8009 | [card](cards/tech/tomcat.md) |
| [Spring Boot Actuators](cards/tech/spring-actuators.md) | Endpoints: /health, /info, /env, /trace, /beans, /mappings, /dump, /heapdump, /logfile, /shutdown, /restart, /jolokia (S… | [card](cards/tech/spring-actuators.md) |
| [WebDAV (PUT/MOVE/COPY) Abuse](cards/tech/put-method-webdav.md) | OPTIONS response Allow/Public headers listing PUT, PROPFIND, COPY, MOVE, DELETE, PROPPATCH, MKCOL, LOCK | [card](cards/tech/put-method-webdav.md) |
| [uWSGI / WSGI Magic-Variable Exploitation](cards/tech/wsgi.md) | Python app served behind uWSGI (uwsgi protocol socket, e.g. socket=127.0.0.1:3031) | [card](cards/tech/wsgi.md) |
| [Werkzeug / Flask Debugger - Console RCE, PIN crack, CL.0 smu…](cards/tech/werkzeug.md) | /console endpoint present (Werkzeug interactive debugger) | [card](cards/tech/werkzeug.md) |

## Application frameworks & stacks

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Django](cards/tech/django.md) | csrftoken / sessionid cookies; sessionid as long signed blob (client-side session) | [card](cards/tech/django.md) |
| [Flask](cards/tech/flask.md) | Session cookie named session (Flask default), signed not encrypted — three dot-separated base64url-ish segments payload.… | [card](cards/tech/flask.md) |
| [Node.js Express — Middleware & Parser Attack Surface](cards/tech/nodejs-express.md) | Header X-Powered-By: Express | [card](cards/tech/nodejs-express.md) |
| [Angular Client- and Server-Side Security](cards/tech/angular.md) | Compiled bundle named [id].main.js in DevTools Sources, often with //# sourceMappingURL=[id].main.js.map | [card](cards/tech/angular.md) |
| [Vue.js — XSS Sinks & SSR Parser Differentials](cards/tech/vuejs.md) | v-html, v-bind:/:href/:src, v-on:/@, :is dynamic component, v-bind="attrs" object spread in templates | [card](cards/tech/vuejs.md) |
| [Next.js](cards/tech/nextjs.md) | /_next/static/<buildId>/ asset URLs and _buildManifest.js / _ssgManifest.js | [card](cards/tech/nextjs.md) |
| [Laravel Stack Attacks](cards/tech/laravel.md) | Cookies XSRF-TOKEN and laravel_session (Base64 of JSON {iv,value,mac,tag}) | [card](cards/tech/laravel.md) |
| [Symfony Framework Attacks](cards/tech/symphony.md) | Headers X-Powered-By: Symfony, X-Debug-Token, X-Debug-Token-Link | [card](cards/tech/symphony.md) |

## CMS, SaaS & managed platforms

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [WordPress Core, Plugin & Theme Pentesting](cards/tech/wordpress.md) | HTML source contains `<meta name="generator" content="WordPress X.Y">` | [card](cards/tech/wordpress.md) |
| [Joomla](cards/tech/joomla.md) | Meta tag: <meta name="generator" content="Joomla! - Open Source Content Management" /> | [card](cards/tech/joomla.md) |
| [Drupal](cards/tech/drupal.md) | HTML meta generator: content="Drupal ..." | [card](cards/tech/drupal.md) |
| [Moodle](cards/tech/moodle.md) | /<moodle>/README.txt, lib/upgrade.txt, question/upgrade.txt, composer.lock, composer.json, admin/environment.xml | [card](cards/tech/moodle.md) |
| [PrestaShop](cards/tech/prestashop.md) | PrestaShop storefront/back-office markers; versions 1.7.x and 8.x | [card](cards/tech/prestashop.md) |
| [Jira & Confluence](cards/tech/jira.md) | /rest/api/2/ or /rest/api/3/ endpoints respond | [card](cards/tech/jira.md) |
| [Grafana — Recon, Path Traversal & SQL-Expressions RCE](cards/tech/grafana.md) | Grafana login page / branding; /api/health returning JSON {commit,database,version} | [card](cards/tech/grafana.md) |
| [Rocket.Chat](cards/tech/rocket-chat.md) | Rocket.Chat web UI / login branding | [card](cards/tech/rocket-chat.md) |
| [Zabbix](cards/tech/zabbix.md) | Web UI vhost like zabbix.example.tld; frontend at /zabbix (Apache pkg) or / (Nginx pkg) | [card](cards/tech/zabbix.md) |
| [Microsoft SharePoint (ToolShell & BDC/Register RCE)](cards/tech/microsoft-sharepoint.md) | Paths /_layouts/15/ (e.g. SharePointHome.png, init.js with spPageContextInfo), /_vti_bin/client.svc (WCF/XSI), /_vti_bin… | [card](cards/tech/microsoft-sharepoint.md) |
| [Sitecore XP — Pre-auth Cache Poisoning to BinaryFormatter RC…](cards/tech/sitecore.md) | Paths under /sitecore/ (/sitecore/admin, /sitecore/shell, /sitecore/admin/login.aspx) | [card](cards/tech/sitecore.md) |

## APIs, buckets & integrations

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Web API Pentesting Methodology](cards/vuln/web-api-pentesting.md) | ?wsdl / application.wadl / openapi.json / swagger.json / /api-docs endpoints | [▶ run](cards/vuln/web-api-pentesting.md#test-plan) |
| [Firebase Realtime Database](cards/vuln/firebase-realtime-database.md) | App/mobile/web SDK calls to https://<database>.firebaseio.com/...json | [▶ run](cards/vuln/firebase-realtime-database.md#test-plan) |
| [ImageMagick Security](cards/vuln/imagemagick-security.md) | Image upload / avatar / thumbnail / document-conversion / CI-CD pipeline accepting user images | [▶ run](cards/vuln/imagemagick-security.md#test-plan) |
| [Artifactory Hacking Guide](cards/tech/artifactory-hacking-guide.md) | /artifactory/ and /access/ paths; jf-router/Traefik route ^/artifactory/(.*)$ -> Tomcat localhost:8081 | [card](cards/tech/artifactory-hacking-guide.md) |
| [Source Code Review / SAST Tools](cards/tool/code-review-tools.md) | Source repo available for white-box review | [card](cards/tool/code-review-tools.md) |

## Supply chain & identifier abuse

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [Dependency Confusion & Supply-Chain Substitution](cards/vuln/dependency-confusion.md) | Exposed manifests/lockfiles in repos or JS bundles: package.json, requirements.txt, package-lock.json, yarn.lock, pnpm-l… | [▶ run](cards/vuln/dependency-confusion.md#test-plan) |
| [Timing Attacks (Server-Side Web Timing Oracles)](cards/vuln/timing-attacks.md) | Two near-identical requests that differ in exactly one hypothesis (header present/absent, valid/invalid hostname, duplic… | [▶ run](cards/vuln/timing-attacks.md#test-plan) |
| [UUID Insecurities](cards/vuln/uuid-insecurities.md) | Resource/reset/session identifiers in 32-hex 8-4-4-4-12 UUID form in URLs or bodies (e.g. /reset/<uuid>) | [▶ run](cards/vuln/uuid-insecurities.md#test-plan) |

## Web3, extensions & tooling

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [DApps - Decentralized Applications](cards/vuln/dapps-decentralizedapplications.md) | window.ethereum usage in frontend JS | [▶ run](cards/vuln/dapps-decentralizedapplications.md#test-plan) |
| [Browser Extension Pentesting Methodology](cards/vuln/browser-extension-pentesting-methodology.md) | chrome-extension://<extension-id>/... URLs in page source or network; web_accessible_resources references | [▶ run](cards/vuln/browser-extension-pentesting-methodology.md#test-plan) |
| [Wfuzz - web fuzzing (FUZZ keyword substitution)](cards/tool/web-tool-wfuzz.md) | Any in-scope web app or API needing content/dir/param/vhost/method/value fuzzing | [card](cards/tool/web-tool-wfuzz.md) |
| [Burp Suite — Intruder payloads & multi-session authz testing](cards/tool/burp-suite.md) | Not a target fingerprint — this is a tooling page used across any web engagement | [card](cards/tool/burp-suite.md) |
| [Third-Party Tools and Resources](cards/tool/third-party-tools-and-resources.md) | Not a target-fingerprint page: this is a tooling catalog consulted when you need a tool for a recon/web/osint/firmware/w… | [card](cards/tool/third-party-tools-and-resources.md) |

## Full vuln coverage · remaining classes (sub-techniques, stacks & variants)

> Every vuln card not surfaced in a core bucket above — route by trigger exactly the same way. Alphabetical.

| Card | Trigger — fire when you see… | Test Plan |
|---|---|---|
| [basic .net deserialization objectdataprovider gadgets expand…](cards/vuln/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md) | ASP.NET / .NET backend (X-AspNet-Version, X-Powered-By: ASP.NET, __VIEWSTATE, .aspx, Windows server) | [▶ run](cards/vuln/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#test-plan) |
| [basic java deserialization objectinputstream readobject](cards/vuln/basic-java-deserialization-objectinputstream-readobject.md) | Endpoints/components accepting serialized Java object graphs (.ser blobs, base64 beginning rO0AB / hex aced0005) | [▶ run](cards/vuln/basic-java-deserialization-objectinputstream-readobject.md#test-plan) |
| [beyondtrust remote support mrs origin spoofing](cards/vuln/beyondtrust-remote-support-mrs-origin-spoofing.md) | BeyondTrust Remote Support appliance (tested build 24.1.2) | [▶ run](cards/vuln/beyondtrust-remote-support-mrs-origin-spoofing.md#test-plan) |
| [big binary files upload postgresql](cards/vuln/big-binary-files-upload-postgresql.md) | PostgreSQL backend reachable via SQL injection (especially SELECT-only / scalar-slot sinks) | [▶ run](cards/vuln/big-binary-files-upload-postgresql.md#test-plan) |
| [blocking main page to steal postmessage](cards/vuln/blocking-main-page-to-steal-postmessage.md) | Parent page sends a sensitive postMessage to an iframe/popup it created, especially with wildcard targetOrigin '*' | [▶ run](cards/vuln/blocking-main-page-to-steal-postmessage.md#test-plan) |
| [browext clickjacking](cards/vuln/browext-clickjacking.md) | Extension manifest.json with web_accessible_resources listing HTML pages (e.g. skin/*, popup.html, phishing.html, inpage… | [▶ run](cards/vuln/browext-clickjacking.md#test-plan) |
| [browext permissions and host_permissions](cards/vuln/browext-permissions-and-host_permissions.md) | manifest.json permissions: cookies, tabs, history, bookmarks, geolocation, clipboard, storage, scripting, webRequest | [▶ run](cards/vuln/browext-permissions-and-host_permissions.md#test-plan) |
| [browext xss example](cards/vuln/browext-xss-example.md) | Extension declares web_accessible_resources listing an HTML page (e.g. message.html, html/bookmarks.html) | [▶ run](cards/vuln/browext-xss-example.md#test-plan) |
| [browser http request smuggling](cards/vuln/browser-http-request-smuggling.md) | Server/intermediary reuses HTTP/1.1 or HTTP/2 connections across requests | [▶ run](cards/vuln/browser-http-request-smuggling.md#test-plan) |
| [bypassing sop with iframes 1](cards/vuln/bypassing-sop-with-iframes-1.md) | window.onmessage handler comparing e.origin !== window.origin | [▶ run](cards/vuln/bypassing-sop-with-iframes-1.md#test-plan) |
| [bypassing sop with iframes 2](cards/vuln/bypassing-sop-with-iframes-2.md) | message handler comparing e.source == someFrame.contentWindow (loose == ) | [▶ run](cards/vuln/bypassing-sop-with-iframes-2.md#test-plan) |
| [cache poisoning to dos](cards/vuln/cache-poisoning-to-dos.md) | Shared-cache headers in responses: X-Cache, CF-Cache-Status, Cache-Status, Age | [▶ run](cards/vuln/cache-poisoning-to-dos.md#test-plan) |
| [cache poisoning via url discrepancies](cards/vuln/cache-poisoning-via-url-discrepancies.md) | CDN in front of origin (Cloudflare, CloudFront, Nginx, Node, Spring, Rails, OpenLiteSpeed) | [▶ run](cards/vuln/cache-poisoning-via-url-discrepancies.md#test-plan) |
| [cgi](cards/vuln/cgi.md) | /cgi-bin/, /cgi-sys/ directories; *.cgi, *.pl, *.sh, *.py extensions | [▶ run](cards/vuln/cgi.md#test-plan) |
| [chrome cache to xss](cards/vuln/chrome-cache-to-xss.md) | API or debug endpoint reachable through one flow (e.g. fetch/XHR returning JSON) that can also be revisited as a top-lev… | [▶ run](cards/vuln/chrome-cache-to-xss.md#test-plan) |
| [client side prototype pollution](cards/vuln/client-side-prototype-pollution.md) | URL params of the form constructor[prototype][x]=y or __proto__[x]=y reflected into page behaviour | [▶ run](cards/vuln/client-side-prototype-pollution.md#test-plan) |
| [cloud ssrf](cards/vuln/cloud-ssrf.md) | App is hosted on a cloud provider (AWS EC2/ECS/EKS/Lambda/Beanstalk, GCP GCE/Cloud Run/Functions, Azure VM/App Service, … | [▶ run](cards/vuln/cloud-ssrf.md#test-plan) |
| [commons text string interpolation](cards/vuln/commons-text-string-interpolation.md) | Java app using Apache Commons Text StringSubstitutor / createInterpolator() | [▶ run](cards/vuln/commons-text-string-interpolation.md#test-plan) |
| [connection pool by destination example](cards/vuln/connection-pool-by-destination-example.md) | HTML injection rendered inside the victim origin (e.g. notes/comments) reachable via injection + CSRF | [▶ run](cards/vuln/connection-pool-by-destination-example.md#test-plan) |
| [connection pool example](cards/vuln/connection-pool-example.md) | Victim app renders attacker-influenced content ordered alphabetically (posts/notes/search results) so presence/absence s… | [▶ run](cards/vuln/connection-pool-example.md#test-plan) |
| [content spoofing text injection](cards/vuln/content-spoofing-text-injection.md) | Pages where a message comes from a parameter not a fixed list: ?error=, ?msg=, 404 pages echoing path, status/search pag… | [▶ run](cards/vuln/content-spoofing-text-injection.md#test-plan) |
| [cookie bomb onerror xs leak](cards/vuln/cookie-bomb---onerror-xs-leak.md) | App feature that turns controlled input names/values into Set-Cookie (e.g. save-preference endpoints) | [▶ run](cards/vuln/cookie-bomb---onerror-xs-leak.md#test-plan) |
| [cookie bomb](cards/vuln/cookie-bomb.md) | App or intermediary (CDN/proxy/server) that rejects requests with an oversized Cookie / request header (e.g. 400/431) | [▶ run](cards/vuln/cookie-bomb.md#test-plan) |
| [cookie jar overflow](cards/vuln/cookie-jar-overflow.md) | Attacker already has JS execution in the victim origin (XSS) | [▶ run](cards/vuln/cookie-jar-overflow.md#test-plan) |
| [cookie tossing](cards/vuln/cookie-tossing.md) | Session or CSRF cookie set without the __Host- prefix | [▶ run](cards/vuln/cookie-tossing.md#test-plan) |
| [csp bypass self unsafe inline with iframes](cards/vuln/csp-bypass-self---unsafe-inline-with-iframes.md) | Response header Content-Security-Policy: default-src 'self' 'unsafe-inline' | [▶ run](cards/vuln/csp-bypass-self---unsafe-inline-with-iframes.md#test-plan) |
| [css injection](cards/vuln/css-injection.md) | User input is reflected inside a <style> block, inline style= attribute, or compiled as LESS/SCSS | [▶ run](cards/vuln/css-injection.md#test-plan) |
| [cypher injection neo4j](cards/vuln/cypher-injection-neo4j.md) | App backed by Neo4j building Cypher by string concatenation (e.g. MATCH (c:Character) WHERE c.name = '<input>' RETURN c) | [▶ run](cards/vuln/cypher-injection-neo4j.md#test-plan) |
| [disable_functions bypass dl function](cards/vuln/disable_functions-bypass-dl-function.md) | phpinfo / foothold output: PHP_SAPI value of cli, embed, or cgi-from-cmdline (NOT fpm-fcgi / apache2handler) | [▶ run](cards/vuln/disable_functions-bypass-dl-function.md#test-plan) |
| [disable_functions bypass imagick less than 3.3.0 php greater…](cards/vuln/disable_functions-bypass-imagick-less-than-3.3.0-php-greater-than-5.4-exploit.md) | PHP Imagick extension present (Imagick <= 3.3.0, PHP >= 5.4 for original PoC) | [▶ run](cards/vuln/disable_functions-bypass-imagick-less-than-3.3.0-php-greater-than-5.4-exploit.md#test-plan) |
| [disable_functions bypass mod_cgi](cards/vuln/disable_functions-bypass-mod_cgi.md) | Apache serving PHP with mod_cgi enabled (check in_array('mod_cgi', apache_get_modules())) | [▶ run](cards/vuln/disable_functions-bypass-mod_cgi.md#test-plan) |
| [disable_functions bypass php 5.2.3 win32std ext protections …](cards/vuln/disable_functions-bypass-php-5.2.3-win32std-ext-protections-bypass.md) | Windows PHP target, very old branch where safe_mode still exists (PoC tested on PHP 5.2.3 / Windows XP SP2) | [▶ run](cards/vuln/disable_functions-bypass-php-5.2.3-win32std-ext-protections-bypass.md#test-plan) |
| [disable_functions bypass php 7.0 7.4 nix only](cards/vuln/disable_functions-bypass-php-7.0-7.4-nix-only.md) | PHP version banner 7.0, 7.1, 7.2, 7.3 or 7.4 on a *nix/Linux host (X-Powered-By: PHP/7.x, phpinfo) | [▶ run](cards/vuln/disable_functions-bypass-php-7.0-7.4-nix-only.md#test-plan) |
| [disable_functions bypass php fpm fastcgi](cards/vuln/disable_functions-bypass-php-fpm-fastcgi.md) | PHP-FPM worker listening on TCP 127.0.0.1:9000 or a Unix socket /var/run/php/php-fpm.sock (e.g. php7.0-fpm.sock) | [▶ run](cards/vuln/disable_functions-bypass-php-fpm-fastcgi.md#test-plan) |
| [disable_functions bypass php perl extension safe_mode bypass…](cards/vuln/disable_functions-bypass-php-perl-extension-safe_mode-bypass-exploit.md) | extension_loaded('perl') true / 'perl' in get_loaded_extensions() | [▶ run](cards/vuln/disable_functions-bypass-php-perl-extension-safe_mode-bypass-exploit.md#test-plan) |
| [disable_functions bypass via mem](cards/vuln/disable_functions-bypass-via-mem.md) | PHP with restrictive disable_functions but code-exec available (webshell/eval) | [▶ run](cards/vuln/disable_functions-bypass-via-mem.md#test-plan) |
| [disable_functions php 5.2.4 ioncube extension exploit](cards/vuln/disable_functions-php-5.2.4-ioncube-extension-exploit.md) | PHP 5.2.4 with ionCube Loader 6.5 (ioncube_loader_win_5.2.dll) on Windows | [▶ run](cards/vuln/disable_functions-php-5.2.4-ioncube-extension-exploit.md#test-plan) |
| [dom clobbering](cards/vuln/dom-clobbering.md) | App renders attacker HTML through a sanitizer that KEEPS id and name attributes (e.g. DOMPurify default) | [▶ run](cards/vuln/dom-clobbering.md#test-plan) |
| [dom xss](cards/vuln/dom-xss.md) | JS reads from document.URL / document.documentURI / document.baseURI / location / location.search / location.hash / docu… | [▶ run](cards/vuln/dom-xss.md#test-plan) |
| [dotnet soap wsdl client exploitation](cards/vuln/dotnet-soap-wsdl-client-exploitation.md) | App functionality that accepts a WSDL URL or lets users configure SOAP endpoints | [▶ run](cards/vuln/dotnet-soap-wsdl-client-exploitation.md#test-plan) |
| [el expression language](cards/vuln/el-expression-language.md) | .jsp / .jsf file extensions, "Servlet" in headers, Java stack traces | [▶ run](cards/vuln/el-expression-language.md#test-plan) |
| [event loop blocking lazy images](cards/vuln/event-loop-blocking---lazy-images.md) | Target renders attacker-injectable posts/content in a deterministic order (e.g. alphabetical) and allows HTML injection | [▶ run](cards/vuln/event-loop-blocking---lazy-images.md#test-plan) |
| [exploiting __viewstate knowing the secret](cards/vuln/exploiting-__viewstate-knowing-the-secret.md) | Hidden __VIEWSTATE field in ASPX page responses | [▶ run](cards/vuln/exploiting-__viewstate-knowing-the-secret.md#test-plan) |
| [exploiting __viewstate parameter](cards/vuln/exploiting-__viewstate-parameter.md) | Hidden form field __VIEWSTATE (base64) in HTML responses | [▶ run](cards/vuln/exploiting-__viewstate-parameter.md#test-plan) |
| [express prototype pollution gadgets](cards/vuln/express-prototype-pollution-gadgets.md) | Express app reflecting request JSON via res.send(obj) | [▶ run](cards/vuln/express-prototype-pollution-gadgets.md#test-plan) |
| [forced extension load preferences mac forgery windows](cards/vuln/forced-extension-load-preferences-mac-forgery-windows.md) | Windows Chromium profile files: %USERPROFILE%/AppData/Local/Google/Chrome/User Data/Default/Secure Preferences (non-doma… | [▶ run](cards/vuln/forced-extension-load-preferences-mac-forgery-windows.md#test-plan) |
| [hql jpql injection](cards/vuln/hql-jpql-injection.md) | Java app using Hibernate/JPA (session.createQuery, from Entity where ...) | [▶ run](cards/vuln/hql-jpql-injection.md#test-plan) |
| [http2 protocol dos](cards/vuln/http2-protocol-dos.md) | Target speaks HTTP/2: ALPN h2 over TLS, or h2c with prior knowledge on cleartext ports | [▶ run](cards/vuln/http2-protocol-dos.md#test-plan) |
| [iframes in xss and csp](cards/vuln/iframes-in-xss-and-csp.md) | Reflected/injected HTML allowing <iframe> tags or srcdoc attribute | [▶ run](cards/vuln/iframes-in-xss-and-csp.md#test-plan) |
| [integer overflow](cards/vuln/integer-overflow.md) | Numeric request params: id, offset, count, limit | [▶ run](cards/vuln/integer-overflow.md#test-plan) |
| [java apache shiro rememberme](cards/vuln/java-apache-shiro-rememberme.md) | Cookie named rememberMe (or any long Base64 cookie) answered by the server with Set-Cookie: rememberMe=deleteMe; Max-Age… | [▶ run](cards/vuln/java-apache-shiro-rememberme.md#test-plan) |
| [java dns deserialization and gadgetprobe](cards/vuln/java-dns-deserialization-and-gadgetprobe.md) | Java serialization magic bytes in requests/responses: hex AC ED 00 05 or base64 prefix rO0AB | [▶ run](cards/vuln/java-dns-deserialization-and-gadgetprobe.md#test-plan) |
| [java hessian burlap amf deserialization](cards/vuln/java-hessian-burlap-amf-deserialization.md) | Content-Type: application/x-hessian request/response | [▶ run](cards/vuln/java-hessian-burlap-amf-deserialization.md#test-plan) |
| [java jsf viewstate .faces deserialization](cards/vuln/java-jsf-viewstate-.faces-deserialization.md) | Hidden form field named `javax.faces.ViewState` in HTML responses | [▶ run](cards/vuln/java-jsf-viewstate-.faces-deserialization.md#test-plan) |
| [java servlet filter memory shells](cards/vuln/java-servlet-filter-memory-shells.md) | Java web app running in Tomcat or Jetty servlet container | [▶ run](cards/vuln/java-servlet-filter-memory-shells.md#test-plan) |
| [java signedobject gated deserialization](cards/vuln/java-signedobject-gated-deserialization.md) | HTTP endpoint that processes an attacker-supplied byte[] expected to be a serialized SignedObject | [▶ run](cards/vuln/java-signedobject-gated-deserialization.md#test-plan) |
| [java transformers to rutime exec payload](cards/vuln/java-transformers-to-rutime-exec-payload.md) | Java app accepting serialized objects (base64 blobs beginning rO0AB / 0xAC 0xED 0x00 0x05) | [▶ run](cards/vuln/java-transformers-to-rutime-exec-payload.md#test-plan) |
| [javascript execution xs leak](cards/vuln/javascript-execution-xs-leak.md) | Authenticated cross-origin target whose response differs by a secret-dependent branch | [▶ run](cards/vuln/javascript-execution-xs-leak.md#test-plan) |
| [jinja2 ssti](cards/vuln/jinja2-ssti.md) | Flask/Python app using render_template_string or jinja2.Template on attacker-influenced input | [▶ run](cards/vuln/jinja2-ssti.md#test-plan) |
| [jndi java naming and directory interface and log4shell](cards/vuln/jndi-java-naming-and-directory-interface-and-log4shell.md) | Java backend (servlet/Spring/Tomcat, .jar/.war, Java stack traces) | [▶ run](cards/vuln/jndi-java-naming-and-directory-interface-and-log4shell.md#test-plan) |
| [js hoisting](cards/vuln/js-hoisting.md) | Reflected injection lands mid-script, inside or after a call to an undeclared identifier (e.g. vulnerableFunction('test'… | [▶ run](cards/vuln/js-hoisting.md#test-plan) |
| [legacy php safe mode bypasses](cards/vuln/legacy-php-safe-mode-bypasses.md) | ini_get('safe_mode') enabled (PHP <= 5.3; removed in 5.4.0) | [▶ run](cards/vuln/legacy-php-safe-mode-bypasses.md#test-plan) |
| [less code injection](cards/vuln/less-code-injection.md) | Parameter directly embedded into a stylesheet string parsed by a LESS engine (e.g. ?param= reflected into CSS) | [▶ run](cards/vuln/less-code-injection.md#test-plan) |
| [lfi2rce via compress.zlib php_stream_prefer_studio path disc…](cards/vuln/lfi2rce-via-compress.zlib---php_stream_prefer_studio---path-disclosure.md) | User controls a complete filename passed to a filesystem function (no forcibly-appended suffix) | [▶ run](cards/vuln/lfi2rce-via-compress.zlib---php_stream_prefer_studio---path-disclosure.md#test-plan) |
| [lfi2rce via eternal waiting](cards/vuln/lfi2rce-via-eternal-waiting.md) | PHP app with Local File Inclusion controlling a relative path inside include() | [▶ run](cards/vuln/lfi2rce-via-eternal-waiting.md#test-plan) |
| [lfi2rce via nginx temp files](cards/vuln/lfi2rce-via-nginx-temp-files.md) | PHP behind an nginx reverse proxy that buffers request bodies to disk (default client_body_buffer_size ~8KB) | [▶ run](cards/vuln/lfi2rce-via-nginx-temp-files.md#test-plan) |
| [lfi2rce via php filters](cards/vuln/lfi2rce-via-php-filters.md) | PHP app with file inclusion sink: include/require/include_once with user-controlled path (?file=, ?page=, ?action=includ… | [▶ run](cards/vuln/lfi2rce-via-php-filters.md#test-plan) |
| [lfi2rce via phpinfo](cards/vuln/lfi2rce-via-phpinfo.md) | A page rendering phpinfo() output (INFO_VARIABLES section showing $_FILES / EGPCS) | [▶ run](cards/vuln/lfi2rce-via-phpinfo.md#test-plan) |
| [lfi2rce via temp file uploads](cards/vuln/lfi2rce-via-temp-file-uploads.md) | Confirmed LFI/include() taking attacker-controlled path (e.g. ?inc=, ?i=, ?page=) | [▶ run](cards/vuln/lfi2rce-via-temp-file-uploads.md#test-plan) |
| [livewire hydration synthesizer abuse](cards/vuln/livewire-hydration-synthesizer-abuse.md) | POST requests to /livewire/update | [▶ run](cards/vuln/livewire-hydration-synthesizer-abuse.md#test-plan) |
| [ms access sql injection](cards/vuln/ms-access-sql-injection.md) | ASP / classic .asp endpoints with numeric or string injection point | [▶ run](cards/vuln/ms-access-sql-injection.md#test-plan) |
| [mssql injection](cards/vuln/mssql-injection.md) | MSSQL backend (SQL Server), error text referencing @@version, information_schema, T-SQL constructs | [▶ run](cards/vuln/mssql-injection.md#test-plan) |
| [mysql injection](cards/vuln/mysql-injection.md) | Backend errors mentioning MySQL/MariaDB or information_schema | [▶ run](cards/vuln/mysql-injection.md#test-plan) |
| [mysql ssrf](cards/vuln/mysql-ssrf.md) | MySQL/MariaDB/Percona backend reachable via SQLi | [▶ run](cards/vuln/mysql-ssrf.md#test-plan) |
| [network privesc port scanner and ntlm chanllenge response di…](cards/vuln/network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md) | PostgreSQL backend (>=9.1 for CREATE EXTENSION dblink), SQL injection or direct DB role access | [▶ run](cards/vuln/network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md#test-plan) |
| [oracle injection](cards/vuln/oracle-injection.md) | Oracle DB backend (ORA-##### error codes in responses, e.g. ORA-31203, ORA-29276, ORA-29263, ORA-24247, ORA-29257) | [▶ run](cards/vuln/oracle-injection.md#test-plan) |
| [other js tricks](cards/vuln/other-js-tricks.md) | Reflected/DOM XSS sink where a filter or WAF strips specific chars | [▶ run](cards/vuln/other-js-tricks.md#test-plan) |
| [performance.now force heavy task](cards/vuln/performance.now---force-heavy-task.md) | Authenticated endpoint embeddable cross-origin via <object>/<iframe> (SameSite/CSP permitting) | [▶ run](cards/vuln/performance.now---force-heavy-task.md#test-plan) |
| [performance.now example](cards/vuln/performance.now-example.md) | postMessage handler that writes attacker HTML into innerHTML via a 'preview'/'search' op | [▶ run](cards/vuln/performance.now-example.md#test-plan) |
| [phar deserialization](cards/vuln/phar-deserialization.md) | PHP application (PHP < 8.0 for automatic metadata deserialization) | [▶ run](cards/vuln/phar-deserialization.md#test-plan) |
| [php deserialization autoload classes](cards/vuln/php-deserialization---autoload-classes.md) | App calls unserialize() on user-controlled data (cookie, POST field, ?p= param, .coverage file) | [▶ run](cards/vuln/php-deserialization---autoload-classes.md#test-plan) |
| [php rce abusing object creation new usd_get a usd_get b](cards/vuln/php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md) | Source pattern new $var($arg) where $var/$arg derive from GET/POST/JSON | [▶ run](cards/vuln/php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md#test-plan) |
| [php ssrf](cards/vuln/php-ssrf.md) | PHP backend passing user-controlled URLs into file_get_contents()/fopen()/file()/md5_file() | [▶ run](cards/vuln/php-ssrf.md#test-plan) |
| [pl pgsql password bruteforce](cards/vuln/pl-pgsql-password-bruteforce.md) | PostgreSQL back end reachable via SQL injection or direct query access | [▶ run](cards/vuln/pl-pgsql-password-bruteforce.md#test-plan) |
| [postgresql injection](cards/vuln/postgresql-injection.md) | PostgreSQL backend confirmed via SQLi (error strings, pg_sleep timing) | [▶ run](cards/vuln/postgresql-injection.md#test-plan) |
| [prototype pollution to rce](cards/vuln/prototype-pollution-to-rce.md) | Node.js backend handling user JSON that is merged/cloned (recursive merge, Object.assign, lodash _.merge, deep extend) | [▶ run](cards/vuln/prototype-pollution-to-rce.md#test-plan) |
| [python yaml deserialization](cards/vuln/python-yaml-deserialization.md) | App ingests user-supplied YAML (config upload, import feature, API body) | [▶ run](cards/vuln/python-yaml-deserialization.md#test-plan) |
| [rce with postgresql extensions](cards/vuln/rce-with-postgresql-extensions.md) | PostgreSQL backend reachable with superuser privileges (direct creds or stacked-query SQLi) | [▶ run](cards/vuln/rce-with-postgresql-extensions.md#test-plan) |
| [rce with postgresql languages](cards/vuln/rce-with-postgresql-languages.md) | Authenticated/injected access to a PostgreSQL database | [▶ run](cards/vuln/rce-with-postgresql-languages.md#test-plan) |
| [reflected file download](cards/vuln/reflected-file-download.md) | JSON / JSONP API endpoints that echo input (callback params, error messages echoing invalid value/path, stored data fetc… | [▶ run](cards/vuln/reflected-file-download.md#test-plan) |
| [request smuggling in http 2 downgrades](cards/vuln/request-smuggling-in-http-2-downgrades.md) | Edge speaks HTTP/2 (ALPN h2; 'Using HTTP2' in curl -v --http2) but origin infra is HTTP/1.1 (CDN/WAF/load-balancer front… | [▶ run](cards/vuln/request-smuggling-in-http-2-downgrades.md#test-plan) |
| [ruby class pollution](cards/vuln/ruby-class-pollution.md) | Ruby app parsing JSON/user input then recursively merging it into an object's attributes | [▶ run](cards/vuln/ruby-class-pollution.md#test-plan) |
| [saml basics](cards/vuln/saml-basics.md) | SAMLRequest / SAMLResponse / RelayState parameters | [▶ run](cards/vuln/saml-basics.md#test-plan) |
| [second order injection sqlmap](cards/vuln/second-order-injection-sqlmap.md) | Input stored in one endpoint but rendered/consumed by a different view/export/moderation/admin endpoint | [▶ run](cards/vuln/second-order-injection-sqlmap.md#test-plan) |
| [server side javascript injection](cards/vuln/server-side-javascript-injection.md) | Node.js app with calculators, formula/rule fields, filter/sort expressions, custom-script options | [▶ run](cards/vuln/server-side-javascript-injection.md#test-plan) |
| [shadow dom](cards/vuln/shadow-dom.md) | Web Components / custom elements with attachShadow usage | [▶ run](cards/vuln/shadow-dom.md#test-plan) |
| [some same origin method execution](cards/vuln/some-same-origin-method-execution.md) | JSONP or callback endpoint that reflects a callback identifier into a <script> response | [▶ run](cards/vuln/some-same-origin-method-execution.md#test-plan) |
| [spring data binding classloader manipulation](cards/vuln/spring-data-binding-classloader-manipulation.md) | Spring MVC/WebFlux app with controller methods taking @ModelAttribute or plain POJO args bound from query string / x-www… | [▶ run](cards/vuln/spring-data-binding-classloader-manipulation.md#test-plan) |
| [sql login bypass](cards/vuln/sql-login-bypass.md) | A login/authentication form building a WHERE username=.. AND password=.. query | [▶ run](cards/vuln/sql-login-bypass.md#test-plan) |
| [sqlite injection](cards/vuln/sqlite-injection.md) | Back end fingerprinted as SQLite (sqlite_version(), last_insert_rowid(), RANDOMBLOB heavy-query delay) | [▶ run](cards/vuln/sqlite-injection.md#test-plan) |
| [ssrf vulnerable platforms](cards/vuln/ssrf-vulnerable-platforms.md) | User-registerable callback/webhook URL that the server fetches later (SaaS dashboards, Git services, on-call, crawlers, … | [▶ run](cards/vuln/ssrf-vulnerable-platforms.md#test-plan) |
| [steal postmessage modifying iframe location](cards/vuln/steal-postmessage-modifying-iframe-location.md) | Target page lacks X-Frame-Options and CSP frame-ancestors (framable) | [▶ run](cards/vuln/steal-postmessage-modifying-iframe-location.md#test-plan) |
| [svg sanitizer bypasses](cards/vuln/svg-sanitizer-bypasses.md) | App accepts SVG upload and serves/renders it in a script-capable context (direct navigation or embedded document, not pl… | [▶ run](cards/vuln/svg-sanitizer-bypasses.md#test-plan) |
| [unicode normalization](cards/vuln/unicode-normalization.md) | A value echoed back changes after submission (sent KELVIN SIGN U+212A %e2%84%aa, 'K' comes back) -> normalization in use | [▶ run](cards/vuln/unicode-normalization.md#test-plan) |
| [url format bypass](cards/vuln/url-format-bypass.md) | A URL/host/hostname parameter that the server fetches (url=, next=, redirect=, webhook, image import, PDF/preview fetche… | [▶ run](cards/vuln/url-format-bypass.md#test-plan) |
| [url max length client side](cards/vuln/url-max-length-client-side.md) | Target is Chromium-based (behavior is Chromium-specific; kMaxURLChars = 2*1024*1024 = 2,097,152) | [▶ run](cards/vuln/url-max-length-client-side.md#test-plan) |
| [via php_session_upload_progress](cards/vuln/via-php_session_upload_progress.md) | PHP backend with a reachable LFI/file-inclusion sink | [▶ run](cards/vuln/via-php_session_upload_progress.md#test-plan) |
| [web vulnerabilities methodology](cards/vuln/web-vulnerabilities-methodology.md) | Intermediary proxies / CDN in front of origin (Cloudflare, Akamai, Fastly, Varnish) → smuggling, cache poison/deception,… | [▶ run](cards/vuln/web-vulnerabilities-methodology.md#test-plan) |
| [web vulns list](cards/vuln/web-vulns-list.md) | Any endpoint that reflects user input into response body, headers, redirects, or downstream API paths | [▶ run](cards/vuln/web-vulns-list.md#test-plan) |
| [xml injection](cards/vuln/xml-injection.md) | User input embedded into a server-constructed XML document (XML store record, SOAP/XML-RPC request to a backend) | [▶ run](cards/vuln/xml-injection.md#test-plan) |
| [xss in markdown](cards/vuln/xss-in-markdown.md) | User-controlled Markdown rendered to HTML (comments, tickets, profiles, notes, chat, README preview) | [▶ run](cards/vuln/xss-in-markdown.md#test-plan) |
| [xss information exfiltration payload](cards/vuln/xss-information-exfiltration-payload.md) | Confirmed JS execution context (reflected/stored/DOM XSS) where arbitrary script runs | [▶ run](cards/vuln/xss-information-exfiltration-payload.md#test-plan) |

---

_232 routed entries · 16 core surfaces + full-coverage tail · 198 vuln cards carry an executable Test Plan (100% of vuln cards)._

