# METHODOLOGY — the ordered web playbook

> Derived from HackTricks *Web Vulnerabilities Methodology*, organized by **input shape & component**. Core checklist below; **appendices** index every sub-technique, added stack, and recon page (280 cards total). Router: [TRIGGERS.md](TRIGGERS.md). The card feeds **hypotheses** — prove on-target and pass the 8-gate.

**Order:** `Orient → Fingerprint → Route → Hypothesize → Stage → [operator fires] → Analyze → Escalate → Validate → Report → Write-back`  ·  **Floor:** scope-is-law · controlled-accounts · stop-on-PII · no-destructive · honest-severity · operator-fires · proxy-on.

## Proxies & the edge

Intermediary proxies/CDNs: parsing, caching, routing differentials.

- [ ] [Abusing Hop-by-Hop Headers](cards/vuln/abusing-hop-by-hop-headers.md)
- [ ] [Cache Poisoning and Cache Deception](cards/vuln/cache-deception.md)
- [ ] [HTTP Connection Contamination](cards/vuln/http-connection-contamination.md)
- [ ] [HTTP Connection-State Request Smuggling (first-request routing/validation)](cards/vuln/http-connection-request-smuggling.md)
- [ ] [HTTP Request Smuggling / HTTP Desync](cards/vuln/http-request-smuggling.md)
- [ ] [HTTP Response Smuggling / Desync](cards/vuln/http-response-smuggling-desync.md)
- [ ] [Upgrade Header Smuggling (H2C & WebSocket Smuggling)](cards/vuln/h2c-smuggling.md)
- [ ] [Server-Side Includes (SSI) / Edge-Side Includes (ESI) Injection](cards/vuln/server-side-inclusion-edge-side-inclusion-injection.md)
- [ ] [Uncovering CloudFlare](cards/tech/uncovering-cloudflare.md)
- [ ] [XSLT Server-Side Injection](cards/vuln/xslt-server-side-injection-extensible-stylesheet-language-transformations.md)
- [ ] [Proxy / WAF Protections Bypass](cards/vuln/proxy-waf-protections-bypass.md)

## User input · Reflected values

Input reflected into the response; find the exact context first.

- [ ] [Client-Side Path Traversal (CSPT / OSRF)](cards/vuln/client-side-path-traversal.md)
- [ ] [Client-Side Template Injection (CSTI)](cards/vuln/client-side-template-injection-csti.md)
- [ ] [OS Command Injection](cards/vuln/command-injection.md)
- [ ] [CRLF (%0D%0A) Injection / HTTP Response Splitting](cards/vuln/crlf-0d-0a.md)
- [ ] [Dangling Markup — HTML Scriptless Injection](cards/vuln/dangling-markup-html-scriptless-injection.md)
- [ ] [File Inclusion and Path Traversal (LFI/RFI)](cards/vuln/file-inclusion.md)
- [ ] [Open Redirect (+ XSS / OAuth / traversal pivots)](cards/vuln/open-redirect.md)
- [ ] [Node.js __proto__ and Prototype Pollution](cards/vuln/nodejs-proto-prototype-pollution.md)
- [ ] [SSRF (Server-Side Request Forgery)](cards/vuln/ssrf-server-side-request-forgery.md)
- [ ] [Server-Side Template Injection (SSTI)](cards/vuln/ssti-server-side-template-injection.md)
- [ ] [Reverse Tab Nabbing](cards/vuln/reverse-tab-nabbing.md)
- [ ] [XSS (Cross-Site Scripting)](cards/vuln/xss-cross-site-scripting.md)
- [ ] [Abusing Service Workers](cards/vuln/abusing-service-workers.md)
- [ ] [WASM Linear-Memory Template Overwrite -> DOM XSS](cards/vuln/wasm-linear-memory-template-overwrite-xss.md)
- [ ] [XSSI (Cross-Site Script Inclusion)](cards/vuln/xssi-cross-site-script-inclusion.md)
- [ ] [XS-Search / XS-Leaks](cards/vuln/xs-search.md)
- [ ] [Reflecting Techniques — PoCs & Polyglots Cheatsheet](cards/vuln/pocs-and-polygloths-cheatsheet.md)

## User input · Search functionalities

Backend search abused to query arbitrary data.

- [ ] [File Inclusion and Path Traversal (LFI/RFI)](cards/vuln/file-inclusion.md)
- [ ] [NoSQL Injection (MongoDB)](cards/vuln/nosql-injection.md)
- [ ] [LDAP Injection](cards/vuln/ldap-injection.md)
- [ ] [Regular Expression Denial of Service (ReDoS)](cards/vuln/regular-expression-denial-of-service-redos.md)
- [ ] [SQL Injection](cards/vuln/sql-injection.md)
- [ ] [ORM Injection / ORM Leak Oracles](cards/vuln/orm-injection.md)
- [ ] [RSQL Injection](cards/vuln/rsql-injection.md)
- [ ] [XPath Injection](cards/vuln/xpath-injection.md)

## User input · Forms, WebSockets & PostMessage

Request-forgery & message-trust.

- [ ] [Cross-Site Request Forgery (CSRF) and bypasses](cards/vuln/csrf-cross-site-request-forgery.md)
- [ ] [WebSocket Attacks](cards/vuln/websocket-attacks.md)
- [ ] [Phone-Number / tel URI Parameter Injection & OTP Normalization](cards/vuln/phone-number-injections.md)
- [ ] [postMessage Vulnerabilities](cards/vuln/postmessage-vulnerabilities.md)

## User input · HTTP headers

Header-gated framing/cookie/policy bugs.

- [ ] [Clickjacking](cards/vuln/clickjacking.md)
- [ ] [Iframe Traps — Persisting Same-Origin XSS](cards/vuln/iframe-traps.md)
- [ ] [Content Security Policy (CSP) Bypass](cards/vuln/content-security-policy-csp-bypass.md)
- [ ] [Cookies Hacking](cards/vuln/hacking-with-cookies.md)
- [ ] [CORS - Misconfigurations & Bypass](cards/vuln/cors-bypass.md)
- [ ] [Referer Header & Referrer Policy Leakage](cards/vuln/referer-header-and-referrer-policy.md)
- [ ] [Reset/Forgotten Password Bypass](cards/vuln/reset-password.md)
- [ ] [Special HTTP Headers](cards/vuln/special-http-headers.md)

## Bypasses & workflow abuse

Verification/flow logic worked around.

- [ ] [2FA / MFA / OTP Bypass](cards/vuln/2fa-bypass.md)
- [ ] [Bypass Payment Process](cards/vuln/bypass-payment-process.md)
- [ ] [Business Logic Vulnerabilities](cards/vuln/business-logic-vulnerabilities.md)
- [ ] [Captcha Bypass](cards/vuln/captcha-bypass.md)
- [ ] [Account Takeover](cards/vuln/account-takeover.md)
- [ ] [403 & 401 Bypasses](cards/vuln/403-and-401-bypasses.md)
- [ ] [Login Bypass](cards/vuln/login-bypass.md)
- [ ] [Race Conditions (TOCTOU / hidden substates)](cards/vuln/race-condition.md)
- [ ] [Rate Limit Bypass](cards/vuln/rate-limit-bypass.md)
- [ ] [Application-Layer DoS (Unrestricted Resource Consumption, API4:2023)](cards/vuln/application-layer-dos.md)
- [ ] [Registration & Takeover Vulnerabilities](cards/vuln/registration-vulnerabilities.md)

## Structured objects / formats

Serialized/structured input fingerprinted by format.

- [ ] [Insecure Deserialization (multi-language)](cards/vuln/deserialization.md)
- [ ] [Email Injections](cards/vuln/email-injections.md)
- [ ] [JWT Vulnerabilities (JSON Web Tokens)](cards/vuln/hacking-jwt-json-web-tokens.md)
- [ ] [JSON, XML, and YAML Hacking and Issues](cards/vuln/json-xml-yaml-hacking.md)
- [ ] [XXE - XML External Entity](cards/vuln/xxe-xee-xml-external-entity.md)
- [ ] [GraphQL Security Testing](cards/vuln/graphql.md)
- [ ] [gRPC-Web Pentesting](cards/vuln/grpc-web-pentest.md)
- [ ] [SOAP/JAX-WS ThreadLocal Authentication Bypass](cards/vuln/soap-jax-ws-threadlocal-auth-bypass.md)
- [ ] [Webhook Security (Inbound Webhook Forgery)](cards/vuln/webhook-security.md)

## Files

Upload sinks, user-input file generation.

- [ ] [File Upload](cards/vuln/file-upload.md)
- [ ] [Formula/CSV/Doc/LaTeX/GhostScript Injection](cards/vuln/formula-csv-doc-latex-ghostscript-injection.md)
- [ ] [PDF Injection (object/action injection in generated PDFs)](cards/vuln/pdf-injection.md)
- [ ] [Server-Side XSS via Dynamic PDF Generation](cards/vuln/server-side-xss-dynamic-pdf.md)

## External identity management

OAuth/SAML/passkeys — abuse the ceremony.

- [ ] [OAuth to Account Takeover](cards/vuln/oauth-to-account-takeover.md)
- [ ] [SAML Attacks](cards/vuln/saml-attacks.md)

## Other helpful primitives

Bugs that unlock/amplify others.

- [ ] [Domain / Subdomain Takeover](cards/vuln/domain-subdomain-takeover.md)
- [ ] [IDOR / BOLA (Insecure Direct Object Reference)](cards/vuln/idor.md)
- [ ] [Mass Assignment (CWE-915) / BOPLA](cards/vuln/mass-assignment-cwe-915.md)
- [ ] [HTTP Parameter Pollution & JSON Injection](cards/vuln/parameter-pollution.md)
- [ ] [Unicode Injection - post-validation normalization/Best-Fit to ASCII metachars](cards/vuln/unicode-injection.md)
- [ ] [Stealing Sensitive Information from a Web Page](cards/vuln/sensitive-information-exfiltration.md)

## Web servers & middleware

Edge-stack misconfig → app-layer impact.

- [ ] [Apache HTTP Server Pentesting](cards/tech/apache.md)
- [ ] [Nginx misconfiguration & CVE attack surface](cards/tech/nginx.md)
- [ ] [IIS / ASP.NET Internet Information Services](cards/tech/iis-internet-information-services.md)
- [ ] [Apache Tomcat](cards/tech/tomcat.md)
- [ ] [Spring Boot Actuators](cards/tech/spring-actuators.md)
- [ ] [WebDAV (PUT/MOVE/COPY) Abuse](cards/tech/put-method-webdav.md)
- [ ] [uWSGI / WSGI Magic-Variable Exploitation](cards/tech/wsgi.md)
- [ ] [Werkzeug / Flask Debugger - Console RCE, PIN crack, CL.0 smuggle](cards/tech/werkzeug.md)

## Application frameworks & stacks

Framework endpoints, gadgets, defaults. Pull bundles+*.map.

- [ ] [Django](cards/tech/django.md)
- [ ] [Flask](cards/tech/flask.md)
- [ ] [Node.js Express — Middleware & Parser Attack Surface](cards/tech/nodejs-express.md)
- [ ] [Angular Client- and Server-Side Security](cards/tech/angular.md)
- [ ] [Vue.js — XSS Sinks & SSR Parser Differentials](cards/tech/vuejs.md)
- [ ] [Next.js](cards/tech/nextjs.md)
- [ ] [Laravel Stack Attacks](cards/tech/laravel.md)
- [ ] [Symfony Framework Attacks](cards/tech/symphony.md)

## CMS, SaaS & managed platforms

Known exploits, weak plugins, admin endpoints.

- [ ] [WordPress Core, Plugin & Theme Pentesting](cards/tech/wordpress.md)
- [ ] [Joomla](cards/tech/joomla.md)
- [ ] [Drupal](cards/tech/drupal.md)
- [ ] [Moodle](cards/tech/moodle.md)
- [ ] [PrestaShop](cards/tech/prestashop.md)
- [ ] [Jira & Confluence](cards/tech/jira.md)
- [ ] [Grafana — Recon, Path Traversal & SQL-Expressions RCE](cards/tech/grafana.md)
- [ ] [Rocket.Chat](cards/tech/rocket-chat.md)
- [ ] [Zabbix](cards/tech/zabbix.md)
- [ ] [Microsoft SharePoint (ToolShell & BDC/Register RCE)](cards/tech/microsoft-sharepoint.md)
- [ ] [Sitecore XP — Pre-auth Cache Poisoning to BinaryFormatter RCE](cards/tech/sitecore.md)

## APIs, buckets & integrations

Parsing/storage weaknesses.

- [ ] [Web API Pentesting Methodology](cards/vuln/web-api-pentesting.md)
- [ ] [Firebase Realtime Database](cards/vuln/firebase-realtime-database.md)
- [ ] [ImageMagick Security](cards/vuln/imagemagick-security.md)
- [ ] [Artifactory Hacking Guide](cards/tech/artifactory-hacking-guide.md)
- [ ] [Source Code Review / SAST Tools](cards/tool/code-review-tools.md)

## Supply chain & identifier abuse

Pipelines & predictable identifiers.

- [ ] [Dependency Confusion & Supply-Chain Substitution](cards/vuln/dependency-confusion.md)
- [ ] [Timing Attacks (Server-Side Web Timing Oracles)](cards/vuln/timing-attacks.md)
- [ ] [UUID Insecurities](cards/vuln/uuid-insecurities.md)

## Web3, extensions & tooling

Wallets, extensions, fuzzing/tooling.

- [ ] [DApps - Decentralized Applications](cards/vuln/dapps-decentralizedapplications.md)
- [ ] [Browser Extension Pentesting Methodology](cards/vuln/browser-extension-pentesting-methodology.md)
- [ ] [Wfuzz - web fuzzing (FUZZ keyword substitution)](cards/tool/web-tool-wfuzz.md)
- [ ] [Burp Suite — Intruder payloads & multi-session authz testing](cards/tool/burp-suite.md)
- [ ] [Third-Party Tools and Resources](cards/tool/third-party-tools-and-resources.md)

## Appendix A — Sub-techniques & deep dives

_Nested pages under a class above. Pull when that class confirms._


**browser-extension-pentesting-methodology**
- [Browser Extension ClickJacking](cards/vuln/browext-clickjacking.md)
- [Browser Extension XSS Example](cards/vuln/browext-xss-example.md)
- [Browser Extension permissions & host_permissions Abuse](cards/vuln/browext-permissions-and-host_permissions.md)
- [Chromium Forced Extension Load via Preferences MAC Forgery (Windows)](cards/vuln/forced-extension-load-preferences-mac-forgery-windows.md)

**cache-deception**
- [Cache Poisoning to DoS (CPDoS)](cards/vuln/cache-poisoning-to-dos.md)
- [Cache poisoning via cache/origin URL discrepancies](cards/vuln/cache-poisoning-via-url-discrepancies.md)

**content-security-policy-csp-bypass**
- [CSP Bypass via 'self' + 'unsafe-inline' with Iframes](cards/vuln/csp-bypass-self---unsafe-inline-with-iframes.md)

**deserialization**
- [.NET Deserialization: ObjectDataProvider / ExpandedWrapper / Json.NET](cards/vuln/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md)
- [ASP.NET __VIEWSTATE Deserialization RCE](cards/vuln/exploiting-__viewstate-parameter.md)
- [Apache Shiro rememberMe Cookie Deserialization](cards/vuln/java-apache-shiro-rememberme.md)
- [Client-Side Prototype Pollution](cards/vuln/client-side-prototype-pollution.md)
- [CommonsCollections1 Java Transformer Gadget Chain (Runtime.exec / Thread.sleep)](cards/vuln/java-transformers-to-rutime-exec-payload.md)
- [Express Prototype Pollution Gadgets](cards/vuln/express-prototype-pollution-gadgets.md)
- [Forging Malicious __VIEWSTATE with Known machineKey](cards/vuln/exploiting-__viewstate-knowing-the-secret.md)
- [JNDI Injection & Log4Shell](cards/vuln/jndi-java-naming-and-directory-interface-and-log4shell.md)
- [Java Deserialization via ObjectInputStream.readObject](cards/vuln/basic-java-deserialization-objectinputstream-readobject.md)
- [Java Hessian, Burlap & AMF Deserialization](cards/vuln/java-hessian-burlap-amf-deserialization.md)
- [Java JSF ViewState Deserialization](cards/vuln/java-jsf-viewstate-.faces-deserialization.md)
- [Java SignedObject-Gated Deserialization + Pre-auth Reachability via Error Handlers (GoAnywhere CVE-2025-10035)](cards/vuln/java-signedobject-gated-deserialization.md)
- [Java URLDNS Deserialization Detection & GadgetProbe](cards/vuln/java-dns-deserialization-and-gadgetprobe.md)
- [Laravel Livewire Hydration & Synthesizer Abuse](cards/vuln/livewire-hydration-synthesizer-abuse.md)
- [Node.js Prototype Pollution to RCE](cards/vuln/prototype-pollution-to-rce.md)
- [PHP Deserialization + Autoload Classes](cards/vuln/php-deserialization---autoload-classes.md)
- [Python YAML Deserialization to RCE (PyYAML / ruamel.yaml)](cards/vuln/python-yaml-deserialization.md)
- [Ruby Class Pollution via Recursive Merge](cards/vuln/ruby-class-pollution.md)
- [phar:// Deserialization (PHP Object Injection)](cards/vuln/phar-deserialization.md)

**drupal**
- [Drupal RCE Techniques](cards/tech/drupal-rce.md)

**file-inclusion**
- [LFI to RCE via PHP Filter Chains](cards/vuln/lfi2rce-via-php-filters.md)
- [LFI to RCE via PHP Temporary Upload Files](cards/vuln/lfi2rce-via-temp-file-uploads.md)
- [LFI to RCE via phpinfo() Temp-File Race](cards/vuln/lfi2rce-via-phpinfo.md)
- [LFI2RCE via Eternal Waiting (PHP temp-upload race)](cards/vuln/lfi2rce-via-eternal-waiting.md)
- [LFI2RCE via Nginx Temp Files](cards/vuln/lfi2rce-via-nginx-temp-files.md)
- [LFI2RCE via PHP_SESSION_UPLOAD_PROGRESS](cards/vuln/via-php_session_upload_progress.md)
- [LFI2RCE via compress.zlib + PHP_STREAM_PREFER_STDIO](cards/vuln/lfi2rce-via-compress.zlib---php_stream_prefer_studio---path-disclosure.md)

**hacking-with-cookies**
- [Cookie Bomb (Client-Side DoS)](cards/vuln/cookie-bomb.md)
- [Cookie Jar Overflow](cards/vuln/cookie-jar-overflow.md)
- [Cookie Tossing](cards/vuln/cookie-tossing.md)

**http-request-smuggling**
- [Browser HTTP Request Smuggling (Client-Side Desync)](cards/vuln/browser-http-request-smuggling.md)
- [HTTP/2 Downgrade Request Smuggling](cards/vuln/request-smuggling-in-http-2-downgrades.md)

**login-bypass**
- [SQL/XPath/LDAP Login Bypass Payload Wordlist](cards/vuln/sql-login-bypass.md)

**php-tricks-esp**
- [ImageTragick Imagick disable_functions Bypass](cards/vuln/disable_functions-bypass-imagick-less-than-3.3.0-php-greater-than-5.4-exploit.md)
- [Legacy PHP safe_mode Bypasses (Windows backslash, fopen srpath, proc_open LD_PRELOAD)](cards/vuln/legacy-php-safe-mode-bypasses.md)
- [PHP 5.2.3 Win32std ext Protections Bypass](cards/vuln/disable_functions-bypass-php-5.2.3-win32std-ext-protections-bypass.md)
- [PHP 5.2.4 ionCube Extension File-Read Bypass](cards/vuln/disable_functions-php-5.2.4-ioncube-extension-exploit.md)
- [PHP 5.2.4/5.2.5 cURL safe_mode/open_basedir Bypass](cards/tech/disable_functions-bypass-php-5.2.4-and-5.2.5-php-curl.md)
- [PHP 5.x Shellshock disable_functions/safe_mode Bypass](cards/tech/disable_functions-php-5.x-shellshock-exploit.md)
- [PHP Command/Code Exec & disable_functions / open_basedir Bypass](cards/tech/php-useful-functions-disable_functions-open_basedir-bypass.md)
- [PHP RCE via Arbitrary Object Instantiation (new $a($b))](cards/vuln/php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md)
- [PHP SSRF via URL-aware functions](cards/vuln/php-ssrf.md)
- [PHP Tricks — Type Juggling, preg_match Bypass, and Code Execution](cards/tech/php-tricks-esp.md)
- [PHP disable_functions Bypass via mod_cgi + .htaccess](cards/vuln/disable_functions-bypass-mod_cgi.md)
- [PHP perl Extension disable_functions / open_basedir / safe_mode Bypass (CVE-2007-4596)](cards/vuln/disable_functions-bypass-php-perl-extension-safe_mode-bypass-exploit.md)
- [disable_functions Bypass via /proc/self/mem](cards/vuln/disable_functions-bypass-via-mem.md)
- [disable_functions Bypass via PHP-FPM / FastCGI](cards/vuln/disable_functions-bypass-php-fpm-fastcgi.md)
- [disable_functions Bypass via dl()](cards/vuln/disable_functions-bypass-dl-function.md)
- [disable_functions bypass - PHP 7.0-7.4 (*nix only)](cards/vuln/disable_functions-bypass-php-7.0-7.4-nix-only.md)

**pocs-and-polygloths-cheatsheet**
- [Web Vulns Shotgun Payloads & Differential Probes](cards/vuln/web-vulns-list.md)

**postmessage-vulnerabilities**
- [Blocking the Main Page to Steal a postMessage](cards/vuln/blocking-main-page-to-steal-postmessage.md)
- [Bypassing SOP with Iframes (opaque-origin null)](cards/vuln/bypassing-sop-with-iframes-1.md)
- [Bypassing SOP with Iframes - 2](cards/vuln/bypassing-sop-with-iframes-2.md)
- [Steal postMessage by Navigating a Child Iframe](cards/vuln/steal-postmessage-modifying-iframe-location.md)

**saml-attacks**
- [SAML Basics and Signature Structure](cards/vuln/saml-basics.md)

**sql-injection**
- [Cypher Injection (Neo4j)](cards/vuln/cypher-injection-neo4j.md)
- [HQL / JPQL Injection (Hibernate)](cards/vuln/hql-jpql-injection.md)
- [MS Access (Jet/ACE) SQL Injection](cards/vuln/ms-access-sql-injection.md)
- [MSSQL Injection: AD Enumeration, SSRF/OOB, File Read, RCE, WAF Bypass](cards/vuln/mssql-injection.md)
- [MySQL FILE Privilege to Outbound SMB, DNS Exfil, and UDF RCE](cards/vuln/mysql-ssrf.md)
- [MySQL Injection](cards/vuln/mysql-injection.md)
- [Oracle SQL Injection to SSRF/XSPA and OOB Exfiltration](cards/vuln/oracle-injection.md)
- [PL/pgSQL Password Bruteforce](cards/vuln/pl-pgsql-password-bruteforce.md)
- [PostgreSQL Injection: dblink/COPY Network Abuse, WAF Bypass, and psql Escaping Break (CVE-2025-1094)](cards/vuln/postgresql-injection.md)
- [PostgreSQL Large Objects - Binary File Write](cards/vuln/big-binary-files-upload-postgresql.md)
- [PostgreSQL RCE via C Extensions / UDF](cards/vuln/rce-with-postgresql-extensions.md)
- [PostgreSQL dblink Privesc, Port Scan & NTLM Leak](cards/vuln/network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md)
- [RCE with PostgreSQL Procedural Languages](cards/vuln/rce-with-postgresql-languages.md)
- [SQLMap Operation & Tamper Reference](cards/tool/sqlmap.md)
- [SQLite Injection](cards/vuln/sqlite-injection.md)
- [Second-Order SQL Injection with sqlmap](cards/vuln/second-order-injection-sqlmap.md)

**ssrf-server-side-request-forgery**
- [Cloud SSRF to Metadata Credential Theft](cards/vuln/cloud-ssrf.md)
- [SSRF URL Format / Validation Bypass](cards/vuln/url-format-bypass.md)
- [SSRF Vulnerable Platforms & Features](cards/vuln/ssrf-vulnerable-platforms.md)

**ssti-server-side-template-injection**
- [EL / SpEL / OGNL Expression Language Injection](cards/vuln/el-expression-language.md)
- [Jinja2 Server-Side Template Injection](cards/vuln/jinja2-ssti.md)

**unicode-injection**
- [Unicode Normalization](cards/vuln/unicode-normalization.md)

**xs-search**
- [CSS Injection (XS-Leak / data exfiltration)](cards/vuln/css-injection.md)
- [Connection Pool by Destination (XS-Leak)](cards/vuln/connection-pool-by-destination-example.md)
- [Cookie Bomb + Onerror XS-Leak](cards/vuln/cookie-bomb---onerror-xs-leak.md)
- [JavaScript Execution XS-Leak Oracle](cards/vuln/javascript-execution-xs-leak.md)
- [LESS Code Injection (LFR, SSRF & RCE)](cards/vuln/less-code-injection.md)
- [URL Max Length - Client Side (XS-Leak)](cards/vuln/url-max-length-client-side.md)
- [XS-Leak via Browser Connection Pool Exhaustion](cards/vuln/connection-pool-example.md)
- [XS-Leak: Event-Loop Blocking + Lazy Images](cards/vuln/event-loop-blocking---lazy-images.md)
- [XS-Search via performance.now() + Forced Heavy Task](cards/vuln/performance.now---force-heavy-task.md)
- [performance.now XS-Search Timing Oracle (DOM-clobber + postMessage)](cards/vuln/performance.now-example.md)

**xss-cross-site-scripting**
- [Chrome Disk-Cache to XSS (bfcache fallback)](cards/vuln/chrome-cache-to-xss.md)
- [DOM Clobbering](cards/vuln/dom-clobbering.md)
- [DOM Invader (Burp Suite)](cards/tool/dom-invader.md)
- [DOM XSS — Sources, Sinks, Gadgets and Interaction-Aware Hunting](cards/vuln/dom-xss.md)
- [Debugging Client-Side JavaScript (DOM XSS tracing)](cards/tool/debugging-client-side-js.md)
- [Iframes in XSS, CSP and SOP Bypasses](cards/vuln/iframes-in-xss-and-csp.md)
- [Integer Overflow (Web Applications)](cards/vuln/integer-overflow.md)
- [JS Hoisting Gadgets for XSS (ReferenceError fixing & handler hijack)](cards/vuln/js-hoisting.md)
- [Misc JS Tricks for XSS/WAF Bypass & Sandbox Escape](cards/vuln/other-js-tricks.md)
- [SOME - Same Origin Method Execution](cards/vuln/some-same-origin-method-execution.md)
- [SVG Sanitizer Bypasses](cards/vuln/svg-sanitizer-bypasses.md)
- [Shadow DOM & Declarative Shadow DOM XSS surfaces](cards/vuln/shadow-dom.md)
- [XSS Information Exfiltration Payload (multi-transport JS)](cards/vuln/xss-information-exfiltration-payload.md)
- [XSS in Markdown](cards/vuln/xss-in-markdown.md)

## Appendix B — Additional stacks, products & standalone techniques

- [ ] [.NET SOAP/WSDL Client Proxy Abuse](cards/vuln/dotnet-soap-wsdl-client-exploitation.md) — Attacker control over a .NET SOAP proxy Url or imported WSDL lets the scheme-agnostic HttpWebClientProtocol swap in file…
- [ ] [80/443 Web Pentesting Methodology](cards/tech/pentesting-web.md) — End-to-end methodology for assessing any HTTP(S) service: fingerprint tech/version, run scanners, spider and brute-force…
- [ ] [AEM (Adobe Experience Manager) Pentesting](cards/tech/aem-adobe-experience-cloud.md) — Adobe Experience Manager (Sling/Felix/JCR CMS) commonly exposes dangerous dev endpoints, weak Dispatcher rules and defau…
- [ ] [Adobe ColdFusion Pentesting (RDS FILEIO, CKEditor traversal, WDDX JNDI)](cards/tech/adobe-coldfusion.md) — Adobe ColdFusion (CFML/Java app server) exposes version fingerprinting plus pre-auth file-read/write-to-RCE, file-manage…
- [ ] [Apache Commons Text String Interpolation Injection (Text4Shell)](cards/vuln/commons-text-string-interpolation.md) — User input reaching Commons Text StringSubstitutor.createInterpolator().replace() lets an attacker pick a StringLookup p…
- [ ] [Apache Tapestry Complex-Direct Component Authorization Mismatch](cards/tech/apache-tapestry.md) — Tapestry 3's 'complex direct' service lets a request render a public page while triggering a component owned by a restri…
- [ ] [BeyondTrust Remote Support MRS Origin Spoofing](cards/vuln/beyondtrust-remote-support-mrs-origin-spoofing.md) — Unauthenticated guest sessions on BeyondTrust Remote Support let an attacker forge an MRS local source address to reach …
- [ ] [Bolt CMS — Twig template-edit & editor async-upload RCE](cards/tech/bolt-cms.md) — Bolt CMS lets a back-end admin (or, on <=6.1.6, a ROLE_EDITOR) plant attacker-controlled Twig into a rendered theme temp…
- [ ] [Burp MCP: LLM-Assisted Traffic Review](cards/tool/burp-mcp.md) — Burp's MCP Server extension exposes intercepted HTTP(S)/WebSocket traffic and Collaborator to MCP-capable LLM clients so…
- [ ] [CGI Pentesting (ShellShock, PHP-CGI argument injection, httpoxy)](cards/vuln/cgi.md) — CGI maps request data into environment variables and argv, enabling ShellShock env-var command injection, PHP-CGI argume…
- [ ] [Citrix NetScaler ADC and Gateway](cards/tech/citrix-netscaler.md) — NetScaler ADC/Gateway fingerprinting plus pre-auth log-poisoning root command injection (CVE-2026-88771) and a DTLS hand…
- [ ] [Content spoofing (text & HTML injection)](cards/vuln/content-spoofing-text-injection.md) — An attacker makes a trusted site (or an email it sends) display attacker-chosen text/HTML without JavaScript execution, …
- [ ] [Custom UDP RPC Enumeration & File-Transfer Abuse (game engines)](cards/tech/custom-protocols.md) — Home-grown UDP RPC stacks in multiplayer games can be mapped with Frida via the engine's own reflection helpers, then fi…
- [ ] [DotNetNuke (DNN) Pentesting](cards/tech/dotnetnuke-dnn.md) — DNN (ASP.NET CMS) exposes a long tail of unauthenticated bugs (cookie-deserialization RCE, SSRF, anonymous CKE upload, N…
- [ ] [Exposed .git & Server-side Git Integration Abuse](cards/tech/git.md) — An exposed .git directory lets you reconstruct source and hunt secrets, and any server-side git integration that runs na…
- [ ] [Exposed Debug, Metrics and Admin Endpoints](cards/tech/debug-and-admin-endpoints.md) — Unauthenticated profiling/monitoring/admin HTTP handlers (Go pprof/expvar, Envoy admin, Prometheus, Consul) leak process…
- [ ] [Fortinet FortiWeb Auth Bypass & Management-Plane CVEs](cards/tech/fortinet-fortiweb.md) — FortiWeb WAF appliances expose a CGI dispatcher reachable via API-prefix path traversal plus a CGIINFO header that trust…
- [ ] [GeoNetwork PreAuth RCE / SSRF / XSS](cards/tech/geonetwork.md) — GeoNetwork (Java/Spring geospatial metadata catalogue) chain: unauthenticated formatter XSLT upload + unsafe Saxon proce…
- [ ] [H2 Java SQL Database](cards/tech/h2-java-sql-database.md) — H2 is an embedded/server Java SQL database whose JDBC URL features (INIT/RUNSCRIPT) and Java-backed ALIAS functions turn…
- [ ] [HTTP/2 Protocol-Level DoS (CONTINUATION Flood, MadeYouReset)](cards/vuln/http2-protocol-dos.md) — Framing-level HTTP/2 DoS: CONTINUATION frames that never set END_HEADERS exhaust CPU/memory, and MadeYouReset tricks the…
- [ ] [ISPConfig Language Editor PHP Code Injection (CVE-2023-46818 + 2025 regression)](cards/tech/ispconfig.md) — ISPConfig's superadmin language-file editor writes attacker-supplied PHP from a malformed translation record into a lang…
- [ ] [JBoss / WildFly / EAP Enumeration & Deserialization](cards/tech/jboss.md) — Fingerprint and attack JBoss AS, WildFly and EAP management consoles, JMX/EJB invoker servlets, and the HTTP Invoker rea…
- [ ] [Java Servlet-Filter Memory Shells](cards/vuln/java-servlet-filter-memory-shells.md) — A post-exploitation technique: register an attacker-controlled Servlet Filter in-memory so its doFilter inspects a chose…
- [ ] [MeshCentral RMM — Agent-Controlled Stored XSS to Fleet-Wide RCE](cards/tech/meshcentral.md) — MeshCentral is a self-hosted RMM where a rogue agent can inject stored XSS into admin-rendered metadata, and same-origin…
- [ ] [Perl command-execution sinks (mod_perl backtick/qx// RCE)](cards/tech/perl-tricks.md) — Perl code that builds a shell command string and runs it via backticks/qx//, system STRING, 2-arg open pipe or IPC::Open…
- [ ] [Proxmox VE (pveproxy :8006)](cards/tech/proxmox-ve.md) — Proxmox VE's pveproxy HTTPS/API management plane on TCP 8006, whose /api2/json/access/ticket endpoint is affected by CVE…
- [ ] [React XSS Sinks and Escaping Model](cards/tech/react.md) — React auto-escapes text and ordinary attribute data bindings, but leaves well-defined escape hatches — dangerouslySetInn…
- [ ] [Reflected File Download (RFD)](cards/vuln/reflected-file-download.md) — A trusted site reflects attacker input into a downloadable response whose filename/extension the attacker controls via t…
- [ ] [Roundcube Webmail](cards/tech/roundcube.md) — Roundcube PHP webmail attack surface: mail-delivered XSS in the authenticated origin (desanitization/service-worker pers…
- [ ] [Ruby / Rails Tricks — Gem CVEs, Mass Assignment, Secret-Key Forgery, Dev Consoles](cards/tech/ruby-tricks.md) — Ruby/Rails attack surface: file-upload/template RCE, a cluster of gem CVEs (Active Storage, Rack, REXML, cgi, google_sig…
- [ ] [SSR Meta-Frameworks (Nuxt, SvelteKit, Remix/React Router, Vite)](cards/tech/ssr-meta-frameworks.md) — SSR meta-frameworks expose per-route data endpoints and framework headers that leak over-serialized data, bypass layout/…
- [ ] [Salesforce Experience Cloud - Aura Guest-User Data Exposure & SOQL Injection](cards/tech/salesforce.md) — Salesforce Experience Cloud (Lightning/Aura) sites expose a single Aura endpoint whose guest-user context can leak CRM o…
- [ ] [Server-Side JavaScript Injection (Node.js)](cards/vuln/server-side-javascript-injection.md) — When a Node.js app builds and runs JavaScript from user input (eval/Function/vm), an attacker executes code with server …
- [ ] [ServiceNow Public ACL / Widget & Table API Data Exposure and Red-Team Chains](cards/tech/servicenow.md) — ServiceNow instances issue anonymous sessions and often expose Service Portal widgets and the Table REST API with weak/p…
- [ ] [Spring Data Binding ClassLoader Manipulation (Spring4Shell / CVE-2022-22965)](cards/vuln/spring-data-binding-classloader-manipulation.md) — Spring MVC/WebFlux data binding lets query/form parameters walk the Java object graph via nested property paths into jav…
- [ ] [Supabase & PostgREST Injection and RPC Authorization Testing](cards/tech/supabase-postgrest.md) — PostgREST exposes a PostgreSQL schema as a REST API that translates URL query strings into SQL; injection into app-built…
- [ ] [Swagger UI / OpenAPI Docs Exposure](cards/tech/swagger-openapi-ui.md) — An exposed Swagger UI leaks the full API definition (admin/internal ops, OAuth client secrets) and, in old versions, all…
- [ ] [Telerik UI ASP.NET AJAX Unsafe Reflection (CVE-2025-3600)](cards/tech/telerik-ui-aspnet-ajax-unsafe-reflection-webresource-axd.md) — Pre-auth unsafe reflection in the Telerik UI for ASP.NET AJAX Image Editor cache handler (WebResource.axd?type=iec) inst…
- [ ] [Traefik Reverse Proxy](cards/tech/traefik.md) — Traefik's unauthenticated API/dashboard leaks full routing/backend config, and middleware path-rewrite, ForwardAuth pref…
- [ ] [VMware ESX / vCenter Pentesting](cards/tech/vmware-esx-vcenter....md) — Fingerprint and exploit VMware vCenter/ESXi over the vSphere SOAP SDK, then pivot to hypervisor-level ransomware/post-ex…
- [ ] [Veeam Service Provider Console (VSPC)](cards/tech/veeam-service-provider-console.md) — Veeam VSPC backup control plane whose agent RPC channel allows GUID-based session identity confusion (CVE-2026-58073) le…
- [ ] [XML Injection (Tag Injection)](cards/vuln/xml-injection.md) — Unencoded XML metacharacters in user input let an attacker inject elements/comments/CDATA into a server-built XML docume…
- [ ] [ZoneMinder, motionEye & Motion CCTV Stack](cards/tech/zoneminder-motioneye-motion.md) — CCTV/NVR web stacks (ZoneMinder, motionEye, Motion) expose default creds, blind SQLi leading to credential reuse, and fi…

## Appendix C — Recon & methodology

_External attack-surface mapping, OSINT, leaks, fuzzing, post-exploitation. Run at Orient._

- [ ] [Database Leaks — Breach & Credential Search Engines](cards/recon/database-leaks.md) — Catalog of data-breach / credential / infostealer / paste search engines plus a CLI to enumerate leaks by email, domain,…
- [ ] [External Recon Methodology](cards/recon/external-recon-methodology.md) — End-to-end external attack-surface mapping: company acquisitions -> ASNs/IP ranges -> domains -> subdomains -> IPs -> we…
- [ ] [Fuzzing Methodology — Coverage, Grammar, Stateful, Snapshot & Differential Campaigns](cards/recon/fuzzing.md) — Campaign-level fuzzing tradecraft: comparison-aware mutation, grammar/stateful/snapshot fuzzing, harness introspection, …
- [ ] [GitHub Dorks & Leaked Secrets](cards/recon/github-leaked-secrets.md) — Hunt credentials/API keys leaked in an org's and its developers' GitHub (code, history, PR refs, gists, issues, Actions …
- [ ] [Pentesting Methodology — End-to-End Engagement Workflow](cards/recon/pentesting-methodology.md) — The master 0-12 pentest loop from physical access / asset discovery through recon pipeline, service pentesting, phishing…
- [ ] [Post-Exploitation Collection Tools](cards/tool/post-exploitation-collection-tools.md) — Short catalog of local credential/secret collectors and token-driven external-SaaS exfil tools for the looting phase.
- [ ] [Proof Assistant & Formal Verification Security](cards/recon/proof-assistant-formal-verification-security.md) — Attack/audit methodology for proof assistants (Lean): differentially evaluate the same closed term through logical vs na…
- [ ] [Reconnaissance & Threat-Intelligence API Catalog](cards/recon/reconnaissance-and-threat-intelligence-apis.md) — Catalog of external OSINT / reputation / breach / enrichment APIs for enriching IPs, domains, emails, companies and cert…
- [ ] [Wide Source Code Search](cards/recon/wide-source-code-search.md) — Catalog of indexed code-search platforms (regex/symbol/path-scoped across millions of repos) and a methodology to pivot …
