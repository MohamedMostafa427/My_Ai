# Proxy / WAF Protections Bypass

`pentesting-web/proxy-waf-protections-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/proxy-waf-protections-bypass.md)

> Exploits parsing/normalization discrepancies between a reverse proxy or WAF and the backend so that denied paths, blocked payloads, and bot controls are bypassed while the origin still reaches the protected handler or reconstructs the attack string.

## Fire when you see (fingerprints)
- Nginx reverse proxy with `location = /admin` / `deny all` ACLs fronting Node/Express, Flask, Spring Boot, or PHP-FPM
- PHP-FPM behind nginx `location ~ \.php$` fastcgi_pass
- WAF present (AWS WAF, Azure WAF/CRS, Akamai, Cloudflare, Imperva, ModSecurity v2/v3) in front of an origin
- ModSecurity v3 <=3.0.12 (REQUEST_FILENAME/REQUEST_BASENAME/PATH_INFO rules)
- First URL path segment selects tenant/app/permission domain (e.g. /proxy/<service>/, /api/auth/public/ prefix allowlists)
- Java servlet containers (Jetty/Tomcat/Undertow) that strip `;` path params
- Auth subrequest/map built from $request_uri while routing uses $uri
- Loopback/internal service trusting Host / X-Forwarded-Host / Forwarded as proof of local origin
- application/json, application/xml, multipart/form-data endpoints behind a WAF
- Endpoint reachable with both x-www-form-urlencoded and multipart bodies (e.g. forgot-password)
- Origin fingerprints Burp's outbound ClientHello (JA3/JA4, HTTP/2 SETTINGS) vs forwarded browser User-Agent
- Static .js GET paths with auto-caching and weak content inspection
- Cisco Catalyst SD-WAN Manager (j_security_check), WebLogic (/PSEMHUB/), N-able N-central, Oracle PeopleSoft, UniFi OS


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* fingerprint the edge AND the origin — read Server/Via/cf-ray/x-amzn-/x-akamai headers, fire one canned payload (`/?x=<script>alert(1)</script>`) to surface a WAF block page/ID, and pin the backend (error page, cookie name, `X-Powered-By`, PHP-FPM `.php`) · *expect:* a distinct WAF/proxy signature + an identifiable origin framework (the two parsers that can disagree) · *→* pass: P1 · fail: no proxy/WAF/ACL layer at all → class not present, stop.
- [P0.2] controlled attacker+victim accounts; proxy on; capture clean baselines — the literal protected-path **403** and the canonical-payload **WAF block** that P2 will try to flip.

**P1 · Surface mapping**
- [P1.1] path-ACL/allowlist surfaces: nginx `location =`/`deny all`, prefix allowlists (`startsWith('/api/auth/public/')`), first-segment tenant/service selectors, PHP-FPM `location ~ \.php$` (path-info).
- [P1.2] raw-vs-normalized dual-identity surfaces: `auth_request`/`map` keyed on `$request_uri` while routing uses `$uri`; servlet `;`-strippers (Jetty/Tomcat/Undertow); Host/XFH/Forwarded loopback-trust checks on internal services.
- [P1.3] WAF body-inspection surfaces: JSON/XML/multipart endpoints + dual urlencoded↔multipart endpoints (forgot-password); record WAF vendor and its inspection size limit (AWS 8/64KB · Azure 128KB · Akamai 8KB · CF 128KB).
- [P1.4] edge/bot surfaces: TLS+HTTP/2 fingerprinting on the proxied connection; cacheable static `.js` GET paths with weak header inspection.

**P2 · Detection probes**
- [P2.1] *do:* path-normalization differential — vs the literal 403, resend with one-char percent-encode (`/%61dmin`), dot-segment after an exempt prefix, and `;` path-param, each via `curl --path-as-is` (see Payloads) · *expect:* 403→200 or the protected handler's own response on any variant · *→* pass: P3 · fail: next probe.
- [P2.2] *do:* WAF body-grammar differential — first prove the WAF blocks a benign marker in a canonical request AND the origin echoes that marker; then mutate only transport grammar (Content-Type deform, token-boundary NUL, duplicate multipart boundary) and resend exact bytes via WAFFLED/raw relay · *expect:* marker reconstructed in the intended field (confirm on an echo server, NOT a WAF parse-error) · *→* pass: P3 · fail: next.
- [P2.3] *do:* WAF size-limit gap — append the benign marker behind padding that pushes it past the vendor inspection limit (sizes above) · *expect:* marker rides uninspected while the origin still parses it · *→* pass: P3 · fail: next.
- [P2.4] *do:* TLS/H2 bot-detection oracle — diff direct-browser vs Burp ClientHello at `tls.peet.ws/api/all` · *expect:* JA3/JA4/ALPN/SETTINGS delta that correlates with block/challenge-vs-pass · *→* pass: P3 (fingerprint evasion viable) · fail: bot layer not fingerprint-keyed.

**P3 · Confirmation**
- [P3.1] *do:* deterministic path confirm — identical request, the normalization token the ONLY change (literal vs `%61`/`..%2f`/`;`), same method+headers · *expect:* the single flip turns 403→the protected handler's authorized response (not a generic WAF 200 error page) · *→* pass: P4.
- [P3.2] *do:* deterministic body confirm — canonical (WAF-blocked) vs transport-mutated carrying the same logical payload, through the full edge→origin path · *expect:* origin processes the payload only in the mutated case · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] route to the protected/internal handler and identify the reached primitive (admin read, login console, SSRF/SQLi/cmd sink) · *expect:* benign proof the gated handler executed (authenticated-only field or admin-read 200) · floor: do NOT fire destructive/cmd payloads at the sink — prove reachability with a benign marker and hand the sink to its own class card.
- [P4.2] second-hop loopback trust — after reaching the internal upstream, add `Host: 127.0.0.1` / `Forwarded: for="127.0.0.\1"` quoted-pair (see Payloads) · *expect:* the local-only function becomes callable · floor: controlled context only.

**P5 · Escalation & chaining**
- [P5.1] ride to ceiling — pre-login session-identity binding (bindUser before authenticate; Cisco SD-WAN `j_security_check`) → replay the authed op on the same session → admin API; OR click-less attribute XSS behind the WAF (`onfocus="(history.length);payload"` + `#fragment`) → bootstrap via `$.getScript`. Pivot: a confirmed routing/body bypass that lands at the identity/HTML sink.
- [P5.2] chain to sibling classes (Related): reached handler → http-request-smuggling, sql-injection, command-injection, hacking-jwt; header-reflection `.js` path → cache-deception. Pivot: the confirmed bypass delivers attacker bytes to each sink.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: literal-403 / canonical-WAF-block baseline + the mutated request's **raw bytes** (sent via raw socket/WAFFLED relay so no client/proxy re-normalized) + the single changed variable + before/after handler response + echo-server capture proving field reconstruction + screenshot/HAR. Run the 8-gate. Severity = demonstrated ceiling (reachability-only ranks low; authed-admin/RCE ranks high). A 200 from a login handler is NOT proof — confirm an authenticated session or a protected endpoint is callable (card Notes).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. echo-server showed a WAF parse-failure not reconstruction → refuted; canonicalize-once origin → blocked) + evidence ref to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays the request with the **single normalization/transport token as the only change** and observes EITHER (routing) the literal/canonical **403/WAF-block flips to the protected handler's own authorized response** — diffed on status AND bytes, byte-distinct from any generic WAF 200 / login placeholder, with a **logged-out negative control** (no session → still denied) and judged against the per-role access map — OR (body-grammar) a **framework echo server shows the backend reconstructed the exact benign marker in the intended field** while the canonical request was WAF-blocked (NOT a WAF parse-error, NOT the application rejecting it).
- **Success shapes:** path/ACL — `/%61dmin` one-char %-encode (upper/lower hex, path case), `..%2f`/dot-segment after an exempt prefix, `;` path-param (Jetty/Tomcat/Undertow), `/admin.php/index.php` PHP-FPM path-info, `/%50SEMHUB/`→`/PSEMHUB/`, service-name grammar gap (`[a-z]+` misses hyphen), raw-`$request_uri` vs decoded-`$uri` divergence, `Forwarded: for="127.0.0.\1"` / `Host: 127.0.0.1` loopback fail-open, pre-login `bindUser` identity retained after a SOAP fault; body — duplicate `boundary=` precedence, per-part `utf16le`/`ucs2`, `--boundary-- ` early-stop, JSON `\x00` token-boundary / Content-Type deform, XML DOCTYPE/structure fuzz, urlencoded↔multipart swap, size-limit ride (AWS 8/64KB · Azure 128KB · Akamai 8KB · CF 128KB); edge — JA3/JA4/ALPN/H2-SETTINGS delta correlating with challenge-vs-pass. A 200 from a login handler, a WAF parse-error, and a generic block page are true negatives.
- **Benign proof (floor):** prove the gated handler executed with a benign read (an authenticated-only field / admin-read 200) or an echo-server marker reconstruction — do NOT fire the downstream sink's destructive payload; hand the reached SQLi/cmd/JWT primitive to its own class card. Send raw bytes via raw socket / WAFFLED relay so no client re-normalizes; one record then stop; origin-direct volume minimal.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: a status/response delta that does not cross a boundary = Low/indicator; reaching a protected or internal handler = Medium–High by what it exposes; pre-login identity binding / `j_security_check` → admin API, or a reached pre-auth RCE sink = Critical. "A 200 from a login handler is not proof."
- **Fallback:** clean deterministic oracle (status + byte diff for routing; echo-server field reconstruction for body); the "crosses a documented boundary" judgment grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict.

**Dedup:** mixed — collapse-by-root-cause for the normalization / parser-differential bypass itself (one canonicalize-once / fail-closed fix; count the gated paths + markers it reaches) · per-input for each distinct downstream sink the bypass delivers to (handed to its class card) · key = {normalization-or-grammar-primitive × gated route-template} for the former, {reached-sink route-template × param} for the latter (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Establish denied baseline against protected literal path first, then compare status/body/route for mutated variant (403->200 = bypass)
- Percent-encode exactly one ordinary path char (e.g. /admin -> /%61dmin) keeping rest unchanged; iterate one char at a time incl upper/lower hex and path case
- Send dot-segment traversal after an exempt prefix: /api/auth/public/../../../proxy/internal/admin
- Insert `;` at segment boundaries: /dms;/services/ServerUI vs blocked /dms/services
- Use curl --path-as-is or raw HTTP editor so client does not normalize before transmission
- For WAF body differentials: prove WAF blocks a safe marker in canonical request AND backend echoes marker, then mutate only transport grammar and send exact bytes via raw socket/relay
- Use framework echo servers (WAFFLED) to confirm backend reconstructed the marker in the intended field (avoids calling a WAF parse-failure a bypass)
- TLS: baseline direct-browser vs Burp at tls.peet.ws/api/all; diff ciphers/extensions/JA3/JA4/ALPN/HTTP2 fields; capture ClientHello in Wireshark
- Request-size: send POST/PUT body over WAF inspection limit (AWS 8KB ALB / 64KB CloudFront; Azure 128KB; Akamai 8KB default; Cloudflare 128KB)


## Exploitation
- Nginx ACL pathname-manipulation: append backend-specific chars nginx keeps but backend strips (Node \xA0/\x09/\x0C, Flask \x85/\xA0/\x1F-\x0B, Spring Boot `;`/\x09)
- PHP-FPM path-info bypass: /admin.php/index.php reaches blocked /admin.php
- Raw-vs-normalized URI auth bypass: traversal (..%2f) or one-char percent-encoding gives request two security identities (policy on raw $request_uri, routing on decoded $uri)
- Prefix-exemption allowlist abuse: startsWith('/api/auth/public/') stays exempt while normalization routes to protected upstream
- Service-name grammar gap: regex [a-z]+ misses hyphenated identifiers -> empty/default authz service while routing still reaches the app
- Semicolon path-parameter differential on Jetty/servlet containers + Forwarded quoted-pair (for="127.0.0.\1") to fail-open loopback trust checks
- Exception-path pre-login identity binding: bindUser() before authenticate() with cleanup only in rejection branch; SOAP fault leaves identity bound -> replay authed op with same session
- ModSecurity path confusion: /foo%3f';alert(1);foo= parsed as /foo by WAF (v3<=3.0.12), /backup%2ebak bypasses .bak block (v2)
- AWS WAF malformed-header: header continuation line (\t' or '1'='1' -- ) not parsed by WAF but joined by Node backend
- Structured-body/multipart parser differentials: duplicate boundary= precedence mismatch, fail-open on malformed octets, per-part charset utf16le/ucs2 hiding markers, duplicate sub-headers, --boundary-- trailing-space early-stop
- JSON/XML (WAFFLED) differentials: deform Content-Type so origin still JSON-parses but WAF misclassifies; NUL byte around key/quote/colon; XML misplaced elements / DOCTYPE closure fuzz; content-type interchangeability (urlencoded<->multipart)
- Unicode compatibility (NFKD) WAF bypass of XSS payloads; contextual-WAF multi-decode abuse (Akamai URL-decodes 10x; /* */ comment context)
- Inline-JS first-statement inspection gap: onfocus="(history.length);payload" executes code after `;`; chain with #fragment autofocus for click-less XSS -> $.getScript
- Static .js GET inspection gap: send payload in untrusted header (User-Agent) to a .js path, then request HTML to seed cached variant (header-reflection cache poisoning)
- TLS/JA3-JA4/HTTP2 fingerprint evasion to defeat bot detection on a proxied connection


## Escalation
- Routing bypass to internal handler -> assess reached primitive: SQLi, command injection, JWT secret compromise, sudo abuse (pre-auth RCE as in UniFi OS 'one request to root')
- Trusted-host second bypass: after reaching internal upstream, send Host: 127.0.0.1 / Forwarded loopback to satisfy local-origin check
- Pre-login session identity binding -> full authentication bypass / admin API access (Cisco SD-WAN j_security_check -> API as admin user)
- Parse-error => allow treated as critical: inspection effectively disabled for the whole request
- Click-less attribute XSS behind WAF -> bootstrap phishing/keylogger via $.getScript
- WAF length-limit bypass by padding request body past inspection size so payload rides uninspected


## Bypasses
- Backend-specific non-ASCII path chars per nginx version (table in page)
- curl --path-as-is / raw socket to preserve dot-segments and malformed framing
- Percent-encode single ordinary char; upper vs lower hex; path case variation
- Semicolon path params + RFC quoted-pair backslash in Forwarded header
- Multipart duplicate boundary / per-part utf16le-ucs2 charset / trailing-space closing marker
- JSON Content-Type deformation + NUL token-boundary; XML structural fuzz; urlencoded<->multipart swap
- Unicode NFKD compatibility chars; 10x URL/unicode/hex/octal multi-decode; /* ... */ comment context
- Inline-JS prefixed harmless statement + semicolon
- HTTP/2 downgrade to drop SETTINGS/pseudo-header-order signals; browser cipher profiles to reshape JA3/JA4
- IP rotation via API gateway (fireprox/catspin/ip-rotate/ShadowClone) to defeat IP reputation/rate limits
- Request body over WAF size limit; $Version=1 phantom cookie (see cookies page)


## Payloads
```
/admin.php/index.php
/proxy/allowed/..%2f..%2fproxy/forbidden/api
/%61dmin  (one-char percent-encode)
POST /%6a_security_check HTTP/1.1  (Cisco SD-WAN)
/%50SEMHUB/hub  (WebLogic decodes to /PSEMHUB/)
curl -sk --path-as-is 'https://target/api/auth/public/../../../proxy/internal/admin' -H 'Host: 127.0.0.1'
POST /dms;/services/ServerUI  + Forwarded: for="127.0.0.\1"
http://example.com/foo%3f';alert(1);foo=  (ModSecurity path confusion)
https://example.com/backup%2ebak  (ModSecurity v2 .bak bypass)
X-Query header continuation: \t' or '1'='1' -- (AWS WAF malformed header)
{"q"\x00:"SAFE_MARKER"}  (JSON token-boundary NUL)
＜img src⁼p onerror⁼＇prompt⁽1⁾＇﹥  (NFKD unicode)
akamai.com/?x=<x/%u003e/tabindex=1 autofocus/onfocus=x=self;x['ale'%2b'rt'](999)>
cloudflare.com/?x=<x tabindex=1 autofocus/onfocus="...Object.prototype.toString=x=>999">
onfocus="(history.length);payload" + #forgot_btn
<sCrIpT>alert(XSS)</sCriPt> ; <<script>alert(XSS)</script> ; /?id=1+un/**/ion+sel/**/ect+1,2,3--
python3 http-request-relay/http_relay.py target.example 443 request.raw -s
```


## Tools
- nowafpls (Burp plugin, length padding)
- WAFFLED (grammar-based HTTP/1.1 differential fuzzer + echo servers + raw relay + normalizer) github.com/sa-akhavani/waffled
- Burp 'Bypass Bot Detection' BApp (browser cipher profiles, HTTP/2 downgrade, brute force)
- Burp Repeater 'Send group in parallel' / 'Change body encoding'
- fireprox, catspin, PortSwigger ip-rotate, ShadowClone (IP rotation)
- curl --path-as-is
- tls.peet.ws/api/all (TLS fingerprint echo), Wireshark (ClientHello capture)
- PayloadsAllTheThings XSS filter bypass, OWASP XSS Filter Evasion cheatsheet


## Notes
- Treat parser-differential WAF bypass as a grammar-equivalence problem, not pure signature evasion.
- WAFFLED results are WAF/framework-pair-specific (1,207 bypasses: 557 JSON, 351 multipart, 299 XML) - use mutation classes as a test corpus, not universal payloads.
- Changing only User-Agent does NOT change TLS (JA3) identity; treat TLS+HTTP/2+headers+behavior as one fingerprint.
- Separate TLS 1.3 full handshakes from resumed sessions (ext 35 session_ticket vs ext 41 pre_shared_key) before attributing JA3 change to tooling.
- A 200 from a login handler is not proof - confirm an authenticated session is established or a protected endpoint is callable.
- Fix pattern: canonicalize once before both authz and routing; exact route/method allowlists; authenticate proxy-to-service identity; reject malformed structured bodies (fail closed).


## Related
- http-request-smuggling/README.md
- file-upload/README.md
- cache-deception/README.md
- h2c-smuggling.md
- parameter-pollution.md
- json-xml-yaml-hacking.md
- sql-injection/README.md
- command-injection.md
- hacking-jwt-json-web-tokens.md
- xss-cross-site-scripting/README.md (attribute-only login XSS)
- network-services-pentesting 12346-udp Cisco SD-WAN
- web-api-pentesting.md
- login-bypass/index.html

