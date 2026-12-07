# Diagrams / images to review

> 104 images flagged as carrying info not restated in text, across the 280-card corpus. URLs resolve to raw GitHub.
> **Read 2026-12-03:** the SSTI engine-ID master chart and 8 SAML XSW shape diagrams are transcribed into their cards. The rest are mostly step-screenshots whose content the card text already covers — pull on request.


### drupal-rce  (`network-services-pentesting/pentesting-web/drupal/drupal-rce.md`)  → [card](cards/tech/drupal-rce.md)
- Attacker setting the cookie and executing commands through the webshell; open to see the exact request/response shape of command exec
  - `../../../images/image (15) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (15) (1).png

### iis-internet-information-services  (`network-services-pentesting/pentesting-web/iis-internet-information-services.md`)  → [card](cards/tech/iis-internet-information-services.md)
- Screenshot of IIS-ShortName-Scanner output showing recovered 8.3 short names; open to see the exact fragment format (e.g. SITEBA~1.ZIP) the tool returns
  - `../../images/image (844).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (844).png

### laravel  (`network-services-pentesting/pentesting-web/laravel.md`)  → [card](cards/tech/laravel.md)
- Screenshot of a Laravel debug-mode (Whoops) error page for http://127.0.0.1:8000/profiles showing exposed source code/config/stack trace; look for leaked env values, file paths, and framework/package versions that confirm debug mode and feed RCE CVEs
  - `../../images/image (1046).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1046).png

### php-tricks-esp  (`network-services-pentesting/pentesting-web/php-tricks-esp/README.md`)  → [card](cards/tech/php-tricks-esp.md)
- Figure illustrating the preg_match PCRE ReDoS/backtracking concept; no caption — open to see the recursion/backtracking diagram the prose describes.
  - `../../../images/image (26).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (26).png
- Screenshot showing the server throwing large errors so PHP fails to set headers (e.g. CSP not sent); illustrates the 'fill body before headers' bypass visually.
  - `../../../images/image (1085).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1085).png

### php-useful-functions-disable_functions-open_basedir-bypass  (`network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md`)  → [card](cards/tech/php-useful-functions-disable_functions-open_basedir-bypass.md)
- Screenshot of full open_basedir bypass via FastCGI/php-fpm — look for the FastCGI request params/PHP_VALUE values that override open_basedir
  - `../../../../images/image (545).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (545).png
- Second screenshot of the FastCGI open_basedir bypass in action (response showing /etc/passwd read); mechanism covered in code but exact output only in image
  - `../../../../images/image (577).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (577).png

### spring-actuators  (`network-services-pentesting/pentesting-web/spring-actuators.md`)  → [card](cards/tech/spring-actuators.md)
- Spring Auth Bypass cheat-sheet image (from Mike-n1/tips SpringAuthBypass.png); open to read the exact request/path manipulations that bypass authentication to reach protected actuator endpoints — not restated in prose
  - `../../images/image (927).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (927).png

### tomcat  (`network-services-pentesting/pentesting-web/tomcat/README.md`)  → [card](cards/tech/tomcat.md)
- Screenshot of a typical default Tomcat error page used to fingerprint the server; look at the page title/footer branding and version string shown
  - `../../../images/image (150).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (150).png

### wordpress  (`network-services-pentesting/pentesting-web/wordpress.md`)  → [card](cards/tech/wordpress.md)
- Screenshot of XML-RPC system.listMethods output; open to see which brute-forceable methods (wp.getUsersBlogs etc.) and pingback.ping are actually present
  - `https://h3llwings.files.wordpress.com/2019/01/list-of-functions.png` → https://h3llwings.files.wordpress.com/2019/01/list-of-functions.png
- Figure of a system.multicall request batching multiple credential attempts in one XML-RPC call; open to see exact multicall XML structure
  - `../../images/image (628).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (628).png
- Screenshot of the oembed proxy SSRF 'does not work' response; open to learn the negative-result response shape to distinguish from a working SSRF
  - `../../images/image (365).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (365).png
- Screenshot of creating the PHP backdoor/plugin file; open to see the exact backdoor plugin header/payload used
  - `../../images/image (183).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (183).png

### browser-extension-pentesting-methodology  (`pentesting-web/browser-extension-pentesting-methodology/README.md`)  → [card](cards/vuln/browser-extension-pentesting-methodology.md)
- Broken image reference (would have shown inspecting the background service worker in DevTools) - not loadable
  - `https://github.com/carlospolop/hacktricks/blob/master/pentesting-web/browser-extension-pentesting-methodology/broken-reference` → https://github.com/carlospolop/hacktricks/blob/master/pentesting-web/browser-extension-pentesting-methodology/broken-reference

### cors-bypass  (`pentesting-web/cors-bypass.md`)  → [card](cards/vuln/cors-bypass.md)
- Advanced CORS exploitation diagram (regex/parser-discrepancy bypass); open to see which crafted-hostname shapes defeat validation while the browser treats attacker suffix as effective origin
  - `../images/image (284).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (284).png
- AWS Route53 console showing a single A record with two IPs (one being 0.0.0.0) for DNS-rebinding; open to see the exact record config GoDaddy/Cloudflare reject but Route53 allows
  - `../images/image (140).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (140).png

### crlf-0d-0a  (`pentesting-web/crlf-0d-0a.md`)  → [card](cards/vuln/crlf-0d-0a.md)
- Zimbra memcache-injection screenshot: shows the crafted HTTP request body carrying injected memcache commands that poison the cache key so victim credentials (usernames/passwords) are sent to the attacker server — open to see exact injected command bytes and field layout
  - `../images/image (659).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (659).png
- Zimbra memcache response-desync screenshot: shows how responses are desynced to send attacker IP/port to users whose email the attacker did not know — open to see the desync request/response pairing
  - `../images/image (637).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (637).png

### deserialization  (`pentesting-web/deserialization/README.md`)  → [card](cards/vuln/deserialization.md)
- BlackHat US-16 slide listing JMS/Java-messaging products vulnerable to deserialization; the specific product names are NOT restated in the text
  - `../../images/image (314).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (314).png
- Second BlackHat US-16 slide continuing the list of vulnerable Java messaging products; names not restated in prose
  - `../../images/image (1056).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1056).png

### basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net  (`pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md`)  → [card](cards/vuln/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md)
- dnSpy view of ObjectDataProvider MethodName setter in PresentationFramework.dll — look for the property setter calling base.Refresh()
  - `../../images/image (427).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (427).png
- dnSpy showing MethodName setter -> base.Refresh() call path
  - `../../images/image (319).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (319).png
- dnSpy showing ObjectDataProvider's overridden BeginQuery implementation
  - `../../images/image (345).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (345).png
- dnSpy showing QueryWorker calling this.InvokeMethodOnInstance(out ex) where the configured method is invoked — the actual execution point
  - `../../images/image (596).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (596).png

### exploiting-__viewstate-parameter  (`pentesting-web/deserialization/exploiting-__viewstate-parameter.md`)  → [card](cards/vuln/exploiting-__viewstate-parameter.md)
- Badsecrets/BBOT output screenshot showing detected machineKey; prose describes the workflow but not the exact on-screen result
  - `https://user-images.githubusercontent.com/24899338/227028780-950d067a-4a01-481f-8e11-41fabed1943a.png` → https://user-images.githubusercontent.com/24899338/227028780-950d067a-4a01-481f-8e11-41fabed1943a.png
- Badsecrets URL-mode output for Case 4; shows carved page/key result a reader should inspect
  - `https://user-images.githubusercontent.com/24899338/227043316-13f0488f-5326-46cc-9604-404b908ebd7b.png` → https://user-images.githubusercontent.com/24899338/227043316-13f0488f-5326-46cc-9604-404b908ebd7b.png
- NotSoSecure diagram/screenshot of successful ViewState exploitation for Test Case 3/4
  - `https://notsosecure.com/sites/all/assets/group/nss_uploads/2019/06/4.2.png` → https://notsosecure.com/sites/all/assets/group/nss_uploads/2019/06/4.2.png

### java-dns-deserialization-and-gadgetprobe  (`pentesting-web/deserialization/java-dns-deserialization-and-gadgetprobe.md`)  → [card](cards/vuln/java-dns-deserialization-and-gadgetprobe.md)
- Animated GIF of the GadgetProbe Burp Intruder workflow; open to see the payload-processor ordering and results tab usage not fully restated in text
  - `../../images/intruder4 (1) (1).gif` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/intruder4 (1) (1).gif
- Screenshot of Deserialization Scanner Manual Testing tab / insertion-point selection; procedural, aids reproduction
  - `../../images/3-1.png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/3-1.png
- Screenshot of Deserialization Scanner Exploiting tab (select gadget chain + command + Attack button); procedural
  - `../../images/4.png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/4.png

### jndi-java-naming-and-directory-interface-and-log4shell  (`pentesting-web/deserialization/jndi-java-naming-and-directory-interface-and-log4shell.md`)  → [card](cards/vuln/jndi-java-naming-and-directory-interface-and-log4shell.md)
- LDAP deserialization exploit flow screenshot — look for how a serialized Java object in the LDAP response is reconstructed; text restates it only partially
  - `../../images/image (275).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (275).png
- JNDI Reference (JavaFactory) exploit screenshot — look for the LDAP entry attributes (javaClassName/javaFactory/javaCodeBase) used to serve the factory class
  - `../../images/image (1059).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1059).png

### client-side-prototype-pollution  (`pentesting-web/deserialization/nodejs-proto-prototype-pollution/client-side-prototype-pollution.md`)  → [card](cards/vuln/client-side-prototype-pollution.md)
- DevTools Call Stack view during root-cause hunt: look for which stack frames attach to library files (right side) vs application code; pick the earliest library stack as root cause
  - `https://miro.medium.com/max/1400/1*S8NBOl1a7f1zhJxlh-6g4w.jpeg` → https://miro.medium.com/max/1400/1*S8NBOl1a7f1zhJxlh-6g4w.jpeg
- sanitize-html prototype pollution bypass payload - exact payload string to pollute the sanitizer config/allow-list
  - `../../../images/image (1140).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1140).png
- DOMPurify prototype pollution bypass payload - exact payload to defeat DOMPurify via PP
  - `../../../images/image (1141).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1141).png

### email-injections  (`pentesting-web/email-injections.md`)  → [card](cards/vuln/email-injections.md)
- Whitelist-bypass technique screenshot (from YouTube talk v=4ZsTKvfP1g0) — look for the specific allowlist-bypass email string/format shown; text does not restate it
  - `../images/image (812).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (812).png
- Quotes-based email-injection technique screenshot (same talk) — look for the quoted local-part email format demonstrated; not restated in prose
  - `../images/image (626).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (626).png
- 'Other vulns' screenshot (same talk) — look for the additional email-related vuln/technique depicted; not described in text
  - `../images/image (1131).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1131).png

### file-inclusion  (`pentesting-web/file-inclusion/README.md`)  → [card](cards/vuln/file-inclusion.md)
- Figure near 'To Fatal Error' section; likely a screenshot of the PHP fatal error produced by including /usr/bin/phar twice. Prose does not detail what the error page shows, so open to see the exact error output/behaviour
  - `../../images/image (1031).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1031).png

### graphql  (`pentesting-web/graphql.md`)  → [card](cards/vuln/graphql.md)
- Screenshot: introspection view where queryType 'Query' exposes a queryable field 'flags' (an object type). Look at which root fields are directly queryable.
  - `../images/Screenshot from 2021-03-13 18-17-48.png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/Screenshot from 2021-03-13 18-17-48.png
- Screenshot: definition of the Flags object showing it contains 'name' and 'value' fields. Look for the object's field list.
  - `../images/Screenshot from 2021-03-13 18-22-57 (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/Screenshot from 2021-03-13 18-22-57 (1).png
- Screenshot: example where the object to query is a primitive type (string), queried directly as query={hiddenFlags}. Look at the primitive-type field shape.
  - `../images/image (958).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (958).png
- Screenshot: example extracting saved usernames and passwords from user/users objects that need no argument. Look at which fields were pulled.
  - `../images/image (880).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (880).png
- Screenshot: error returned when querying user/users without the required argument. Shows the error that reveals an argument is needed.
  - `../images/image (1042).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1042).png
- Screenshot: successful IDOR result of query={user(uid:1){user,password}} returning a username and password via uid brute force. Look at the returned credential data.
  - `../images/image (90).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (90).png
- Screenshot: error from query={user(uid:1){noExists}} revealing valid field names by rejection. Look at the field-suggestion error text.
  - `../images/image (707).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (707).png
- Screenshot: introspection showing MutationType 'Mutation' containing mutation names like addPerson. Look for the declared mutations list.
  - `../images/Screenshot from 2021-03-13 18-26-27 (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/Screenshot from 2021-03-13 18-26-27 (1).png
- Screenshot: batching brute-force request with 3 email/password pairs in one HTTP request. Look at how multiple credential pairs are packed via aliases/batch.
  - `../images/image (1081).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1081).png
- Screenshot: batching brute-force response where 1st and 3rd returned null/error but 2nd returned a valid auth session token. Look at which batched entry succeeded and the token.
  - `../images/image (119) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (119) (1).png
- Screenshot: auth bypass by appending a 'register' query after a 'forgotPassword' operation, with a user variable, to register a new user. Look at the combined operation structure.
  - `../images/GraphQLAuthBypassMethod.PNG` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/GraphQLAuthBypassMethod.PNG

### hacking-with-cookies  (`pentesting-web/hacking-with-cookies/README.md`)  → [card](cards/vuln/hacking-with-cookies.md)
- Cookie Crumbles research figure showing parser discrepancy where lookalike cookie names (name with '=' at beginning or both ends) are accepted and treated as the protected __Host- name. Look for the exact malformed cookie-name syntax that the backend normalizes to the protected name.
  - `../../images/image (6) (1) (1) (1) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (6) (1) (1) (1) (1).png
- PHP figure showing characters prepended to a cookie name that PHP replaces with underscores, allowing overwrite of __HOST- cookies. Look for which leading characters map to underscore and the resulting normalized name.
  - `../../images/image (7) (1) (1) (1) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (7) (1) (1) (1) (1).png

### http-response-smuggling-desync  (`pentesting-web/http-response-smuggling-desync.md`)  → [card](cards/vuln/http-response-smuggling-desync.md)
- Flow diagram showing attacker sends a request, the legit response meant for the victim is answered before the attacker's request, so the victim's response (with Set-Cookie) is delivered to the attacker. Look at the request/response ordering arrows.
  - `../images/image (1020).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1020).png
- Second panel of the same response-stealing flow (attacker receives victim's response). Look at exact queue positions of blue/yellow messages.
  - `../images/image (719).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (719).png
- Diagram: attacker payload ends with a final POST carrying a reflected parameter and a large Content-Length. Look at where the reflected param sits relative to the Content-Length boundary.
  - `../images/image (1053).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1053).png
- Diagram: after the initial (blue) request is processed and the sleepy (yellow) one is in flight, the victim's next request is appended in the queue just after the reflected parameter. Look at the concatenation point.
  - `../images/image (794).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (794).png
- Diagram: injected HEAD request structure in the smuggled payload. Look at the HEAD placement among the stacked requests.
  - `../images/image (1107).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1107).png
- Diagram: after the blue response returns to the attacker, the victim's request is introduced into the queue behind the HEAD. Look at ordering.
  - `../images/image (999).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (999).png
- Diagram: victim receives the HEAD response (Content-Length set, no body) so the proxy waits and fills the body from the yellow injected response. Look at how the HEAD Content-Length maps to the following body bytes.
  - `../images/image (735).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (735).png
- Diagram: content-confusion request whose crafted HEAD Content-Type/Content-Length + body yields XSS in the victim. Look at the exact header/body the attacker sets.
  - `../images/image (688).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (688).png
- Diagram: cache-poisoning malicious request carrying the XSS payload. Look at the request layout targeting a cacheable URL.
  - `../images/image (614).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (614).png
- Diagram: malicious response delivered to the victim including the header that instructs the cache to store it. Look at which caching header is present.
  - `../images/image (566).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (566).png
- Diagram: web cache deception variant where victim information gets cached. Look at how the victim's private response is routed into the cache.
  - `../images/image (991).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (991).png
- Diagram: response-splitting exploit payload combining reflecting endpoint with a known HEAD Content-Length. Look at the byte boundaries producing a fully attacker-crafted response.
  - `../images/image (911).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (911).png
- Diagram: after the first request returns to the attacker, the victim's request is added into the queue (response-splitting step). Look at ordering.
  - `../images/image (737).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (737).png
- Diagram: victim receives HEAD response + the reflected content of the second request, sized to the HEAD Content-Length, forming a valid crafted response for the next victim. Look at the length-matching between reflected data and HEAD Content-Length.
  - `../images/image (356).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (356).png

### iframe-traps  (`pentesting-web/iframe-traps.md`)  → [card](cards/vuln/iframe-traps.md)
- TrustedSec regEvents screenshot — shows the registered event hooks / JS-Tap style event instrumentation list; look at which browser events are being captured. Prose summarizes the concept but not the specific events in the shot.
  - `../images/image (1248).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1248).png
- TrustedSec fakeAddress screenshot — demonstrates the spoofed address bar created via history.replaceState so the framed path looks like real navigation. Concept is described in text; screenshot shows the visual result.
  - `../images/image (1249).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1249).png

### ldap-injection  (`pentesting-web/ldap-injection.md`)  → [card](cards/vuln/ldap-injection.md)
- Embedded reference PDF (not an image): Blackhat Europe 2008 paper on blind LDAP injection technique — open for the full blind-extraction methodology
  - `EN-Blackhat-Europe-2008-LDAP-Injection-Blind-LDAP-Injection.pdf` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/pentesting-web/EN-Blackhat-Europe-2008-LDAP-Injection-Blind-LDAP-Injection.pdf

### nosql-injection  (`pentesting-web/nosql-injection.md`)  → [card](cards/vuln/nosql-injection.md)
- Cockpit CMS screenshot (cockpit_auth_check) demonstrating the {"$func":"var_dump"} NoSQL injection reaching arbitrary PHP function execution via MongoLite — open to see the exact request and the var_dump output confirming function execution
  - `../images/image (933).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (933).png

### phone-number-injections  (`pentesting-web/phone-number-injections.md`)  → [card](cards/vuln/phone-number-injections.md)
- Diagram of tel URI structure: global vs local number plus optional parameters (ext, isub, phone-context) - shows exactly where suffixes attach to a phone string
  - `../images/image (461).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (461).png
- Table/diagram of example malicious phone-number parameters mapped to target issue classes (XSS, SSRF, OTP rate limits, telephony parsers) - concrete example payload strings
  - `../images/image (941).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (941).png
- OTP spraying example showing tel URI extension (ext) values being rotated to obtain separate rate-limit counters for one destination number
  - `../images/image (116).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (116).png

### reverse-tab-nabbing  (`pentesting-web/reverse-tab-nabbing.md`)  → [card](cards/vuln/reverse-tab-nabbing.md)
- OWASP diagram: parent-child page relationship WITH back link (window.opener reference retained) when no prevention attribute is used
  - `https://owasp.org/www-community/assets/images/TABNABBING_OVERVIEW_WITH_LINK.png` → https://owasp.org/www-community/assets/images/TABNABBING_OVERVIEW_WITH_LINK.png
- OWASP diagram: parent-child page relationship WITHOUT back link (opener severed) when prevention attribute is used
  - `https://owasp.org/www-community/assets/images/TABNABBING_OVERVIEW_WITHOUT_LINK.png` → https://owasp.org/www-community/assets/images/TABNABBING_OVERVIEW_WITHOUT_LINK.png

### saml-attacks  (`pentesting-web/saml-attacks/README.md`)  → [card](cards/vuln/saml-attacks.md)
- Diagram of how REXML parsed the ORIGINAL XML document (first child = Y) — shows the tree the signature sees before round-trip; open to see exact node structure
  - `../../images/image (1001).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1001).png
- Diagram of how REXML saw the SAME document AFTER parse+serialize round-trip (first child = Z) — visualizes the differential the text only summarizes numerically
  - `../../images/image (445).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (445).png
- XSW #1 structure diagram — new root element wrapping the signature; open to see exact placement of evil Response/Assertion/Subject vs legitimate
  - `../../images/image (506).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (506).png
- XSW #2 structure diagram — detached-signature variant node layout
  - `../../images/image (466).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (466).png
- XSW #3 structure diagram — evil Assertion at same hierarchy level as original
  - `../../images/image (120).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (120).png
- XSW #4 structure diagram — original Assertion nested as child of duplicated evil Assertion
  - `../../images/image (551).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (551).png
- XSW #5 structure diagram — copied Assertion envelopes the Signature (non-standard)
  - `../../images/image (1030).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1030).png
- XSW #6 structure diagram — copied Assertion envelopes Signature which envelopes original Assertion (nested)
  - `../../images/image (169).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (169).png
- XSW #7 structure diagram — copied Assertion inside an Extensions element to bypass schema validation
  - `../../images/image (971).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (971).png
- XSW #8 structure diagram — original Assertion as child of a less-restrictive element (reverse of #7)
  - `../../images/image (541).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (541).png

### ssrf-server-side-request-forgery  (`pentesting-web/ssrf-server-side-request-forgery/README.md`)  → [card](cards/vuln/ssrf-server-side-request-forgery.md)
- Spring Boot proxy code vulnerable to the ';@' pathname-interpretation SSRF; look at how the request path is parsed/forwarded to confirm the matrix-parameter (;) then @-host injection point
  - `../../images/image (1201).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1201).png

### url-format-bypass  (`pentesting-web/ssrf-server-side-request-forgery/url-format-bypass.md`)  → [card](cards/vuln/url-format-bypass.md)
- Diagram of WHATWG vs RFC3986 URL parsing difference for the backslash-trick; open to see exactly which component (host vs path) each spec assigns the bytes after backslash
  - `https://bugs.xdavidhu.me/assets/posts/2021-12-30-fixing-the-unfixable-story-of-a-google-cloud-ssrf/spec_difference.jpg` → https://bugs.xdavidhu.me/assets/posts/2021-12-30-fixing-the-unfixable-story-of-a-google-cloud-ssrf/spec_difference.jpg
- Claroty URL parsing confusion chart mapping how different languages/parsers handle ambiguous URL components; open to read the per-parser behavior matrix not restated in text
  - `../../images/image (600).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (600).png

### ssti-server-side-template-injection  (`pentesting-web/ssti-server-side-template-injection/README.md`)  → [card](cards/vuln/ssti-server-side-template-injection.md)
- Identification-by-payloads cheat table (0xAwali 'Template Engines Injection 101'): maps probe payloads to expected responses across many engines — use to pin the engine from a single response; text lists only a few of these mappings
  - `../../images/image (9).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (9).png
- Cross-engine comparison chart for additional Java template syntax and payloads not fully restated in prose
  - `../../images/image (7).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (7).png
- Cross-engine comparison chart of additional PHP engine fingerprints/payloads
  - `../../images/image (6).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (6).png
- Cross-engine comparison of additional Node.js template markers/payloads
  - `../../images/image (1) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1) (1).png
- Second Node.js engine comparison image with further markers
  - `../../images/image (1) (1) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1) (1) (1).png
- Cross-engine comparison of other Ruby engine behaviors and payload styles
  - `../../images/image (4).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (4).png
- Second Ruby engine comparison image
  - `../../images/image (5).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (5).png
- Cross-engine comparison of additional Python template engines
  - `../../images/image (2) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (2) (1).png
- Second Python engine comparison image
  - `../../images/image (3) (1).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (3) (1).png
- Go template engine detection/payload comparison image (width 375)
  - `../../images/image (8).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (8).png

### unicode-normalization  (`pentesting-web/unicode-injection/unicode-normalization.md`)  → [card](cards/vuln/unicode-normalization.md)
- Table of Unicode characters usable for XSS (which compatibility chars fold into HTML-significant characters). The specific char list is NOT fully restated in prose - open to read the exact code points.
  - `../../images/image (312) (2).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (312) (2).png

### xs-search  (`pentesting-web/xs-search/README.md`)  → [card](cards/vuln/xs-search.md)
- Manual Redirect (fetch) code example / diagram — the only inline content image. Prose only says 'it's possible to find out if a response to a fetch request is a redirect' but does NOT restate the actual JS/fetch code shown in the image; open it to read the exact Fetch-API manual-redirect detection snippet.
  - `../../images/image (769).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (769).png

### xss-cross-site-scripting  (`pentesting-web/xss-cross-site-scripting/README.md`)  → [card](cards/vuln/xss-cross-site-scripting.md)
- DevTools Network/Elements panel showing page resource URLs rewritten to an external host via JSP getContextPath() manipulation (/attacker.example//.. producing //attacker.example/xss.js in a <script src>). Look at which resource rows point off-origin.
  - `../../images/image (326).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (326).png
- Tweet image depicting a WAF-bypass XSS payload using image/encoding tricks; open it to read the exact obfuscated payload string shown, which the prose does not transcribe.
  - `../../images/EauBb2EX0AERaNK (1).jpg` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/EauBb2EX0AERaNK (1).jpg

### other-js-tricks  (`pentesting-web/xss-cross-site-scripting/other-js-tricks.md`)  → [card](cards/vuln/other-js-tricks.md)
- Illustrates using the -- decrement assignment to overwrite/replace an existing JavaScript value in the environment (map js files context); shows the before/after of the assigned variable
  - `../../images/image (993).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (993).png
- Second screenshot of the decrement (--) assignment replacing an existing JavaScript value; shows the resulting coerced numeric/NaN value
  - `../../images/image (329).png` → https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (329).png
