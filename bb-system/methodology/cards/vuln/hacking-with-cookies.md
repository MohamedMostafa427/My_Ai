# Cookies Hacking

`pentesting-web/hacking-with-cookies/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/README.md)

> Attacks on cookie attributes, prefixes, parsing, and cryptography that let an attacker steal, overwrite, forge, or smuggle cookies to hijack sessions, bypass CSRF/prefix protections, and take over accounts.

## Fire when you see (fingerprints)
- Set-Cookie with SameSite=None / missing SameSite / HttpOnly / Secure flags
- __Host- or __Secure- prefixed cookies
- Session cookie unchanged across logins / reflects username pattern (ECB/static-key artifacts)
- Base64 or hex cookie value whose decoded length is a multiple of 8 or 16 bytes and changes with input
- Cookie header parsed by Java (Jetty/Tomcat/Undertow) or Python (Zope/cherrypy/web.py/aiohttp/bottle/webob) servers
- $Version=1 / $Domain / $Path RFC2109/2965 legacy cookie attributes honored
- Django / framework that trims Unicode whitespace on cookie keys
- stay-logged-in / remember-me / role / share-token cookie that is encrypted and echoed
- Endpoint reflecting raw Cookie header or session ID (phpinfo(), debug block, TRACE, HTML comments)
- Same host answering on multiple ports / plain HTTP / path-mounted apps
- Node.js app exposing Math.random()-derived values in pre-auth flow (HFS 3.x pattern)
- Pre-auth flows storing identity in session (forgot-password, registration step1, MFA step1)
- GlobalProtect portal /ssl-vpn/login.esp with authentication-override cookies (portal-userauthcookie)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* inspect `Set-Cookie` and cookie values for an attack surface — `SameSite=None`/missing / no `HttpOnly` / no `Secure`, `__Host-`/`__Secure-` prefixes, a base64/hex value decoding to a multiple of 8 or 16 bytes, `$Version=1` honored, or an endpoint reflecting the raw `Cookie` header · *expect:* at least one such observable · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] two controlled accounts (attacker + victim) + optional admin; proxy on; capture `Set-Cookie` on login and a baseline authed request; decode every cookie value.

**P1 · Surface mapping**
- [P1.1] classify each cookie (role: session / remember-me / CSRF-token / share-token; flags; prefix; value plaintext/base64/encrypted-looking, len %8 or %16) and note the parser + pre-auth stack (Java Jetty/Tomcat/Undertow or Python Zope/cherrypy/aiohttp/bottle/webob; pre-auth flows storing identity in session — forgot-password / registration-step1 / MFA-step1).
- [P1.2] map same-host weak surfaces: other ports, a plain-HTTP answer, path-mounted apps on the EXACT host name (Path/port are not security boundaries, even for `__Host-`) — set/overwrite/inject candidates.

**P2 · Detection probes**
- [P2.1] *do:* integrity + lifecycle basics — decode+modify one field and replay; check same-cookie-each-login, cookie-valid-after-logout, valid-after-password-change, valid on 2 devices · *expect:* server accepts a modified field, or a session cookie survives logout/password-change = weak integrity/lifecycle · *→* pass: P3/P4.
- [P2.2] *do:* crypto-shape probe — register multiple near-identical usernames (long `aaaa…`), diff cookie bytes for repeated 16-byte blocks (ECB); run `padbuster` for an error-vs-valid padding oracle · *expect:* repeated blocks (ECB) or a padding-oracle distinguisher · *→* pass: P4. floor: `padbuster` against your controlled account, minimum requests to prove the oracle — do not mass-run.
- [P2.3] *do:* prefix-bypass probing — leading Unicode whitespace (U+2000/U+0085/U+00A0) before a `__Host-`/`__Secure-` name; `$Version=1` first in the Cookie header; duplicate-name first-vs-last-wins (see Payloads) · *expect:* browser sets the look-alike yet backend `str.strip()`/normalize resolves it onto the protected name · *→* pass: P4.
- [P2.4] *do:* SameSite CSRF window — fire a top-level cross-site POST with a just-set no-SameSite cookie (Lax-allowing-unsafe, ~2 min) · *expect:* the state-changing POST rides with the cookie · *→* pass: P5 (CSRF chain).
- [P2.5] *do:* session-puzzling probe — start a pre-auth flow with the victim's identifier, stop before completion, request authed pages in the same session · *expect:* the authed page treats you as the victim · *→* pass: P4.

**P3 · Confirmation**
- [P3.1] *do:* deterministic single-variable confirm for the flagged class — send the look-alike/overwritten cookie (or one modified field) vs the clean baseline, exactly one byte/name/flag changed · *expect:* server resolves to the protected/elevated value where baseline did not · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* unsigned/decoded tamper — flip `role`/`id` in a plaintext/base64 cookie on YOUR account · *expect:* server honors the tampered value (e.g. `1`=admin) · floor: your own account.
- [P4.2] *do:* crypto-forgery rung — `padbuster` decrypt+forge (see Payloads) / ECB block-rearrange / CBC-MAC null-IV / static-key offline mint / public-key decryption-as-auth (`forge_cookie.py`, GlobalProtect) to produce `stay-logged-in=administrator` · *expect:* forged cookie authenticates · floor: controlled target; AFTER a valid signature, verify server-side session checks (timestamp, IP-binding, account lookup, admin network restriction) before claiming ATO (Notes).
- [P4.3] *do:* prefix/parser overwrite rung — from a same-host weaker service or subdomain, set the Unicode-whitespace or `$Version=1` look-alike (see Payloads) to overwrite the legit `__Host-` cookie / inject a spoofed CSRF-token cookie · *expect:* backend reads the attacker value for the protected name · floor: your controlled victim session.
- [P4.4] *do:* HttpOnly-bypass rung — via a reflecting sink (phpinfo/debug/echoed session-ID in HTML comments/TRACE) or Cookie Sandwich (see Payloads), recover the HttpOnly session value · *expect:* HttpOnly cookie read back · floor: one proof, your own session.

**P5 · Escalation & chaining**
- [P5.1] forgery / static-key / public-key → full auth bypass / admin ATO with no credentials (ceiling); session puzzling → log in as victim. Pivot: a forged/overwritten cookie that survives the server-side session checks (a valid signature alone is NOT takeover — Notes).
- [P5.2] cookie injection of a spoofed CSRF-token → CSRF-protection bypass on backends that trust passed cookies (chain → `csrf-cross-site-request-forgery.md`, `cookie-tossing.md`); same-host HttpOnly theft → steal main-app session; a cookie carrying a JWT → chain → `hacking-jwt-json-web-tokens.md`; prefix overwrite with a reflected value → stored XSS; jar overflow → `cookie-jar-overflow.md`.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture per finding: decoded original cookie + modified/forged cookie + the single changed byte/name/flag + baseline-denied vs modified-granted raw req/resp + `Set-Cookie` before/after + HAR/screenshot (redact session secrets and any third-party PII per evidence-hygiene). A valid forged signature is NOT takeover until the server-side session checks are shown to pass (Notes). Base64 is not encryption — always decode and test integrity. Severity = demonstrated ceiling. Run the 8-gate.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control to this card's `## Live results` and engagement memory — note which parser, prefix trick, or crypto flaw worked and which server-side check blocked it (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** with ONE variable changed (one decoded field, one cookie name/prefix, or one flag) vs the clean baseline, the server resolves to the protected/elevated value or authenticates the forged cookie where the baseline did not; a logged-out / unmodified-cookie negative control for the same request MUST stay denied. A valid forged signature alone is NOT takeover until the server-side session checks (timestamp, IP-binding, account lookup, admin-network restriction) are shown to pass. Base64 is not encryption — always decode and test integrity first.
- **Success shapes:** unsigned/base64 field tamper honored (`role`/`id`→admin); padbuster padding-oracle distinguisher (error-vs-valid) → decrypt+forge; ECB repeated 16-byte blocks for a long `aaaa…` username → block-rearrange; CBC-MAC null-IV forge; static-key offline mint (predictable ID under a reused key, `1`=admin); encryption-oracle (an encrypt feature + a decrypt feature share a key) → block-aligned `stay-logged-in=administrator`; public-key-decryption-as-auth forge (GlobalProtect `portal-userauthcookie`); leaked-`Math.random()` V8-state recovery → signed forged session; prefix overwrite via leading Unicode whitespace (U+0085·U+00A0·U+1680·U+2000–U+200A·U+2028/9·U+202F·U+205F·U+3000 — browser allows, backend `str.strip()` normalizes onto `__Host-`/`__Secure-`) or `$Version=1` legacy split, resolved last-wins; HttpOnly read-back via a reflecting sink (phpinfo/debug/echoed session-ID/TRACE) or Cookie Sandwich; session-puzzling (pre-auth identity trusted by authed pages). Safari rejects multibyte whitespace but allows single-byte U+0085/U+00A0 — cross-test browsers before refuting.
- **Benign proof (floor):** your OWN accounts only; flip exactly one byte/name/flag; padbuster at the minimum requests to show the oracle (no mass run); forge → `administrator` on your own session then STOP once the server-side session checks are observed; prefix overwrite / CSRF-cookie injection demonstrated against your controlled victim session; HttpOnly read-back = one proof; redact session secrets and third-party PII.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — crypto/static-key/public-key forgery or session-puzzling giving full auth bypass / admin ATO with no credentials (after the server-side checks pass); High — prefix/parser overwrite or spoofed-CSRF-cookie injection against a controlled victim session, or same-host HttpOnly session theft; Medium — SameSite recent-cookie CSRF window only.
- **Fallback:** clean deterministic oracle; for the auth-bypass / session-puzzling impact the judge is grounded in the per-role access map (`COVERAGE-MODEL.md`).

**Dedup:** mixed · collapse-by-root-cause for the systemic crypto/mint root cause (static-key / padding-oracle / encryption-oracle / public-key forgery → one key-management fix) + per-input for each distinct protected cookie overwritten or injected (prefix/parser overwrite, spoofed CSRF-token cookie) — each protected name is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Decode (base64/hex) cookies and inspect fields; modify a field and test whether server enforces integrity
- Basic checks: same cookie each login, cookie valid after logout, cookie valid on 2 devices, cookie valid after password change
- Create multiple near-identical usernames to infer the cookie algorithm; look for ECB repeated-block patterns (long 'aaaa...' username)
- Padding-oracle detection with padbuster; identify error vs valid condition
- SameSite CSRF window: test if a recently-set no-SameSite cookie rides a top-level cross-site POST (Lax-allowing-unsafe, ~2 min)
- Prefix bypass probing in Burp: leading Unicode whitespace (U+2000/U+0085/U+00A0), $Version=1 first in Cookie header, duplicate-name first-vs-last-wins
- Enumerate other ports/schemes/path-mounted apps on the exact host name; check plain-HTTP answer and header/cookie reflection
- Session puzzling: start a pre-auth flow with victim's identifier, stop before completion, then request authed pages in the same session
- For encryption oracle: list encrypted-looking values, cross-put encrypt-feature output where a token is expected and vice-versa


## Exploitation
- Session hijacking (steal cookie), session fixation (victim logs in with attacker cookie; no rotation on login), session donation (victim uses attacker session)
- HttpOnly bypass: fetch a page that reflects cookie in body (phpinfo, debug, echoed session ID in HTML comments) via XSS, regex secret, exfiltrate
- Cookie Jar overflow to overwrite HttpOnly cookies; Cookie Smuggling / Cookie Sandwich to exfiltrate HttpOnly cookies
- Cross-Site Tracing: TRACE method reflects sent cookies (legacy; IE6 SP2 \r\nTRACE bypass)
- __Host-/__Secure- prefix overwrite: Cookie Crumbles parser discrepancies (name with leading/both-ends '='), PHP leading-char->underscore replacement
- Unicode whitespace cookie-name smuggling: prepend U+2000 etc so browser allows setting from subdomain but backend str.strip() normalizes to __Host-name; duplicate-name last-wins overwrites legit cookie
- Legacy $Version=1 cookie splitting on Java backends to inject a forged __Host- entry
- Empty-name cookie manipulation: setting '=a=b' makes servers interpret a=b; Chrome surrogate-codepoint corruption (\ud800=meep)
- Cookie smuggling via quoted values with semicolons (RENDER_TEXT="...; JSESSIONID=..."); cookie injection via Undertow/Zope/SimpleCookie delimiter gaps -> spoof CSRF-token cookie
- Same-host weaker service (other port/scheme/path) to steal or overwrite/inject session & CSRF cookies (Path is not a security boundary; port ignored even for __Host-)
- Session puzzling: identity stored in session by pre-auth flow trusted by authed pages -> log in as victim
- Decoding/manipulating unsigned cookies; Padding Oracle (padbuster) decrypt+forge; CBC-MAC null-IV signature forgery; ECB block rearrangement to forge admin
- Encryption oracle: use an encrypt feature (invalid-email notification cookie) + decrypt feature to forge stay-logged-in=administrator by block alignment
- Static-key cookie forgery: app encrypts predictable user ID under global hardcoded key (e.g. IDEA+hex) -> mint cookie for any ID (1=admin) offline
- Public-key cookie forgery: server treats successful private-key decryption as auth with no signature/MAC -> encrypt forged plaintext with public key from TLS cert/JWKS (GlobalProtect authentication override)
- Key recovery from leaked Math.random(): pre-auth session cookie stores Math.random() that also seeded fallback signing key -> Z3 V8 PRNG state recovery -> sign forged session


## Escalation
- Prefix overwrite -> CSRF token override, session fixation, or stored XSS if cookie value reflected
- Cookie injection of spoofed CSRF-token cookie -> CSRF-protection bypass / authorization bypass on backends that trust passed cookies
- Encryption/static-key/public-key forgery -> full authentication bypass / admin account takeover (no credentials)
- Session puzzling -> login as victim / privilege escalation; HFS key recovery -> account takeover after checking server-side session checks (timestamp, IP binding, admin network restriction)
- Same-host cookie theft -> steal main app session even when HttpOnly (via reflecting debug/phpinfo/TRACE service)


## Bypasses
- Lax-allowing-unsafe compatibility mode for recently-set SameSite-less cookies (top-level cross-site POST, ~2 min)
- Leading Unicode whitespace (U+0085 NEL, U+00A0 NBSP, U+2000-U+200A, U+2028/2029, U+202F, U+205F, U+3000) to forge __Host-/__Secure- prefix
- $Version=1 legacy RFC2109 parsing (phantom version cookie) to split/reparse Cookie header and bypass WAF/prefix checks
- Quoted-string escape unescaping: "\e\v\a\l\(..." decodes to eval(...) to bypass WAF value analysis
- Comma as cookie separator + spaces/tabs around '=' to bypass cookie-name blocklists ($Version=1; foo=bar, admin = qux -> foo & admin)
- Cookie splitting across multiple Cookie headers joined by backend (name=eval('test// + comment') ) to bypass WAF
- Cookie Sandwich: $Version=1 + open-quote param + reflected victim cookie + close-quote param to steal HttpOnly cookie
- Safari blocks multibyte unicode whitespace but allows single-byte U+0085/U+00A0 - cross-test browsers


## Payloads
```
document.cookie = `${String.fromCodePoint(0x2000)}__Host-name=injected; Domain=.example.com; Path=/;`
document.cookie = `$Version=1,__Host-name=injected; Path=/somethingreallylong/; Domain=.example.com;`
Cookie: __Host-name=Real;  __Host-name=<img src=x onerror=alert(1)>;
document.cookie = "=test value;"  (empty-name cookie manipulation)
setCookie("", "a=b")  -> server reads cookie a=b
RENDER_TEXT="hello world; JSESSIONID=13371337; ASDF=end";  (quoted-value smuggling)
$Version=1; document.cookie=`param1="start`; document.cookie=`param2=end";`  (Cookie Sandwich)
Cookie: name=eval('test//  \n Cookie: comment')  -> name=eval('test//, comment')
padbuster http://web.com/index.php <COOKIE> 8 -cookies auth=<COOKIE> -plaintext user=administrator
openssl s_client -connect <target>:443 -showcerts </dev/null ; python3 forge_cookie.py --target <t> --context both --user admin
fetch('/index.php?module=Touch&action=ws') ... regex <!-- startscrmprint -->...<!-- stopscrmprint --> and exfil (HttpOnly bypass via echoed session ID)
```


## Tools
- Burp Suite
- CookiePrefixBypass.bambda (Burp Custom Action)
- padbuster (padding oracle decrypt/forge)
- V8 randomness predictor (PwnFunction) + Z3 for Math.random() state recovery
- openssl s_client (retrieve cert chain for public-key cookie forgery)
- forge_cookie.py (CVE-2026-0257 GlobalProtect PoC)


## Notes
- Cookies are scoped by host name, not origin: port gives no isolation (even __Host-), non-Secure cookie sent over http://, Path is not a security boundary.
- __Host- prevents broader Domain and non-root Path but cannot isolate services on the exact same host.
- Base64 is not encryption - always decode and test integrity enforcement.
- Core of prefix bypasses is RFC6265 octet-vs-string gap: browsers send bytes, servers decode/normalize/trim; many frameworks resolve duplicate names last-wins.
- A valid forged signature alone is not takeover: verify server-side session checks (timestamp, IP binding, account lookup, admin network restriction) first.
- Mitigation: prefer server-side sessions or authenticated encryption/signatures with anti-replay; never mint auth cookies by encrypting predictable IDs with a reusable key or by treating decryption-success as authentication.


## Diagrams to review (not in text)
- `../../images/image (6) (1) (1) (1) (1).png` — Cookie Crumbles research figure showing parser discrepancy where lookalike cookie names (name with '=' at beginning or both ends) are accepted and treated as the protected __Host- name. Look for the exact malformed cookie-name syntax that the backend normalizes to the protected name.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (6) (1) (1) (1) (1).png
- `../../images/image (7) (1) (1) (1) (1).png` — PHP figure showing characters prepended to a cookie name that PHP replaces with underscores, allowing overwrite of __HOST- cookies. Look for which leading characters map to underscore and the resulting normalized name.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (7) (1) (1) (1) (1).png


## Related
- cookie-jar-overflow.md
- cookie-tossing.md
- cookie-bomb.md
- xs-search/cookie-bomb-+-onerror-xs-leak.md
- hacking-jwt-json-web-tokens.md
- csrf-cross-site-request-forgery.md (Lax-by-default recent-cookie POST window)
- account-takeover.md (session idle/absolute timeout)
- login-bypass/
- postmessage-vulnerabilities (predicting Math.random callback tokens)
- proxy-waf-protections-bypass.md ($Version phantom cookie WAF bypass)

