# Node.js Express — Middleware & Parser Attack Surface

`network-services-pentesting/pentesting-web/nodejs-express.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/nodejs-express.md)

> Fingerprint Express and attack its middleware chain: cookie-signing secrets, qs nested-key parsing (mass-assignment/NoSQL/proto-pollution), trust-proxy header spoofing, session fixation, method-override tunneling, and parser CVEs.

## Fire when you see (fingerprints)
- Header X-Powered-By: Express
- Stack traces mentioning express, body-parser, qs, cookie-parser, express-session, finalhandler
- Cookies prefixed s: (signed) or j: (JSON); session cookie connect.sid
- Hidden fields / query params _method=PUT or _method=DELETE
- Error strings: 'Cannot GET /path', 'Cannot POST /path', body-parser 'Unexpected token', 'URIError' on query parse


## Detection
- Crack cookie secret with cookie-monster against s:<value>.<sig> cookies; array-of-secrets means old rotation keys still validate
- Probe nested parsing: ?user[role]=admin (extended qs) vs literal key (Express 5 simple default); test express.urlencoded({extended:true}) body form for nested keys
- Deep-nesting / duplicate-key / bracket vs dotted vs __proto__ tests to detect parser behavior and prototype pollution
- trust proxy test: send X-Forwarded-Host/Proto/For and check if generated links, redirects, logs, or ACL decisions use the spoofed values
- Session fixation: grab anonymous connect.sid, authenticate, check if SID stays the same (no regenerate)
- method-override: send POST with X-HTTP-Method-Override / _method and see if hidden PUT/PATCH/DELETE routes execute
- Open-redirect/XSS redirect: compare validated URL vs Location header vs browser destination; GET /login?next=javascript:alert(1)
- Version check with source: npm ls express multer append-field serve-static


## Exploitation
- Signed-cookie forgery once secret known: re-sign arbitrary cookie value (cookie-monster -e)
- qs nested-object injection → mass assignment, NoSQL injection ({$ne:x}), prototype pollution if merged into app state or reaches EJS render sink
- trust proxy spoofing → password-reset poisoning / absolute-URL poisoning, IP-allowlist & rate-limit & audit bypass, secure-cookie/HTTPS-logic confusion, cache/redirect poisoning via templated absolute links
- express-session fixation: if login does not call req.session.regenerate(), authenticated state binds to a pre-known SID (replay in a second browser)
- method-override tunneling: reach PUT/PATCH/DELETE through a POST-only edge control, bypass middleware that only checks req.method, trigger state-change via CSRF validating only outer method
- Multer multipart CVEs (<2.3.0): sparse-array-to-object conversion DoS via large numeric bracket index + nonnumeric key; async fileFilter lets oversized files exceed limits.fileSize before limit listener installs
- res.redirect javascript: scheme rendered into <a href> link body (click-to-exec, not reflection XSS); Express 4<4.19.2/5<beta.3 res.location encoded malformed URL after allowlist check → open-redirect bypass


## Escalation
- If nested-parsed object merges into app state → prototype pollution gadget chain or EJS SSTI → RCE
- If user input reaches eval/new Function/vm → Server-Side JavaScript Injection
- trust-proxy host spoof → full password-reset ATO via poisoned reset link


## Bypasses
- Rotation-key arrays: retained old secrets keep validating old cookie signatures
- Express 5 simple query parser defeats ?a[b]= nesting unless app restores extended; urlencoded({extended:true}) still nests body keys
- method-override smuggles verbs past POST-only WAF/CSRF/front-end controls
- res.location malformed-URL re-encoding bypassed allowlists (GHSA-rv95-896h-c2vc)
- HTML-escaping did NOT neutralize javascript: scheme in old res.redirect link body


## Payloads
```
curl 'https://target/profile?role=admin&isAdmin=true'
curl 'https://target/search?user[role]=admin&filters[name][$ne]=x'
curl -X POST 'https://target/api/update' -H 'Content-Type: application/x-www-form-urlencoded' --data 'profile[role]=admin&filters[$ne]=x'
a[b][c]=1 / a.b=1 / __proto__[x]=y / constructor[prototype][x]=y
POST /reset-password with X-Forwarded-Host: attacker.example / X-Forwarded-Proto: https / X-Forwarded-For: 127.0.0.1
POST /users/42 + X-HTTP-Method-Override: DELETE
POST /users/42?_method=PUT  body role=admin
curl -i --path-as-is 'https://target/login?next=javascript:alert(1)'
items[0] vs items[name] (Multer sparse-array probe)
```


## Tools
- cookie-monster (DigitalInterruption)
- curl
- npm ls (version check)
- jsluice / strings (secret & route mining)


## Notes
- Invalid signed cookie makes unsigned value = false, not the attacker string
- saveUninitialized:true supplies pre-auth SIDs easing fixation testing but is not fixation itself
- MemoryStore is non-production (leaks, single-process, lost on restart)
- Confirm Multer process-blocking index via source, not against live service (DoS = availability floor breach)


## Related
- pentesting-web/mass-assignment-cwe-915.md
- pentesting-web/deserialization/nodejs-proto-prototype-pollution/express-prototype-pollution-gadgets.md
- pentesting-web/reset-password.md
- pentesting-web/cache-deception/README.md
- pentesting-web/open-redirect.md
- pentesting-web/server-side-javascript-injection.md
- pentesting-web/ssti-server-side-template-injection/ (EJS)
- binary-exploitation/brotli-block-switch-decoder-state-corruption.md

