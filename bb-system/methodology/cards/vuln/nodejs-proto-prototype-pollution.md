# Node.js __proto__ and Prototype Pollution

`pentesting-web/deserialization/nodejs-proto-prototype-pollution/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/nodejs-proto-prototype-pollution/README.md)

> Attacker-controlled keys injected into merge/clone/path-set operations write onto Object.prototype, letting undefined-property checks be forced true and template-engine AST gadgets reach RCE (or XSS client-side).

## Fire when you see (fingerprints)
- JSON bodies merged into config/options objects (recursive merge, Object.assign, lodash _.merge/_.defaultsDeep)
- Keys named __proto__, constructor, prototype accepted in request JSON or query (e.g. __proto__.x or __proto__[x])
- Node/Express apps using jQuery $.extend(true,...), lodash <4.17.11, flat, or template engines Handlebars/Pug
- Server-side object-backed dictionaries indexed by attacker-chosen bracket key then checked for truthiness (2FA code maps, session stores, authz maps, feature flags)
- Client-side: location/hash/query params parsed into objects then used in innerHTML / document.write sinks
- if(user.admin) / if(obj.X) checks on properties that are normally undefined


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* JSON bodies merged into config/options (recursive merge, Object.assign, lodash _.merge/_.defaultsDeep, $.extend(true), flat), a template engine (Handlebars/Pug), a truthiness-gated dictionary (OTP/2FA map, session store, feature-flag/authz map), or client-side hash/query→object→innerHTML · *do:* point at the exact endpoint/param and send a __proto__/constructor key · *expect:* key accepted (no 400 / schema reject) · *→* pass: P1 · fail: no merge/dict/template sink, stop.
- [P0.2] controlled attacker+victim accounts (needed for authz-flip and OTP-bypass proofs); proxy on; baseline the merge/lookup request.

**P1 · Surface mapping**
- [P1.1] server-side merge sinks — JSON profile/cart/config/options bodies that get deep-merged. One line per endpoint.
- [P1.2] read-side truthiness dictionaries — OTP/2FA code maps, session stores, feature-flag/authz maps indexed by an attacker-chosen bracket key.
- [P1.3] template render paths reachable post-pollution (Handlebars/Pug) → RCE gadget surface.
- [P1.4] client-side — location.hash/query parsed into an object then used in innerHTML/document.write.

**P2 · Detection probes**
- [P2.1] *trigger:* merge sink (P1.1) · *do:* send `{"__proto__":{"polluted":"x"}}` and the constructor.prototype variant (Payloads block); triage with PortSwigger SSPP / doyensec scanner · *expect:* a later unrelated object/response inherits `polluted` · *→* pass: P3 · fail: P2.2.
- [P2.2] *trigger:* truthiness-gated dict (P1.2) · *do:* supply bracket key __proto__/toString/constructor (e.g. `X-2FA-Code: __proto__`) · *expect:* truthy bypass; Object.hasOwn(table,key) false but Boolean(table[key]) true (ref Detection) · *→* pass: P3 · fail: P2.3. *note:* read-side writes NOTHING — pure [[Get]] prototype-chain walk.
- [P2.3] *trigger:* client-side (P1.4) · *do:* `#__proto__[x]=y` in the hash · *expect:* `({}).x` set / DOM reflects the injected prop · *→* pass: P3 · fail: class absent, stop.

**P3 · Confirmation**
- [P3.1] *do:* deterministic write — baseline `({}).devMode===undefined`, then send `{"__proto__":{"devMode":true}}`, recheck `({}).devMode===true`, one variable changed · *expect:* undefined→true flip · *→* pass: P4. Pollution, not reflection.
- [P3.2] *do:* read-side deterministic — a valid stored key succeeds vs the __proto__ key succeeding with hasOwn=false (nothing stored) · *expect:* both "succeed" → prototype-chain lookup confirmed · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* authz flip — `Object.prototype.isAdmin=true` (or the app's flag) then read it off a fresh object / your session · *expect:* isAdmin/flag reads true · *→* P4.2. *floor:* flip on YOUR controlled account, prove one gated action, then revert the pollution.
- [P4.2] *trigger:* OTP/session dict (P3.2) · *do:* `pendingCodes[__proto__]`-style truthy lookup to pass the gate · *expect:* OTP/session/flag check passes with no valid value · *→* P5. *floor:* your own account only.
- [P4.3] *trigger:* client-side pollution (P2.3) · *do:* innerHTML gadget via the polluted prop · *expect:* a benign marker (console.log/alert) executes = DOM XSS · *→* P5. *floor:* PoC marker, no live payload.

**P5 · Escalation & chaining**
- [P5.1] *trigger:* server-side pollution + Handlebars/Pug render reachable (P1.3) · *do:* AST gadget — Handlebars type='Program'+body MustacheStatement, or Pug __proto__.block Text (use Payloads block) · *expect:* precompile/render emits attacker JS → benign command (id / DNS callback) · *→* ceiling = RCE. *floor:* operator-fires + approval; benign canary only, no destructive cmd, no persistence.
- [P5.2] *do:* name the chains — read-side bypass + CSPT → OTP-protected ATO (Related: client-side-path-traversal.md, 2fa-bypass.md, account-takeover.md); undefined-flip → privilege escalation; client pollution → DOM XSS → ATO. *pivot:* each needs its sink reachable once the prototype is polluted.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture baseline vs polluted object state, raw req/resp, `({}).X` before/after, hasOwn-vs-truthy for read-side, RCE callback log / XSS marker screenshot. Run the 8-gate. Severity = ceiling shown (flag flip / read-side bypass < DOM XSS < AST RCE). *note:* pollution is process-global — revert it or flag test-env contamination.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (schema validation, Object.freeze(Object.prototype), Object.create(null)/Map, lodash≥4.17.11) + evidence ref to this card's Live results and engagement memory — refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays the merge/lookup PoC from fresh process state and observes a benign sentinel appear on an UNRELATED object — baseline `({}).__sentinel===undefined`, then after `{"__proto__":{"__sentinel":1}}` a fresh `({}).__sentinel===1` (pollution, not reflection); for the read-side no-write variant, a truthiness-gated lookup returns truthy for a key where `Object.hasOwn(table,key)===false` (nothing stored); the escalation rung fires its own signal (DOM marker executes client-side, or OOB/`uid=` server-side).
- **Success shapes:** server-side merge sink (recursive merge / `Object.assign` / lodash `_.merge`/`_.defaultsDeep` / `$.extend(true)` / flat) → fresh-object flip; `__proto__` filtered → `constructor.prototype` / `Function.prototype` path; read-side `[[Get]]` bypass (`__proto__`/`toString`/`constructor` truthy — `in`/`Reflect.has`/`!==undefined` all walk the chain, only `Object.hasOwn`/`Map`/`Object.create(null)` reject); client-side hash/query→object→`innerHTML` → DOM marker; template-AST gadget — Handlebars `type:'Program'`+MustacheStatement/NumberLiteral, Pug `__proto__.block` Text → benign per-OS output (`uid=`/`gid=`) or OOB token. A missing shape is not a negative for the others.
- **Benign proof (floor):** a non-enumerable sentinel prop on your own fresh object (never a real authz flag); read-side proof = hasOwn-false-but-truthy, nothing written; DOM marker `window.__x`/`console.log`, never `alert`; RCE rung → one OOB token or one read-only `id`; pollution is process-global — revert it or flag test-env contamination; no persistence.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — template/AST gadget turns pollution into server RCE; undefined-flip authz / read-side OTP-or-session bypass bands to the gated action reached (up to ATO); client-side pollution → DOM XSS = High. Band the rung actually landed, not the class.
- **Fallback:** clean deterministic oracle (fresh-object flip + gadget marker/OOB); the flipped boolean is itself deterministic, but where the gated decision is role-nuanced a judge grounded in the per-role access map (three-way verdict).

**Dedup:** per-input · key = each pollution entry sink (host + route-template + the accepted `__proto__`/`constructor` key/param) × the reached gadget (merge-flip / read-side dict / client `innerHTML` / template-AST) — each its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send {"__proto__":{"polluted":"x"}} or {"constructor":{"prototype":{"polluted":"x"}}} and observe a later object inheriting polluted
- jQuery deep-extend test: $.extend(true,{},JSON.parse('{"__proto__":{"devMode":true}}')) then check {}.devMode===true
- Use PortSwigger server-side-prototype-pollution Burp extension or doyensec Server-Side-Prototype-Pollution-Gadgets-Scanner
- Read-side (no write) oracle: supply bracket key __proto__/toString/constructor to a truthiness-gated dictionary and watch for bypass
- Confirm write vs no-write: Object.hasOwn(table,key) false but Boolean(table[key]) true distinguishes inherited lookup from real entry


## Exploitation
- Pollute Object.prototype directly (Object.prototype.X) or via a constructor prototype (example.constructor.prototype.X)
- Force authorization/flag booleans: Object.prototype.isAdmin=true then user.isAdmin reads true on {}
- Array index pollution: a.constructor.prototype[1]='yolo' fills unset but read indexes (cannot overwrite existing values)
- HTML element pollution: overwrite innerHTML (and ownerDocument.body.innerHTML to survive overwrite) to inject markup
- AST pollution in Handlebars: set Object.prototype.type='Program' + Object.prototype.body=[MustacheStatement with NumberLiteral payload] so precompile emits attacker JS -> RCE
- AST pollution in Pug: __proto__.block={type:'Text',line:'<node child_process payload>'} then trigger render -> RCE
- Read-side prototype-chain lookup bypass (not pollution): pendingCodes[__proto__] returns truthy -> bypass OTP/session/flag checks without storing anything
- Prototype pollution to RCE via application gadgets (Kibana CVE-2019-7609 class)


## Escalation
- Undefined-property flip -> privilege escalation (isAdmin)
- Server-side pollution + template-engine/AST gadget -> full RCE (Handlebars, Pug, Kibana)
- Client-side pollution -> DOM XSS via innerHTML gadget
- Read-side lookup bypass chained with CSPT -> completed OTP-protected account takeover


## Bypasses
- When __proto__ is filtered, use constructor.prototype path or Function.prototype pollution
- Pollute a specific object then walk window properties (constructor.prototype===Object.prototype) to reach Object.prototype
- For read-side: `in`, Reflect.has, and `!==undefined` all still walk the prototype chain and remain vulnerable; only Object.hasOwn / Map / Object.create(null) are safe
- Handlebars NumberLiteral numeric enforcement circumvented by polluting input.type='Program' so compiler treats AST as pre-parsed


## Payloads
```
{"__proto__":{"isAdmin":true}}
$.extend(true,{},JSON.parse('{"__proto__":{"devMode":true}}'))
{"__proto__.type":"Program","__proto__.body":[{"type":"MustacheStatement","path":0,"params":[{"type":"NumberLiteral","value":"process.mainModule.require('child_process').execSync('...')"}],"loc":{"start":0,"end":0}}]}
{"__proto__.block":{"type":"Text","line":"process.mainModule.require('child_process').execSync('...')"}}
a.constructor.prototype[1]='yolo'
X-2FA-Code: __proto__ (read-side truthiness bypass)
```


## Tools
- PortSwigger server-side-prototype-pollution (Burp)
- doyensec Server-Side-Prototype-Pollution-Gadgets-Scanner (Burp)
- badsecrets (adjacent)
- KTH-LangSec/server-side-prototype-pollution payload set


## Notes
- Read-side lookup bypass writes NOTHING - it abuses [[Get]]/[[HasProperty]] walking the prototype chain; arrays add truthy names like map/filter
- Preventions: Object.freeze(Object.prototype), schema validation, avoid unsafe recursive merge, Object.create(null), Map, update lodash>=4.17.11
- CVE-2019-11358 (jQuery $.extend), CVE-2018-3721 & CVE-2019-10744 (lodash), CVE-2019-7609 (Kibana PP->RCE)


## Related
- prototype-pollution-to-rce.md
- client-side-prototype-pollution.md
- account-takeover.md
- client-side-path-traversal.md
- 2fa-bypass.md

