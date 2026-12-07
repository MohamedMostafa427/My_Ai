# Cache poisoning via cache/origin URL discrepancies

`pentesting-web/cache-deception/cache-poisoning-via-url-discrepancies.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/cache-deception/cache-poisoning-via-url-discrepancies.md)

> Discrepancies in how a cache proxy and origin parse delimiters, encodings and dot-segments let an attacker get a dynamic/personalized/malicious response stored under a reusable cacheable key.

## Fire when you see (fingerprints)
- CDN in front of origin (Cloudflare, CloudFront, Nginx, Node, Spring, Rails, OpenLiteSpeed)
- Cache keys that preserve a suffix/static-extension/normalized path the origin discards
- Static-extension or static-directory cache rules (/static,/assets,/wp-content,/media,/templates,/public,/shared)
- Special-cased static files (/robots.txt,/favicon.ico,/index.html)
- Framework delimiter behaviors: Spring matrix-var ';', Rails format '.', OpenLiteSpeed null-byte, Nginx newline


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a CDN in front of the origin and that it caches by extension — fetch an `/x.js`-style path · *expect:* `cf-cache-status: HIT`/`Age>0`, proving the cache preserves a suffix the origin may discard · *→* pass: P1 · fail: no extension-based caching → class narrowly scoped, probe static dirs only.
- [P0.1b] *note:* if a prior web-cache-deception remediation is in place — URL-discrepancy keying overlaps that fix, so treat deception-flavored keying partly as a regression re-test. If the CDN strips the query string → use distinct locale paths (`/en/` vs `/de/`) as the cache-buster baseline, not `?cb=`.
- [P0.2] use controlled, NON-sensitive test accounts only (card: a successful cache-deception probe may PUBLISH a response); proxy on; cache-busted baseline taken on a locale path.

**P1 · Surface mapping**
- [P1.1] static-directory cache rules (`/static`,`/assets`,`/wp-content`,`/media`,`/public`,`/shared`) + a CDN host — candidates keyed-as-static; and static-file special-cases (`/robots.txt`,`/favicon.ico`,`/index.html`).
- [P1.2] dynamic/personalized routes (account pages, verb-dispatcher responses) reachable via a delimiter/traversal that the cache keys as static.
- [P1.3] delimiter set, matched to the target's stack: nginx newline `%0a` (`/users/MyAccount%0aaaa`), Spring `;`, Rails `.`, OpenLiteSpeed `%00` — fire the on-stack delimiter first; the rest are low-prob but cheap one-shot probes.

**P2 · Detection probes**
- [P2.1] *do:* delimiter discovery (card Step1-3) — non-cacheable req → append a random suffix → insert a candidate delimiter before the suffix · *expect:* suffix alone leaves routing unchanged but the delimiter changes the routed response = delimiter in use · *→* pass: P2.2.
- [P2.2] *do:* static-extension force — append a CF-default-list extension to a dynamic path (`/home$image.png`, `/MyAccount.css`, see Payloads) · *expect:* the dynamic body is served but keyed/cached as static (`cf-cache-status` MISS→HIT on replay) · *→* pass: P3.1.
- [P2.3] *do:* static-dir + encoded traversal — `/static/..%2Fhome`, `/static/..%5Chome`, `/home/..%2Frobots.txt` (Payloads) · *expect:* cache keys the static path, origin returns the dynamic/home body.
- [P2.4] *do:* encoding mismatch — load the path unencoded, then re-request `%3F`/`%2e`/`%2f` variants (`/myAccount%3Fparam`) · *expect:* the encoded path is served the cached response = cache/origin decode divergence.

**P3 · Confirmation**
- [P3.1] *do:* deterministic — cache-busted locale-path baseline vs the normalized vs non-normalized variant, then fetch the variant from a second independent client · *expect:* the variant's dynamic/personalized body returned under the static key (`cf-cache-status: HIT`, `Age>0`) · *→* pass: P4.1. Floor: non-sensitive account only; stop the moment one reusable-key storage is shown — do not leave a personalized body cached (let TTL expire).

**P4 · Exploitation ladder**
- [P4.1] *read/info:* store your own test account's personalized response under a reusable key, fetch as a second client = cross-identity info disclosure. Stop at one redacted record (PII floor).
- [P4.2] *write/XSS:* store an XSS/redirect response, or a reference to attacker-controlled JS, under a static key — on a key you own only; demonstrate the stored reflected payload executes on fetch.

**P5 · Escalation & chaining**
- [P5.1] poisoned static key serving attacker JS / redirect → stored-XSS → ATO (chain to cache-deception README + the xss/ato classes). Pivot condition: a reflected sink lands inside the keyed response.
- [P5.2] same keying primitive → CPDoS (blank/error under the static key) — but DoS is OOS here (see cache-poisoning-to-dos.md); keep as a reframing lever, never a DoS submission.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture baseline + variant + the single changed char + `cf-cache-status` MISS→HIT/`Age` + the second-client fetch + raw req/resp + HAR (redact any personalized data). Run the 8-gate. Severity = demonstrated ceiling: XSS-under-static-key = high; cross-identity info-disclosure = medium; self-only keying = info. If a prior WCD remediation already blocks the keying → blocked-by-control.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + which delimiter/encoding the CF↔nginx pair honored or refused, to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a SECOND, independent client fetches the discrepant variant and observes the dynamic/personalized (or XSS/redirect) body served from cache under the static/normalized key — `cf-cache-status` MISS→HIT + `Age>0` on the exact key, confirmed against a cache-busted (distinct-locale-path) CONTROL. The signal is cross-client retrieval under a reusable key, not a single reflection.
- **Success shapes:** delimiter + static-extension (`/home$image.png` → origin routes `/home`, cache keys the `.png`); static-dir + encoded traversal (`/static/..%2Fhome`, `..%5Chome`); static-file special-case (`/home/..%2Frobots.txt` keyed as `/robots.txt`); encoding mismatch (`/myAccount%3Fparam` decoded by origin, kept literal by cache); framework delimiters — Spring `;` matrix-var, Rails `.` format, OpenLiteSpeed `%00`, Nginx `%0a` (on-stack here). The CF default cacheable-extension list forces storage, but "cacheable by extension" ≠ always cached (method/code/cache-control/size/plan/rules still gate). A miss in one delimiter/encoding is not a negative for the others.
- **Benign proof (floor):** non-sensitive test account only; store under a key you own and STOP the moment one reusable-key storage is shown — do not leave a personalized body cached (let TTL expire); XSS proof = benign DOM marker, not `alert()`; one redacted record on any personalized data.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: XSS / attacker-JS under a static key = High (→ stored-XSS/ATO when execution in another controlled user's context is shown); cross-identity info-disclosure of a personalized response = Medium; self-only keying = Info. If a prior WCD remediation already blocks the keying → blocked-by-control.
- **Fallback:** clean deterministic oracle (second-client retrieval under the static key + MISS→HIT vs a cache-busted control); ground cross-identity reads in the per-role access map where the personalized body is access-controlled.

**Dedup:** mixed · key = info-disclosure/deception collapses by root cause (the cache↔origin URL-parsing discrepancy that stores a personalized response under a reusable key → one finding + count of affected routes); XSS/redirect-under-static-key stays per-input (each delimiter/encoding × route-template that stores an executing payload = its own fix) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Step1: find non-cacheable requests to monitor URL handling
- Step2: append random suffix to path, compare response to detect a delimiter char
- Step3: insert candidate delimiter before random suffix; changed response indicates delimiter use
- Encoding probe: load path unencoded, then URL-encode different chars and check if encoded path served the cached response (inconsistency)
- Dot-segment probe: compare cache-busted baseline vs normalized and non-normalized variants
- Use only non-sensitive test accounts — a successful cache-deception probe may publish a response


## Exploitation
- Delimiter + static extension: cache keys /home$image.png while origin treats $image.png as suffix and routes to /home
- Static dir + encoded traversal: cache keys /home/..%2fstatic/something as /static/something while origin returns /home
- Static file special-case: /home/..%2Frobots.txt keyed as /robots.txt but origin responds /home
- Encoding mismatch: origin decodes /myAccount%3Fparam -> /myAccount?param but cache keeps /myAccount%3Fparam


## Escalation
- Store personalized response under reusable key (info disclosure)
- Store XSS/redirect response, or reference to attacker-controlled JavaScript, under a static key


## Bypasses
- Abuse Cloudflare default cacheable-extension list (7z,css,js,png,pdf,svg,woff,... full list in page) to force caching of dynamic responses
- 'Cacheable by extension' != always cached — storage still depends on method, code, cache-control, size, plan, rules


## Payloads
```
/hello;var=a/world;var1=b;var2=c (Spring matrix var -> /hello/world)
/MyAccount.css (Rails format select -> /MyAccount)
/MyAccount%00aaa (OpenLiteSpeed null-byte truncation)
/users/MyAccount%0aaaa (Nginx newline separator)
/home$image.png
/static/..%2Fhome , /static/..%5Chome
/home/..%2Frobots.txt
/myAccount%3Fparam
```


## Tools
- Burp (cache-buster + variant comparison)


## Notes
- Based on PortSwigger 'Gotta cache em all' (Kettle)
- Goal: cache classifies request as cacheable while origin routes same URL to dynamic endpoint


## Related
- pentesting-web/cache-deception
- pentesting-web/cache-deception/README (Web Cache Deception)
