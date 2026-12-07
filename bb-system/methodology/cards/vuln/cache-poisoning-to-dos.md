# Cache Poisoning to DoS (CPDoS)

`pentesting-web/cache-deception/cache-poisoning-to-dos.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/cache-deception/cache-poisoning-to-dos.md)

> Make the origin return an error, blank body, or broken redirect for a request the cache still treats as cacheable, so the stored poisoned object denies service to every user sharing that cache key.

## Fire when you see (fingerprints)
- Shared-cache headers in responses: X-Cache, CF-Cache-Status, Cache-Status, Age
- A cacheable asset (e.g. /app.js, static paths) fronted by a CDN
- Origin that errors on oversized/meta-char headers or unexpected Content-Type while CDN forwards them
- Method-override middleware honoring X-HTTP-Method-Override / X-HTTP-Method / X-Method-Override
- Unkeyed headers (Host port, X-Forwarded-Host/Port, Forwarded) reflected into response/redirect
- Next.js / framework internal caches (ISR)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a CDN-cacheable object exists — fetch an `/assets/*.js` (or a CDN-host asset) and read cache headers · *expect:* `cf-cache-status: HIT`/`Age>0` on a static asset fronting the origin · *→* pass: P1 · fail: no shared-cache object → class moot here (the primary HTML is `no-store`/`DYNAMIC`).
- [P0.1b] *FLOOR GATE (hard):* DoS / resource-exhaustion is **OUT OF SCOPE and unrewardable** on this program, and "no automated abuse" binds. This plan proves the MISSING cacheability limit on a key you control at **volume 1**, reads the trend, and STOPS. Never poison a shared prod key, never blank a real asset other users fetch. Honest ceiling = missing-control/logic note, not a fileable DoS — it only becomes reportable if it chains to non-DoS impact (P5.1).
- [P0.2] pick a sacrificial / attacker-primed key: a distinct locale path (if the CDN strips the query string, `?cb=` will NOT isolate a key — use `/en/` vs `/de/`). Proxy on. Baseline with the card's curl verify flow (Payloads): egrep `HTTP/|x-cache|cf-cache-status|age|content-length`.

**P1 · Surface mapping**
- [P1.1] CDN-cacheable static assets (`/assets`, a CDN host, CF default-extension list) fronting the origin — HHO/HMC/HMO/Fat-GET targets.
- [P1.2] method-override honoring: does the origin's verb-dispatcher respect `X-HTTP-Method-Override`/`X-HTTP-Method`/`X-Method-Override`? One probe.
- [P1.3] unkeyed headers reflected into a redirect `Location` (Host port, X-Forwarded-Host/Port, Forwarded) on a cacheable route; plus a secondary SSR origin's SSR/ISR internal cache as a blank-page target (Next/Nuxt-style GHSA bug class, lower-prob).

**P2 · Detection probes** — each is baseline→poison→validate on a key you own (card Detection):
- [P2.1] *do:* HHO — oversized header (see Payloads) · *expect:* origin 4xx while CDN forwarded; if the 4xx is cacheable (`cf-cache-status: HIT` on the clean validate req) = susceptible · *→* pass: P3.1. Floor: own key only.
- [P2.2] *do:* HMC — `X-Metachar-Header: \0` or bogus `Content-Type: HelloWorld` (Payloads) · *expect:* origin error object cached under the clean key.
- [P2.3] *do:* HMO — `X-HTTP-Method-Override: HEAD` on a cacheable asset · *expect:* `200 Content-Length:0` blank stored under the GET key.
- [P2.4] *do:* unkeyed-port / long-redirect — `Host: target:1`, or a long `?x=` copied into `Location` (Payloads) · *expect:* a cached 301 that resolves to 414/431 on follow-up.

**P3 · Confirmation**
- [P3.1] *do:* the deterministic triple — baseline (clean 200, body length N, cache-status) → single poison request → validation request WITHOUT the malicious input · *expect:* validation returns the error/blank AND `cf-cache-status: HIT` + `Age>0` + a body-length delta (card Notes: confirm with status + length + cache-header delta together, never status alone) · *→* pass: P4.1. Floor: the instant validate shows the poisoned object would serve, STOP — do not let it ride; let your key's TTL expire.

**P4 · Exploitation ladder**
- [P4.1] *bounded demonstration:* show the poisoned object is returned on a second fetch of YOUR key (`cf-cache-status: HIT`). That is the entire ladder — availability impact is asserted by argument, never executed at scale. Floor: do not expand blast radius beyond the one owned key.

**P5 · Escalation & chaining**
- [P5.1] *reframe toward a reportable class:* if the primitive stores attacker-controlled content (not just blank/error), pivot to cache-poisoning (README) / cache-poisoning-via-url-discrepancies.md for XSS/redirect under a static key — that moves the finding off the OOS DoS floor into a reportable class. This is the only path to real severity here.
- [P5.2] framework blank-page (a secondary SSR origin's SSR/ISR → single request blanks an HTML route) — still DoS, still OOS; document as a missing-control note only, do not submit as DoS.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the baseline+poison+validate triple (card's curl flow), status + body-length + `cf-cache-status`/`Age` deltas, raw req/resp, HAR. Run the 8-gate. Honest severity: DoS is OOS/unrewardable → FILE only if it chains to XSS/redirect (P5.1); otherwise log as info/missing-control and move on. Never attach anything resembling a scanner or brute-force run (scope OOS clause).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref, naming which primitive the CDN↔origin limit discrepancy exposed or refuted, to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on a key the operator ALONE fetches (sacrificial locale path / unkeyed cache-buster), the deterministic triple — baseline (clean 200, body-length N, cache-status) → ONE poison request → a validation request WITHOUT the malicious input — and the validation returns the error/blank/broken-redirect object with `cf-cache-status: HIT` + `Age>0` + a body-length delta. Status alone is NOT the signal: status + body-length + cache-header delta TOGETHER. Stop at the one bounded demonstration.
- **Success shapes:** HHO (CDN>origin header limit → cacheable 4xx); HMC (`\0`/`\b`/`\r`/`\n` or bogus `Content-Type` → origin error cached); unkeyed error header (`X-Amz-Website-Location-Redirect`, `Forwarded`, `X-Forwarded-*`); HMO (`X-HTTP-Method-Override: HEAD` → `200 Content-Length: 0` blank; also TRACE/PUT/DELETE/POST); unkeyed Port (`Host: host:1` → broken redirect); Long-Redirect (unkeyed param → cached 301 resolving to 414/431); `Host` case-normalization; path-normalization/static-rule confusion (`%2e`, static extension → dynamic origin error); fat GET; framework/internal cache (204 No Content, `200 Content-Length: 0`, `private`→`s-maxage`/`stale-while-revalidate`, Next.js GHSA-67rr-84xm-4c7r). A miss in one shape is not a negative for the others.
- **Benign proof (floor):** volume 1 on a key you alone fetch; read the trend and STOP — availability impact is argued, never executed at scale; never blank/poison a shared prod key or a real asset other users fetch; let the key's TTL expire.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: DoS is OUT OF SCOPE / unrewardable on this program → Info / missing-control note only; it reaches reportable severity ONLY when the same keying primitive is reframed to store attacker-controlled content (XSS/redirect) under a static key (→ `cache-deception/README`, `cache-poisoning-via-url-discrepancies.md`), scored there.
- **Fallback:** clean deterministic oracle (baseline→poison→validate triple on an owned key; status + length + cache-header delta together).

**Dedup:** collapse-by-root-cause · key = the CDN↔origin limit/classification discrepancy that makes an error/blank response cacheable (one proxy/origin fix), with each affected cacheable route counted (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Lowest-blast-radius flow: baseline request -> poison request -> validation request without malicious input; compare status, body length, X-Cache/CF-Cache-Status/Cache-Status/Age
- Use a sacrificial endpoint or unkeyed cache-buster first
- For frameworks, compare the same endpoint with and without framework-specific cache/data headers, watch Cache-Control, body length, shared-cache headers


## Exploitation
- HTTP Header Oversize (HHO): header block accepted by cache but rejected by origin (effective when CDN limit > origin limit)
- HTTP Meta Character (HMC): control chars \0 \b \r \n or malformed/bogus Content-Type forwarded by cache, refused by origin
- Unkeyed header triggering origin error (e.g. X-Amz-Website-Location-Redirect) where cache key doesn't vary on it
- HTTP Method Override (HMO): X-HTTP-Method-Override: HEAD turns GET into HEAD at origin -> 200 OK Content-Length:0 blanks asset; also TRACE/PUT/DELETE/POST
- Unkeyed Port: Host: target:1 reflected into redirect Location to unused port
- Long Redirect DoS: unkeyed param copied into redirect that resolves to 414/431 on follow-up
- Host header case normalization: mixed-case Host poisons canonical bucket when cache normalizes but origin uses raw value
- Path normalization / static-rule confusion: static-looking key (/assets, .css/.js, encoded dots %2e) maps to dynamic origin route returning error
- Fat GET: GET with a body where origin rejects or reads body params but cache keys only URL
- Framework/internal cache: coerce 204 No Content, 200 with Content-Length:0, or private/no-store -> s-maxage/stale-while-revalidate


## Escalation
- A single poisoned cache entry denies the resource to all users on that cache key
- Blank an HTML page or JS asset without a traditional error page via framework cache bugs


## Bypasses
- Exploit discrepancy where CDN/header limit is larger than origin/framework limit
- Encoded dot-segments (%2e) and static extensions to desync cache classification from origin routing


## Payloads
```
X-Oversized-Header: Big-Value-0000...0000
X-Metachar-Header: \0
Content-Type: HelloWorld
X-Amz-Website-Location-Redirect: someThing
X-HTTP-Method-Override: HEAD
Host: redacted.com:1
GET /login?x=veryLongUrl (redirect -> 414 URI Too Large)
Host: Cdn.redacted.com (mixed case)
GET /api/v1%2e1/user
Fat GET: GET /index.html with Content-Length: 3 and body xyz
```


## Tools
- curl


## Notes
- Next.js DoS via cache poisoning: GHSA-67rr-84xm-4c7r
- Confirm with status + body length + cache-header deltas, not status alone


## Related
- cache-poisoning-via-url-discrepancies.md
- network-services-pentesting/pentesting-web/nextjs.md
