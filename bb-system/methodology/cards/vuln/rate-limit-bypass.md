# Rate Limit Bypass

`pentesting-web/rate-limit-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/rate-limit-bypass.md)

> Techniques to defeat (or weaponize) throttling/lockout so an attacker can brute-force OTP/credentials/password-reset at scale or deny legitimate users access by forcing account lockout.

## Fire when you see (fingerprints)
- Protected auth/OTP/reset endpoints: /api/vX/sign-up, /login, /verify, /resetpwd, /api/v2/verify
- 429 Too Many Requests responses after N attempts
- Rate-limit response headers: X-RateLimit-Reset, X-RateLimit-Remaining
- Account lockout after 3-5 failed logins
- Anti-CSRF cookie+hidden form token pairs on login forms
- Bulk/batch endpoints: /v2/batch or request bodies accepting arrays of operation objects
- GraphQL endpoint (alias-based multiplexing)
- HTTP/2 enabled (multiplexed streams)
- WebSocket/gRPC variants of the same login/OTP operation
- App behind reverse proxy / CDN (Cloudflare PoP-sharded counters)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a real throttle/lockout exists — drive a protected auth/OTP/reset endpoint until **429**/lockout, read `X-RateLimit-Reset`/`-Remaining`, note lockout-after-3-5, anti-CSRF cookie+token pair, and any batch/GraphQL/WS/gRPC twin · *expect:* the limit actually trips and you can see what it keys on · *→* pass: P1 · fail: no server-side limit to bypass, stop.
- [P0.2] controlled attacker+victim accounts (both yours); proxy on; baseline — the exact attempt count until 429/lockout and the reset-window timing.

**P1 · Surface mapping**
- [P1.1] limited operations: login, OTP/2FA verify, password-reset issue/verify, sign-up — and each one's protocol twins (REST vs `/api/vN/` vs GraphQL vs batch array vs WS/gRPC).
- [P1.2] limiter-key candidates: determine whether the counter keys on account / source-IP / session / client header, and whether canonicalization runs before or after the limit decision; note CDN (Cloudflare PoP-sharded) and H2 availability.

**P2 · Detection probes**
- [P2.1] *do:* key-isolation probe — past the baseline limit, vary ONE thing at a time: spoofed client-IP header (XFF/X-Client-IP/duplicate XFF), new session, rotated User-Agent/cookie, rotated CSRF cookie+token pair (see Payloads) · *expect:* quota resets = limiter keyed to that client-controlled value · *→* pass: P3 · fail: next.
- [P2.2] *do:* path/canonicalization probe — hit `/verify` vs `/api/v2/verify`, `/Sign-up` vs `/sign-up`, append ignored `?someparam=1`, or inject a trailing control char (`code=1234%0a`) · *expect:* fresh quota per syntactically-distinct form = canonicalization after the limit decision · *→* pass: P3 · fail: next.
- [P2.3] *do:* multiplexing/structure probe — H2 many-streams-one-connection (`h2load -m 100`), GraphQL aliasing `verify()` ×N in one request, or a batch/bulk array body (see Payloads) · *expect:* many attempts collapse into ~one quota unit / all processed · floor: low N on your own account — stop at the "limit absent" signal, don't run a full OTP sweep · *→* pass: P3 · fail: next.
- [P2.4] *do:* window-boundary probe — from `X-RateLimit-Reset`, burst max just before reset and again right after · *expect:* ~2x allowance across the fixed-window boundary · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* deterministic confirm — vanilla baseline (429/lockout at exactly N) vs one-changed-variable (rotated key / path variant / H2 multiplex), all else identical · *expect:* attempts continue well past N with normal processing = real server-side bypass, not a client-pipelining artifact (card Notes) · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] scaled guess against YOUR OWN account — brute your own OTP/2FA or reset code via the confirmed bypass · *expect:* the valid code still returns 200/token even after 401s begin (keep sending past the first 429, card Notes) · floor: controlled account, the OTP space is your own — stop at the single successful guess that proves the bypass; never point it at a third-party account.
- [P4.2] lockout-as-DoS (missing-limit proof) — from the attacker context, lock YOUR OWN victim account by username (3-5 wrong passwords), then re-lock seconds after unlock · *expect:* the owner is blocked and re-lockable · floor: DoS rung — demonstrate on your controlled account at low volume and STOP at the "can re-lock" trend; never lock real users or sustain it (privileged accounts are often lockout-exempt).

**P5 · Escalation & chaining**
- [P5.1] ride to ATO — a successful OTP/credential brute → takeover of your controlled victim; state the honest ceiling (OTP→ATO). Chain → phone-number-injections#otp-rate-limit-bypass, business-logic sensitive-flow.
- [P5.2] enumeration + shared-budget — username enumeration via lockout (only existing accounts lock); shared proxy-IP login-budget exhaustion to block co-located accounts. Pivot: limiter keyed on shared IP · floor: prove the oracle against your own accounts; do not harvest real usernames; IP rotation only via tester-owned/authorized egress (card Notes).

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline (N-then-429/lockout count + reset header) + the bypass request set + the single changed variable + before/after accepted-attempt count + raw req/resp + Intruder/`h2load` results table (hide request bodies per evidence hygiene) + screenshot/HAR. Run the 8-gate. Severity = demonstrated ceiling (bypass/missing-limit alone ranks lower; demonstrated OTP→ATO ranks high). Notes: `seq|xargs` ≠ one multiplexed connection; each GraphQL alias has its own field/error — inspect individually.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. limiter correctly keyed to account AND canonicalizes first → blocked; counts H2 streams not TCP conns → refuted) + evidence ref to this card's `## Live results` and engagement memory (refutations first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** on controlled accounts, past the baselined limit N, the ONE changed variable (rotated limiter key / path-canon variant / H2 multiplex / GraphQL alias / batch array / window-boundary burst / WS-gRPC inner message / PoP-sharded egress) yields continued normal processing (2xx + accepted-attempt accounting) well past N, all else identical vs the vanilla baseline that 429s/locks at exactly N — a real server-side bypass, not a client-pipelining artifact (`seq|xargs` ≠ one multiplexed connection; one GraphQL response = one HTTP status, so inspect each alias's own field/error). Lockout-DoS inversion: a provably inconsistent state on your own victim — owner refused the CORRECT password after N attacker failures, re-lockable seconds after unlock.
- **Success shapes:** canonicalization/routing after the limit decision (path variants, ignored query param = fresh quota); limiter keyed to a client-controlled value (XFF/X-Client-IP/X-Host/UA/cookie/anti-CSRF cookie+token pair); H2 streams miscounted as TCP connections; GraphQL alias multiplexing; wrapper-dependent failure accounting (Zimbra SOAP-vs-GraphQL); batch/bulk array sidestepping a legacy-only limiter; fixed-window ~2x boundary burst; WS/gRPC inner-message pass-through; CDN PoP-sharded counters; the "keep trying" shape (valid OTP still 200 after 401s begin); lockout-DoS (account-keyed lock triggerable by username, re-lockable, privileged accounts often exempt). A miss on one key/mechanism is not a negative for the others.
- **Benign proof (floor):** your own accounts only, low volume — stop at the FIRST accepted attempt past N (or the single successful guess in your own OTP space); never a full OTP/credential sweep. Lockout-DoS: one lock + one re-lock on your controlled account, then STOP. IP rotation only via tester-owned/authorized egress — never open/public proxies.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: a bare bypass / missing limit is Low–Medium; a demonstrated OTP-or-credential brute → ATO of controlled B is High–Critical; owner-lockout DoS is Medium (higher only when unauthenticated, long/unlimited duration, admin-only unlock). Known-username / auth state recorded as precondition.
- **Fallback:** clean deterministic oracle (accepted-attempt count past baseline N, or owner-locked-out state, on controlled accounts).

**Dedup:** per-input · key = each protected operation {login | OTP/2FA-verify | reset-issue/verify | signup} × bypass mechanism {path-canon | key-rotation | ignored-param | H2-multiplex | GraphQL-alias | batch | window-burst | WS/gRPC | PoP-shard | lockout-DoS} — each is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Compare endpoint path variants (/Sign-up, /SignUp, /api/v1/sign-up) to see if canonicalization happens after the limit decision
- Observe whether 200 is returned for a valid OTP even after 401s begin (limiter may keep evaluating the guess) — don't close Intruder too soon
- Check X-RateLimit-Reset to learn fixed-window boundary timing
- Test whether lockout is keyed to account, source IP, session, or client-controlled header by varying one at a time
- Probe whether limiter counts TCP connections vs HTTP/2 request streams
- Confirm real server-side limit vs client pipelining artifact before claiming a bypass


## Exploitation
- Endpoint/path variation and path confusion (limiter on /verify but not /api/v2/verify)
- Inject blank/control chars into code or params (%00 %0d%0a %0d %0a %09 %0c %20) to change the limiter key while app trims them
- Spoof client-IP headers (X-Forwarded-For, X-Originating-IP, X-Remote-IP/Addr, X-Client-IP, X-Host, X-Forwarded-Host, duplicate XFF) where a trusted proxy accepts them
- Rotate limiter-key headers: User-Agent, device IDs, cookies
- Rotate the matched anti-CSRF cookie+form-token pair (not cookie alone, which fails CSRF with 500)
- Add ignored query params (/resetpwd?someparam=1) to get a fresh quota per syntactically distinct request at an API gateway
- Re-login / issue a new session before each attempt batch to reset counters
- Split attempts across multiple accounts/sessions
- HTTP/2 multiplexing: many streams on one connection to collapse requests into one quota unit
- GraphQL aliases: invoke verify() many times under different response names in one HTTP request
- Batch/bulk endpoint: wrap many login attempts in one array body that bypasses per-legacy-endpoint limits
- Wrapper-dependent failure accounting (Zimbra: GraphQL path invokes shared auth handler without SOAP wrapper that marks auth.failed)
- Fixed-window boundary burst: send max burst just before X-RateLimit-Reset and again right after (~2x allowance)
- Upgrade to WebSocket/gRPC after handshake where edge inspects only the upgrade, not inner messages
- CDN PoP-sharded counters: one quota per data center via distributed egress nodes


## Escalation
- Brute-force OTP / 2FA code to account takeover (the $2,200 ATO)
- Credential/password brute-force at high speed via path-confusion + HTTP/2 multiplexing
- Weaponize lockout as DoS: lock any account by username (3-5 wrong passwords from another IP), keep re-locking seconds after admin unlock
- Username enumeration via lockout (only existing accounts lock)
- Shared proxy-IP login budget: exhaust limiter to block other accounts behind same reverse proxy


## Bypasses
- Canonicalization/routing performed after rate-limit decision
- Limiter keyed to client-controlled value (header/cookie/session)
- Limiter counts TCP connections not HTTP/2 streams
- Throttle counts HTTP requests not resolver invocations (GraphQL aliases)
- Limiter in front of legacy endpoints only (batch/bulk bypass)
- Shared auth handler where only one protocol wrapper marks failures
- Edge inspects WS upgrade but not inner messages (Cloudflare WAF)
- CDN counters not shared across PoPs


## Payloads
```
code=1234%0a  (trailing LF changes limiter key)
X-Forwarded-For: 127.0.0.1  (and duplicate/empty XFF pair)
h2load -n 100 -c 1 -m 100 -d post.json -H 'content-type: application/json' https://target/api/v2/verify
mutation { a: verify(code:"111111"){token} b: verify(code:"222222"){token} ... }
[{"path":"/login","method":"POST","body":{"user":"bob","pass":"123"}},{"path":"/login","method":"POST","body":{"user":"bob","pass":"456"}}]
seq -w 000000 000999 | websocat -n ws://target.tld/api/verify-ws
```


## Tools
- h2load (HTTP/2 multiplexing: -n 100 -c 1 -m 100)
- Turbo Intruder (BApp — HTTP/2, requestsPerConnection 100-1000, maxConcurrentConnections)
- Burp Intruder Pitchfork (rotate creds/session tokens following redirects)
- Burp IPRotate extension (proxy pool / AWS API Gateway source-IP rotation)
- fireprox (ustayready — AWS API Gateway source-IP rotation)
- hashtag-fuzz (Hashtag-AMIN — header randomisation, chunked wordlists, round-robin proxy)
- websocat (WebSocket flooding)
- grpcurl (gRPC streaming of Verify requests)


## Notes
- A valid OTP may still yield 200 even after rate-limit 401s begin — keep sending past the first 429.
- seq | xargs curl spawns separate processes and does NOT demonstrate a single multiplexed connection.
- One GraphQL response has a single HTTP status; inspect each alias's field/error entry individually.
- Use only tester-owned/authorized egress nodes — never unknown public/open proxies (credential capture, non-consenting routing).
- Account-lockout DoS is a finding when an unauthenticated attacker can block the owner for a long/unlimited time; privileged accounts are often exempt from lockout.


## Related
- phone-number-injections.md#otp-rate-limit-bypass
- ldap-injection.md#external-ldap-provisioning-and-lockout-boundaries
- business-logic-vulnerabilities.md#unrestricted-access-to-sensitive-business-flows
- GraphQL API vulnerabilities (PortSwigger)

