# PHP SSRF via URL-aware functions

`network-services-pentesting/pentesting-web/php-tricks-esp/php-ssrf.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-ssrf.md)

> PHP filesystem functions that accept URL wrappers (file_get_contents, fopen, file, md5_file) turn an unvalidated attacker URL into SSRF, with WordPress DNS-rebinding and historical CRLF header-injection variants.

## Fire when you see (fingerprints)
- PHP backend passing user-controlled URLs into file_get_contents()/fopen()/file()/md5_file()
- allow_url_fopen / URL-aware wrappers enabled
- WordPress using wp_safe_remote_get/post/head/request, download_url(), wp_remote_fopen(), WP_oEmbed::discover(), WP_REST_URL_Details_Controller::get_remote_url()
- Features: URL preview/fetch, oEmbed discovery, remote file import, avatar-by-URL
- PHP HTTP stream wrapper usage with a controllable 'from' INI directive


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* find a fetch param reaching `file_get_contents()`/`fopen()`/`file()`/`md5_file()` (or WP `wp_safe_remote_*`/`download_url`/`WP_oEmbed::discover`); name the feature it backs (URL preview/unfurl, oEmbed discovery, remote import, avatar-by-URL) · *expect:* the server retrieves an attacker-supplied URL · *→* pass: P1 · fail: class not present here, stop.
- [P0.2] establish controlled account; proxy on; OOB collaborator (DNS+HTTP) ready; capture clean baseline of the fetch request.

**P1 · Surface mapping**
- [P1.1] enumerate URL-input features — preview/unfurl, oEmbed discovery, remote file/image import, avatar-by-URL, webhook target.
- [P1.2] *trigger:* WordPress · map the affected callers — `wp_safe_remote_get/post/head/request`, `download_url()`, `wp_remote_fopen()`, `WP_oEmbed::discover()`, `WP_REST_URL_Details_Controller::get_remote_url()`.
- [P1.3] header-injection surface — code copying input into `stream_context_create()` header strings or a controllable `from` INI directive.

**P2 · Detection probes**
- [P2.1] *do:* supply `http://<collaborator>/uniq` to the fetch param · *expect:* inbound DNS+HTTP from the server's egress IP (not the browser's) · *→* pass: P3 · fail: next probe.
- [P2.2] *do:* point the param at `http://127.0.0.1:<port>` for an open vs a closed port · *expect:* response/timing delta (served body vs connect-refused) proving server-side fetch of internal addresses · *→* pass: P3 · fail: likely filtered, note and stop.

**P3 · Confirmation**
- [P3.1] *do:* baseline an allowed external URL vs `http://127.0.0.1:<internal-port>`, one variable changed · *expect:* collaborator/response proof that the server (not the client) fetched the internal address · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* reach one internal-only service/port and retrieve a banner/response · *expect:* internal content not reachable externally · *→* P4.2. Floor: one proof, then stop.
- [P4.2] *trigger:* internal addressing permits link-local · *do:* fetch `http://169.254.169.254/...` cloud metadata · *expect:* one metadata/credential line returns · floor: capture ONE redacted record and STOP — do not enumerate or use the creds; severity = demonstrated ceiling.

**P5 · Escalation & chaining**
- [P5.1] *trigger:* WP allowlist enforced by `wp_http_validate_url()` · *do:* DNS rebinding — hostname resolves to an allowed IP at validation, an internal IP at fetch (TOCTOU) · floor: controlled rebind host only; version-match WordPress + HTTP library first; one internal proof then stop. Pivot to the **DNS rebinding** card.
- [P5.2] *trigger:* controllable `from` INI / header string · *do:* CRLF via `ini_set('from',"Hi\r\nInjected: ...")` to smuggle an extra outbound header into the backend fetch (Payloads) · floor: ⚠ test ONLY against an isolated/controlled destination — the probe sends attacker-controlled headers to the target. Pivot to the **CRLF injection** card.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline external-URL fetch vs internal-URL fetch, the single changed URL variable, collaborator DNS+HTTP log showing the server egress IP, the internal response body (redact any third-party data), one redacted metadata line if P4.2 reached, raw req/resp, HAR. Run the 8-gate. Severity = demonstrated ceiling (OOB-only vs internal-read vs metadata-credential), not assumed metadata access.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory; refutations are first-class (e.g. "`allow_url_fopen` off / only https-scheme allowed", "egress firewalled from 127.0.0.1 and link-local", "WP version patched against the rebinding path", "`from` INI not reachable / runtime patched for #81680").


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a unique-token OOB callback (DNS or HTTP) from the target's EGRESS IP (not the browser's) fired by the fetch param ONLY — proving the SERVER performed the attacker-supplied request (blind still confirmed); internal reach is confirmed by a baseline (allowed external URL) vs one-variable (`http://127.0.0.1:<port>`) response/timing delta (served body vs connect-refused) that only the server could produce. The CRLF rung confirms separately: the `\r\n`-smuggled header provably lands in the backend's OUTBOUND request, reflected at a controlled destination.
- **Success shapes:** `file_get_contents`/`fopen`/`file`/`md5_file` → `http://127.0.0.1:<port>` (`allow_url_fopen`/URL wrapper on); OOB DNS+HTTP from the egress IP for the blind case; WP callers (`wp_safe_remote_get/post/head/request`, `download_url()`, `wp_remote_fopen()`, `WP_oEmbed::discover()`, `WP_REST_URL_Details_Controller::get_remote_url()`) reached via DNS rebinding — hostname resolves ALLOWED at `wp_http_validate_url()` validation, INTERNAL at fetch (TOCTOU, version-matched); CRLF via `ini_set('from',"Hi\r\nInjected: …")` (PHP bug #81680) or untrusted input in a `stream_context_create()` header string. Cloud-metadata reach (`169.254.169.254`, GCP `metadata.google.internal`, …) is the escalation ceiling where internal addressing permits. An egress-firewalled host returning no internal body is outbound-only, not a negative for the OOB primitive.
- **Benign proof (floor):** one OOB token / one internal banner then STOP; at most ONE redacted metadata line if reached — do NOT enumerate or use the creds; DNS-rebind = a controlled rebind host, one internal proof; ⚠ CRLF = an isolated/controlled destination ONLY (the probe sends attacker-controlled headers to the target).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — a cloud metadata / internal admin surface reached and a privileged response returned; High — an internal service reached with a meaningful response; Medium — an outbound-only DNS/HTTP callback with no internal reachability shown. Precondition (`allow_url_fopen` / scheme allowlist / egress policy / WP+HTTP-lib version) recorded separately; score demonstrated reach, not assumed metadata access.
- **Fallback:** clean deterministic oracle (unique-token OOB from the egress IP; internal-vs-external response/timing delta; CRLF header reflected at a controlled sink).

**Dedup:** per-input · key = each fetcher sink (host + route-template + the URL/host parameter) reaching a restricted address is its own finding; the CRLF header-injection sub-rung on that same sink is tracked as its own rung (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Supply http://127.0.0.1:<port> or an OOB/collaborator URL to a fetch parameter and watch for inbound connection
- For WP DNS rebinding: serve a hostname whose DNS answer flips from an allowed IP (at validation time) to an internal IP (at request time); verify exact WP + HTTP-library versions first
- For CRLF: test only against an isolated target — inject \r\n via the 'from' INI setting into outbound headers


## Exploitation
- file_get_contents('http://127.0.0.1:8081') and equivalents reach internal services
- WordPress SSRF: bypass wp_http_validate_url()/wp_safe_remote_get() via DNS rebinding (TOCTOU between validation and connection) — version-dependent (Patchstack)
- Historical CRLF header injection via ini_set('from', "Hi\r\nInjected: ...") on the HTTP stream wrapper (PHP bug #81680), injecting extra request headers
- Abuse app code that copies untrusted input into stream_context_create() http header strings


## Escalation
- Reach internal-only services / localhost ports
- CRLF to inject arbitrary outbound request headers (smuggle additional headers into the backend fetch)
- Cloud metadata reach where internal addressing permits (DNS rebinding bypass of SSRF allowlists)


## Bypasses
- DNS rebinding to defeat wp_http_validate_url() allowlist (resolve allowed during validation, internal during fetch)
- JPEG/CRLF header injection via 'from' INI on patched-vs-unpatched runtimes


## Payloads
```
file_get_contents("http://127.0.0.1:8081"); fopen(...); file(...); md5_file(...)
ini_set("from", "Hi\r\nInjected: I HAVE IT"); file_get_contents("http://127.0.0.1:8081");
stream_context_create(['http'=>['header'=>"...\r\n"]]) with attacker-tainted header
```


## Notes
- Header-injection and rebinding behaviors are version-dependent; do not assume on patched runtimes
- Setting stream-context headers is legitimate — dangerous only when untrusted input lands in the header string


## Related
- network-services-pentesting/pentesting-web/php-tricks-esp
- SSRF
- DNS rebinding
- CRLF injection
- pentesting WordPress
