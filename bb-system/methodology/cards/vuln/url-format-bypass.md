# SSRF URL Format / Validation Bypass

`pentesting-web/ssrf-server-side-request-forgery/url-format-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/ssrf-server-side-request-forgery/url-format-bypass.md)

> A catalogue of URL-parsing and encoding tricks to defeat SSRF allow/deny-list filters and reach localhost, cloud metadata and internal hosts despite a validator.

## Fire when you see (fingerprints)
- A URL/host/hostname parameter that the server fetches (url=, next=, redirect=, webhook, image import, PDF/preview fetcher)
- Allow-list or deny-list validation that blocks 127.0.0.1 / localhost / 169.254.169.254 / RFC1918 but still fetches other hosts
- Server stack where validator parser != HTTP-client parser (e.g. Python requests+urllib, Spring UriComponentsBuilder, Node ip/nossrf packages, libcurl)
- Validator checks the literal hostname string but not the resolved IP (enables DNS-based bypass)
- Fetcher follows HTTP redirects (302) returned by the fetched host


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm a URL/host param the server fetches (`url=`,`next=`,`redirect=`, webhook, image import, PDF/preview) AND a filter that blocks `127.0.0.1`/`localhost`/`169.254.169.254`/RFC1918 but fetches other hosts. Point at the exact param + the block-vs-fetch delta · *expect:* a benign external host triggers a confirmed outbound request (OOB/Collaborator) — fetcher works · *→* pass: P1 · fail: no server-side fetch, stop.
- [P0.2] stand up controlled attacker infra (OOB listener + authoritative DNS + 302 redirector, see redirector.py in Payloads); proxy on; baseline the blocked-payload response vs the allowed-fetch response.

**P1 · Surface mapping**
- [P1.1] enumerate each fetcher sink + its requirement (must-be-host, must-end-in-path/extension, must-be-https) and fingerprint the stack: validator parser vs HTTP-client parser (Python `requests`+`urllib`, Spring `UriComponentsBuilder`, Node `ip`/`nossrf`, libcurl) — the mismatch is the bug.
- [P1.2] determine whether the filter checks the literal hostname string vs the resolved IP (→ DNS-based bypass) and whether the fetcher follows 302 (→ redirect bypass).

**P2 · Detection probes** (one family per case, single-variable)
- [P2.1] *trigger:* loopback blocked literally · *do:* alternate IP reps one at a time — decimal `2130706433`, octal, hex `0x7f000001`, short `127.1`/`0` (see Localhost payloads) · *expect:* a blocked target becomes fetched (response delta / OOB hit) · *→* pass: P3 · fail: next.
- [P2.2] *trigger:* host allow-list · *do:* domain-parser confusion — `@attacker`, `{domain}@attacker`, backslash `\`, `%00`/`%0A`/`%23`, double-encoded `%2523`, param pollution `next=a&next=b` (see Domain parser/confusion) · *expect:* fetch resolves to the host the filter did NOT authorize · *→* pass: P3 · fail: next.
- [P2.3] *trigger:* string-based host filter · *do:* unicode dot / enclosed-alphanumerics (`127。0。0。1`, `%E3%80%82`, `①②⑦.⓪.⓪.⓪`) · *expect:* parser normalizes to an internal IP post-filter · *→* pass: P3 · fail: next.
- [P2.4] *trigger:* fetcher follows redirects · *do:* point the param at an attacker 302 → `127.0.0.1` (redirector.py in Payloads) · *expect:* internal target reached though the filter only vetted the original URL · *→* pass: P3 · fail: next.

**P3 · Confirmation**
- [P3.1] *do:* baseline vs one-changed-variable — same sink, benign external host (fetched) vs the single bypass payload that resolves/redirects to a controlled internal/loopback marker (your own loopback banner, or an OOB-logging internal name) · *expect:* unambiguous proof the fetch reached the otherwise-blocked destination · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] Reach loopback — fetch `http://127.0.0.1:<port>/` via the winning representation · *expect:* one internal service banner/response an external request cannot get. floor: read one banner, do not sweep the internal port range.
- [P4.2] Reach cloud metadata — hit IMDS (`169.254.169.254` / IPv6 `[fd00:ec2::254]`) `/latest/meta-data/` · *expect:* the metadata index returns. floor: stop at proof-of-reach; if creds appear, capture ONE redacted record and STOP — never use the creds (stop-on-third-party-data).
- [P4.3] Path/extension-constrained sink — `#/expected/path`, `#.extension`, `..%2f..%2f` traversal to still hit the metadata path (see Paths/Extensions) · *expect:* the constrained sink still reaches the internal path.

**P5 · Escalation & chaining**
- [P5.1] DNS rebinding in the validation→fetch window (TTL 0; first answer public, second internal) to beat resolved-IP checks; confirm via DNS-log two-lookup + internal reached. floor: controlled zone, benign internal marker, low volume — it is a race, not a flood.
- [P5.2] chain (Related): redirect-follow → `gopher://` → blind-SSRF→RCE (documented $15k) is REFERENCE / operator-approval only, benign proof; loopback reach → cloud-ssrf (IMDS over IPv6) for role creds (one redacted record, stop). pivot: fetcher follows protocol switch / IMDS reachable.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture the blocked baseline payload+response, the winning bypass payload, the exact validator-vs-client mismatch, OOB/DNS logs, the internal response (redacted), raw req/resp, screenshot/HAR. Run the 8-gate; severity = demonstrated ceiling (loopback banner ≠ IMDS-cred reach — prove the reach you actually achieved, redact, do not pivot). Record which validator+client the payload matched.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + encoding family + stack; evidence ref to this card's `## Live results` + engagement memory. Refutations first-class — a validator that re-resolves and re-checks the IP after redirect kills the whole redirect family here; log it.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a one-changed-variable replay on the SAME fetcher sink — a benign external host (fetched, confirmed by a unique-token OOB callback from the target egress IP) vs the single bypass payload that resolves/redirects to a controlled internal/loopback marker — proving the fetch reached the otherwise-blocked destination. Blind is still confirmed by the OOB callback; for a readable sink the internal service banner / IMDS metadata index returned is the signal. Record which validator AND HTTP-client the winning payload matched.
- **Success shapes (per encoding family / parser):** alternate loopback IP reps (decimal `2130706433`, octal `0177.0.0.1`, hex `0x7f000001`, short `127.1`/`0`, IPv6 `[::]`/`[0:0:0:0:0:ffff:127.0.0.1]`, CIDR siblings); unicode-dot / enclosed-alphanumerics (`127。0。0。1`, `%E3%80%82`, `①②⑦.⓪.⓪.⓪`); domain-parser/credentials confusion (`@attacker`, `{domain}@attacker`, backslash WHATWG-vs-RFC3986, `[` userinfo Spring CVE-2024-22243/-22262, colon+backslash CVE-2025-0454, `%00`/`%0A`/`%23`, double-encoded `%2523`, param pollution `next=a&next=b`); DNS-name-to-internal (`localtest.me`, `nip.io`, `spoofed.burpcollaborator.net`); resolved-IP misclassification (`ip` CVE-2024-29415 `127.1`/`012.1.2.3`, `nossrf` CVE-2025-2691); 302-redirect-follow and validation→fetch DNS rebinding (two lookups, TTL 0); IPv6 zone-id `%25`; path/extension constraint (`#/expected/path`, `#.extension`, `..%2f..%2f`). The payload MUST match the specific validator AND HTTP client — a bypass for one parser failing on another is a TRUE NEGATIVE for that stack, not a missing shape.
- **Benign proof (floor):** confirm REACH only — read one internal banner / the IMDS index, do NOT sweep the internal port range; if creds appear at metadata, capture ONE redacted record and STOP — never use the creds; DNS rebinding on a controlled zone with a benign internal marker, low volume (a race, not a flood); `gopher://`→RCE is reference / operator-approval only.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: outbound-only DNS/HTTP callback (no internal reachability shown) = Medium; an internal service reached with a meaningful response = High; a cloud metadata / internal admin surface reached returning a privileged response = Critical. Precondition = a server-side fetcher sink + a validator-vs-HTTP-client parser mismatch (or literal-host-not-resolved-IP check, or redirect-follow) — recorded separately.
- **Fallback:** clean deterministic oracle (unique-token OOB callback from the egress IP, or the internal/metadata response observed on the one-changed-variable replay); no LLM-judge needed.

**Dedup:** per-input · key = each fetcher sink (host + route-template + the URL/host parameter) reaching a restricted address is its own finding; the many encoding-family payload variants against one sink collapse into that sink's finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Submit benign external host, confirm server makes the outbound request (Collaborator/OOB) to establish the fetcher works
- Test each encoding family against the filter one at a time and compare blocked vs fetched responses
- For redirect bypass: point url param at an attacker server that 302s to 127.0.0.1/gopher and watch whether the internal target is reached
- For DNS rebinding: use attacker-authoritative zone with TTL 0, answer first lookup public then internal, log queries to confirm a second lookup happened
- Local client sanity check for IPv6 zone id: curl --noproxy '*' -g -v --max-time 3 'http://[fe80::1%25eth0]/'


## Exploitation
- Localhost reach via alternate IP representations: decimal (2130706433), octal (0177.0.0.1 / 017700000001), hex (0x7f000001), short-form (127.1, 0), IPv6 ([::], [0:0:0:0:0:ffff:127.0.0.1]), CIDR siblings
- Dot bypass with ideographic full-stop (127。0。0。1) and %E3%80%82 encoding
- Enclosed-alphanumeric unicode digits (①②⑦.⓪.⓪.⓪) for IPs and (ⒶⓉⓉⒶⒸⓀⒺⓡ.Ⓒⓞⓜ) for domains
- DNS names that resolve to internal IPs: localtest.me, nip.io, xip.io, spoofed.burpcollaborator.net, bugbounty.dod.network
- Domain-parser confusion between credentials/host: @attacker.com, {domain}@attacker.com, backslash, %00/%0A/%23 injection, fragment (#), parameter pollution (next=a&next=b)
- Backslash-trick: WHATWG treats \ == / for host/path transition while RFC3986 does not
- Spring '[' in userinfo returns a different host than browsers (CVE-2024-22243/-22262)
- colon+backslash confusion http://localhost:\@google.com/../ (CVE-2025-0454 autogpt)
- IPv6 zone-identifier %25 trick accepted by libcurl to pivot scoped link-local interfaces
- DNS rebinding in the validation->fetch window (server-side TOCTOU, distinct from browser SOP rebinding)


## Escalation
- Localhost reach -> cloud metadata (IMDS, incl. IPv6 [fd00:ec2::254] on Nitro)
- Redirect-follow bypass -> switch protocol to gopher:// -> blind SSRF to RCE (documented $15k case)
- Path/extension requirement bypass: #/expected/path, #.extension, ..%2f..%2f traversal to still hit the metadata path


## Bypasses
- Encoding families: decimal / octal / hex / mixed / added-zeros / unicode dot / enclosed-alphanumerics
- Domain-parser confusion, backslash-trick, square-bracket userinfo, null/CRLF injection in host
- Redirect-based filter bypass (filter on original request only)
- DNS rebinding and DNS-name-to-internal-IP resolution
- Resolved-IP mis-classification in library (ip isPublic 127.1, 012.1.2.3 CVE-2024-29415)


## Payloads
```
http://2130706433/ (=127.0.0.1)
http://0x7f000001/
http://0177.0000.0000.0001
http://[0:0:0:0:0:ffff:127.0.0.1]/thefile
http://localhost:\@google.com/../
https://example.com\[@internal
https://{domain}@attacker.com
https://attacker.com%2523@victim
http://[fe80::1%25eth0]/
https://metadata/vulnerable/path#/expected/path
python3 ssrf_maker.py --allowed example.com --attacker attacker.com -A -o payloads.txt
```


## Tools
- Burp-Encode-IP (Burp extension for IP formatting bypasses)
- recollapse (regex/blacklist bypass variation generator)
- SSRF-PayloadMaker / ssrf_maker.py (generate 80k+ host-mangling payloads)
- PortSwigger URL validation bypass cheat sheet webapp
- NCC Group Singularity (browser DNS rebinding framework - note: NOT for the server-side validation race)
- silisoftware ipconverter.php


## Notes
- Payload MUST match the specific validator AND HTTP client the app uses; a bypass for one parser fails on another
- Server-side validation-to-fetch DNS rebinding is a race, distinct from browser same-origin rebinding; Singularity is not a drop-in
- Low TTL alone does not force a re-lookup if the client reuses a connection or resolver caches
- RFC 9844 obsoleted RFC 6874 zone-id URI syntax; not all parsers accept the %25 form


## Diagrams to review (not in text)
- `https://bugs.xdavidhu.me/assets/posts/2021-12-30-fixing-the-unfixable-story-of-a-google-cloud-ssrf/spec_difference.jpg` — Diagram of WHATWG vs RFC3986 URL parsing difference for the backslash-trick; open to see exactly which component (host vs path) each spec assigns the bytes after backslash
  https://bugs.xdavidhu.me/assets/posts/2021-12-30-fixing-the-unfixable-story-of-a-google-cloud-ssrf/spec_difference.jpg
- `../../images/image (600).png` — Claroty URL parsing confusion chart mapping how different languages/parsers handle ambiguous URL components; open to read the per-parser behavior matrix not restated in text
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (600).png


## Related
- cloud-ssrf.md (AWS IMDS over IPv6)
- SSRF DNS rebinding and CORS/SOP bypass
- gopher SSRF to RCE escalation
