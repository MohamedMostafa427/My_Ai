# Domain / Subdomain Takeover

`pentesting-web/domain-subdomain-takeover.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/domain-subdomain-takeover.md)

> A DNS record (CNAME/A/NS/MX) or an expired domain still trusted by the target points to an unclaimed third-party resource or zone the attacker can register, letting them serve content, receive mail/tokens, and abuse the inherited trust for phishing, CORS/CSP/OAuth/cookie attacks.

## Fire when you see (fingerprints)
- CNAME/A/AAAA/ALIAS/ANAME records pointing to deleted buckets/apps/pages/LBs (GitHub Pages, Heroku, Fastly, Netlify, Vercel, Zendesk, Shopify, Atlassian, S3/CloudFront, Azure Websites, GCP App Engine/Storage)
- Provider "no such app / NoSuchBucket / 404" error signatures on a target subdomain
- Wildcard DNS (*.target.com) resolving arbitrary names via CNAME to a claimable third party
- NS delegation to a provider with no active zone (Sitting Ducks): REFUSED/SERVFAIL/no-aa SOA from delegated servers
- Expired registrable domain still referenced in app URLs/redirects/Referer
- Dangling MX records; OAuth redirect_uri or CSP script-src trusting a subdomain


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* resolve every in-scope name (dig CNAME/A/AAAA, dig NS/MX) and flag records pointing at a third-party provider (GitHub Pages, Heroku, Fastly, Netlify, Vercel, Zendesk, Shopify, Atlassian, S3/CloudFront, Azure Websites, GCP) or an apex whose registration is expired · *expect:* a live DNS record whose target serves a provider "unclaimed" signature — `NoSuchBucket`/`The specified bucket does not exist`, GitHub `There isn't a GitHub Pages site here`, Heroku `No such app`, Fastly/Netlify/Vercel 404, Zendesk `help center no longer exists` · *→* pass: P1 · fail: no dangling record / signature, class not present here, stop.
- [P0.2] scope-gate the candidate (host in scope AND claiming the third-party resource permitted by program rules); proxy on; record baseline dig output + HTTP body + TLS cert for the candidate host. Floor: creating a zone or TXT proof can disrupt production DNS — only with explicit operator approval.

**P1 · Surface mapping**
- [P1.1] dangling CNAME/A/AAAA/ALIAS/ANAME → claimable provider resource (deleted bucket/app/page/LB); incl. wildcard `*.target.com` → claimable provider page (takeover-generation amplifier).
- [P1.2] NS delegation to a provider with no active zone (Sitting Ducks) — parent-side referral.
- [P1.3] dangling MX, plus any subdomain trusted in an OAuth `redirect_uri` / CSP `script-src` / CORS allowlist / `Domain=`-scoped cookie (escalation surfaces).

**P2 · Detection probes**
- [P2.1] *do:* run can-i-take-over-xyz / subzy / Subdominator / dnsReaper / `nuclei -tags takeover` over the dangling set · *expect:* tool matches a known provider takeover fingerprint · *→* pass: P3 · fail: P2.2.
- [P2.2] *do:* for NS leads read parent-side delegation, then query each delegated NS for an authoritative `aa` SOA (dig commands in Payloads); also confirm wildcard vs explicit by querying a random non-existent label · *expect:* REFUSED/SERVFAIL/timeout/no-`aa` SOA = broken-delegation lead; random label resolving via the same CNAME = wildcard amplifier · *→* pass: P3 · fail: healthy delegation + explicit record, drop.
- [P2.3] *do:* passive/historical DNS (SecurityTrails/VirusTotal/Censys/Chaos) for retired CNAMEs · *expect:* an old third-party service still referenced by a live record · *→* pass: P3.

**P3 · Confirmation**
- [P3.1] *do:* check the matched provider's ownership/verification requirement BEFORE any claim (e.g. GitLab Pages / some clouds demand a domain-verification TXT) · *expect:* provider permits claiming the in-use name with no ownership proof · *→* pass: P4 · fail: dangling-but-not-claimable, log blocked-by-control, stop.

**P4 · Exploitation ladder**
- [P4.1] *do:* claim the unclaimed third-party resource (register account, claim the in-use name) and serve a benign unique marker (e.g. `/takeover-poc-<rand>.txt`) · *expect:* the target subdomain serves attacker marker over the legitimate host/cert · *→* pass: P5. Floor: benign marker only, no phishing content, one-record proof then stop.
- [P4.2] *do:* (Sitting Ducks, operator-approved only) claim the hosted zone at the provider matching parent delegation and publish ONE authorized random TXT · *expect:* TXT answered authoritatively from the claimed zone · *→* pass: P5. Floor: TXT proof only — never touch production A/MX.
- [P4.3] *do:* (wildcard) generate one attacker-chosen label `poc-<rand>.target.com` pointing at attacker page · *expect:* arbitrary subdomain resolves to attacker content · *→* demonstrates amplification, stop at one label.

**P5 · Escalation & chaining**
- [P5.1] cookie attach + CORS: a `Domain=target.com` cookie is attached to requests to the taken host (HttpOnly/Secure do not prevent attach), and/or the main domain reflects the subdomain in `ACAO` with `ACAC:true` → read ONE controlled-account record. Pivot: Related csrf same-site-sibling-origin / cors.
- [P5.2] OAuth: the taken subdomain is accepted in a `redirect_uri` → run a controlled-account auth flow and show the code/token delivered to the attacker host → ATO. Pivot: oauth.
- [P5.3] CSP `script-src` trusts the taken host → load a benign script to strengthen an injection; or MX takeover → receive mail as the subdomain (reset-token interception) on a controlled mailbox, operator-approved. Pivot: csp-bypass.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: pre-claim dig/HTTP/cert baseline + post-claim dig/HTTP showing the attacker marker + provider-dashboard screenshot proving ownership + raw req/resp + timestamp; for a chain add the controlled-account before/after (cookie attached / token delivered / cross-origin read). Run the 8-gate. Severity = demonstrated ceiling — bare takeover = serve-content; raise to ATO/PII only when the chain is actually demonstrated on a controlled account, never carry another target's landed severity.

**P7 · Write-back**
- record confirmed / refuted (dangling-but-provider-blocks-claim) / blocked-by-control + evidence path to this card's `## Live results` and engagement memory; note provider + fingerprint so the next session skips dead ground. Refutations are first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator resolves the in-scope name and fetches it, observing that the target host now serves an engagement-owned unique benign marker (`/takeover-poc-<rand>.txt`) over the legitimate hostname/cert — attacker-controlled content on a trusted name, absent from the pre-claim baseline. Per sub-case: a CNAME/A re-claim serves the marker at the host; a Sitting-Ducks / NS claim answers ONE authorized random TXT authoritatively (`aa` SOA) from the claimed zone; a wildcard resolves an attacker-chosen `poc-<rand>` label to attacker content. A provider error page / non-`aa` response / fingerprint match alone is `unreached`, never confirmed. Each escalation rung (cookie-attach, CORS read, OAuth code/token delivery, MX intercept) is confirmed by ITS class oracle on a controlled account, never inferred from the takeover.
- **Success shapes:** dangling CNAME/A/AAAA/ALIAS/ANAME → claimable provider resource (`NoSuchBucket` / `The specified bucket does not exist`, GitHub `There isn't a GitHub Pages site here`, Heroku `No such app`, Fastly/Netlify/Vercel 404, Zendesk `help center no longer exists`); wildcard `*.target` CNAME → claimable provider page (amplifier); lame NS / Sitting Ducks (parent-side delegation to a provider with no active zone — `REFUSED`/`SERVFAIL`/no-`aa` SOA) → provider-hosted-zone claim; dangling MX → mail receive. Provider ownership/verification present (e.g. GitLab Pages domain-TXT) = `blocked-by-control`, not a negative.
- **Benign proof (floor):** one unique benign marker file / one authorized random TXT only — never phishing content, never touch production A/MX; zone or TXT creation only with explicit operator approval (it can disrupt production DNS); prove one record, then STOP; chains ride only a controlled account B (own / in-scope mailbox for any MX rung).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: bare takeover serving a marker on the trusted host = the demonstrated reach (content-serve / phishing-grade trust abuse); raise ONLY when a chain actually lands on a controlled account — `Domain=`-cookie attach or CORS read of account B (High), OAuth code/token delivered to the taken host → ATO or authoritative NS/zone control (Critical). Never carry another target's landed severity across.
- **Fallback:** base takeover = clean deterministic oracle (served marker / authoritative `aa` TXT / wildcard resolution over the legitimate name); each trust-inheritance chain confirmed by its downstream class oracle on controlled account B (a judge, if ever needed, grounded in the per-target trust map).

**Dedup:** mixed · per-input for each discrete dangling record/host (each needs its own record-removal/claim fix: host + record-type + provider-resource); collapse-by-root-cause for a wildcard CNAME to a claimable provider (one wildcard misconfig → one finding + count of generable labels) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Enumerate dangling records and match provider fingerprints via can-i-take-over-xyz / subzy / Subdominator / dnsReaper / nuclei -tags takeover
- Sitting Ducks: read parent-side delegation (dig @parentNS zone NS +norecurse +noall +answer +authority), then query each delegated NS for an authoritative aa SOA; REFUSED/SERVFAIL/timeout/no-aa = broken delegation lead
- Confirm wildcard vs explicit records to avoid false positives
- Passive/historical DNS (SecurityTrails, PassiveTotal, DNSDB, VirusTotal, Censys, Shodan, Chaos) to find old CNAMEs/third-party services
- Check orphaned cloud assets per provider; match TLS cert / HTTP / DNS-error patterns


## Exploitation
- Register the unclaimed third-party resource (create account, claim the in-use name) to serve attacker content on the subdomain
- Register the expired parent domain for full domain takeover
- Wildcard CNAME abuse: if *.target.com CNAMEs to a claimable provider page, attacker generates arbitrary target subdomains pointing to their pages
- Sitting Ducks / lame NS: claim the hosted zone at the DNS provider matching parent delegation and publish arbitrary records without registrar/victim-account access
- Dangling CNAME re-claim where provider ownership validation is absent
- MX manipulation to send/receive mail as the subdomain


## Escalation
- Serve phishing with legitimate domain + attacker Let's Encrypt cert (evades spam filters)
- OAuth token/code theft when a client accepts the taken subdomain in redirect_uri
- CORS bypass to read sensitive data if main domain trusts all subdomains with credentials
- CSP bypass: taken subdomain (or broad wildcard) in script-src becomes a permitted script source, strengthening an injection
- CSRF via SameSite: compromised subdomain is same-site with siblings, so SameSite alone may not block cross-origin requests
- Cookie theft/attach: Domain-scoped cookies (Domain=example.com) sent to the taken host; HttpOnly/Secure do not prevent attach
- NS delegation takeover -> answer authoritatively for the delegated namespace


## Bypasses
- Provider domain-verification (e.g. GitLab Pages) can block a claim — a dangling record is not automatically exploitable
- Sitting Ducks bypasses registrar/DNS-account control entirely by contesting the provider-hosted zone


## Payloads
```
*.testing.com wildcard CNAME -> attacker GitHub Pages -> something.testing.com
dig @"${pns%.}" "$zone" NS +norecurse +noall +answer +authority
dig @"${ns%.}" "$zone" SOA +norecurse +noall +comments +answer +authority
```


## Tools
- can-i-take-over-xyz
- subzy
- Subdominator
- dnsReaper
- subjack
- tko-subs
- SubOver
- mx-takeover
- nuclei (-tags takeover)
- cariddi
- bbot
- aquatone
- dig


## Notes
- Read the referral from the parent zone — a recursive NS query can return cached/child-side data
- A broken delegation / provider error page / single non-aa response is only a lead; validate provider ownership requirements separately
- Creating a zone or TXT proof can disrupt production DNS — only with explicit permission
- Mitigation ordering: create DNS record last in provisioning, remove first in teardown; change parent NS and wait TTL before deleting provider zone


## Related
- csrf-cross-site-request-forgery.md#same-site-sibling-origin-and-fetch-metadata-bypass
- pentesting-dns.md#ns-delegation-integrity--lame-delegation
- cache/cors/oauth/csp chaining pages

