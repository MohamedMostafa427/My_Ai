# XML Injection (Tag Injection)

`pentesting-web/xml-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xml-injection.md)

> Unencoded XML metacharacters in user input let an attacker inject elements/comments/CDATA into a server-built XML document, overriding trusted fields (e.g. privilege IDs) or smuggling markup past filters — distinct from XXE and works with entities/DTDs disabled.

## Fire when you see (fingerprints)
- User input embedded into a server-constructed XML document (XML store record, SOAP/XML-RPC request to a backend)
- Injected XML metacharacters cause parser errors / 500 / changed behavior
- Input reflected into XML without encoding (raw < & " vs <)
- Registration/profile forms where a field like userid sets privileges in XML
- Frontend builds SOAP/XML-RPC from form or JSON fields


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* find a request whose body/field is serialized into a server-BUILT XML document or downstream SOAP/XML-RPC call (not JSON/GraphQL) — look for `Content-Type: text/xml | application/xml | application/soap+xml`, an RSS/sitemap generator, an invoice/export XML, or a payment-bridge call · *expect:* an XML-bearing response or an error echoing XML structure · *→* pass: P1 · fail: no server-built XML sink carries user input (IG is JSON/GraphQL) → class not present here, stop.
- [P0.2] establish controlled attacker+victim accounts; proxy on; capture a clean baseline of the candidate request (registration, profile save, payment init, review submit) including the untouched XML/200.

**P1 · Surface mapping**
- [P1.1] Payment/checkout bridge — `holderName`,`cc_brand`,`bank_swift`,`allopass` possibly serialized into a backend SOAP/XML-RPC call to the PSP (Transactial). ⚠ payment-abuse floor: structure-only probes, never move money.
- [P1.2] Registration/profile save — fields (`nickname`,`username`,`first_name`,`last_name`, social URLs) that may land in an XML user/profile record; prioritise any field co-resident with a privilege/id element (OWASP `userid`-in-XML shape).
- [P1.3] Document generators — news RSS/sitemap, order invoice/receipt XML, affiliate-payout export: user-influenced values rendered into server-built XML.

**P2 · Detection probes**
- [P2.1] *do:* inject each XML metachar alone into each candidate value — `'` `"`, then `foo<`, `<!--`, `&foo`, `]]>` (see Detection) · *expect:* parser error / 500 / changed behaviour on a raw char · *→* pass: that field is an XML sink, P2.2 · fail: next field.
- [P2.2] *do:* send the encoded twin `&lt;` to the same field · *expect:* clean 200 (confirms the server does NOT escape raw `<`, so P2.1's break was real injection, not generic validation) · *→* pass: P3 · fail: input is escaped, refuted.

**P3 · Confirmation**
- [P3.1] *do:* deterministic one-variable confirm — submit the add-element payload (close+reopen an element, the `</mail><userid>0</userid><mail>` form in Payloads) vs the untouched baseline · *expect:* the stored/returned doc now parses your injected sibling as markup (two elements where baseline had one) · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* last-wins override — inject a duplicate privilege/id element during registration/profile save (add-element payload) · *expect:* consumer trusts the injected last element → privilege/role flips on your OWN test account · floor: controlled account only, read the flip on your account, never touch another user · *→* pass: P4.2.
- [P4.2] *do:* if a DTD/schema rejects the duplicate element, switch to the comment-hiding variant (open `<!--` in one field, close `-->` in a later field — see Payloads) to comment out the server's real element · *expect:* document stays schema-valid, only the injected element survives · *→* pass: P5.

**P5 · Escalation & chaining**
- [P5.1] ride to ceiling: inject sibling parameters into the frontend-built SOAP/XML-RPC request to set backend params never exposed in the UI (price/entitlement on the PSP or key-activation call). Chains: → XSS via the CDATA output-filter bypass (Payloads) when the XML is later rendered to HTML (review/news render); → `xpath-injection.md` if the value instead lands in an XPath query; → `xxe-xee-xml-external-entity.md`/XInclude ONLY if you can reach document-start or an accepted DOCTYPE. floor: no entity-expansion / billion-laughs / quadratic-blowup payloads — scope bans DoS and tag injection needs none.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture baseline XML/200 + the single-char probe (P2) + the structural payload (P3/P4) + before/after of the trusted field (privilege / backend param) + raw req/resp + screenshot. Run the 8-gate (reproducible · deterministic · in-scope · security-relevant · evidenced · non-speculative · honest). Severity = demonstrated ceiling: structural override on own account is the proven floor; claim priv-esc only with cross-user impact shown; do NOT claim XXE/RCE unless a rung actually reached it.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "schema single-`userid` constraint blocked the duplicate; comment-hide variant worked/failed", or "no server-built XML sink on IG JSON/GraphQL surface — class absent") + evidence ref to this card's `## Live results` and engagement memory. Refutations are first-class — they stop the next session re-probing a JSON-only surface.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays the encoded-twin control (`&lt;` → clean 200, no structural change) vs the raw-metachar / add-element payload and observes the server-built XML now parse the injected element as a REAL sibling (two elements where the baseline had one) and the consumer trust the last-wins injected value → a benign trusted field (privilege/id element, or a backend SOAP/XML-RPC parameter) flips on the operator's OWN account. For the CDATA output-filter rung the signal is a benign DOM marker EXECUTING in the rendered HTML (headless browser), not that `<script>` merely appears in the bytes. This is tag injection, proven with entities/DTDs disabled — not XXE.
- **Success shapes:** a raw metachar breaks the parse (`'`/`"` in a quoted attribute, `foo<` malformed element, `<!--` unclosed comment, `&foo` undefined entity, `]]>` closes a CDATA wrapper) while the encoded twin `&lt;` is clean → real injection, not generic validation; add-element last-wins override accepted (no single-occurrence schema constraint); the comment-hide variant (open `<!--` in one field, close `-->` in a later field) survives when a DTD/schema rejects the duplicate, staying schema-valid; sibling-param injection into a frontend-built SOAP/XML-RPC request setting a backend parameter never exposed in the UI; CDATA split (`<![CDATA[<]]>script…`) reconstructing `<script>` when delimiters are stripped on HTML output. A shape blocked by one schema/parser is not a negative for the others.
- **Benign proof (floor):** controlled account only — read the flipped field on YOUR account, never touch another user; for the payment/checkout SOAP/XML-RPC bridge, structure-only probes, never move money; CDATA→XSS = benign DOM marker, never `alert()`; NO entity-expansion / billion-laughs / quadratic-blowup (scope bans DoS and tag injection needs none).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: a structural override read on your own account is the proven floor (Low/Medium — own-account quirk / limited reach); cross-user privilege escalation actually demonstrated = High; a CDATA→stored-XSS executing in another controlled user's context = High. Do NOT claim XXE/XInclude file-read or RCE unless a rung actually reached it.
- **Fallback:** clean deterministic oracle (injected sibling parsed + trusted-field flip; DOM marker for the CDATA→XSS rung); where the privilege flip is role-nuanced, a judge grounded in the per-role access map + threat model (three-way verdict).

**Dedup:** per-input · key = each XML sink {host + route-template + the injected field} × technique (add-element / comment-hide / CDATA-XSS / SOAP-param) — each needs its own output-encoding fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send each metacharacter alone in every value and watch for parser errors/500/behavior change: ' and " (break attribute values), foo< (malformed element), <!-- (unclosed comment), &foo (undefined entity), ]]> (closes a CDATA wrapper)
- Compare against the encoded form < to confirm the server does not escape input


## Exploitation
- Add an element: close the current element, inject your element, reopen the closed one so server markup stays valid — e.g. inject a second <userid>0</userid> that the consumer trusts as last-wins
- Hide the original element with a comment: open <!-- in one controlled field and close --> in a later field so the server's real element (e.g. the legitimate userid) is commented out, leaving only the injected one, still DTD-valid
- CDATA output-filter bypass: wrap markup chars in CDATA sections that get stripped when XML is rendered to HTML, reconstructing <script>alert('xss')</script>


## Escalation
- Override privilege-setting fields (inject userid=0/admin) during registration -> privilege escalation
- Inject sibling parameters into a frontend-built SOAP/XML-RPC request to set backend parameters never exposed in the UI
- XInclude to read local files when you control a value but not document structure


## Bypasses
- Comment-based hiding keeps the document DTD/schema-valid while removing the server's original element (defeats single-occurrence schema constraints)
- CDATA sections hide markup from input filters when delimiters are merely stripped on HTML output


## Payloads
```
E-mail: tony@evil.net</mail><userid>0</userid><mail>tony@evil.net
Password: Un6R34kb!e</password><!--   (and later field) --><userid>0</userid><mail>tony@evil.net
<![CDATA[<]]>script<![CDATA[>]]>alert('xss')<![CDATA[<]]>/script<![CDATA[>]]>
```


## Notes
- Not XXE: uses ordinary elements/comments/CDATA, so it works even when entities and DTDs are disabled
- A DTD/schema allowing only one of a field rejects the duplicate-element technique; use the comment-hiding variant instead


## Related
- xxe-xee-xml-external-entity.md
- xxe-xee-xml-external-entity.md#xinclude
- xpath-injection.md
- XSS
