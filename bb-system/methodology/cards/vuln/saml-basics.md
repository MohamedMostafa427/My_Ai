# SAML Basics and Signature Structure

`pentesting-web/saml-attacks/saml-basics.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/saml-attacks/saml-basics.md)

> Foundational SAML 2.0 Web Browser SSO flow, request/response message anatomy, and XML Signature types needed to understand and attack SP assertion validation.

## Fire when you see (fingerprints)
- SAMLRequest / SAMLResponse / RelayState parameters
- 302 redirect to IdP with DEFLATE+base64+URL-encoded SAMLRequest in Location query (HTTP-Redirect binding)
- POST to Assertion Consumer Service (ACS) URL with SAMLResponse (HTTP-POST binding)
- XML samlp:AuthnRequest, samlp:Response, saml:Assertion, ds:Signature elements
- AssertionConsumerServiceURL, Destination, ProtocolBinding, saml:Issuer attributes


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm SAML browser-SSO is live — `SAMLRequest`/`SAMLResponse`/`RelayState` params, a 302 to the IdP carrying a DEFLATE+base64+URL-encoded `SAMLRequest` in the `Location` query, and a POST to the ACS URL with `SAMLResponse` · *expect:* that redirect→IdP→POST-to-ACS shape on the wire · *→* pass: P1 · fail: no SAML SSO here, stop.
- [P0.2] establish TWO controlled SP accounts federated to the same IdP (attacker + victim, both yours); proxy on with SAML Raider loaded; capture a clean baseline HAR of the whole flow — resource access → AuthnRequest → IdP auth → Response → ACS POST → 200.

**P1 · Surface mapping**
- [P1.1] map the SP-initiated flow end to end; record ACS URL, `Destination`, `saml:Issuer`, `AssertionConsumerServiceURL`, `ProtocolBinding`.
- [P1.2] decode the `SAMLRequest`: URL-decode → base64-decode → raw-inflate → read the `AuthnRequest`; note whether the request itself is signed.
- [P1.3] enumerate `ds:Signature` elements in the Response — how many, message-level vs assertion-level — and record for each which element its `SignedInfo`/`Reference URI` (`#ID`) actually points at.
- [P1.4] locate `RelayState` and the exact post-login destination it drives.

**P2 · Detection probes**
- [P2.1] *trigger:* RelayState echoed into the post-login redirect · *do:* set `RelayState` to an external URL on your controlled host · *expect:* post-ACS 302 lands on your host = RelayState unbound/unvalidated · *→* pass: P3 · fail: validated, next probe.
- [P2.2] *do:* diff the element ID in `Reference URI` against the element the SP actually reads identity from (`saml:Subject`/`Assertion`) · *expect:* the SP accepts a doc where the valid Signature references element A but Subject is read from unsigned element B = signature-wrapping precondition · *→* pass: P5 (full XSW lives on the sibling page).
- [P2.3] *do:* mutate assertion content while leaving one valid Signature elsewhere in the doc · *expect:* still accepted = "a valid Signature somewhere" ≠ "the consumed element was validated" · floor: controlled victim account only, never a real user's assertion.

**P3 · Confirmation**
- [P3.1] *do:* RelayState open-redirect — baseline (normal internal `RelayState`) vs one-changed (external host) through the real ACS POST · *expect:* unambiguous cross-origin redirect off the SP post-auth · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* demonstrate the RelayState open redirect — land the authenticated user on your controlled host after login · *expect:* 302 to attacker origin · floor: stop at the redirect proof; do not weaponize into a credential relay against real users.
- [P4.2] *do:* hand the P2.2/P2.3 signature-consumption weakness to XML Signature Wrapping on the sibling SAML page, staged against your OWN victim account · *expect:* SP session established as the victim principal · floor: controlled victim only; one-session proof, then stop — this rung's full ladder is not on this basics card.

**P5 · Escalation & chaining**
- [P5.1] signature-consumption weakness (P2.2/P2.3) → XML Signature Wrapping (sibling SAML pages) → authentication bypass / SP session as another principal. Pivot: consumed element ≠ signed element.
- [P5.2] unvalidated RelayState → chain into the OAuth/OIDC layer (Related: OAuth, OpenID Connect) when the SSO stack mixes protocols — open redirect → auth-code/token theft. Pivot: RelayState or `redirect_uri` reflected cross-origin.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: decoded `AuthnRequest`, full Response XML, the `Reference URI`→consumed-element mapping, RelayState baseline vs tampered with the resulting redirect, raw req/resp + HAR. Run the 8-gate. Severity = demonstrated ceiling: RelayState open-redirect alone = low/med; assertion-manipulation login-as-victim (proven via the sibling XSW page) = critical — do NOT claim ATO from mapping alone.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. SP validates the consumed element, or binds RelayState) + evidence ref to this card's results and engagement memory; refutations are first-class — a bound-RelayState / validated-reference result saves the next pass.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a clean-context validator replays the ACS POST with baseline (a normal internal `RelayState`) vs one-changed (`RelayState` = an external origin on the operator's host) and observes the post-authentication 302 `Location` provably carry the user to that external origin OFF the SP — confirmed against a clean control (the internal RelayState lands on-SP). The separate signature-consumption precondition (a valid `Signature` references element A while `Subject`/`Assertion` is read from attacker-injected element B) is confirmed only on the sibling SAML-attacks page, whose access-control oracle (SP session as the operator's OWN victim principal + logged-out negative control) owns the login-as-victim claim — this basics card never asserts ATO from the flow mapping alone.
- **Success shapes:** RelayState reflected into the post-login redirect `Location` to an attacker origin — absolute URL, scheme-relative `//evil`, or a value that is base64/URL-decoded server-side then reflected (open redirect still confirmed). Signature-consumption handoff: `Reference URI=#A` verifies while the consumed `Subject`/`Assertion` is unsigned element B (XSW precondition, proven on the sibling). A RelayState that is bound/validated (lands on-SP) is a true negative for the redirect; a reference whose consumed element == signed element is a true negative for XSW.
- **Benign proof (floor):** land the operator's OWN authenticated session on the operator's controlled host after login — one redirect = proof, then STOP; do not weaponize into a credential relay against real users; the XSW rung is controlled-victim-only, one session, and proven on the sibling page.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: RelayState open-redirect alone = Low/Medium; chained into the OAuth/OIDC layer (auth-code/token theft where the stack mixes protocols) or the signature-consumption → XSW login-as-victim = High/Critical — scored only for the ladder actually landed on the sibling, never from the mapping.
- **Fallback:** clean deterministic oracle (external-origin `Location` vs a clean internal control); the signature-consumption → XSW handoff carries the sibling access-control oracle (two controlled identities + logged-out control).

**Dedup:** collapse-by-root-cause · key = the unbound/unvalidated `RelayState` sink in the SSO post-login redirect (one binding flaw → one finding) — the signature-consumption / XSW finding dedups on the sibling page by validation-flaw × signed-message handler (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Map the SP-initiated flow: resource access -> SAML Request -> redirect to IdP -> auth -> SAML Response -> POST to ACS -> access granted
- Identify how many ds:Signature elements exist (message vs assertion) and which element SignedInfo actually references
- Inspect whether RelayState is bound/validated before use as post-login destination
- Decode SAMLRequest (URL-decode, base64-decode, inflate) to read AuthnRequest


## Exploitation
- Attack surface framing: verify the app consumes the exact element referenced by SignedInfo, not merely that some valid Signature exists in the document
- RelayState unbound/unvalidated -> open redirect or state confusion
- Understand enveloped/enveloping/detached signature placement to craft signature-wrapping style manipulations (covered on sibling pages)


## Escalation
- SP session establishment / authentication bypass via assertion manipulation (detailed on dedicated SAML attack pages)


## Bypasses
- Finding a valid Signature somewhere in the document is insufficient validation - target apps that validate signature cryptographically but consume a different (attacker-injected) element


## Tools
- SAML Raider / Burp (implied by methodology reference)


## Notes
- SAML 2.0 defines assertions/protocols/bindings/profiles in XML; OAuth 2.0 is authorization (not auth), OIDC adds identity on top
- Enveloped signatures on Response and/or Assertion are the most common in practice
- XML Signature structure: SignedInfo(CanonicalizationMethod, SignatureMethod, Reference(Transforms, DigestMethod, DigestValue)), SignatureValue, optional KeyInfo, optional Object


## Related
- OAuth
- OpenID Connect
- XML signature wrapping (sibling SAML pages)
