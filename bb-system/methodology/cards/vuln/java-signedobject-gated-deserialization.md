# Java SignedObject-Gated Deserialization + Pre-auth Reachability via Error Handlers (GoAnywhere CVE-2025-10035)

`pentesting-web/deserialization/java-signedobject-gated-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-signedobject-gated-deserialization.md)

> A guarded Java deserialization pattern where a ValidatingObjectInputStream restricts the outer type to java.security.SignedObject and a signature-verify gate protects the inner gadget chain; exploitation hinges on a private key / signing oracle, while error-handler flows can make the sink pre-auth reachable by minting session tokens for unauthenticated users.

## Fire when you see (fingerprints)
- HTTP endpoint that processes an attacker-supplied byte[] expected to be a serialized SignedObject
- Use of ValidatingObjectInputStream / custom adapter constraining outer type to SignedObject or byte[]
- SignedObject.getObject() call materializing an inner object (gadget sink, e.g. CommonsBeanutils1)
- JSF (.xhtml) pages with javax.faces.ViewState; error handler servlets performing privileged actions
- GoAnywhere MFT: /goanywhere/lic/accept/<GUID>, /goanywhere/license/Unlicensed.xhtml, ASESSIONID cookie, bundle=<...> redirect param
- stack-trace frames: java.security.SignedObject.getObject, com.linoma.license.gen2.BundleWorker.verify


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm GoAnywhere MFT (or any SignedObject-gated license/bundle servlet) is the live target — request `/goanywhere/` and `/goanywhere/license/Unlicensed.xhtml`, look for the JSF `.xhtml` admin UI + `Set-Cookie: ASESSIONID` · *expect:* GoAnywhere license servlet reachable and in scope · *→* pass: P0.2 · fail: class not present here, stop. Scope note: this is an internal MFT appliance — only in play if the program lists it as an exposed asset.
- [P0.2] proxy on; no creds needed (pre-auth class); capture a clean baseline of `GET Unlicensed.xhtml` (no trailing junk, valid/empty ViewState) — note its redirect carries NO `bundle=`.

**P1 · Surface mapping**
- [P1.1] enumerate the `/goanywhere/` servlets — `license/Unlicensed.xhtml`, `lic/accept/<GUID>`, `LicenseResponseServlet` (doPost) — mark which respond and which set/consume `ASESSIONID`.
- [P1.2] pin the deserialization sink: the attacker-supplied `byte[]` `bundle=` reaching `BundleWorker.verify` → outer `SignedObject` (ValidatingObjectInputStream, outer type restricted) → `getObject()` inner gadget. Note the `isServer()` branch takes the hardened path; the signature gate guards the non-server path.

**P2 · Detection probes**
- [P2.1] *do:* the impact-less reachability probe in Payloads (`Unlicensed.xhtml/x?javax.faces.ViewState=x&GARequestAction=activate`) · *expect:* `302 Location: my.goanywhere.com/lic/request?bundle=...` + `Set-Cookie: ASESSIONID=...` · *→* pass: P3 · fail: 302 without `bundle=` ⇒ patched (>=7.8.4 / Sustain 7.6.3), class refuted here, stop.
- [P2.2] *do:* fingerprint build/version from the admin UI banner · *expect:* version < 7.8.4 · *→* corroborates P2.1; >=7.8.4 means error-handler token-mint was removed.

**P3 · Confirmation**
- [P3.1] *do:* baseline (clean path / valid ViewState) vs the one-changed variable (trailing junk + invalid `javax.faces.ViewState`) on the same unauth session · *expect:* ONLY the error-path response mints `bundle=` and binds `ASESSIONID` — proves `AdminErrorHandlerServlet` → `generateLicenseRequestToken(session)` fires for an unauthenticated user · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* decrypt the recovered `bundle` offline with the product's hard-coded keys · *expect:* a valid license-request `GUID` · *→* pass: P4.2. Floor: offline, zero target impact.
- [P4.2] *do:* reuse the same `ASESSIONID`, POST `/goanywhere/lic/accept/<GUID>` with a benign/malformed `SignedObject` `byte[]` (valid outer type, no valid signature) · *expect:* the sink is reached pre-auth and fails at the gate — `Unable to verify signature!` / a `SignedObject.getObject` or `BundleWorker.verify` stack frame · *→* this is the demonstrated ceiling absent a key. Floor: send a NON-weaponized object that errors at verify(); never deliver a working gadget — one deser-reached proof, then stop.
- [P4.3] *do:* (GATED — only with a matching private key or a signing oracle) deliver a correctly-signed `SignedObject` wrapping a `CommonsBeanutils1` inner gadget (ysoserial) · *expect:* command exec as the service account · *→* RCE. Floor: operator-fires; benign command (`id`/`hostname`); single proof. Without the key this rung is UNREACHABLE — do not claim RCE from P4.2 alone.

**P5 · Escalation & chaining**
- [P5.1] hunt a signing oracle — any vendor/license endpoint that signs attacker-embedded serialized content flips P4.3 from unreachable to RCE; pivot condition = a sign-this response on client input. Inner-gadget chain → Related `basic-java-deserialization` / CommonsBeanutils1.
- [P5.2] generalize the pattern (card Notes): probe other privileged error handlers that mint tokens or set security-relevant session attributes on unauth sessions — the recurring pre-auth primitive, independent of this CVE.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline redirect (no `bundle=`) vs error-path redirect (`bundle=`+`ASESSIONID`); the one changed variable (valid vs invalid ViewState + trailing junk); decrypted-GUID artifact; raw req/resp of the `/lic/accept` sink-reach including the signature-verify error; screenshot/HAR. Run 8-gate. Severity = **pre-auth reach of a guarded deserialization sink** (honest ceiling) unless a key/oracle actually demonstrated RCE — then Critical. Never score RCE on reachability alone.

**P7 · Write-back**
- record confirmed (pre-auth reach) / refuted (patched, 302 sans bundle) / blocked-by-control (signature gate held, no key) + evidence ref to this card's results and engagement memory; refutations first-class — a patched build kills this for the whole target.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** two stages on one unauth session. (1) PRE-AUTH REACH — a clean-context validator replays baseline `GET Unlicensed.xhtml` (valid/empty ViewState, no trailing junk) vs the one changed variable (`.../x?javax.faces.ViewState=x&GARequestAction=activate`, invalid ViewState + trailing junk); ONLY the error-path response returns `302 Location: …my.goanywhere.com/lic/request?bundle=…` AND `Set-Cookie: ASESSIONID=…`, proving `AdminErrorHandlerServlet`→`generateLicenseRequestToken(session)` mints a token for an unauthenticated user. (2) SINK REACH — reusing that `ASESSIONID`, `POST /goanywhere/lic/accept/<GUID>` with a NON-weaponized `SignedObject` byte[] (valid outer type, no valid signature) returns `Unable to verify signature!` or a `java.security.SignedObject.getObject` / `com.linoma.license.gen2.BundleWorker.verify` stack frame — the guarded deser sink was reached pre-auth and failed closed at the signature gate. RCE is a THIRD stage, gated on a private key / signing oracle, never implied by stages 1–2.
- **Success shapes:** reach = the 302-with-`bundle=`+`ASESSIONID` differential (patched ≥7.8.4 / Sustain 7.6.3 = 302 WITHOUT `bundle=` → refute; a server-mode `isServer()` target takes the hardened `deserializeUntrustedSignedObject` path and never exposes the gate → `unreached`, not a negative); sink-reach = the `verify`-stage error / stack frame; RCE (gated) = a correctly-signed `SignedObject` wrapping a `CommonsBeanutils1` inner gadget → a unique-token OOB callback OR per-OS benign command output (Linux `uid=`/`gid=`, Windows `NT AUTHORITY\…`). A key-version shift (`SHA1withDSA` v1 ↔ `SHA512withRSA` v2) changes only the signing requirement, not the oracle.
- **Benign proof (floor):** stage 2 sends an object that ERRORS at `verify()` — never a working gadget; one deser-reach proof, then stop. The GUID is decrypted OFFLINE (zero target impact). The gated RCE rung is operator-fired only, benign `id`/`hostname` or one OOB token, single proof — no post-exploitation, no persistence.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical ONLY if a key/signing-oracle actually lands a signed gadget (OOB / per-OS output); absent that, the demonstrated ceiling is **pre-auth reach of a guarded deserialization sink** with exec `unreached` — band from the reach shown, never Critical on reachability alone. Pre-auth (no account) is recorded as precondition (raises likelihood), never folded into the band.
- **Fallback:** clean deterministic oracle (the 302-`bundle=` differential + the `verify`-stage error frame; OOB / per-OS output for the gated RCE rung).

**Dedup:** per-input · key = the SignedObject deserialization sink (host + the `/goanywhere/lic/accept/{guid}` route reaching `BundleWorker.verify`→`getObject`); each distinct appliance host, and a near-duplicate staging/clone host, is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Impact-less reachability probe: GET /goanywhere/license/Unlicensed.xhtml/x?javax.faces.ViewState=x&GARequestAction=activate
- Unpatched => 302 Location to my.goanywhere.com/lic/request?bundle=... plus Set-Cookie: ASESSIONID=...
- Patched => redirect without bundle (no token generation)
- Blue-team: watch logs for readObject -> SignedObject.getObject -> BundleWorker.verify/unbundle chain


## Exploitation
- Error path: hit Unlicensed.xhtml with trailing junk + invalid JSF ViewState to trigger AdminErrorHandlerServlet, which calls generateLicenseRequestToken(session) and redirects with signed bundle
- Decrypt bundle offline (hard-coded keys) to recover GUID
- Keep same session cookie and POST /goanywhere/lic/accept/<GUID> with attacker-controlled bundle bytes, reaching the SignedObject sink pre-auth
- RCE requires delivering a correctly signed SignedObject wrapping a malicious gadget inner object


## Escalation
- Pre-auth reach of deserialization sink
- RCE only with: matching private key compromise, a signing oracle (coerce vendor/license server to sign attacker content), or an alternate path that deserializes the inner object without enforcing verify()


## Bypasses
- Error-handler inadvertently mints and attaches a session-bound license-request token to an unauthenticated session, bypassing the apparent auth requirement
- Invalid javax.faces.ViewState routes into a privileged JSF error handler


## Payloads
```
GET /goanywhere/license/Unlicensed.xhtml/watchTowr?javax.faces.ViewState=watchTowr&GARequestAction=activate
POST /goanywhere/lic/accept/<GUID> with Cookie: ASESSIONID=<value> and body bundle=<attacker-controlled-bytes>
```


## Tools
- ysoserial (CommonsBeanutils1 inner gadget)
- offline bundle decryptor using hard-coded keys


## Notes
- Signature verification against a product-baked public key prevented researchers from reaching inner gadget deserialization; absent key/oracle, the sink is not exploitable to RCE
- key version controls sig algorithm (SHA1withDSA vs SHA512withRSA)
- Recurring pre-auth pattern: break into error handlers that perform privileged actions / set security-relevant session attributes
- Fixed in GoAnywhere MFT 7.8.4 and Sustain 7.6.3 (hardened inner deserialization + removed error-handler token generation)


## Related
- pentesting-web/deserialization/README.md
- JEP 290 / ObjectInputFilter
- CVE-2025-10035
