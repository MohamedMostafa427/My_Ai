# Apache Shiro rememberMe Cookie Deserialization

`pentesting-web/deserialization/java-apache-shiro-rememberme.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-apache-shiro-rememberme.md)

> Apache Shiro decrypts and Java-deserializes the AES-encrypted base64 rememberMe cookie BEFORE authentication; with a known/forged AES key an attacker injects an arbitrary object graph for pre-auth RCE via a classpath gadget chain.

## Fire when you see (fingerprints)
- Cookie named rememberMe (or any long Base64 cookie) answered by the server with Set-Cookie: rememberMe=deleteMe; Max-Age=0 -> identifies Shiro
- Set-Cookie rememberMe=deleteMe pattern (deleteMe oracle)
- Java web app; principals stored AES-encrypted + Base64 in cookie
- Cookie structure: 16-byte IV + ciphertext (+16-byte GCM tag), Base64-encoded


## Test Plan
> Senior-tester execution order for Apache Shiro rememberMe deserialization. Each case — *trigger* · *do* · *expect* · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* send `Cookie: rememberMe=x` on a page that does NOT log you in (note: `onSuccessfulLogin` also forgets the prior identity) · *expect:* response `Set-Cookie: rememberMe=deleteMe; Path=/; Max-Age=0` = Shiro; also scan any other long Base64 cookie answered with `<name>=deleteMe` (the cookie name may be customized) · *→* pass: P1 · fail: no `deleteMe` on any cookie → not Shiro, class absent, stop.
- [P0.2] controlled account; proxy on; baseline the login+rememberMe flow and capture a genuine cookie (confirm Base64 decodes to 16-byte IV + ciphertext [+16-byte GCM tag]).

**P1 · Surface mapping**
- [P1.1] pin the exact rememberMe cookie (name, length, Base64→IV+ct) and the pre-auth read surface — any authenticated route served with the cookie and no session triggers the decrypt+deserialize BEFORE auth.
- [P1.2] version/mode hints — server/banner/error/JAR strings → Shiro band (`≤1.4.1` CBC+PKCS5 vs `≥1.4.2` GCM) so the key oracle tries the right mode(s); note whether pre-1.4.2 CBC padding-oracle config is plausible.

**P2 · Detection probes** (key discovery — all safe, only a Shiro class is deserialized)
- [P2.1] *do:* default-key check (SHIRO-550 / CVE-2016-4437) — encrypt an empty serialized `SimplePrincipalCollection` with the hardcoded key `kPH+bIxk5D2deZiIxcaaaA==` in BOTH CBC and GCM (use `shiro_cookie.py` in Payloads) · *expect:* for the right key+mode the `deleteMe` DISAPPEARS (valid principals, no exception) · *→* pass: P3 · fail: next.
- [P2.2] *do:* public/leaked-key list — same empty-`SimplePrincipalCollection` oracle across known/leaked cipher keys (apps copy from examples/`shiro.ini`/decompiled JAR/public repo) in CBC+GCM · *expect:* `deleteMe` disappears for the real key · *→* pass: P3 · fail: P2.3.
- [P2.3] *do:* padding oracle (CVE-2019-12422, default pre-1.4.2 CBC) — if the version band fits, forge valid ciphertext WITHOUT the key · *expect:* a cookie that decrypts cleanly (no `deleteMe`) · *→* pass: P3 · floor: padding-oracle = many requests; controlled account + low volume only, never a DoS.

**P3 · Confirmation**
- [P3.1] *do:* key/forgery confirm — baseline = cookie encrypted with a WRONG key → `deleteMe`; changed = empty `SimplePrincipalCollection` with the discovered key/mode (or padding-forged) → `deleteMe` ABSENT · *expect:* the single variable (key/mode) flips the oracle · *→* pass: P4.
- [P3.2] *do:* deserialization proof (no gadget) — with the key, encrypt a URLDNS payload carrying a unique DNS label · *expect:* a DNS hit for that label = pre-auth deserialization proven · *→* pass: P4 (safe; URLDNS needs no gadget library).

**P4 · Exploitation ladder**
- [P4.1] *do:* classpath gadget fingerprint — run GadgetProbe (ref Related `java-dns-deserialization-and-gadgetprobe.md`) over the confirmed sink to enumerate present gadget libraries · *expect:* a list of reachable libs · floor: benign DNS-based probing only.
- [P4.2] *do (ceiling, GATED):* RCE via gadget chain — build a ysoserial command-exec chain matched to the fingerprinted libs → pre-auth RCE · floor: ONLY with explicit operator approval (card + floor); prove with a benign `id`/single DNS/HTTP callback, capture, STOP — no post-exploitation, no persistence.

**P5 · Escalation & chaining**
- [P5.1] key-reuse lateral pivot — the same copied `cipherKey` often validates on sibling hosts/apps · pivot: same `deleteMe` oracle + the same key clears `deleteMe` on another IN-SCOPE host.
- [P5.2] chain to Related — `basic-java-deserialization-objectinputstream-readobject.md` for gadget mechanics and the Java deserialization index for an alternate `ObjectInputStream` sink if rememberMe is hardened but another path exists.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline (wrong-key → `deleteMe`) + modified (right-key/forged → no `deleteMe`) + the changed variable (key/mode) + the URLDNS DNS-hit log + raw req/resp (cookie value + `Set-Cookie`) + GadgetProbe output + screenshot/HAR; run the 8-gate; severity = demonstrated ceiling — URLDNS-proven deserialization is already High, pre-auth RCE is Critical but claim it ONLY if actually demonstrated under approval.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g., `deleteMe` present but every key wrong + no padding oracle = random generated key, blocked) + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** two-stage. (1) KEY/MODE — a baseline cookie encrypted with a WRONG key returns `Set-Cookie: rememberMe=deleteMe; Max-Age=0`; the one changed variable — an empty serialized `org.apache.shiro.subject.SimplePrincipalCollection` encrypted with the candidate key+mode — makes `deleteMe` DISAPPEAR (no exception), and nothing else flips the oracle. (2) DESERIALIZATION — with that key, a `URLDNS` payload carrying a unique label produces a DNS callback at the operator listener = pre-auth Java deserialization proven, gadget-independent. Blind still confirmed.
- **Success shapes:** `deleteMe` disappearance across BOTH AES modes — CBC+PKCS5 (Shiro ≤1.4.1) and GCM (≥1.4.2); key sources — hardcoded default `kPH+bIxk5D2deZiIxcaaaA==` (SHIRO-550/CVE-2016-4437), public/leaked-key lists, or padding-oracle-forged ciphertext (CVE-2019-12422, pre-1.4.2 CBC, no key needed); URLDNS DNS callback (reachability); per-gadget-lib OOB + per-OS exec output (Linux `uid=`/`gid=`, Windows `NT AUTHORITY`) once a chain fires. A mode or key-source not yet tried is not a negative; `deleteMe` present on every key with no padding oracle = random generated key (blocked-by-control).
- **Benign proof (floor):** the key oracle deserializes ONLY a Shiro class (empty `SimplePrincipalCollection`) — side-effect-free; URLDNS first for reachability; command-exec gadget chains ONLY with explicit operator approval — one benign `id`/single OOB token then STOP, no post-exploitation, no persistence.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — pre-auth RCE on the Shiro app as its identity. URLDNS-only = deserialization-proven (High reachability); `unreached` for exec until a gadget fires. Pre-auth (no account) is recorded as precondition (raises likelihood), never discounts the band.
- **Fallback:** clean deterministic oracle (`deleteMe` flip + URLDNS DNS callback).

**Dedup:** per-input · key = the rememberMe deserialization sink (host + the cookie name [may be customized] reaching the pre-auth decrypt→`readObject`); each distinct Shiro host/app, and a key-reuse hit on a sibling in-scope host, is its own finding (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Fingerprint: send Cookie: rememberMe=x on a page that does NOT log you in (onSuccessfulLogin also forgets prior identity) -> response rememberMe=deleteMe confirms Shiro
- Cookie name may be customized — also look for other long Base64 cookies answered with <name>=deleteMe
- deleteMe triggered whenever reading remembered principals throws any RuntimeException (onRememberedPrincipalFailure -> forgetIdentity)


## Exploitation
- Build a rememberMe value by encrypting a serialized Java object with the AES key (CBC <=1.4.1 PKCS5, GCM >=1.4.2) -> prepend 16-byte IV -> base64
- Key oracle: encrypt a serialized empty org.apache.shiro.subject.SimplePrincipalCollection with each candidate key in BOTH CBC and GCM; wrong key fails decryption (deleteMe), right key with non-PrincipalCollection fails cast (deleteMe), right key with valid SimplePrincipalCollection raises NO exception -> deleteMe DISAPPEARS = that is the key (only deserializes a Shiro class, safe)
- Deserialization proof: with key, encrypt a URLDNS payload -> DNS hit on unique label proves deserialization with no gadget library needed
- Enumerate classpath gadget libs with GadgetProbe, then send command-execution gadget chain (only with explicit approval)


## Escalation
- Known key + classpath gadget chain -> pre-auth RCE
- URLDNS proof -> GadgetProbe gadget-library fingerprint -> targeted gadget chain -> RCE


## Bypasses
- Hardcoded default key kPH+bIxk5D2deZiIxcaaaA== (SHIRO-550 / CVE-2016-4437, fixed 1.2.5) — forge cookie with no key knowledge needed
- Test lists of public/leaked keys, not only the default (apps copy cipherKey from examples; leaked shiro.ini / Spring config / decompiled JAR / public repo exposes it)
- Padding oracle CVE-2019-12422 (default rememberMe config before Shiro 1.4.2, CBC) forges valid ciphertext WITHOUT the key
- Try both CBC (<=1.4.1) and GCM (>=1.4.2) modes when testing a key


## Payloads
```
DEFAULT_CIPHER_KEY_BYTES = Base64.decode("kPH+bIxk5D2deZiIxcaaaA==")
python3 shiro_cookie.py <base64-key> payload.ser [cbc|gcm]  -> prints rememberMe=<base64(IV+ct[+tag])>
Empty SimplePrincipalCollection serialized -> key-oracle probe (deleteMe disappears on correct key)
```


## Tools
- ysoserial (gadget chains)
- pycryptodome (cookie-building script)
- URLDNS gadget (deserialization proof)


## Notes
- Since Shiro 1.2.5 an unconfigured manager calls generateNewKey() so the key is random per start — but explicitly-set/copied keys and padding oracle remain
- Cipher mode depends on version: up to 1.4.1 CBC+PKCS5, 1.4.2+ GCM
- Only send command-execution chains with explicit approval


## Related
- basic-java-deserialization-objectinputstream-readobject.md
- java-dns-deserialization-and-gadgetprobe.md (URLDNS + GadgetProbe)
- pentesting-web/deserialization/ (Java deserialization index)
