# Laravel Livewire Hydration & Synthesizer Abuse

`pentesting-web/deserialization/livewire-hydration-synthesizer-abuse.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/livewire-hydration-synthesizer-abuse.md)

> Livewire 3's snapshot hydration treats synthetic tuples as a generic object-instantiation engine, letting an attacker with APP_KEY (forged checksum) or via CVE-2025-54068 (no APP_KEY, unchecked updates) instantiate arbitrary classes and reach phpggc POP chains for RCE.

## Fire when you see (fingerprints)
- POST requests to /livewire/update
- Snapshot JSON containing data, memo and checksum fields
- Script tag <script src="/livewire/livewire.js?id=HASH"> or ?v=HASH
- Synthetic tuples in snapshot: [value, {"s":"<key>", ...}] e.g. {"s":"form"}, {"s":"clctn"}, {"s":"mdl"}, {"s":"arr"}
- Filament admin/login pages (hydrate a form tuple: {"s":"form","class":"App\\Livewire\\Forms\\LoginForm"})
- Livewire v3 versions 3.0.0-beta.1 through 3.6.3 (CVE-2025-54068); fixed >=3.6.4


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm Livewire v3 — POST to /livewire/update, a snapshot JSON with `data`/`memo`/`checksum`, and `<script src="/livewire/livewire.js?id=HASH">` (or `?v=HASH`); look for synthetic tuples `[value,{"s":"..."}]` · *expect:* a /livewire/update exchange carrying a checksummed snapshot · *→* pass: P1 · fail: not Livewire v3 → class not present, stop.
- [P0.2] controlled attacker account (and a victim account if testing an authed component); proxy on; capture a clean /livewire/update baseline (snapshot + checksum + _token).

**P1 · Surface mapping**
- [P1.1] enumerate Livewire entrypoints (/livewire/update + each component mount), the livewire.js hash, every snapshot's public props (typed vs untyped/object), any pre-existing form tuple (`{"s":"form"}` — Filament login = pre-auth gold), and whether APP_KEY is known/leaked (recon: exposed .env, debug pages, git). One line per component surface.

**P2 · Detection probes**
- [P2.1] *do:* hash `/livewire/livewire.js?id=HASH` and map to a release, or run Livepyre `-c` (non-destructive) · *expect:* version 3.0.0-beta.1 .. 3.6.3 → CVE-2025-54068 (no APP_KEY) candidate; ≥3.6.4 → signed-only (needs APP_KEY) · *→* pass: P2.2.
- [P2.2] *do:* decode `components[0].snapshot` from the baseline; scan for an untyped public prop (`public $count;`) or an existing `{"s":"form"|"clctn"|"mdl"|"arr"}` tuple · *expect:* at least one coercible/object-typed property · *→* pass: P3 · fail: all props strictly typed and no form tuple → CVE path unlikely; try the signed path if APP_KEY is known, else stop.
- [P2.3] *do:* flip one byte of the snapshot checksum and replay · *expect:* `CorruptComponentPayloadException` (checksum enforced) · *→* confirms the signed path needs APP_KEY and the CVE path must ride the un-checksummed `updates`.

**P3 · Confirmation**
- [P3.1] *trigger:* CVE-2025-54068 candidate · *do:* send `"updates":{"<prop>":[]}` to coerce an untyped prop to array · *expect:* the next snapshot stores `[[],{"s":"arr"}]` — type-juggle took and updates aren't checksum-covered · *→* pass: P4.1.
- [P3.2] *do:* benign no-arg function-call primitive — FnStream `{"__toString":"phpinfo"}` + ShardedPrefixPublicUrlGenerator prefix cast (tuples in Payloads) · *expect:* phpinfo() output in the response = attacker instantiated classes and invoked a function, no checksum break · *→* pass: instantiation→call confirmed, P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* via the arr→nested-tuple recursion reach a synth (clctn/form/mdl) to instantiate an arbitrary attacker-named class · *expect:* class instantiated (observable via a benign side effect) · *→* arbitrary instantiation demonstrated.
- [P4.2] *do:* full RCE — phpggc Laravel/RCE4Adapted into a Queueable `$chained` gadget (dispatchNextJobInChain → unserialize → Signed::__invoke → system), command = `id`; use the stealth `[new Terminal(),'exit']` FnStream to end the request clean · *expect:* `uid=...` in the response/OOB · *→* RCE demonstrated · floor: benign cmd only, single proof, no persistence, operator fires.
- [P4.3] *trigger:* version ≥3.6.4 but APP_KEY leaked · *do:* signed path — forge the snapshot with gadget tuples, recompute `checksum = hash_hmac('sha256', json_encode(snapshot_without_checksum), APP_KEY)`, keep `_token`/`memo`, replay (laravel-crypto-killer livewire mode, Tools) · *expect:* the same system() exec on a patched-but-key-leaked target.

**P5 · Escalation & chaining**
- [P5.1] *trigger:* Filament (or any pre-auth component exposing a form tuple) · *do:* send `updates.form` with nested malicious tuples directly (skips the scalar→arr setup), no creds/APP_KEY on ≤3.6.3 · *expect:* pre-auth RCE · *→* ceiling: unauthenticated system() — highest severity.
- [P5.2] *do:* chain to php-deserialization-+-autoload-classes / alternate phpggc chains (Related); if APP_KEY is recovered, note persistent offline forging across code patches → recommend APP_KEY rotation.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline snapshot + forged/updates payload + the changed variable (checksum or updates diff) + before/after responses + phpinfo/`id` output + raw req/resp + HAR. Run the 8-gate. Severity = demonstrated ceiling: pre-auth system() = Critical; authed RCE = Critical/High per account cost; arbitrary instantiation or a no-arg call only = High. Do not claim RCE on an instantiation-only proof.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g. "≥3.6.4 and no APP_KEY", "all public props strictly typed", "patch ef04be7 present — nested synth switch blocked") + evidence ref to this card's ## Live results and engagement memory. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a benign no-arg call primitive fires without breaking the checksum — FnStream `{"__toString":"phpinfo"}` + Flysystem `ShardedPrefixPublicUrlGenerator` prefix-cast yields phpinfo() output in the `/livewire/update` response; full rung: the phpggc `Laravel/RCE4Adapted` Queueable/`BroadcastEvent` chain reaches `system('id')` → command output (blind → unique-token OOB).
- **Success shapes:** CVE-2025-54068 path signal = after `"updates":{"<prop>":[]}` the next snapshot stores `[[],{"s":"arr"}]` (type-juggle took, `updates` not checksum-covered); signed path = a forged `checksum = hash_hmac('sha256', json_encode(snapshot_without_checksum), APP_KEY)` is accepted (no `CorruptComponentPayloadException`); instantiation-only = a benign side-effect proves an attacker-named class was built (High, NOT RCE); no-arg call = phpinfo() output; RCE = Linux `uid=`/`gid=` from `system('id')`, or a unique-token OOB (DNS/HTTP) callback from the app egress for blind. Do not claim RCE on an instantiation-only or no-arg-call-only proof.
- **Benign proof (floor):** benign no-arg function (`phpinfo`) or `id` only; single proof; stealth `[new Terminal(),'exit']` optional; no persistence, no destructive gadget; a recovered APP_KEY is reported (recommend rotation), never reused off-scope; operator-fires.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — pre-auth `system()` on a Filament/pre-auth form tuple (≤3.6.3, no APP_KEY); authed or APP_KEY-gated RCE is still a Critical impact (precondition recorded separately); arbitrary instantiation or a no-arg function call only = High.
- **Fallback:** clean deterministic oracle (benign function output / `uid=` / unique-token OOB).

**Dedup:** per-input · key = host + `/livewire/update` route-template + the component (livewire.js `?id=HASH` / snapshot component name) + the coerced prop or `form` tuple (each vulnerable component is its own fix) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Fingerprint Livewire version by hashing /livewire/livewire.js?id=HASH and mapping to vulnerable releases
- Capture a legit /livewire/update request, decode components[0].snapshot, look for object-typed/untyped public properties
- Non-destructive check: Livepyre -c / --check probe
- Identify a component with an untyped public property (public $count;) or a pre-existing form tuple (Filament)


## Exploitation
- Signed path (APP_KEY known): forge snapshot by injecting nested tuples pointing at gadget classes and recompute checksum = hash_hmac('sha256', json_encode(snapshot_without_checksum), APP_KEY); keep _token/memo, replay
- Instantiation primitives via synthesizers: CollectionSynth (clctn) does new $meta['class']($value); FormObjectSynth (form) does new $meta['class']($component,$path) then assigns public props from children; ModelSynth (mdl) does new $class when key absent (zero-arg instantiation of any class)
- Function-call primitive: FnStream with {"__toString":"phpinfo"} + Flysystem ShardedPrefixPublicUrlGenerator casts prefix to string -> invokes attacker __toString callable (any no-arg function)
- Full RCE: adapt phpggc Laravel/RCE4 -> Illuminate\Bus\Queueable public $chained -> unserialize(array_shift($chained)) in dispatchNextJobInChain(); BroadcastEvent wrapper; chain builds PendingBroadcast -> Validator -> SerializableClosure Signed::__invoke -> call_user_func_array -> system($cmd)
- CVE-2025-54068 (no APP_KEY): updates are merged AFTER checksum validation; (1) set untyped public prop to [] so next snapshot stores [[],{"s":"arr"}]; (2) send updates where that prop contains deeply nested arrays embedding tuples like [<payload>,{"s":"clctn","class":"GuzzleHttp\\Psr7\\FnStream"}]; recursion honours attacker synth keys/classes because getMetaForPath trusts stale meta and updates are not checksum-covered
- Filament pre-auth: form tuple already present, send updates.form with nested malicious tuples directly (skips the scalar->arr setup step)
- Stealth: pass second FnStream callable [new Laravel\Prompts\Terminal(),'exit'] to end request with exit() instead of noisy exception


## Escalation
- Arbitrary class instantiation -> no-arg function call -> full RCE (system) via Queueable/BroadcastEvent + phpggc chain
- Pre-auth RCE on Filament login forms (no credentials, no APP_KEY needed with CVE-2025-54068)


## Bypasses
- Checksum HMAC bypassed by knowing APP_KEY (offline forging) OR sidestepped entirely via CVE-2025-54068 because updates aren't covered by the snapshot checksum
- Weak typing lets scalar property be coerced to array -> tuple, enabling synth metadata injection
- Recursion lets each nested array be reinterpreted as a fresh tuple so arbitrary s/class reach hydration mid-flight (pre-patch)


## Payloads
```
"updates": {"count": []}  (step 1, coerce to arr tuple)
"count": [[], {"s": "arr"}]  (resulting snapshot tuple)
[ <payload>, {"s":"clctn","class":"GuzzleHttp\\Psr7\\FnStream"} ]
{"form":[{...},{"s":"form","class":"App\\Livewire\\Forms\\LoginForm"}]}  (Filament)
FnStream constructor data { "__toString": "phpinfo" }
```


## Tools
- synacktiv/laravel-crypto-killer (livewire mode: ./laravel_crypto_killer.py exploit -e livewire -k base64:APP_KEY -j request.json --function system -p "bash -c 'id'")
- synacktiv/Livepyre (python3 Livepyre.py -u <url> -f system -p id ; -a base64:APP_KEY for signed path; -c check, -F skip version gate, -H/-P headers/proxy)
- phpggc (Laravel/RCE4 / RCE4Adapted)


## Notes
- Patch (commit ef04be7) adds hydratePropertyUpdate() which revalidates nested update values against original raw snapshot path, blocking synth/class switching mid-recursion
- Rotate APP_KEY after any disclosure - it enables offline snapshot forging regardless of code patches
- Defensive: explicitly type public properties; register only needed synthesizers; reject property JSON-type changes


## Related
- php-deserialization-+-autoload-classes.md
- phpggc gadget chains
