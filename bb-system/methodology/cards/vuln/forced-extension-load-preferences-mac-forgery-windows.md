# Chromium Forced Extension Load via Preferences MAC Forgery (Windows)

`pentesting-web/browser-extension-pentesting-methodology/forced-extension-load-preferences-mac-forgery-windows.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/browser-extension-pentesting-methodology/forced-extension-load-preferences-mac-forgery-windows.md)

> A same-user disk-write primitive in a Windows Chromium profile can force-load a fully privileged unpacked extension by injecting the extension entry and forging the HMAC-SHA256 integrity MACs (seed embedded in resources.pak), with no command-line flags or user prompts.

## Fire when you see (fingerprints)
- Windows Chromium profile files: %USERPROFILE%/AppData/Local/Google/Chrome/User Data/Default/Secure Preferences (non-domain, has super_mac) or Preferences (domain-joined)
- Edge/Brave equivalent profile directories
- Pref nodes extensions.settings.<id>, protection.macs.*, extensions.ui.developer_mode
- Chromium 130-139 (seed usable), Chrome 148 tested for newer flow
- protection.macs.extensions.settings_encrypted_hash (newer builds, ABE-backed)
- Native messaging registry HKCU\Software\Google\Chrome\NativeMessagingHosts\<host>


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm you ALREADY hold a same-user write primitive to the target Chromium profile dir — this card is post-exploitation, NOT initial access/privesc — and the engagement authorizes host-level action on a CONTROLLED test machine · *expect:* you can write `%USERPROFILE%\AppData\Local\Google\Chrome\User Data\Default\` and can stop Chromium · *→* pass: P1 · fail: no primitive, or a production/third-party profile → out of scope, stop.
- [P0.2] stand up a disposable Windows profile; back up the whole profile dir + `Secure Preferences`/`Preferences` before any edit; record the Chrome/Edge/Brave build. Proxy N/A — this is local disk, not network.

**P1 · Surface mapping**
- [P1.1] classify the profile and enumerate the pref nodes you will touch — `Secure Preferences` with `super_mac` (non-domain) vs `Preferences` without it (domain-joined), plus `extensions.settings.<id>`, `protection.macs.*`, `extensions.ui.developer_mode`, and on newer builds `protection.macs.extensions.settings_encrypted_hash`. One surface.

**P2 · Detection probes**
- [P2.1] *do:* extract the HMAC seed from `resources.pak` with GRIT `pak_util.py` (file id 146 in tested builds; diff clean-vs-dirty pak with `xxd` to locate) · *expect:* a non-null seed recovered · *→* pass: P2.2 · fail (Edge/Brave null or different seed): HMAC structure is identical — retry the per-browser seed; else blocked-by-control.
- [P2.2] *do:* read the Chromium version · *expect:* 130–139 → seed usable; `>=134` also requires a signed `developer_mode` MAC; newer builds need `settings_encrypted_hash` handling · *→* pass: P3 (record which extra authenticators are required).

**P3 · Confirmation**
- [P3.1] *do:* derive device id = current user's trimmed SID, recompute the HMAC over an EXISTING `extensions.settings` entry and compare it to the stored `protection.macs` value · *expect:* recomputed == stored → seed + algorithm + SID-ordering all correct · *→* pass: P4. (forge capability proven before injecting anything)

**P4 · Exploitation ladder**
- [P4.1] inject rung: generate a deterministic ext ID + RSA keypair, embed the base64 DER SPKI in `manifest.json` `key` (locks the ID across hosts); add an `extensions.settings.<id>` node (`state=1`, `path=`unpacked) · floor: a benign DOM-only test extension on the controlled profile only.
- [P4.2] MAC rung: compute `ext_mac`, then `devmode_mac`/`account_devmode_mac`, then `protection.super_mac` LAST (use the `mac_upper(...)` call in Payloads); on newer builds either delete the whole `settings_encrypted_hash` dict (legacy fallback) or regenerate with a recovered App-Bound key.
- [P4.3] load rung: write prefs with Chromium STOPPED, relaunch (SilentChrome-BOF automates the sequence) · *expect:* the extension loads with NO `--load-extension` flag and NO prompt, not flagged corrupted/disabled · *→* pass: forced-load primitive demonstrated.

**P5 · Escalation & chaining**
- [P5.1] in-browser rung: exercise ONE declared permission — DOM read, request intercept/redirect, or ask the already-authenticated browser for cookies (bypasses App-Bound Encryption without breaking it) → in-browser code execution + durable persistence · floor: one benign capability proof, then stop.
- [P5.2] OS pivot: Native Messaging Host sidecar (`connectNative`) for filesystem/process ops, or IWA Direct Sockets for raw TCP/SOCKS — demonstrate reachability only on the controlled host; chain to `windows-hardening/mythic` and the sibling `macos-chromium-injection`.
- [P5.3] allowlist-defeat variant: copy an allowed Web Store extension's public key as `manifest.key` to reproduce its ID → ID-only `ExtensionInstallAllowlist` bypassed / extension-stomping takes precedence (verified Chrome/Edge, Adobe PDF) — name the exact control defeated.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: profile classification, recovered seed (redacted), the P3.1 recomputed==stored proof, a before/after `Secure Preferences` diff, a `chrome://extensions` screenshot showing the unpacked ext loaded with no flag/prompt, and the one escalation-capability proof. Run the 8-gate. Severity = demonstrated ceiling (in-browser exec / durable persistence); state the precondition honestly — requires a pre-existing same-user write, NOT initial access or privesc.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (`ExtensionDeveloperModeSettings=1` → ext fails `DISABLE_UNSUPPORTED_DEVELOPER_EXTENSION`; null seed on this Edge/Brave build; `kDisallowLegacyPrefMacFallback` set so the legacy-HMAC fallback is gone) + evidence ref to this card's `## Live results` and engagement memory; refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** in a controlled disposable Windows profile, after writing the forged `extensions.settings.<id>` node + recomputed MACs and relaunching Chromium, the unpacked extension LOADS and ACTIVATES with NO `--load-extension` flag and NO prompt (visible at `chrome://extensions`, not flagged corrupted/disabled) — where the baseline (same node without a valid forged MAC) is rejected/wiped. Precondition signal: the P3 recomputed HMAC over an existing entry EQUALS the stored `protection.macs` value (seed + trimmed-SID + serialization correct). Writing the node alone is never the signal — activation at relaunch is.
- **Success shapes:** per build/browser — legacy split-HMAC only (Chromium 130–133); + signed `extensions.ui.developer_mode` (and `account_values...developer_mode`) MAC (≥134); + `settings_encrypted_hash` handled, either delete the whole dict for legacy fallback (Chrome 148) or regenerate with a recovered App-Bound key (≥144); `protection.super_mac` recomputed LAST. Chrome/Edge/Brave share the HMAC structure; Edge/Brave may use a null/different seed. A null/different seed, `ExtensionDeveloperModeSettings=1` (→ `DISABLE_UNSUPPORTED_DEVELOPER_EXTENSION`), or `kDisallowLegacyPrefMacFallback` set = blocked-by-control, not a negative for other builds.
- **Benign proof (floor):** controlled test machine + disposable profile ONLY (never a production/third-party profile); back up the whole profile + `Secure Preferences`/`Preferences` and restore after; a benign DOM-only test extension; exercise ONE declared capability (one own-account DOM read, or ask the browser for one own-account cookie) then stop — no NMH/OS pivot, no persistence beyond the proof.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — forced load of a fully privileged unpacked extension = in-browser code execution + durable profile persistence on the controlled host; reaches Critical when chained to OS-level exec via a Native Messaging Host sidecar, or to session theft via an own-account cookie. Precondition is load-bearing and recorded separately: a pre-existing same-user profile-write primitive (prior foothold) — post-exploitation, NOT initial access or privesc; reflected in CVSS `PR`/`AV`, never silently discounting the band.
- **Fallback:** clean deterministic oracle (controlled-profile relaunch: forged-MAC entry loads+activates with no flag/prompt vs a non-forged baseline that is rejected; plus the recomputed==stored MAC check).

**Dedup:** collapse-by-root-cause · key = the forgeable preference-integrity store per browser-build on the controlled host (embedded `resources.pak` seed + SID-bound HMAC over `Secure Preferences`); the enterprise-control-defeat variants (ID-only `ExtensionInstallAllowlist` via `manifest.key`, extension-stomping, GPO-via-HKCU) are the same root cause — one hardening finding + count (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Identify whether profile is domain-joined (Preferences, no super_mac) vs not (Secure Preferences, super_mac present)
- Extract HMAC seed from resources.pak with GRIT pak_util.py (file id 146 in tested builds); compare clean vs dirty pak to locate seed
- Determine device id = current user's trimmed SID on Windows
- Check Chromium version: >=134 requires signed extensions.ui.developer_mode; newer needs settings_encrypted_hash handling


## Exploitation
- Generate deterministic extension ID + RSA keypair; embed base64 DER SPKI public key in manifest.json 'key' to lock ID across hosts
- Create extensions.settings.<id> node with manifest + install metadata (state=1, path=unpacked path)
- Compute ext_mac = HMAC_SHA256(seed, trimmed_sid || 'extensions.settings.<id>' || compact_json(settings))
- Compute devmode_mac and account_devmode_mac over '...developer_mode'||'true'
- Recompute protection.super_mac = HMAC(seed, trimmed_sid || compact_json(protection.macs)) LAST
- On newer builds either delete entire settings_encrypted_hash dict (legacy fallback) or regenerate encrypted authenticators with recovered App-Bound key
- Write prefs while Chromium stopped; relaunch loads extension
- SilentChrome-BOF automates the sequence


## Escalation
- Loaded extension runs with declared permissions: DOM access, request interception/redirect, cookie/storage access, screenshot capture = in-browser code execution + durable persistence
- Native Messaging Host sidecar (connectNative) for OS-level filesystem/process ops, COFF execution (Ditto/Mythic)
- IWA Direct Sockets sidecar for raw outbound TCP / SOCKS proxying off an alternate Windows desktop
- Cookie access: extension asks already-authenticated browser for cookies (bypasses App-Bound Encryption without breaking it)


## Bypasses
- Whitelisted extension hash spoofing: copy an allowed Web Store extension's public key as manifest.key to reproduce its ID -> ID-only ExtensionInstallAllowlist bypassed
- Extension stomping: local unpacked extension sharing an ID with an installed Web Store one takes precedence (verified Chrome/Edge, e.g. Adobe PDF)
- Neutralize GPO via HKCU policy key deletion (requires admin): reg delete HKCU\Software\Policies\Google\Chrome\ExtensionInstall(Allow|Block)list
- Encrypted split-hash fallback: delete whole settings_encrypted_hash dict so Chromium self-heals via legacy HMAC (when kDisallowLegacyPrefMacFallback not set)
- App-Bound key recovery: read decrypted OSCrypt key from live browser process memory (ReadProcessMemory) to regenerate encrypted hashes


## Payloads
```
silentchrome --install-extension --browser chrome --ext-path "C:\Users\Public\ditto\extension" --profile Default
silentchrome --install-native-host --browser chrome --native-host-name com.application --native-host-manifest "...com.application.json"
mac_upper(seed_hex, trimmed_sid, 'extensions.settings.<id>', settings_json).hexdigest().upper()
--load-extension noisy fallback (Chromium>=137 also needs --disable-features=DisableLoadExtensionCommandLineSwitch)
```


## Tools
- pak_util.py (GRIT) to extract resources.pak seed
- SilentChrome-BOF (kingofthenops)
- Ditto Mythic agent (KingOfTheNOPs)
- Python cryptography lib for keygen/ID derivation
- xxd for seed inspection


## Notes
- Post-exploitation same-user primitive only - NOT initial access or privesc; requires ability to stage extension + modify victim profile; Chromium must be stopped during edit
- Edge/Brave may use null/different seed; HMAC structure identical
- Unpacked ID = map of first 16 digest bytes of SHA256(UTF-16LE abs path), nibbles 0-15 -> a-p; packed ID = SHA256(DER SPKI) first 32 hex -> a-p
- Hardening: set ExtensionDeveloperModeSettings=1 (Disallow) -> injected ext fails DISABLE_UNSUPPORTED_DEVELOPER_EXTENSION; avoid ID-only allowlists
- KREMLIN banking malware (Elastic) and SpecterOps 'Attack of the Extensions' document in-the-wild use


## Related
- macos-hardening/.../macos-chromium-injection.md
- windows-hardening/mythic.md
- browser-extension-pentesting-methodology
- browext-permissions-and-host_permissions.md
