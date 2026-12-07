# ImageMagick Security

`network-services-pentesting/pentesting-web/imagemagick-security.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/imagemagick-security.md)

> ImageMagick behind upload/thumbnail/conversion pipelines can be driven from a single crafted SVG/PNG/PDF to arbitrary file read, arbitrary file write and RCE by abusing weak policy.xml, MVG/MSL coders and the Ghostscript delegate.

## Fire when you see (fingerprints)
- Image upload / avatar / thumbnail / document-conversion / CI-CD pipeline accepting user images
- Backend calls magick / convert / mogrify / identify or a language binding
- Accepts SVG, EPS, PS, PDF, MSL, or MSVG inputs
- ImageMagick version strings (e.g. 7.1.0-49, 7.1.1-35) / AppImage builds
- Ghostscript delegate present (gs in delegates.xml)
- policy.xml present but denylist-style or missing coder restrictions
- Processed/resized copy of an uploaded image is downloadable


## Test Plan
> Senior-tester execution order for ImageMagick coder/delegate abuse. Each case — *trigger* · *do* · *expect* · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* find an upload/avatar/thumbnail/conversion surface that returns a processed/resized copy, and confirm ImageMagick is in the pipeline (EXIF `Software`/`ImageMagick` tag or `identify`-style banner in the processed output, IM error strings, or re-encode behavior) · *expect:* processed copy is retrievable AND IM evidence present · *→* pass: P1 · fail: no IM or no readback → black-box file-read oracle gone, downgrade to blind-only or stop.
- [P0.2] controlled account; proxy on; baseline a clean upload→download cycle and note exactly where processed output is retrievable (the file-read oracle).

**P1 · Surface mapping**
- [P1.1] enumerate every image sink — avatar, review/screenshot image, profile banner, document/image conversion, thumbnail/preview, and archive-import/media workers (ref Notes: BLASTPASS-style `.pkpass`/ZIP wrappers reach decoders indirectly).
- [P1.2] per sink: which inputs are accepted (SVG/EPS/PS/PDF/MSL/MSVG vs raster-only) and whether the processed copy is downloadable (readback = the file-read oracle).
- [P1.3] fingerprint IM build/version, whether the Ghostscript delegate is reachable (does a benign PDF/EPS rasterize?), and `policy.xml` posture (does a PS-denied input still process via the PDF route?).

**P2 · Detection probes**
- [P2.1] *trigger:* sink with downloadable processed copy · *do:* upload a pngcrush-crafted PNG whose `tEXt` `profile` keyword points at a benign path (`/etc/hostname`) — use the pngcrush payload in Payloads — then `identify -verbose`/`exiv2` the processed copy · *expect:* a `Raw profile type` hex blob decoding to the file (CVE-2022-44268) · *→* pass: P3 · fail: no raw profile → per Notes absence does NOT rule out; try another path / metadata-kept variant, else next probe.
- [P2.2] *do:* upload SVG with an injected MVG `image Over` primitive referencing an internal coder (`data:`/`msl:`) — the polyline CR-injection payload in Payloads · *expect:* conversion honors the injected MVG line (output changes / error names MVG/MSL) · *→* pass: P3 · fail: librsvg-only or coder denied → next.
- [P2.3] *do:* submit a `.pdf`-suffixed file whose body is non-`%PDF-` PostScript, and/or an SVG embedding `data:image/x-eps;base64,...` (ref Payloads) · *expect:* Ghostscript interprets it — the PDF coder forwards even when the PS/EPS coder is denied · *→* pass: P3 · fail: delegate disabled → GS chain dead.
- [P2.4] *do:* probe the MSL read primitive via `<read filename="label:@/etc/hostname"/>` (ref Payloads) · *expect:* file rendered into the output image · *→* pass: P4 (file-read).

**P3 · Confirmation**
- [P3.1] *do:* deterministic file-read confirm — baseline = `tEXt profile` → a nonexistent path (expect empty/absent profile); changed = identical upload pointing at a real benign file · *expect:* only the real-file variant returns a decodable hex blob matching that file's known bytes · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] *do:* arbitrary file read — pull ONE benign file (`/etc/hostname` or a planted marker); if a sensitive file (`/etc/passwd`, app config/secret) is reachable, pull ONE line as proof · floor: stop-on-secret, one-record proof, do not exfil secret troves.
- [P4.2] *do:* arbitrary file write — MSL `<read xc:red><write png:/path>` (ref Payloads) drops ONE harmless marker file to a writable non-destructive path · *expect:* the marker appears/served · floor: never overwrite `authorized_keys`/cron/shell-init on a live host — proof file only.
- [P4.3] *do (ceiling, GATED):* RCE — chain file-write into web root, or ImageTragick/CVE-2020-29599 delegate command injection, to run `id`/a DNS callback · floor: explicit operator approval required, benign command/callback only, capture then STOP.
- note DoS CVE-2022-44267 (`profile` value `-` → stdin hang): floor — this is a DoS; test only the MISSING guard at low volume on a controlled target and STOP at the trend, never hang a live worker.

**P5 · Escalation & chaining**
- [P5.1] *do:* file-write → RCE/persistence — demonstrate only to a benign marker in web root / proof file (webshell / cron / `authorized_keys` are the real ceiling, approval-gated) · pivot: a writable path that is also executed or web-served.
- [P5.2] chain to Related — `pentesting-web/file-upload/` bypass to reach the coder, and `race-condition.md` validate-then-reopen MSVG TOCTOU (ref Bypasses) as the pivot that defeats byte-validation; sibling `formula-csv-doc-latex-ghostscript-injection.md`.
- [P5.3] AppImage CVE-2024-41817 local privesc (empty `LD_LIBRARY_PATH`/`MAGICK_CONFIGURE_PATH` loads libs/config from attacker-writable CWD) — reference-only unless you have local exec on an AppImage build; pivot: scheduled `mogrify`/`convert` over an attacker-writable CWD.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: baseline upload + crafted upload + the single changed variable (tEXt path / injected primitive) + before/after processed output + raw req/resp + `identify`/`exiv2` output showing the hex blob + screenshot/HAR; run the 8-gate; severity = demonstrated ceiling (file-read Med–High, write High, RCE Critical — only if actually demonstrated under approval).

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control (e.g., allowlist policy + upper-cased coders + GS delegate disabled = blocked) + evidence ref to this card's `## Live results` and engagement memory (refutations are first-class).


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the crafted upload and observes a benign operator-controlled signal in the processed/downloadable output — never a secret trove: (file-read) a benign sentinel file (`/etc/hostname` or a planted marker) returned VERBATIM in the processed image's "Raw profile type" hex blob (`identify -verbose`/`exiv2`), decoding to that file's KNOWN bytes, while the nonexistent-path baseline returns an empty/absent profile — consistency across a second benign path = real, not a metadata artifact; (file-write) a single harmless marker file appears/served at a non-destructive writable path; (RCE ceiling, approval-gated) a unique-token OOB callback OR a benign read-only command marker.
- **Success shapes:** CVE-2022-44268 PNG `tEXt` `profile`→raw-profile file read · MSL `label:@/path` rendering the file into the output image · SVG→MVG `image Over`→`msl:`/`data:image/x-eps` Ghostscript-delegate path (reachable via the PDF coder even when PS/EPS is denied) · MSVG validate-then-reopen TOCTOU (atomic-renamed `.msvg` forces the internal MSVG parser, not librsvg) file read/write · MSL `<write png:/path>` benign marker drop · CVE-2020-29599 delegate `-authenticate` / ImageTragick metacharacter injection → OOB token or per-OS output (Linux `uid=`/`gid=`; Windows `NT AUTHORITY`). An ABSENT raw profile is NOT a negative (different path / no file access / metadata stripped — try another path or a metadata-kept variant).
- **Benign proof (floor):** ONE benign non-secret file (`/etc/hostname` or a planted sentinel); if a sensitive file is reachable, pull ONE line as proof then STOP (stop-on-secret); file-write drops ONE harmless marker to a non-destructive path (never overwrite `authorized_keys`/cron/shell-init); the RCE rung only under explicit operator approval, benign command / OOB callback only, capture then STOP; CVE-2022-44267 DoS (`profile` value `-`→stdin hang) tested only as the MISSING guard at low volume, STOP at the trend — never hang a live worker.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: arbitrary file read = Medium–High (by what the ImageMagick process can reach); arbitrary file write to a writable path = High; file-write into web root/cron/`authorized_keys` or delegate command injection → RCE = Critical ONLY if actually demonstrated under approval (else the RCE rung is a precondition-gated hypothesis, not a band). Precondition = IM in the pipeline + a downloadable processed copy (the file-read oracle) + a reachable coder/GS-delegate + weak `policy.xml`; a version/fingerprint match alone is `unreached` — all recorded separately.
- **Fallback:** clean deterministic oracle (benign sentinel file returned verbatim / marker file written / OOB token or `uid=` on the RCE rung) — no judge needed.

**Dedup:** per-input · key = {image-sink route-template (avatar / thumbnail / conversion / import-worker) × the reached primitive (profile-file-read / MSL-write / GS-delegate-RCE / MSVG-TOCTOU)} — each sink reaching a coder/delegate is its own fix (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- magick -list policy ; identify -list format | grep -E 'SVG|MSL|PS|EPS|PDF' ; convert -list delegate | grep -iE 'gs|ghostscript' ; find / -iname policy.xml
- Black-box CVE-2022-44268: upload pngcrush-crafted PNG with tEXt profile pointing at a file, download processed copy, identify -verbose for a 'Raw profile type' hex blob
- Confirm active policy.xml, mime.xml, delegate.xml on the target build — a PS deny rule alone is insufficient if the PDF coder + delegate remain reachable
- For AppImage CVE-2024-41817, inspect packaging/AppRun search paths and privileged execution without invoking magick from an untrusted CWD
- **Pseudo-protocol differential matrix** — fingerprint the live coder set + policy *by elimination*: submit each of `label:`, `xc:`, `vid:`, `text:`, `caption:`, `pango:`, `msl:`, `mvg:`, `ephemeral:` and diff which render vs error — each that works maps one live coder, each that fails rules one out. Then ask **"what happens to the bytes after they're parsed?"**: a reachable coder reached through a fetch/SSRF carrier (or a direct-upload twin) is the RCE path even when XXE/external-DTD probes produce nothing


## Exploitation
- SVG -> MVG line injection: XML-encoded CR (
) in <polyline points="..."> becomes a new MVG line
- MVG 'image Over X,Y W,H URL' primitive loads internal coders/handlers (data:, msl:) not just HTTP
- msl: execution: run Magick Scripting Language from disk → arbitrary file write (<read>/<write> filenames)
- Ghostscript delegate as file dropper (even for SVG, via embedded data:image/x-eps;base64,...): .tempfile + writestring + renamefile under SAFER to drop /tmp/payload.msl, then load msl:/tmp/payload.msl
- PNG tEXt chunk with keyword 'profile' treated as a filename → file content attached as raw profile, kept in output → arbitrary file read (CVE-2022-44268)
- PDF filename routing: a .pdf suffix selects the PDF coder whose Ghostscript delegate interprets PostScript not starting with %PDF- even if PS coder is denied
- MSL label:@ read: <read filename="label:@/etc/passwd"/> renders a file into an output image
- CVE-2020-29599: SVG/MSL reaching PDF delegate supplies unsafe -authenticate value → shell command injection
- Classic ImageTragick delegate shell-metacharacter injection


## Escalation
- Arbitrary file write into web root / cron path / shell init / authorized_keys → RCE or persistence
- Arbitrary file read of /etc/passwd, config/secret files with ImageMagick process permissions
- Local privilege escalation via AppImage empty LD_LIBRARY_PATH/MAGICK_CONFIGURE_PATH entry loading libs/config from attacker-writable CWD (CVE-2024-41817)
- DoS: profile value '-' makes ImageMagick read from stdin and hang (CVE-2022-44267)
- Scheduled mogrify/convert over a lower-privileged writable upload dir runs attacker files under the helper's identity


## Bypasses
- PS/EPS deny rule bypassed because reachable PDF coder forwards to Ghostscript delegate
- Coder policy patterns are case-sensitive — lowercase coder names leave permissions unintentionally open
- Denylist policies bypassed by new coder/payload variants — allowlist needed
- Validate-then-reopen TOCTOU: validate bytes, then atomic-rename replacement .msvg forces internal MSVG parser (not librsvg) before reopen-by-pathname
- JXL-like signature with 0x25 (%) size byte makes codestream lines PostScript comments, satisfying image-type checks while .pdf routes to Ghostscript


## Payloads
```
<polyline points="0,0 50,50
image Over 0,0 1,1 'msl:/tmp/payload.msl'
100,0"/>
image Over X,Y W,H 'URL'
<image><read filename="xc:red[10x10]"/><write filename="png:/var/www/html/poc.png"/></image>
<image><read filename="label:@/etc/passwd"/><write filename="/tmp/output.png"/></image>
data:image/x-eps;base64,...  (embedded EPS loaded via injected MVG)
pngcrush -text a "profile" "/etc/hosts" input.png  then  convert pngout.png processed.png  then  identify -verbose processed.png
Hardening: <policy domain="coder" rights="none" pattern="{SVG,EPS,PS,MSL}" />
```


## Tools
- magick / convert / mogrify / identify (-list policy, -verbose)
- pngcrush (-text a "profile" "/etc/hosts" input.png)
- exiv2 (-pS to list tEXt chunk)
- ImageMagick Security Policy Evaluator (doyensec hosted tool)
- ImagePanick PoC / Docker lab (e1abrador)
- CVE-2022-44268 PoC (duc-nt)
- Sandboxes: nsjail, firejail, container, librsvg


## Notes
- An absent raw profile in the processed image does NOT rule out CVE-2022-44268 (different path / no file access / metadata stripped).
- Do not invoke magick merely to check its version from an untrusted CWD — execution is the dangerous step (AppImage CVE).
- The MSVG race is a post-validation file-read/write primitive, not a Ghostscript sandbox escape; it needs the app to reopen the same attacker-influenced pathname.
- Prefer allowlist policy, upper-cased coder names, disabled Ghostscript delegate, dedicated librsvg, and sandboxed conversion.


## Related
- formula-csv-doc-latex-ghostscript-injection.md
- pentesting-web/file-upload/
- pentesting-web/race-condition.md
- CVE-2024-41817
- CVE-2020-29599
- CVE-2022-44268
- CVE-2022-44267

