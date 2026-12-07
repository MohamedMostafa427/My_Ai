# LFI2RCE via Nginx Temp Files

`pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md)

> Turns a PHP LFI into RCE by forcing nginx to buffer an attacker-controlled request body to a disk temp file, then including the still-open descriptor via /proc/<pid>/fd/<fd> after nginx unlinks the filename.

## Fire when you see (fingerprints)
- PHP behind an nginx reverse proxy that buffers request bodies to disk (default client_body_buffer_size ~8KB)
- LFI/file-read sink: include/require/readfile on a user-controlled path (e.g. ?file=, ?action=read|include)
- nginx temp paths present: /var/lib/nginx/body, /var/lib/nginx/fastcgi, /tmp/nginx/client-body
- /proc readable through the LFI (procfs symlink resolution works)
- nginx ingress controllers / service meshes (IngressNightmare CVE-2025-1974 style surface)


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* confirm PHP behind nginx AND an LFI/file-read sink on a user-controlled path (`?file=`, `?action=read|include`) · *expect:* the sink reads a known local file; `Server: nginx` (or ingress-nginx) fronting PHP · *→* pass: P1 · fail: no file-read sink or no nginx, class not present, stop.
- [P0.2] controlled target, low volume; proxy on; baseline the sink against a known file.

**P1 · Surface mapping**
- [P1.1] the `include`/`require`/`readfile` sink on the user path (one line per sink; note which verb — `readfile` = read-only, `include` = exec).
- [P1.2] buffering + temp paths: check configs/headers for `proxy_request_buffering off`, high `client_body_buffer_size`, or `proxy_max_temp_file_size 0` (any one = much harder); note default temp paths `/var/lib/nginx/body`, `/var/lib/nginx/fastcgi`, `/tmp/nginx/client-body`.

**P2 · Detection probes**
- [P2.1] *do:* read `/proc` via the sink — `?file=/proc/self/cmdline`, then walk low `/proc/<pid>/cmdline` · *expect:* procfs content returned, and `nginx: worker process` on a worker PID = `/proc` readable + procfs symlink resolution works · *→* pass: P2.2 · fail: no procfs read, technique dead.
- [P2.2] *do:* send ONE POST/PUT body >8KB and scan `/proc/<nginx_pid>/fd/` · *expect:* a descriptor whose `readlink` contains `client-body`/`nginx` = buffering ON and the body spilled to disk · *→* pass: P3 · fail: buffering off (see P1.2 configs), much harder.

**P3 · Confirmation**
- [P3.1] *do:* send ONE large body with overclaimed `Content-Length`, withhold the final chunk to pin the temp file (~60s); enumerate worker PIDs and brute fd 10–45 (see Tools scanner / Payloads), then point the sink at the matching `/proc/<pid>/fd/<fd>` · *expect:* the sink returns your buffered body content = the unlinked-fd read/include is proven · floor: ONE hanging upload, not a worker flood · *→* pass: P4.

**P4 · Exploitation ladder**
- [P4.1] read rung: `readfile()` the fd to exfiltrate the buffered bytes (the benign marker you sent) · *expect:* your marker returned = file-read of the unlinked temp demonstrated · floor: your own benign body only · *→* P4.2.
- [P4.2] RCE rung: make the buffered body a benign-nonce PHP payload and `include` (not `readfile`) the fd · *expect:* the nonce executes = RCE as the php/nginx user even though the name was unlinked · floor: benign nonce, one shot, operator-fires, no destructive command · *→* P5.

**P5 · Escalation & chaining**
- [P5.1] realpath-bypass pivot: if `realpath()` normalization blocks the direct fd path, use the traversal chain `/proc/<pidA>/cwd/proc/<pidB>/root/proc/<pidC>/fd/<fd>` (see Bypasses); pivot condition = direct path normalized away.
- [P5.2] ingress-nginx variant (CVE-2025-1974 IngressNightmare): if config injection into the generated nginx config is reachable, inject `ssl_engine /proc/<pid>/fd/<fd>;` to load a buffered `.so` → RCE in the ingress pod → K8s secrets (ref Related: CVE-2025-1974); pivot condition = ingress-nginx + template injection · floor: one-record secret proof then stop.

**P6 · Validation (8-gate) & evidence**
- [P6.1] capture: `/proc` readability proof; the fd `readlink` showing `client-body`; baseline (no temp file) vs pinned-temp-file include; the included-fd response (benign bytes / nonce); raw req/resp + HAR + screenshot; run the 8-gate; severity = read vs RCE actually demonstrated on this target, not imagined.

**P7 · Write-back**
- record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory; buffering-off (`proxy_request_buffering off` / `proxy_max_temp_file_size 0`) is a first-class blocked-by-control refutation.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** the sink pointed at `/proc/<nginx_pid>/fd/<fd>` returns the exact benign bytes you buffered — read rung: `readfile()` echoes your unique body marker; exec rung: an `include`/`require` of that fd runs a benign PHP nonce you buffered — proving the *unlinked* temp descriptor was executed, not merely that the path resolves.
- **Success shapes:** read rung = your unique buffered marker returned verbatim; exec rung = benign nonce executes → Linux `uid=`/`gid=` from `id`, or a unique sentinel echo; blind include → unique-token OOB (DNS/HTTP) callback from the php/nginx egress IP. A `realpath()`-normalised direct path that still resolves through the `/proc/<pidA>/cwd/proc/<pidB>/root/proc/<pidC>/fd/<fd>` chain is a hit, not a negative. ingress-nginx (CVE-2025-1974) variant = the buffered `.so` loads via `ssl_engine /proc/<pid>/fd/<fd>;` → constructor side-effect / OOB from the ingress pod.
- **Benign proof (floor):** ONE hanging upload carrying your own benign body (Content-Length overclaim, final chunk withheld ~60s); `readfile` the fd for the marker or `include` a one-shot benign nonce; stop at the marker / `uid=`; no worker flood, no destructive command; ingress variant → one K8s-secret existence proof then stop; operator-fires.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: Critical — server code execution as the php/nginx user via `include` of the buffered descriptor (ingress-nginx → pod RCE → Kubernetes secrets); the read-only rung (`readfile` the fd) tops out at High (local-file/source disclosure).
- **Fallback:** clean deterministic oracle (benign nonce executes / `uid=` / unique-token OOB callback).

**Dedup:** per-input · key = host + route-template of the `include`/`require`/`readfile` sink + the `?file=`/`?action=` param that reaches `/proc/<pid>/fd/<fd>` (each sink is its own fix) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Confirm LFI can read /proc: fetch /proc/self/cmdline or /proc/<pid>/cmdline through the parameter
- Check whether body buffering is on: look for proxy_request_buffering off, high client_body_buffer_size, or proxy_max_temp_file_size 0 in configs/headers — buffering ON means exploitable
- Send a >8KB POST/PUT body and look for a temp file descriptor under /proc/<nginx_pid>/fd/


## Exploitation
- 1) Enumerate nginx worker PIDs via /proc/<pid>/cmdline until you see 'nginx: worker process' (few workers, scan low PID space)
- 2) Send a large POST/PUT body (>buffer threshold) so nginx spills it to /var/lib/nginx/body/XXXXXXXX; keep the stream hanging so the descriptor stays open after the name is unlinked
- 3) Map descriptors by brute-forcing fd 10-45 (nginx reuses that range) at /proc/<pid>/fd/<fd>
- 4) include/require the fd path to execute the buffered PHP payload (or readfile() to just exfiltrate)


## Escalation
- include of buffered body == RCE as the PHP/nginx user even though the file was unlinked
- IngressNightmare variant: inject ssl_engine /proc/<pid>/fd/<fd>; into generated nginx config to load a buffered malicious .so -> RCE in the ingress pod -> Kubernetes secrets


## Bypasses
- Unlinked-filename race defeated by keeping the fd open via a hanging/incomplete upload (lie in Content-Length, never send the last chunk; temp file pinned ~60s)
- Bypass realpath() normalization with traversal chains like /proc/<pidA>/cwd/proc/<pidB>/root/proc/<pidC>/fd/<fd>
- Works even when the backend never reads the whole body (keep-alive the upload thread)


## Payloads
```
?file=/proc/<pid>/fd/<fd>
<?php $action=$_GET['action']??'read'; $path=$_GET['file']??'index.php'; $action==='read'?readfile($path):include $path; ?>
ssl_engine /proc/<pid>/fd/<fd>;  (ingress-nginx config injection)
Content-Length overclaim + withheld final chunk to pin the temp file
```


## Tools
- Custom Python procfs scanner (os.readlink over /proc/<pid>/fd ranges, matching 'client-body'/'nginx')
- bierbaumer PHP-LFI-with-nginx-assistance lab


## Notes
- Classic technique: PHP LFI with nginx assistance (bierbaumer)
- Modern evolution: CVE-2025-1974 IngressNightmare (unauth RCE in ingress-nginx)
- Primitive generalizes: any way to drop bytes into nginx buffers + any file-read primitive to walk /proc


## Related
- file-inclusion (LFI) parent
- CVE-2025-1974 IngressNightmare (Wiz)
- LFI2RCE via PHP sessions / phpinfo / other temp-file variants
