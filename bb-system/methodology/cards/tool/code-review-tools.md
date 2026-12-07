# Source Code Review / SAST Tools

`network-services-pentesting/pentesting-web/code-review-tools.md` · **tool** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/code-review-tools.md)

> Toolbox and manual-review gotchas for static analysis across C/C++, Java, .NET, Python, Node/JS, Go, PHP, Rust, Solidity — Semgrep/CodeQL/SonarQube/Snyk usage, agentic SAST pipelines, and JS deobfuscation/source-map recovery workflow.

## Fire when you see (fingerprints)
- Source repo available for white-box review
- Exposed .map files (foo.js.map next to foo.js), sourceMappingURL comments
- Minified/obfuscated JS bundles (webpack chunks, obfuscator.io output)
- Language markers: package.json/yarn.lock, requirements.txt, *.csproj, pom.xml, Cargo.toml, composer.json
- C/C++ use of inet_ntoa(), system()/popen(), CreateProcess*, RtlQueryRegistryValues


## Detection
- Semgrep: semgrep scan --config auto; write targeted taint rules (pattern-sources request.args.get → pattern-sinks os.system) noting CE does not trace across files
- CodeQL: database create --language X --source-root; database analyze with security-extended QL packs → SARIF
- SonarQube in Docker + sonar-scanner; Snyk code test (not snyk test = deps)
- Node deps: npm/yarn/pnpm audit, RetireJS, nodejsscan; Python: Bandit (AST), safety; Go: gosec; Rust: cargo audit; PHP: Psalm/PHPStan; Electron: electronegativity
- JS discovery: Burp find-scripts, waybackurls |grep .js; JS Miner for .map files
- Agentic SAST (VVAH): threat-model → per-lens passes → deterministic gates → adversarial verification → chain/CWE/CVSS/SARIF output as triage candidates


## Exploitation
- C/C++ gotcha: non-reentrant libc return buffers (inet_ntoa static storage) collapse allowlist/equality checks when pointer stored/reused across branches
- C/C++ gotcha: input validated by parser (inet_aton) but original raw string reused in system()/popen() → command injection survives
- Windows driver: user-chosen registry path via IOCTL + RtlQueryRegistryValues RTL_QUERY_REGISTRY_DIRECT steering callbacks/dispatch → DoS or kernel code-exec
- Windows path footguns: unquoted CreateProcess* paths, ANSI/Wide mismatches, WorstFit/Best-Fit ANSI reinterpretation into separators/traversal
- JS deobfuscation: recover source via exposed .map (Maximize), JSnice, wakaru/webcrack/humanify; console.log(packerReturnVariable) + jsconsole + prettier for recursively-packed


## Escalation
- Confirmed SAST taint source→sink → feed command-injection / specific-vuln exploitation
- Recovered source maps → full readable source → secrets/endpoints/logic for further hunting
- Agentic pipeline chains deduped to CWE/CVSS/SARIF → ingest into code-scanning / vuln-mgmt platforms


## Payloads
```
semgrep scan --config flask-shell.yml /path/to/repo (taint request.args.get → os.system)
codeql database create /tmp/db --db-cluster --source-root /repo && codeql database analyze ... --format=sarif-latest
waybackurls <domain> | grep -i "\.js" | sort -u
```


## Tools
- Semgrep (+VSCode ext, taint mode)
- CodeQL CLI (+SARIF viewer, VSCode ext)
- SonarQube + sonar-scanner
- Snyk (code/container/iac), Insider, DeepSource, Naxus AI-Gents
- VVAH (vvaharness doctor/estimate/scan --resume)
- Bandit, safety (Python); gosec (Go); cargo audit (Rust); Psalm, PHPStan (PHP); solium (Solidity)
- nodejsscan, RetireJS, electronegativity; npm/yarn/pnpm audit
- dnSpy, JD-Gui, procyon, javac (Java/.NET decompile)
- Prettier, beautifier.io, JSnice, wakaru, webcrack, humanify, CyberChef, JS Miner, DOM Invader, JSHint


## Notes
- Semgrep Community Edition does NOT trace across files — a clean result does not rule out flows through wrappers in other files
- Treat agentic/AI SAST output as triage candidates needing evidence-based human validation, never confirmed vulns
- Parsing data never makes the original string safe — the recurring review anti-pattern


## Related
- pentesting-web/command-injection.md (Semgrep targeted taint rule, payload behavior)
- AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md
- generic-methodologies-and-resources/rust-basics.md (unsafe code / Miri)

