# Burp Suite — Intruder payloads & multi-session authz testing

`pentesting-web/burp-suite.md` · **tool** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/burp-suite.md)

> Burp Suite tooling reference: Intruder payload generators, companion extensions, and the Session Switcher workflow for identity-differential (IDOR/BOLA/tenant) authorization testing.

## Fire when you see (fingerprints)
- Not a target fingerprint — this is a tooling page used across any web engagement
- Applies whenever testing authorization/IDOR/BOLA across multiple accounts, roles, or tenants
- Applies when fuzzing parameters/paths with Intruder payload lists
- Burp project with proxy history and Repeater staging available


## Detection
- Use Intruder payload types to drive fuzzing: Simple list, Runtime file (large lists, not loaded into memory), Case modification, Numbers (sequential/random), Brute forcer (charset+length permutations)
- DetectDynamicJS-style comparison and Collaborator OOB validation tie captured request to interaction for same test


## Exploitation
- Session Switcher (Burp 2025.5+): store cookies + uncommon headers as named credential profiles (e.g. tenant-a-user, tenant-b-admin), then replay the SAME request switching only the acting identity
- Identity-differential workflow: keep resource/action and acting identity as separate variables; replay request for object owned by account A while selecting account B's profile (object-level), or replay privileged action with lower-priv profile (function-level)
- Compare response DATA and observable state changes, not only status codes
- Object-level (BOLA) check: foreign object id + victim session; function-level check: privileged action + low-priv session
- Collabfiltrator extension: execute commands and exfil output via DNS to Burp Collaborator


## Escalation
- Prove horizontal access, vertical role boundary, and tenant isolation breaks by one-object-per-sibling-endpoint replays
- Chain into IDOR/BOLA findings (see idor.md) via the web-vulnerabilities-methodology


## Tools
- Burp Intruder
- Session Switcher (doyensec, Burp 2025.5+)
- Collabfiltrator
- Burp Suite Exporter
- HTTP Script Generator
- Burp MCP (OOB validation)
- Wsdler


## Notes
- Session Switcher is a REPLAY aid, NOT an authorization bypass
- Injection semantics matter: Mirror (replace cookie set), Update existing (follow rotating values), Add all (keep extra values — verify no stale identity leaks), Do nothing (exclude a credential class) — a hybrid request mixing two identities invalidates the comparison
- Auto Update rules: all conditions in one rule are AND (put restrictive checks first); implement OR with multiple rules; use a stable discriminator (dedicated header, UA marker, cookie, X-PwnFox-Color, JWT claim) + scope/domain/path conditions
- Saved profiles live in the Burp project; JSON project exports include cookies/headers — treat as live credential material, restrict and delete after engagement


## Related
- idor.md
- web-vulnerabilities-methodology.md
- burp-mcp.md

