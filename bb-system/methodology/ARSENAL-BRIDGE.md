# Arsenal bridge — proven primitives ↔ textbook cards

> **Purpose.** This system ships two trigger sources that must fire **together**:
> 1. `TRIGGERS.md` → `cards/{vuln,tech,tool,recon}/` — ~280 HackTricks **textbook** leads (broad, inert, no live history).
> 2. `~/.claude/arsenal/` (global) — ~20 **battle-tested** primitives, each a fingerprint + a *validated* repro ladder + an oracle + a `## Live results` write-back table, proven/refuted across real targets.
>
> The arsenal already auto-loads into every session via the routing table in `~/.claude/CLAUDE.md`, gated to authorized engagements (a `scope.md` in the working dir satisfies the gate — which `hunt <name>` always creates). This file is the missing cross-reference so a `hunt` session uses **both**: textbook breadth *and* proven ladders.

## Precedence (read before generating hypotheses)

1. **On any fingerprint match, check the arsenal first.** A proven primitive is a lead *with a validated ladder attached* — it outranks a textbook card hypothesis for the same class. Fire the arsenal ladder, fall back to the card for breadth.
2. **The arsenal feeds hypotheses, never findings** (arsenal rule 2). An entry becomes a finding only after it is demonstrated **on this target** and passes the 8-gate (`VALIDATORS.md`). Never cite an arsenal entry as evidence; never carry another target's landed severity across.
3. **The Floor outranks the arsenal** (SYSTEM-PROMPT §1). Entries banded `⛔ DESTRUCTIVE — REFERENCE ONLY` are studied, never staged.

## Bridge table — arsenal primitive → the card class(es) it specializes

| Arsenal (`~/.claude/arsenal/techniques/<id>`) | Primitive | Fire alongside these cards |
|---|---|---|
| T-0001 | Read the in-jail manifest, not /etc/passwd | `vuln/file-inclusion`, `vuln/file-upload` |
| T-0002 | Mine the diagnostic bundle for credentials | `recon/github-leaked-secrets`, `vuln/*-information-disclosure` |
| T-0003 | Admin-panel script console is RCE | `vuln/web-api-pentesting`, tech admin-console cards |
| T-0004 | Recover blind output from a readable sink | `vuln/sql-injection` (blind), `vuln/*ssrf`, OOB cards |
| T-0005 | Eval via the Wizaly analytics tag `@js:` op | `vuln/*xss*`, `vuln/csp-bypass-*` |
| T-0006 | Rotation that doesn't revoke old material | `vuln/web-api-pentesting` (API-key/token lifecycle), `vuln/oauth-to-account-takeover` |
| T-0007 | A 5xx that still writes poisons the record | `vuln/business-logic-vulnerabilities`, `vuln/race-condition` |
| T-0008 | List values interpolate raw into TSDB queries | `vuln/sql-injection`, `vuln/nosql*`, injection family |
| T-0009 | Decode-mismatch bypasses CDN edge suffix blocks | `vuln/*-information-disclosure` (source-map/.bak), proxy/CDN cards |
| T-0010 | Validate/test twin skips the ownership check | `vuln/web-api-pentesting`, IDOR/BOLA cards |
| T-0011 | Free-tier gates enforced client-side only | `vuln/business-logic-vulnerabilities` |
| T-0012 | 403/401 request-manipulation bypass catalog | 403/401-bypass cards, `vuln/parameter-pollution` |
| T-0013 | Second-order session-scoped authz-state reuse | IDOR/BOLA cards, 2FA/step-up cards, `vuln/oauth-to-account-takeover` |
| M-0001 | Webhook PUT-time fetch oracle | fetcher/SSRF cards, webhook-security |
| M-0002 | Action-subpath endpoints outside the object queryset | IDOR/BOLA cards, `vuln/web-api-pentesting` |
| M-0003 | Quote-twin endpoints skip booking scoping | IDOR/BOLA cards, `vuln/business-logic-vulnerabilities` |
| M-0004 | Redirect Location leaks handler grammar | `vuln/reflected-file-download`, open-redirect / proxy-WAF cards |
| M-0005 | Webhook carve-outs on Basic-gated hosts | webhook-security, auth-gate cards |
| M-0006 | Basic-gate 401/404 file-existence oracle | `vuln/*-information-disclosure`, recon file-census |
| M-0007 | Async create skips tenant check; readers enforce | IDOR/BOLA cards, `vuln/business-logic-vulnerabilities` |

> The table is a *starting* map, not a fence — a primitive can specialize any card whose fingerprint it matches. Re-derive from `~/.claude/arsenal/INDEX.md` when the arsenal grows.

## Write-back (the one intake path)

- **Target-local result** of firing an arsenal primitive → the engagement's `hunt-memory/` + the path-derived `MEMORY.md`. **Never** write target-local results onto shared `~/bb-system/` cards (they are read-only central reference in the hybrid layout).
- **A confirmed, generalizable new primitive** → promote it into `~/.claude/arsenal/` via the **`writeup-ingest` skill** (the single intake path). Do **not** fork a second arsenal inside `~/bb-system/`.
- The arsenal's own `## Live results` rows and per-target applicability blocks stay inside `~/.claude/arsenal/` — that store is deliberately cross-target; this system references it live and never copies it.
