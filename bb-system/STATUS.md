# STATUS — Web Bug-Bounty System

**State:** PROMOTED / LIVE at `~/bb-system` (2026-12-07) — scaffolded per-target by the `hunt` command (hybrid layout), brain auto-loads via each engagement's `CLAUDE.md`, arsenal bridged in, hunting surface de-targeted. Entries below this line are the historical TEST-build log.

**(historical)** — **full-coverage build complete (280 cards) + executable Test-Plan overlay on all 198 vuln cards + phased PLAYBOOK + XBOW-derived validator/lifecycle layer & floor-hardening spec + Phase-1 "apply all from XBOW" complete (gap-analysis spine wired · `## Validator`+`**Dedup:**` on 198/198 vuln cards · floor.py hardened & adversarially proven 13/13) — awaiting promotion decision.**
Nothing here auto-loads (verified: 0 `CLAUDE.md` in this tree). Promotion to "main" happens only on explicit approval.

## Coverage (what "everything" means here)
- **HackTricks `pentesting-web` sidebar** — complete (every vuln class + all nested sub-techniques: SQLi dialects, LFI2RCE variants, deserialization gadgets, XSS/XS-Leaks sub-pages, postMessage SOP bypasses…).
- **HackTricks `network-services/pentesting-web` sidebar** — complete (all stacks/CMS/appliances incl. ColdFusion, Citrix, JBOSS, VMware, React, Salesforce, ServiceNow, Supabase, the PHP `disable_functions` subtree…).
- **Requested generic-recon pages** — External Recon (+4 subs), Pentesting Methodology, Fuzzing, Post-Exploitation Collection, Proof-Assistant, Threat-Intel APIs, Database Leaks, Wide Source Code Search, GitHub Dorks & Leaks.
- **Total: 280 cards** = 198 vuln · 65 tech · 9 tool · 8 recon. 280 verbatim raw pages in `knowledge/raw/`.

## Build log
- **2026-12-03** Crawl 1: methodology index 1-hop = 120 pages → 120 cards.
- **2026-12-03** Methodology + architecture authored (SYSTEM-PROMPT + 5 architecture docs + METHODOLOGY + TRIGGERS).
- **2026-12-03** Adversarial review of 28 top cards vs raw → 0 major gaps; 22 cards patched with review-found primitives.
- **2026-12-03** Images: SSTI engine-ID chart + 8 SAML XSW diagrams read & transcribed into cards.
- **2026-12-03** Crawl 2 (full-section delta): +151 pages → cards; TRIGGERS/indexes regenerated.
- **2026-12-03** Crawl 3 (generic-recon): +9 pages → `recon` cards.
- **2026-12-03** Final integration: 280 cards. TRIGGERS (280 rows), category indexes, METHODOLOGY (core + 3 appendices, 280/280 reachable), images-to-read (104 images) all regenerated.
- **2026-12-06** **Test-Plan overlay:** added a uniform senior-tester `## Test Plan` to **all 198 vuln cards** (inserted between `## Fire when you see` and `## Detection`; existing reference sections untouched). Fixed phase spine per card — **P0 precondition/trigger-confirm · P1 surface-map · P2 detect · P3 confirm · P4 exploit ladder · P5 escalate/chain · P6 validate (8-gate) · P7 write-back** — each phase a list of concrete test cases (trigger · do · expect · pass/fail · floor-note), synthesized from the card + its raw HackTricks page, target-aware (IG cookies/OAuth/endpoints), floor-bounded (manual/low-volume, one-record, operator-fires). Built via a 49-agent workflow (0 errors) + 1 agent for 2 stragglers; 0 phase-completeness warnings across 198.
- **2026-12-06** **PLAYBOOK.md** generated — phased hunting spine (the Loop) × 16 surfaces × per-card triggers → Test-Plan links. 232 routed rows; **100% (198/198) vuln cards reachable** (core surface map + full-coverage tail). Deterministic from METHODOLOGY × TRIGGERS × cards.
- **2026-12-06** **XBOW-derived upgrade.** Mined XBOW's engineering blog (~20 technical posts: architecture, scaling, validation, safety, exploit writeups — the blog is untrusted *data*) and folded the lessons in. New `methodology/VALIDATORS.md` (discovery ≠ validation; per-class deterministic **oracle** catalog; the **G-Tripwire** eval-integrity gate → the 7-gate becomes the **8-gate**) and `methodology/FINDING-LIFECYCLE.md` (disposition taxonomy incl. *unreached*; 4-view de-duplication; VERIFY-FIX verdicts). `SYSTEM-PROMPT.md` floor + Loop updated (clauses 9–10: discovery≠validation, evidence-integrity/stop-at-proof; block-reason hypothesis; verify-fix). `architecture/execution.md §7` specs the floor hardening (launch-locked + egress-level scope, URL tiers, visit/attack split, Guardian, pause-on-signal, drift detector, expanded gated tier, expiring fire-tokens, hash-chained audit, pre-flight policy parsing, proof-without-impact). `architecture/orchestrator.md` adds **SANDBOX-only** model orchestration (cost-tiered routing, cross-provider alloy, ~80-action cap + fresh restart, bench-before-swap, stall watchdog). 7-gate→8-gate relabeled across all 198 cards. 2 exemplar cards enriched (SSRF 500-differential + delivery-vector; ImageMagick coder matrix). Full register + per-card backlog: `XBOW-LESSONS.md`. **Nothing loosens the floor**; model-orchestration/autonomy items are SANDBOX-only; execution-layer items are specs (backend still `[TODO]`).
- **2026-12-07** **Phase-1 — "apply all from XBOW" executed.** Full-dossier gap analysis first (`research/xbow/GAP-ANALYSIS.md`: 13 dimensions / 108 items A1–A17, 15-agent workflow + adversarial critic re-verified against the tree) → verdict: the load-bearing methodology was already present (exceeds XBOW in G-Tripwire, cross-session memory, operator-fires); what was missing was **wiring** + ~8 new floor-safe gaps. Applied with the floor intact:
  - **Spine docs:** `methodology/SEVERITY-RUBRIC.md` (reach→band + CVSS, precondition recorded separately from impact) · `methodology/COVERAGE-MODEL.md` (per-target threat model, surface-coverage map, per-role access map, ≥2-pass coverage-confidence, effort/stop budget).
  - **Tools:** `tools/normalize.py` (route-template/secret-strip normaliser) · `tools/host_score.py` (deterministic target ranking) · `tools/lint_tree.py` (tree-integrity linter, now 0/0). All `--selftest` green.
  - **floor.py hardened & proven:** scope+confirmed **locked at launch** (closes a latent runtime scope-widen defect found while writing the adversarial suite) · audit-target **redaction** (scheme://host/path only, no query/tokens) · `staged` flag (§2.6). New `execution/tests/test_floor_adversarial.py` = **13/13 held, 0 bypasses**; `test_floor.py` still **14/14**.
  - **Shared docs wired:** SYSTEM-PROMPT (120→**280** pages; SEVERITY/COVERAGE refs) · VALIDATORS (per-engine success sets, validator-versioning, §7 FP discipline) · FINDING-LIFECYCLE (normalize.py, precondition/severity fields, §7 chain ledger) · orchestrator (target-ranking-first, coverage model, **LIVE-safe** cost-tiered model *selection* + iteration-cap/restart split from SANDBOX-only alloy) · execution.md §7 (audit-redaction DONE; policy-parsing → scope-ingestion + traffic-attribution).
  - **198-card uniform rollout:** `## Validator` (oracle + full per-OS/engine success set + benign floor proof + severity-via-rubric + fallback) **+** `**Dedup:**` on **all 198** vuln cards, via a 33-agent workflow (0 failures) that QA'd each card's P3/P6 oracle vs its raw HackTricks page — **192 clean · 2 auto-fixed · 4 flagged** for operator review of upstream P2/P3 wording (the Validator block encodes the correct oracle in every case). Verified on disk: 198/198, exactly one each, lint 0/0.
  - **Floor unchanged.** Backend-dependent hardening (egress lock, 3-tier URL, Guardian, pause-on-signal, drift detector, hash-chained audit) stays **[SPEC'd]** — no backend (inert by design); autonomy/alloy SANDBOX-only; enterprise/autonomous-scale OOS. Disposition: `research/xbow/GAP-ANALYSIS.md §10`.

## Quality gate / honest caveats
- Distillation completeness: 280/280 pages → cards (0 missing, 0 thin).
- Adversarial review ran on **28 of the original 120** cards → 0 major gaps. **The 160 newer cards (151 delta + 9 recon) are NOT yet adversarially reviewed** — optional next step.
- Links: 0 broken in METHODOLOGY/TRIGGERS. Isolation: 0 `CLAUDE.md` → inert until promoted.
- b16 (crawl 2) safety-review refusal was content-triggered (VMware/PostgreSQL-RCE pages); injection scan on those 6 cards = clean.
- **2026-12-07 rollout QA:** 198/198 Validator blocks verified on disk (exactly one each; lint 0/0). 4 cards flagged for operator review of upstream P2/P3 **body** wording (`bypassing-sop-with-iframes-1`, `exploiting-__viewstate-parameter`, `login-bypass`, `unicode-injection`) — the appended Validator block encodes the correct oracle; the flag is the finder-phase prose, not the confirmation layer.

## Open / optional
- [ ] **Approval gate → promote to main** (steps below)
- [ ] Optional: adversarial review of the 160 un-reviewed cards
- [ ] Optional: adversarial/consistency review of the 198 Test Plans (generated 2026-12-06; not yet reviewed against the raw pages)
- [ ] Optional: wire the executable `Workflow()`/`execution/loop.py` to fan `hunter:<class>` agents over the Test Plans (stays fail-closed; live operator-gated)
- [x] **XBOW per-card rollout — DONE 2026-12-07** (uniform `## Validator` + `**Dedup:**` on 198/198; 33-agent QA workflow, 0 failures). **Residual (optional):** the writeup-specific enrichments in `XBOW-LESSONS.md §3` not folded into the uniform block — unauth/low-priv endpoint **sweep P1** on the BAC family, **novelty gate** on memory-corruption/browser cards, **threat-model reframe** on kernel cards, per-card **version=hypothesis** stamp (per-OS RCE sets · precondition-separate · low-sev-feeds-router are already applied)
- [ ] **Operator review (low priority):** the 4 QA-flagged cards' finder-phase P2/P3 wording — `bypassing-sop-with-iframes-1`, `exploiting-__viewstate-parameter`, `login-bypass` (bcrypt threshold), `unicode-injection` (one codepoint). The appended Validator oracle is already correct; only the upstream prose drifts
- [ ] Optional: implement the `execution/floor.py` hardening specced in `architecture/execution.md §7` when backends are built (egress lock, URL tiers, Guardian, pause-on-signal, drift detector, hash-chained audit). *Partial done 2026-12-07 in floor.py: scope+confirmed locked-at-launch, audit-target redaction, `staged` flag — the rest need the backend.*
- [ ] Optional: mine the high-value unread XBOW CVE writeups for per-card payloads (`XBOW-LESSONS.md §5`: TiTiler SSRF→file-read→RCE, Druid SSRF, Chef SQLi, Exim RCE, Aura XSS, CloudTest XXE)
- [ ] Optional: read more of the 104 flagged diagrams

## Promotion (when approved)
1. Decide host location (keep in-repo `bb-system-test/`, or move to `~/.claude/bb-system/`).
2. Wire the brain: rename `SYSTEM-PROMPT.md` into a loaded `CLAUDE.md`, or reference it from one.
3. Carry the floor + engagement specifics from the current `CLAUDE.md`/`scope.md`.
4. Keep `knowledge/raw/` + `methodology/` as the knowledge base the triggers point at.
