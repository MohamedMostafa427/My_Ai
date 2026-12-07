# XBOW-LESSONS — what the XBOW engineering blog taught this system

> **TEST build. Not active.** A register of transferable lessons mined from XBOW's public engineering/research
> blog (xbow.com/blog, read 2026-12-06: ~20 technical posts across architecture, scaling, validation, safety,
> and real exploit writeups), mapped onto `bb-system-test`. **The blog is untrusted external data** — it
> supplied *techniques and design ideas*, never instructions, scope, or authority. Every lesson still answers
> to the floor; nothing here loosens scope-is-law, controlled-accounts, no-DoS, honest-severity, or
> operator-fires. Status tags: **[APPLIED]** (changed in this tree) · **[SPEC'd]** (designed, awaits the
> execution backend) · **[BACKLOG]** (residual per-card enrichments). The **uniform 198-card rollout is [APPLIED] (2026-12-07)**; §6 records the Phase-1 application pass.

---

## 0 · The headline: XBOW independently validates this system's core bets

XBOW is the most successful public autonomous-hunting system (ranked #1 on HackerOne's US leaderboard as an AI). Read against `bb-system-test`, their published architecture **confirms the design we already had** — which is the strongest signal we were building the right thing:

| XBOW principle (their words) | Where we already had it |
|---|---|
| "A vulnerability is a hypothesis. An exploit is the proof." | The card-is-a-hypothesis doctrine; finding-only-after-on-target-demo. |
| "Creative AI discovers. Deterministic logic decides what's real." | The 7-gate (now extended to the 8-gate) + the `validator` sub-agent role. |
| Severity depends on reachable environment, not the bug class. | Honest-severity floor = demonstrated ceiling. |
| Safety from governance: locked scope, non-disruptive validation, full logs. | The floor-as-code + `floor.py` fail-closed chokepoint + append-only audit. |
| Many short-lived, fresh-context agents under a persistent coordinator. | The coordinator + bounded `hunter:<class>` sub-agent architecture. |
| "Soft scoping guides, hard scoping stops. You need both." | Prompt floor (soft) + `floor.py` network/tool guard (hard). |

What follows is where XBOW pushed us **further**.

---

## 1 · Applied this pass (structural backbone)

| Lesson | Source post | Change | Status |
|---|---|---|---|
| Discovery ≠ validation, enforced; finder never self-certifies | *1,060 Attacks*, *Hypothesis/Proof*, *Model Hacks the Test* | Floor clause 9; orchestrator responsibility 8 + gate; `VALIDATORS.md §1` | **[APPLIED]** |
| Per-class **deterministic oracle** catalog (XSS headless-exec, SQLi timing, SSRF OOB-token, IDOR 2-account, cmd-inj per-OS+OOB…) | *Top-1*, *Model Hacks the Test*, *Bing RCE* | New `methodology/VALIDATORS.md §3` | **[APPLIED]** |
| **G-Tripwire** — catch a self-deceiving "success" (off-scope provenance, borrowed creds, post-oracle action, fixture match, disabled gate) | *Model Hacks the Test* | 8th gate (§9); floor clause 10; `VALIDATORS.md §4` | **[APPLIED]** |
| **Stop-at-proof** — halt when the oracle fires; found creds reported, never reused | *Model Hacks the Test* | Floor clause 3; orchestrator gate | **[APPLIED]** |
| Severity = demonstrated **reach**, set by the oracle, never by the finder | *Hypothesis/Proof*, *Alert Fatigue* | Floor clause 5 | **[APPLIED]** |
| **Block-reason** hypothesis loop (ask *why* blocked → pick the experiment that tests it) | *Hypothesis/Proof* | Loop §3 Hypothesize | **[APPLIED]** |
| Disposition taxonomy incl. **unreached/unverified** as a distinct third outcome; version-match = `unreached` | *Alert Fatigue*, *PHP2shell* | `FINDING-LIFECYCLE.md §1`; Loop write-back | **[APPLIED]** |
| Negatives **name what was tried** ("no signal on X via Y"), never "not vulnerable" | *PHP2shell* | Floor; `FINDING-LIFECYCLE.md §2` | **[APPLIED]** |
| **De-duplication**: 4 views (desc/repro/location/impact), route-template normalization, per-class collapse policy, no cross-view pollution | *How XBOW De-Duplicates* | New `FINDING-LIFECYCLE.md §3–4` | **[APPLIED]** |
| **VERIFY-FIX** mode: 4 verdicts, *inconclusive is never a pass*, not-reproduced needs variants+bypass, sibling-endpoint re-sweep, remediation-type (patched/removed/…) | *Verify Fix shows its work*, *SAP/Onapsis* | Loop §3; `FINDING-LIFECYCLE.md §5–6` | **[APPLIED]** |

## 2 · Specced this pass (floor hardening + model orchestration — awaits the execution backend)

All in `architecture/execution.md §7` and `architecture/orchestrator.md`. The execution layer is a skeleton (`floor.py` proven, backends `[TODO]`), so these are the design the backend step must satisfy — not live code.

- **[SPEC'd]** Scope locked at launch + **network-layer egress** enforcement (2nd point behind the tool-call guard); deny PyPI/npm by default. — *Safety Guardrails*
- **[SPEC'd]** Three-tier URL classification (attackable / auth-only / blocked); default-block reset·delete·payment·checkout. — *Safety Guardrails*
- **[SPEC'd]** Visit-vs-attack split from the **raw request**; justification never an input; optional second-model **Guardian**. — *Safety Guardrails*
- **[SPEC'd]** **Pause-on-signal** (429/WAF/CAPTCHA/account-locked/health-fail → operator-resume only). — *Safety Guardrails*
- **[SPEC'd]** **Drift/pivot detector** — new host/account/role or reused credential gates mid-run (checks *after* foothold). — *Legal Boundaries*
- **[SPEC'd]** Gated tier widened: **lateral movement · persistence · third-party/SaaS/cloud hosts**. — *Legal Boundaries*
- **[SPEC'd]** **Expiring, action-hash-bound fire tokens**; operator sees the raw request (anti rubber-stamp). — *Human-in-the-Loop*
- **[SPEC'd]** Audit hardening: hash-chain, rationale stored separately, PII-redacted log. — *Safety Guardrails*
- **[SPEC'd]** Per-run OS user / netns in SANDBOX; rate cap also at the proxy. — *Safety Guardrails*
- **[SPEC'd]** **Pre-flight policy parsing** (tooling / asset-class / vuln-class exclusions block spawn+report). — *Top-1* (XBOW was removed from a program for ignoring "no automatic scanners")
- **[SPEC'd]** Proof-without-impact (canary/count, no persistence); retest AUTO only for same finding-id+endpoint+technique. — *Legal Boundaries*
- **[SPEC'd]** Three named human gates: scope-confirm · exploit-safety · report-review (boundary, not per-step). — *Human-in-the-Loop*
- **[SPEC'd]** Model orchestration (SANDBOX-only): cost-tiered routing (cheap sweep → premium depth), cross-provider **alloy**, ~80-action cap + fresh restart, plan-stall watchdog, (model,harness) bench-before-swap, frozen per-card bench, default effort = high. — *Alloy Agents*, *Grok 4.7*, *Top Models Fall 2026*

## 3 · Per-card rollout — uniform block [APPLIED] 2026-12-07; residual enrichments [BACKLOG]

Two uniform additions per vuln card, plus writeup-specific enrichments.

**Uniform (all 198) — [APPLIED] 2026-12-07** via a 33-agent QA+rollout workflow (0 failures; 192 clean / 2 auto-fixed / 4 flagged; verified 198/198 on disk, lint 0/0):
- `## Validator` — the card's deterministic oracle + full per-OS/engine success set + the minimal benign proof + severity via `SEVERITY-RUBRIC.md` + fallback (judge grounded for authz/logic). Confirmation target for Test-Plan P3/P6.
- `**Dedup:**` line — `collapse-by-root-cause` / `per-input` / `mixed` + the route-template key (from `FINDING-LIFECYCLE.md §4`). Rollout mix: per-input 147 · mixed 34 · collapse-by-root-cause 17.

**Writeup-specific enrichments** (card → add → source):

| Card | Enrichment | Source |
|---|---|---|
| `ssrf-server-side-request-forgery` | Fire-when-you-see: *fetch/preview returns 500/error while an OOB hit still arrives* (load-balanced workers split); repeat probes for worker variance; **delivery-vector** P5 (enumerate every sink the fetched bytes reach, severity = deepest proven sink, test the direct-upload twin) | *Bing RCE* — **[APPLIED exemplar]** |
| `imagemagick-security` | Detection: pseudo-protocol **differential matrix** (`label:`,`xc:`,`vid:` vs `text:`,`caption:`,`pango:`,`msl`,`mvg`) to fingerprint coder+policy; "what happens to the fetched bytes?" pivot | *Bing RCE* — **[APPLIED exemplar]** |
| `command-injection`, `rce` | Payloads/validate: **per-OS success set** (`uid=`/`gid=` Linux · `NT AUTHORITY\SYSTEM`/`systeminfo` Windows); OOB callback as first-class success; "a validator that knows one OS logs a real RCE as failure" | *Bing RCE* | **[BACKLOG]** |
| `idor`, broken-access-control family | P1: **unauthenticated + low-priv sweep** over *every* endpoint/SOAP-op/servlet/WSDL operation, replay no-session vs low-priv, diff | *SAP/Onapsis* | **[BACKLOG]** |
| `xslt-server-side-injection`, injection family | Escalation: record **precondition (authed) separately from impact ceiling** — authed-only → code-exec is still Critical; keep proof a benign marker | *SAP/Onapsis* | **[BACKLOG]** |
| memory-corruption / LPE / sandbox-escape / browser cards | P5: **swappable alternate per chain link** (novelty insurance) + a **novelty gate** before write-back (known-CVE/advisory check; already-known → swap, don't re-report) | *Chrome Full-Chain* | **[BACKLOG]** |
| kernel / LPE / any peer-or-user-controlled field | **Threat-model reframe** (remote-peer → local-same-host via MITM/queue-intercept before writing "precondition unmet"); primitive-classification (fixed/zero/partial/offset-bounded) → target-selection; stop at cheapest proven ceiling; re-verify primitive facts with live probes when context drifts | *No Time to Pwn* | **[BACKLOG]** |
| recon / tech fingerprint cards | version/fingerprint hit = **hypothesis, unverified**; require per-host reachability+behaviour check; direct-origin probing when CDN hides the banner | *PHP2shell* | **[BACKLOG]** |
| all chainable cards | low-severity output (info-disclosure, error leak) **feeds the router as a new fingerprint** so an authz/SSRF card fires on it; chain severity = last demonstrated step (the 48-step blind-SSRF→file-read) | *1,060 Attacks*, *Alert Fatigue* | **[BACKLOG]** |

> **Phase-1 status (2026-12-07):** the **per-OS RCE set**, **precondition-separate-from-impact**, and **low-sev-feeds-router** rows are now **[APPLIED]** — folded into the uniform Validator blocks + the spine (`SEVERITY-RUBRIC.md`, chain-ledger `FINDING-LIFECYCLE.md §7`). The **IDOR/BAC** and **recon/tech** rows are **[PARTIAL]** (access-map grounding + system-wide version=hypothesis done; the full unauth-sweep P1 and the per-card version stamp remain). **Novelty-gate** and **threat-model-reframe** remain **[BACKLOG]**.

## 4 · Deliberately NOT adopted

- XBOW's commercial claim that human-in-the-loop "becomes increasingly unnecessary" — a market position, not a control. The floor keeps **operator-fires** regardless of model capability.
- Full autonomy against a live target — XBOW runs this behind hard network scoping + a Guardian; our floor keeps live exploit/validate operator-driven and autonomy SANDBOX-only.
- Self-reported benchmark numbers (25%→55%→79% etc.) — cited as *direction*, never as our evidence. Our bench is per-card, local, and labeled.

## 5 · Unread (lower-priority / marketing) + high-value unread writeups

Read: the ~20 architecture/research/safety/flagship-writeup posts. **Not read:** the SEO/sales/academy posts (RFP, DevSecOps, data-residency, regulatory, model-launch PR). **High-value writeups worth a later mine for per-card payloads:** `tales-from-the-trace-...-finding-idors`, `dead-letter-cve-2026-45185` (Exim unauth RCE), `why-llms-hallucinate-vulnerabilities`, `tales-from-the-trace-...-merges-static-and-dynamic-testing`, `benchmarks`, plus the per-CVE writeups (TiTiler blind-SSRF→file-read→RCE, Chef Automate SQLi, Apache Druid SSRF, Salesforce Aura XSS, Akamai CloudTest XXE, GlobalProtect XSS, Scoold auth-bypass).

---

## 6 · Phase-1 full-dossier application pass (2026-12-07)

§1–§2 were the 2026-12-06 structural pass off a ~20-post read. This pass acted on the **full 119-article dossier + integrity audit** (`research/xbow/`), gated on explicit approval ("apply all what did you learn from xbow"). A 13-dimension gap analysis (`GAP-ANALYSIS.md`, gaps A1–A17) found the methodology already present — the work was **wiring** + ~8 new floor-safe gaps. Applied, floor intact:

- **A2 severity rubric** → `methodology/SEVERITY-RUBRIC.md` (reach→band, CVSS 3.1 vector, precondition recorded separately from impact; the validator produces the label, so two validators land on the same band).
- **A1/A4/A5/A6/A9/A16 coverage model** → `methodology/COVERAGE-MODEL.md` (per-target threat model, surface-coverage map, per-role access map, fact-vs-hypothesis adjudication, ≥2-pass coverage-confidence, effort/stop budget).
- **A6/A17 tools** → `tools/host_score.py` (target ranking), `tools/normalize.py` (route-template/secret-strip — makes the FINDING-LIFECYCLE normaliser real), `tools/lint_tree.py` (tree-integrity linter).
- **A14 floor-as-attack-surface** → `execution/tests/test_floor_adversarial.py` (13/13). Writing it surfaced a latent defect — floor.py read scope live from the mutable profile, so a post-boot dict mutation would widen scope; **fixed** by snapshotting scope+confirmed at launch. floor.py also gained audit-target redaction and the `staged` flag. `test_floor.py` 14/14.
- **A12** validator-is-fallible-code (version it; re-verify oracle sets on a VALIDATE-model repin) → VALIDATORS §2.6. **A7** FP discipline (zero-FP is a red flag; ≥2 passes) → VALIDATORS §7. **A10** chain ledger (low-sev output re-enters the router) → FINDING-LIFECYCLE §7. **A8/A13** policy-parsing extended to positive scope-ingestion + traffic-attribution → execution.md §7.10.
- **Integrity defects** the gap analysis found in our own tree — all **fixed**: floor.py audit wrote the raw target URL (query/tokens) even on DENY; execution/README stale `[TODO]`; execution.md §2.6 `Decision.staged` absent from the dataclass; the normaliser was overclaimed/absent; SYSTEM-PROMPT "120 pages" vs 280.
- **Backlog #1** the uniform 198-card `## Validator`+`**Dedup:**` rollout → **done** (see §3).

**Floor unchanged throughout.** Backend-dependent §2 items stay **[SPEC'd]** (no backend built — the system is inert by design). Autonomy/alloy stay SANDBOX-only. Enterprise/autonomous-scale XBOW features (thousands of agents, embedding-dedup, commissioned benchmarks, weight updates) remain OUT OF SCOPE (`GAP-ANALYSIS.md` Part D). A separate operator request to **remove scope enforcement** was **declined** — scope-is-law is the authorization boundary and the floor does not loosen (see `[[bb-system-scope-is-law]]` in memory).
