# GAP ANALYSIS — bb-system-test vs the audited full 119-article XBOW dossier

> **What is our current system missing compared to the engineering and methodology XBOW's research revealed?**
>
> Additive research artifact (the 10th file in `research/xbow/`). **Research-only. Nothing in here has been applied.** Every `PROPOSAL` below is a *proposed* change, not an executed one. No methodology, architecture, system prompt, vulnerability card, profile, or floor rule was modified to produce this document. The 6 original dossier files and the 3 Phase-0.5 audit files are untouched. This stays within the Phase-0/0.5 floor: no live target testing, no modification of hunting methodology/architecture/prompts/cards, no execution or rollout. **Stops for explicit approval before any application (Phase 1).**
>
> Produced: 2026-12-07. Method: a 15-agent workflow (13 per-dimension gap scanners → 1 synthesis → 1 adversarial critic), ~1.92M subagent tokens, 0 agent errors, grounded on the real tree + the full dossier + `XBOW-LESSONS.md`. The critic's corrections were independently re-verified against the tree by hand before folding (see §5); load-bearing counts and defect line-numbers in this file were checked directly, not taken from the agents.

---

## 1. Headline verdict

**bb-system-test already encodes XBOW's load-bearing *methodology* — and in places exceeds it.** The spine XBOW's research is built on is present and faithful: discovery ≠ validation (independent clean-context validator owns the verdict), exploit-as-proof with a **per-class deterministic-oracle catalog** (broader than XBOW actually discloses), severity = demonstrated reach set by the oracle, short-lived fresh-context sub-agents, the disposition taxonomy, 4-view dedup, VERIFY-FIX. In three places we go *beyond* XBOW's public posture: the **G-Tripwire eval-integrity gate**, **cross-session engagement memory**, and **operator-fires** as a hard floor rather than a Guardian bolt-on.

So "what's missing" is **not the doctrine**. It is almost entirely two things:

1. **Wiring, not doctrine.** The central oracle / dedup / severity doctrine is `[APPLIED]` in the methodology docs but is not consolidated *at the card the operator loads at fire-time* (the `## Validator` block and `**Dedup:**` line exist on **0 of 198** vuln cards — though 165 cards already carry "severity = demonstrated ceiling/reach" and all 198 Test Plans carry card-local P3/P6 oracle steps, so this is **enrichment of an existing baseline, not a void**). And every execution / floor-hardening / model-orchestration capability is `[SPEC'd]`/`[BACKLOG]` with **no backend**: `floor.py` is the only running enforcement component.

2. **A short list of genuinely NEW methodology gaps** that the full 119-article dossier surfaces and the earlier ~20-post mining (`XBOW-LESSONS.md`) missed — chiefly: threat-model / per-role grounding for the access-control validator, an in-system reach→severity-label rubric, a structured coverage/threat-model "worldview", coverage-confidence redundancy, host scoring, and (added by the critic) **content-QA of the distilled oracles themselves** and a **per-target effort/stop budget**.

**Nothing identified requires loosening the floor.** The only truly out-of-scope XBOW capabilities are its enterprise / autonomous-scale machinery (thousands of parallel autonomous agents, embedding-dedup backends, commissioned 104-task benchmark harness, weight-update training). Those are correctly **not** ours to match.

> **Scale of the gap, in one line:** the methodology is ~90% there as doctrine; the *running system* is a skeleton (one built component); and there are ~8 substantive new methodology improvements worth considering, all floor-safe.

---

## 2. Coverage scoreboard

108 capability items scanned across 13 dimensions (XBOW principles §1–13 ≈ architecture sections).

| Status | Count | | Tracked as | Count | | Applicability | Count |
|---|---|---|---|---|---|---|---|
| PRESENT | 38 | | APPLIED | 40 | | IN_SCOPE | 78 |
| PARTIAL | 55 | | SPEC'd (no backend) | 26 | | CAVEAT_BOUND | 22 |
| ABSENT | 15 | | UNTRACKED (new) | 32 | | OUT_OF_SCOPE_SCALE | 8 |
| | | | BACKLOG | 8 | | | |
| | | | NOT_ADOPTED | 2 | | Severity: MED 34 / LOW 74 |

**39 of 108 items are new signal vs the prior 20-post mining.** Per dimension:

| Dimension | items | PRESENT | PARTIAL | ABSENT | new | MED |
|---|--|--|--|--|--|--|
| D1 discovery ≠ validation | 6 | 3 | 3 | 0 | 3 | 2 |
| D2 exploit-as-proof & per-class oracles | 8 | 4 | 4 | 0 | 2 | 2 |
| D3 severity = demonstrated reach | 6 | 2 | 2 | 2 | 1 | 3 |
| D4 de-duplication (multi-view) | 10 | 4 | 5 | 1 | 4 | 1 |
| D5 false-positive & hallucination control | 7 | 4 | 3 | 0 | 3 | 3 |
| D6 multi-step chaining | 5 | 2 | 2 | 1 | 1 | 3 |
| D7 orchestration & cost-tiered models | 9 | 3 | 6 | 0 | 1 | 1 |
| D8 many short-lived fresh-context agents | 7 | 4 | 2 | 1 | 2 | 3 |
| D9 safety / scope / guardrails / HITL | 17 | 3 | 11 | 3 | 4 | 8 |
| D10 evaluation & benchmark discipline | 9 | 0 | 7 | 2 | 6 | 2 |
| D11 reporting & evidence | 6 | 4 | 1 | 1 | 3 | 0 |
| D12 recon / continuous testing / AEM | 11 | 4 | 4 | 3 | 5 | 4 |
| D13 context management | 7 | 1 | 5 | 1 | 4 | 2 |

The two weakest columns are **D10 (0 PRESENT — evaluation discipline is all spec)** and **D9 (11 PARTIAL + 8 MEDIUM — floor-hardening is all spec'd, one component built)**. Both are *wiring/backend* weakness, not doctrine weakness.

---

## 3. Part A — Genuinely NEW methodology gaps (what the full dossier revealed that the 20-post mining missed)

These are the high-value output: in-scope, floor-safe, and *not* already tracked in `XBOW-LESSONS.md`. All are `PROPOSAL (not applied)`.

**A1 — Threat-model / per-role access-map grounding for the non-deterministic (IDOR/BOLA/business-logic) validator.** `[MEDIUM · new]`
Our access-control validator judges only raw PoC+response plus a single two-account A-vs-B diff (verified in `idor.md`: P0.2 A-reads-own baseline, P2.1 swap-id; **no per-role map, no logged-out negative control**). XBOW grounds it in a passive per-role access baseline (log in as each role, record allowed/denied) **plus** a generated per-target threat model, and judges "matches this role's access / breaks a boundary / no role should do this". That grounding is the precision lever for ambiguous-context accuracy on broken access control — **our stated #1 priority class** (SYSTEM-PROMPT §8). Both source articles (`why-llms-hallucinate-vulnerabilities`, `tales-from-the-trace` IDORs) are listed **UNREAD** in `XBOW-LESSONS §5` — exactly why the 20-post mining missed it.
→ *PROPOSAL: read the two unread articles first; add a passive per-role exploration step to idor/BAC cards' P0/P1, a persistent cross-role access-map artifact the judge-confirmed validator must consult (three-way verdict), and a logged-out/least-priv negative control. Controlled-accounts-only; floor unchanged.*

**A2 — No in-system reach→severity-LABEL rubric owned by the validator.** `[MEDIUM · new]`
"Severity = demonstrated reach, set by the oracle" is encoded as *doctrine* (floor clause 5, gate 7, VALIDATORS §2.5) but there is **no decision procedure** turning observed reach into a calibrated band/vector. Verified: no severity/CVSS rubric file in `methodology/`; CVSS appears in only **2 of 198** vuln cards; the CVSS 3.1 quick-ref lives only in the external `triage-validation` skill, which a clean-context validator sub-agent is **not guaranteed to load**. So a clean-spawned validator has the "reject imported severity" principle but **no label-production procedure** → inconsistent/defaulted severities.
→ *PROPOSAL: one small `methodology/` rubric mapping observed-oracle-reach → severity band (optionally a CVSS 3.1 vector), owned by the validator, referenced from VALIDATORS §2.5, folded into the per-card Validator block, carrying the "precondition recorded separately from impact ceiling" rule. (S effort; closes A2 + a known backlog item at once.)*

**A3 — Per-ENGINE success-shape completeness beyond the per-OS RCE instance.** `[MEDIUM · new]`
"Reject only true negatives — know every success shape" is doctrine, and the RCE/cmd-inj row enumerates Linux+Windows centrally, but per-engine success shapes for **SQLi (per-DBMS error+timing)**, **XSS (per-sink/context)**, and **XXE** are not enumerated even centrally in VALIDATORS §3 — only per-OS RCE is tracked. A card-local oracle for a non-RCE class therefore risks the exact **Bing false-negative** XBOW warns about (discarding a real hit whose shape the author didn't anticipate).
→ *PROPOSAL: in the per-card Validator rollout, enumerate the full success-pattern set per class AND engine, not just the per-OS RCE default.*

**A4 — No structured coordinator-owned "worldview" (coverage map + per-target threat model) with an adjudication gate on entry.** `[MEDIUM · new]`
We persist per-card dispositions + auto-loading engagement memory (`MEMORY.md`), but that is **backward-looking prose**, not a forward-looking structured coverage map or per-target threat model the orchestrator can query to decide *what coverage remains* (verified: 0 runtime coverage-map/threat-model artifact). And adjudication exists only for *findings* (validator/8-gate), not for *coverage/belief knowledge* entering auto-loading memory — so an unvalidated wrong belief can silently mislead the next session.
→ *PROPOSAL: spec a coordinator-owned worldview object (coverage map + per-target threat model — the latter shared with A1) distinct from per-card Live-results, that hunters debrief into and the orchestrator reads to rank remaining coverage; add a light adjudication gate (validator-passed/operator-confirmed = fact, else tagged hypothesis). Builds on existing write-back + MEMORY.md; no vector store.*

**A5 — No redundancy / coverage-confidence rule.** `[MEDIUM · new]`
There is no doctrine that a single non-deterministic hunter pass is unreliable, and none to re-assess a high-value surface region with fresh independent agents before concluding "no signal" (verified ABSENT tree-wide). A solo LLM hunt can silently miss a finding with no coverage-confidence signal to catch it.
→ *PROPOSAL: a de-scaled rule — for high-ranked regions, run ≥2 independent fresh-context hunter passes before marking "assessed/no-signal", recording a coverage-confidence note in memory. Bound by the floor's rate/concurrency caps; **never import XBOW's unproven "4"** (caveat-bound, see §7).*

**A6 — No multi-signal host/target scoring to order where to hunt first.** `[MEDIUM · new]`
External recon collects the raw signals (httpx status/title/tech/jarm, screenshots, subdomains) but nothing converts them into a **ranked host list** (orchestrator ranks *leads* per-vuln, not *hosts*; no scorer anywhere). IG owns several origins/mirrors (project memory: OVH clutch origin, rotating AWS tk, Leaseweb ig.team), so even one operator benefits from spending first on the highest-signal host.
→ *PROPOSAL: a small deterministic host-scorer (weights over WAF/status/redirect/auth-form/endpoint-count/tech from the recon JSONL) emitting a ranked "hunt these first" list at end of Orient; single-host collapses to a no-op.*

**A7 — No aggregate FP/accuracy signal + no "zero-FP is a red flag" self-skepticism.** `[MEDIUM · new]` *(narrowed per critic — see §5)*
Per-technique FP-rejection *is already present* in multiple vuln cards (negative/baseline controls: `spring-data-binding` P2.3, `http-request-smuggling` fresh-connection control, `file-inclusion` P3.1 consistency check, etc.). **Genuinely absent** is only (a) an *aggregate* computed FP/accuracy signal feeding TRIGGERS priority, and (b) XBOW's P5.3 principle "zero FP is a red flag; keep an internal FP methodology; distrust your own confirmations". Directly relevant to a solo operator's H1/Bugcrowd validity ratio.
→ *PROPOSAL: a simple per-card accuracy tally (confirmed vs refuted vs program N/A/informative over time) as an FP proxy feeding TRIGGERS priority; add the self-skepticism principle to validator/floor doctrine. **Do NOT adopt a vendor-style headline FP-rate** — XBOW itself flags that as the red flag.*

**A8 — Scope ingestion is exclusion-only; no positive-half parse of a program policy into a structured target list.** `[MEDIUM · new]`
Pre-flight policy parsing is `[SPEC'd]` but **only** to extract exclusions (tooling/asset-class/vuln-class). The positive half — parse a messy prose policy into the structured in-scope + target list that feeds prioritization — is neither built nor specced. Foundational for scope-is-law; feeds A6.
→ *PROPOSAL: extend execution.md §7.10 policy-parsing from exclusion-only to full scope ingestion (→ structured scope profile: in-scope hosts, asset classes, caps) with an operator-confirm gate. Floor stays default-deny.*

**A9 — No change-watch recon sub-mode.** `[MEDIUM · new, CAVEAT_BOUND]`
Target-facing change-tied testing is ABSENT (the only CI reference is SANDBOX self-testing of our *own* system, not change-tied testing of a *target*). Enterprise PR/GitHub-Action automation is out of single-operator reach, but the in-scope analog — re-fingerprint/re-route when the target's JS bundle or route list changes — is effectively unbuilt.
→ *PROPOSAL: a lightweight change-watch (snapshot JS-bundle hashes / route list per run, diff on re-visit, auto-re-route changed surface). **Do NOT** adopt the enterprise PR/Action automation (OOS). Operator-fires unchanged.*

**A10 — No first-class "chain ledger" carrying a hypothesis + branches across the fresh-restart.** `[MEDIUM · new, CAVEAT_BOUND]`
The full-119 dossier frames P6.1 as "carry hypotheses across long, branching paths" (the 48-step blind-SSRF→file-read); prior mining compressed it to one severity line. We realize chaining as linear per-card ladders + an 80-action fresh-restart with a compact handoff, but have **no ledger** recording the running hypothesis and tried/abandoned branches across cards — so a deep SSRF→parser→RCE path depends on operator memory across context resets.
→ *PROPOSAL: a lightweight chain ledger in engagement memory (running hypothesis, each proven rung, abandoned branches). Every rung stays operator-fired; autonomous unattended traversal stays OOS.*

**A11 — Benchmark metric hygiene (when the bench is built).** `[LOW · new]`
The frozen per-card bench is `[SPEC'd]` with no backend; even as spec it lacks a **miss-rate + hit/miss odds** metric (only solve/stall), a **token/wall-clock-normalized** axis (only cost — so models could be wrongly ranked by the 80-action iteration count XBOW explicitly warns against), repetition/variance handling, and an **anti-memorization flag** — a real hazard because our cards distill public HackTricks the underlying model has likely memorized (would read falsely high).
→ *PROPOSAL: when the lean frozen bench lands, record miss-rate + odds, add a token/wall-clock axis, forbid ranking models by the 80-action count, flag HackTricks-derived cases as contamination-prone.*

**A12 — Validators not treated as versioned code re-verified on model-pin change.** `[LOW · new]`
Validators are fallible code that can false-ACCEPT and drift on model upgrades (GPT-5 broke XBOW's XSS validator). orchestrator.md requires a **bench re-run on model change for the HUNTER harness** but has **no matching rule** to confirm the *validator* oracle success-sets didn't regress (verified ABSENT). A solo operator who repins their own VALIDATE model has no validator-regression guard.
→ *PROPOSAL: one-line discipline — re-verify validator success-sets / re-read judge-confirmed verdicts whenever the pinned VALIDATE model changes.*

**A13 — No source-IP / traffic-attribution field for defender correlation & program compliance.** `[LOW · new]`
Replayable logging is present (proxy-on, raw req/resp, HAR, timestamps, append-only audit) but the **defender-correlation half** of P11.3 — declaring the operator's source IP(s) or a program-required identifying header/username so the program can correlate test traffic — has **no field** in the scope profile or report template. Some programs *mandate* traffic identification and block undeclared traffic → a scope-is-law touchpoint. *(Note: "source IP" does appear ~11× in cards for SSRF callback-origin classification — a different use; the attribution field is still genuinely absent. See §5.)*
→ *PROPOSAL: add a per-engagement "traffic attribution" field to the scope profile (declared source IP(s) + any required identifying header / bounty username / User-Agent). Natural home: the SPEC'd pre-flight policy parsing.*

**A14 — The floor's own controls are never adversarially self-tested (controls-as-attack-surface).** `[LOW · new]`
`test_floor.py` only tests the floor's *own rules* — there is **no adversarial test** that a subprocess/agent can *bypass* the in-process floor (the known single-layer bypass is acknowledged but unexercised). XBOW treats its proxy/sandbox as attack surface a determined optimizer will probe.
→ *PROPOSAL: adversarial tests that attempt to bypass the floor (subprocess egress, scope-widening, flag under-declaration, encoded out-of-scope host) and assert DENY — turning "controls are attack surface" from posture into a suite. Cheap, in-scope even before the backend.*

### Three further NEW gaps the first synthesis missed (surfaced by the adversarial critic, re-verified)

**A15 — No content-QA of the distilled card / Test-Plan / TRIGGERS oracles against the raw HackTricks ground truth.** `[MEDIUM · new, PRECONDITION for the per-card rollout]`
XBOW's D1/D5 doctrine ("validators are fallible code; know every success shape; versioned & regression-checked") applies **first** to whether the *oracle content itself* is correct. STATUS.md states the **160 newer cards are NOT yet adversarially reviewed** and the 198 Test Plans are "not yet reviewed against the raw pages". Rolling a `## Validator` block onto 198 **un-QA'd** cards would *scale* any distillation error — the exact "logged a real hit as a failure" error, mass-produced. The synthesis treated card-provenance only as a *benchmark-contamination* hazard, never as a *content-correctness* gap.
→ *PROPOSAL: treat an adversarial content-review of the existing P3/P6 oracle steps against `knowledge/raw/**` as a **precondition** for the per-card Validator rollout (§4 top priority), not a follow-on.*

**A16 — No operator effort/time budget or diminishing-returns "stop this target" criterion.** `[MEDIUM · new]`
`live.json` pins `max_rps_global=1`, `max_global_concurrency=1`, `manual_low_volume=true`, and the operator fires every rung by hand. A5 (≥2 passes), A4 (coverage worldview) and A6 (host scoring) all **add work** without reconciling with that 1-rps/1-concurrency reality — a single human cannot cheaply run ≥2 passes across 198 card-classes × IG's several origins. XBOW's throughput answer (thousands of agents, 80-action budget, stuck-rate) is correctly OOS, but the **solo analog** — a prioritized effort budget + explicit per-target stop criterion — is absent from both the system **and** the synthesis, which *bounds the actionability of three of the top-7 items*.
→ *PROPOSAL: a small per-target effort budget + "stop/declare-assessed" criterion (coverage-confidence + diminishing-returns threshold) that A4/A5/A6 feed into, so added rigor is spent where it pays and the target is declared done deliberately, not by exhaustion.*

**A17 — No automated consistency/integrity lint over the knowledge tree.** `[LOW–MEDIUM · new]`
Nothing checks the tree for count drift, stale references, dangling `[TODO]`s, or doc/code drift. This analysis found **six** such defects (see §8) — four by the synthesis, two it *itself* missed — precisely because no lint exists (`test_floor.py` tests floor rules, not tree integrity). XBOW's D10 is disciplined self-evaluation; the in-scope analog is a cheap lint asserting counts, resolving refs, and flagging stale `[TODO]`/doc-code drift.
→ *PROPOSAL: a small consistency script (assert card counts match STATUS/SYSTEM-PROMPT, resolve cross-file refs, flag stale `[TODO]` and doc/code drift). Floor-neutral, cheap, runs today.*

---

## 4. Part B — Known gaps: their TRUE status (wiring, not doctrine)

These were already tracked (`XBOW-LESSONS §1–3` / STATUS "open items"). The full dossier confirms they are real; the value here is an honest status.

| Known item | Tracked | True status |
|---|---|---|
| Per-card `## Validator` + `**Dedup:**` rollout | BACKLOG | **Not run. 0 of 198 cards carry either heading.** BUT 165/198 already carry "severity = demonstrated ceiling/reach" and all 198 Test Plans carry P3-confirm/P6-validate oracle steps → the rollout **enriches** existing steps (consolidated per-OS/engine success set + collapse line), it does **not** fill a void. Same proven 49-agent workflow as the delivered Test-Plan overlay. **Gate on A15 first.** |
| Floor hardening (DNS/netns egress 2nd point, 3-tier URL class, visit/attack-from-raw-request, 2nd-model Guardian, pause-on-signal, drift detector, fire-tokens, hash-chain+PII-redact audit, policy parsing) | SPEC'd | **No backend. Not real capabilities.** `floor.py` is the only built enforcement and is single-layer in-process — a subprocess/curl/pip bypasses it entirely. The PII-redaction + audit-hardening slivers are pullable forward (see §8/§9); the rest awaits the execution backend. Not exercisable in the inert TEST build. |
| Model orchestration (cost-tiered routing, per-task fleet, cross-provider alloy, 80-action cap+restart, plan-stall watchdog, bench-before-swap, frozen per-card bench) | SPEC'd | **No backend; profiles lack the fields** (`live/sandbox.json` carry no cost/model/tier/budget field; no `loop.py`/router/bench code). In LIVE the model is pinned so none runs. *(Two scope re-calls — cost-tiered model SELECTION and the 80-action cap are LIVE-safe for a solo operator; see §5.)* |
| discovery≠validation, clean-context validator, 8-gate, G-Tripwire, oracle catalog, stop-at-proof, honest-severity, dispositions (incl. unreached), VERIFY-FIX (4 verdicts), 4-view dedup | APPLIED (doctrine) | **PARTIAL as *running* capability.** Genuinely encoded and faithful (sometimes exceeding XBOW) — the system's strongest spine. BUT the typed-call hard-reject of a candidate carrying confirmed/severity is **doctrinal** (functions.md describes the boundary; no running guard enforces it), and VERIFY-FIX/dispositions/4-view aren't logged by any backend. Rests on operator discipline + sub-agent spawning, not a running service. |
| `floor.py` deterministic fail-closed chokepoint | BUILT | **The only real execution component. 14/14 brake-proofs pass.** Two integrity defects (§8). |
| Unauth + low-priv endpoint sweep for idor/BAC | BACKLOG | Recon **coverage** (replay no-session vs low-priv, diff) — distinct from and lighter than the NEW per-role access-MAP validator-grounding (A1); don't conflate. |
| Precondition recorded separately from impact ceiling | BACKLOG | Exists only in `XBOW-LESSONS §3`; FINDING-LIFECYCLE finding-record has no precondition field → risks both under- and over-rating. Fold into A2's rubric. |
| Low-sev output re-enters the router as a new fingerprint (chaining re-entry) | BACKLOG | 0 cards carry a "re-run the router on this primitive's output" line → a chain crossing an unlisted class pairing can be missed. Pairs with A10. |

---

## 5. Part C — Corrections folded from the adversarial critique (independently re-verified)

The critic flagged the first synthesis as "substantially trustworthy… hand it over, but fix four things." All four are **verified against the tree** and already folded above. Recorded here for transparency.

1. **COUNT ERROR (verified, corrected throughout).** The synthesis repeatedly wrote **199 vuln / 284 total**; the system-canonical figures are **198 vuln / 280 total** — the extras are per-category `README.md` index files (`find … -name '*.md'` → 199/284; excluding READMEs → 198/280; STATUS & SYSTEM-PROMPT both say 198/280). Conclusions survive (0 is still 0), but every denominator here uses **198/280**.

2. **Two OVERSTATED gaps (verified, narrowed).**
   - *"No FP/precision methodology"* overstated → **per-technique FP-rejection steps already exist in multiple cards.** Only the aggregate metric + the "zero-FP red flag" principle are truly absent (now A7).
   - *Rank-1 "0 real capability at the card / nothing at the point of use"* overstated → **165/198 cards already carry "demonstrated ceiling" and all 198 Test Plans carry P3/P6 oracle steps.** Reframed as **enrichment** (B, top-priority 1). `## Validator`=0, `**Dedup:**`=0, CVSS=2 confirm only the *narrow* consolidated-block gap.

3. **One EVIDENCE error (verified, gap preserved).** The D11 "grep for source ip returns nothing" line was **wrong** — "source IP" appears ~11× across 8 cards (SSRF callback-origin classification). The underlying operator-traffic-attribution gap (A13) is still real; only the evidence sentence was corrected.

4. **Scope re-calls (verified, reclassified).**
   - **Cost-tiered model SELECTION is LIVE-safe / IN_SCOPE** (reclassified from CAVEAT_BOUND): running a cheap model for broad recon sweeps and a premium model for deep exploit-crafting, with VALIDATE pinned, changes no target traffic, no firing, no scope. orchestrator.md blanket-gates *all* model-orchestration SANDBOX-only as "autonomy-adjacent," but selection ≠ autonomy. (The autonomous cost-*optimization/routing* half stays SANDBOX-only.)
   - **The ~80-action cap + fresh-restart is IN_SCOPE / LIVE-safe context-hygiene** (the synthesis classified it inconsistently — IN_SCOPE in D8, SANDBOX-only in D7/D2). A context reset touches no target traffic and preserves operator-fires. Unified to IN_SCOPE.
   - **Full network-layer egress defense-in-depth (DNS+netns+proxy-token-bucket 2nd chokepoint + PyPI/npm default-deny) is REFERENCE-only for a solo operator** until SANDBOX autonomy with parallel agents exists — the "rogue subprocess egresses off-scope" threat is weak when a human fires every request and owns the host. The solo-appropriate sliver is narrow: **route all tooling through the single floor seam + an optional host-allowlist at the Burp proxy.** The rest belongs with the correctly-OOS per-agent OS-user isolation.

**No caveat violations and no floor-loosening were found** in the synthesis — caveat discipline (judge structure not numbers, de-scale "4"→"≥2", never loosen the floor) was intact.

---

## 6. Part D — Out of scope (scale-bound): never a gap, never loosen the floor

Twelve XBOW capabilities are artifacts of enterprise / always-on / autonomous scale. They are **not** missing — they would be wrong for a single floor-bound operator.

- Thousands of parallel credential-free autonomous black-box agents (AEM) — the floor mandates operator-fires, no-mass-targeting, autonomy SANDBOX-only. The solo analog (bounded parallel hunter sub-agents under the coordinator) already exists. **Never loosen toward "thousands."**
- Full autonomy / autonomous live firing — explicitly NOT adopted (`XBOW-LESSONS §4`). Our floor keeps live exploit/validate operator-driven regardless of model capability.
- Portfolio severity-distribution dashboard (54c/242h/524m/65l over ~1,060) — a volume artifact; a trivial local tally suffices if ever wanted.
- Embedding/cosine per-CWE weighted-sum dedup backend + per-CWE auto-tuner + drag-to-cluster labelling — FINDING-LIFECYCLE §4 *explicitly defers embeddings*; deterministic field-match over normalized views is sufficient and more auditable at human volume.
- SimHash + screenshot-imagehash fleet target de-duplication — *in-scope sliver worth promoting:* a content-fingerprint twin check so a finding is reported once across IG's prod/staging/mirror origins. The visual/SimHash fleet machinery is not.
- Multi-audience reporting (attestation letter / exec summary / engineer report) from one snapshot — *in-scope kernel:* freeze the evidence bundle at report time. The rest is pentest-as-a-service deliverables.
- Bidirectional Jira remediation-tracker — the load-bearing principle ("only a passing retest closes a finding") is already in FINDING-LIFECYCLE §5.
- Per-agent OS-user / network-namespace isolation on a shared attack container — isolates thousands of concurrent agents; irrelevant to one operator.
- Cross-provider "alloy" (random per-turn model over one thread) — a long-autonomous-loop solve-rate optimization; VALIDATE stays single-model for reproducibility.
- Trace-based model reinforcement / weight updates — modifies the model itself; a floor-bound inert assistant neither has nor should have it. Local per-card bench curation is the only analog.
- 104-task commissioned benchmark corpus + 50×10-rep harness + drive-stuck-rate-to-0 — enterprise eval scale. The in-scope analog is a lean local frozen regression bench over our own confirmed cases.
- ~80-action PoC/solver auto-cap *as an autonomous-solver reliability mechanism* — but see §5: the cap-as-context-hygiene is LIVE-safe.

---

## 7. Part E — Caveat-bound: XBOW claims never to inherit as fact

Standing caveat (from Phase-0.5): **judge XBOW's engineering structure only; never treat vendor metrics as a bar we must match or as proof a capability is mandatory.** The nine recurring claims:

- "#1 on HackerOne US" / "most successful public autonomous system" — vendor ranking/marketing.
- Solve-rate deltas (25%→55%→79%; "more than doubled"; file-read FP 18%→0) — undisclosed sample/variance/scoring. Direction only.
- ~1,060 findings & the 54/242/524/65 mix — vendor-reported outputs; evidence of *structure* (severity assigned post-validation), not a volume to reproduce.
- Dedup "~90% effectiveness" — measured on XBOW's own tuning set; model/weights undisclosed. Adopt the multi-view *structure*, not the number.
- Command-safety classifier 77–90% — undisclosed methodology; a design datapoint, not a bar.
- "It typically takes four agents" — a vendor redundancy number. Adopt the principle (≥2 independent passes), never import "4" (gates A5).
- Exploit anecdotes (48-step SSRF→file-read, 17-min padding-oracle, 148 endpoints/spec, $40k-compute/$250k-bounty) — judge the *mechanic*, not the counts/dollars.
- "Deterministic validators eliminate hallucination" / any "zero FP" framing — XBOW itself flags zero-FP as a **red flag**; validator precision undisclosed. Our FP methodology must be *measured*, not asserted (gates A7).
- Whether the validator runs a *different* underlying model — UNKNOWN for XBOW. Our clean-context (same-model) validator is defensible parity, **not** a gap.

---

## 8. Byproduct — integrity defects observed in our OWN tree (verified; NOT fixed)

Surfaced during the read-only scan and **confirmed by direct inspection** (reported, not corrected — fixing is a Phase-1 action awaiting approval):

1. **`floor.py:185–187` writes the raw `target` URL (query string, any tokens) to `audit.jsonl` for *every* decision, including out-of-scope DENYs — unredacted.** This contradicts the floor's own one-redacted-record ethic, and execution.md §7.8 (line 170) itself lists "Redact PII from the audit log" as a *future* hardening. *(The one hardening sliver worth pulling forward before any live run.)*
2. **`execution/README.md:10,20` mark `floor.py` AND `test_floor.py` `[TODO]`** — stale, contradicting execution.md's "brakes proven" / 14-14-pass.
3. **Doc/code drift: `architecture/execution.md §2.6` (line 72–73) documents `Decision = {… staged?}`; the real `floor.py` `Decision` dataclass (lines 32–38) has no `staged` field.** This directly blocks the SPEC'd "operator sees the raw request" fire-token — the floor cannot surface a staged request it doesn't carry.
4. **Overclaim: FINDING-LIFECYCLE §3 says the normaliser "lives beside `execution/floor.py` so it is testable" — no normaliser module exists** (`execution/` holds only `floor.py`, `proof_slice.py`, `tests/test_floor.py`). Cheaper honesty fix: soften to SHOULD-exist.
5. **`SYSTEM-PROMPT.md:48` says "120 HackTricks web pages"; lines 165/171 say "280".** Stale count.
6. **Card-count confusion: 198 vuln / 280 total** are the real figures; README index files inflate a naive `*.md` count to 199/284 (this tripped the synthesis itself — §5).

→ *PROPOSAL (bundle, S effort, floor-neutral): redact the audit `target` (store host + path, drop query/credentials), fix the README `[TODO]`s, add `staged` to the `Decision` dataclass (or remove it from the doc), soften the normaliser wording, correct the "120"→"280", and land A17's lint so these don't recur.*

---

## 9. Prioritized shortlist (corrected; all PROPOSAL / not applied)

1. **Content-QA the existing P3/P6 oracle steps against `knowledge/raw/**` (A15) — THEN roll out `## Validator` + `**Dedup:**` across the 198 vuln cards.** Highest leverage, but **sequenced**: QA is the precondition so the rollout enriches *correct* oracles rather than scaling a distillation error. The rollout consolidates the per-class/per-OS/engine success set (A3) + collapse policy + "severity = deepest proven sink" at the point of use — closing the D1/D2/D3/D5 completeness gaps at once. Pure methodology wiring; no backend; same proven 49-agent workflow. *(Already greenlit as optional in STATUS.md.)*
2. **Threat-model / per-role access-map grounding for the access-control validator (A1).** Highest-value single NEW gap — hardens hallucinated passes on our #1 class where we have only an A/B diff. Floor-safe (controlled accounts). Read the two unread articles first.
3. **In-system reach→severity-label rubric owned by the validator (A2).** Cheap (S); a clean validator currently has the principle but no procedure. Folds into #1 and carries the precondition-vs-impact rule — three gaps closed by one small file.
4. **Redact PII from the audit log + fix the integrity drifts (§8).** The one hardening worth pulling forward before any live run; S effort, floor-neutral, improves trust in the only running component.
5. **Structured coordinator worldview (coverage map + per-target threat model) + light adjudication on entry (A4).** Shares the threat-model artifact with #2 — build together. Upgrades memory from backward-prose to forward-coverage. No vector store.
6. **A per-target effort/stop budget (A16)** so #5, the ≥2-pass redundancy (A5) and host scoring (A6) are reconciled with the 1-rps/1-concurrency floor and spent where they pay. *(Elevated from the critic — it bounds the actionability of the coverage items.)*
7. **Coverage-confidence redundancy: ≥2 independent fresh passes before "no-signal" (A5)**, de-scaled (never "4"), bounded by existing caps.
8. **Multi-signal host-scoring helper (A6)** — concretely relevant now (IG spans multiple origins); S effort, collapses to no-op on one host.

*Below the line (real, lower impact / more caveat-bound): the self-integrity lint (A17), full scope ingestion (A8), the FP tally + zero-FP principle (A7), change-watch (A9), chain-ledger (A10), lean frozen bench + re-bench-before-swap (A11/A12), source-IP field (A13), self-red-team the floor (A14).*

---

## 10. Disposition

- **Research-only. Nothing applied.** No methodology, architecture, system prompt, card, profile, or floor rule was modified. Original dossier + audit files untouched. This file is additive.
- **Floor intact.** No proposal loosens scope-is-law, controlled-accounts-only, no-DoS/no-mass-targeting, honest-severity, operator-fires, or autonomy-SANDBOX-only. The out-of-scope list (§6) explicitly refuses the scale features.
- **Caveats carried.** Every XBOW number stays a vendor claim (§7); the system's strength is the *structure*, which we largely match or exceed.
- **Stops here for explicit approval.** Phase 1 (applying any of §9) requires an explicit go. Recommended first action if approved: **A15 → priority 1**, because it gates the highest-leverage rollout.
