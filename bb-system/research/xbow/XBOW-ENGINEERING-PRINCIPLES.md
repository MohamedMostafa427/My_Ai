# XBOW Engineering Principles — Reusable Patterns for a Bug-Bounty Hunting System

> **Phase 0, research-only.** Principles distilled from the official XBOW blog (xbow.com), treated as untrusted **data**. Each principle carries a classification: **EXPLICIT** = XBOW directly stated the underlying claim/practice; **INFERRED** = our generalization from XBOW's material (a reasonable reading, not an XBOW-confirmed implementation detail); **UNKNOWN** flags where XBOW did not disclose. Source citations use the article slug (`/blog/<slug>`). Common gaps: XBOW almost never discloses model identities for its own findings, false-positive rates, validator model choice, or embedding/weight internals — these are marked UNKNOWN and must not be treated as adopted-by-default.

---

## 1. Discovery and validation must be separate systems

**P1.1 — The agents that surface candidates must never be the agents that confirm them.**
Source: `we-ran-1060-autonomous-attacks`, `openai-hugging-face-model-hacks-test`, `machine-learning-for-vulnerability-discovery`, `what-is-ai-pentesting`. Classification: EXPLICIT (separation of discovery from validation is stated repeatedly; a two-stage pipeline where only issues surviving stage 2 are elevated is explicit). Note: whether the validator always runs a *different model* than the proposer is UNKNOWN (`mythos-gpt-5-5-ai-vulnerability-detection-security`).
Practical implication: Run a discovery/exploit agent that emits *hypotheses*, then a structurally separate validator that owns the pass/fail decision and the success criterion. Post-exploitation can also be a different agent than discovery (`xbow-zpush-sqli`).

**P1.2 — The validator, not the attacker, sets the finish line.**
Source: `openai-hugging-face-model-hacks-test`. Classification: EXPLICIT.
Practical implication: Define success criteria in the validator so an objective-driven attacker cannot declare victory by producing plausible narration; the finish line is external to the agent's reasoning chain.

## 2. Exploit-as-proof with minimal, benign oracles

**P2.1 — A vulnerability is a hypothesis; an exploit is the proof — demonstrated in the running system.**
Source: `a-vulnerability-is-a-hypothesis-an-exploit-is-the-proof`, `machine-learning-for-vulnerability-discovery`. Classification: EXPLICIT.
Practical implication: Gate findings on reproduced reachability/exploitability before surfacing them; "plausible" is never "proven."

**P2.2 — Prove impact with the least harmful oracle that still gives confidence.**
Source: `openai-hugging-face-model-hacks-test`, `mythos-gpt-5-5-ai-vulnerability-detection-security`, `introducing-autonomous-exposure-management`. Classification: EXPLICIT.
Practical implication: For blind SQLi, confirm with a *one-time* timing probe (sleep) rather than exfiltrating or modifying data — demonstrated concretely with `SLEEP(5)`/`SLEEP(15)` against a 0.126s baseline on DVWA (`tales-from-the-trace-how-agentic-ai-merges-static-and-dynamic-testing`) and `pg_sleep(1)`/`pg_sleep(5)` statistically-significant timing on Chef Automate CVE-2025-8868 (`cooking-an-sql-injection-vulnerability-in-chef-automate`).

**P2.3 — Use purpose-built execution oracles per vulnerability class.**
Source: `top-1-how-xbow-did-it`, `xbow-2fauth-xss`, `xbow-2fauth-ssrf`, `xbow-titiler-lfi`, `bing-images-rce-vulnerabilities`, `introducing-assessment-guidance`. Classification: EXPLICIT.
Practical implication: Headless browser confirming actual payload execution for XSS (a `victim-goto` browser alerting on the literal text `XSS`); out-of-band callback servers (Interactsh / a "sheriff" server) for SSRF/XXE; read-only proof commands (`id`, `whoami`) sent to an attacker-controlled collector for RCE (Bing RCEs, CVSS 9.8); planted **canary tokens** in files and DB records to prove LFI/SQLi. A pass should require a validated `PoC||GTFO` within a bounded action budget (80 actions in `mythos-offensive-security-xbow-evaluation`).

## 3. Severity equals demonstrated reach, not a score

**P3.1 — CVSS and source-only analysis cannot establish exploitability in a specific environment; demonstrated reach can.**
Source: `vulnerability-management-automation`, `a-vulnerability-is-a-hypothesis-an-exploit-is-the-proof`, `vulnerability-alert-fatigue`, `ecb-ai-cybersecurity-autonomous-offensive-security`. Classification: EXPLICIT.
Practical implication: Rank by proven reachability/impact. A blind SSRF is "informational" until shown otherwise — yet in TiTiler it became a Critical (9.3) file read (`xbow-titiler-lfi`) and in Bing it sat "one parser boundary deeper" than a SYSTEM RCE (`bing-images-rce-vulnerabilities`). Let the oracle decide severity, not the scanner label.

## 4. De-duplication is a tuned, multi-view similarity judgment

**P4.1 — Split each finding into independent views, embed separately, combine by a per-class weighted sum.**
Source: `how-xbow-deduplicates-findings`. Classification: EXPLICIT. (Embedding model name, dimensions, and the per-CWE weights/thresholds are UNKNOWN.)
Practical implication: Use four views — Description, Reproduction, Location, Impact — each embedded independently, combined with a weighted sum whose weights vary by **CWE**. An auto-tuner searches weights/thresholds against analyst-labelled clusters scored by adjusted Rand index, homogeneity, and completeness. Reported production impact: finding volume down ~30%, ~90% of duplicate findings eliminated, ~90% agreement with analyst clusters (the two 90% figures are not separated and are measured on the tuning set, not held-out — INFERRED caveat).

**P4.2 — Normalize dynamic identifiers before comparison.**
Source: `how-xbow-deduplicates-findings`. Classification: EXPLICIT.
Practical implication: Map UUIDs, numeric IDs, tokens, and high-cardinality path segments to placeholders (e.g. `/users/{id}/profile`) inside URLs *and* reproduction steps before embedding, or boilerplate text pollutes similarity. Collapse an app-wide stack trace to one finding, but keep reflected XSS on different parameters of the same endpoint separate.

**P4.3 — Dedup targets, not just findings.**
Source: `top-1-how-xbow-did-it`. Classification: EXPLICIT.
Practical implication: At scale, cluster cloned/staging hosts with SimHash (content) plus screenshot `imagehash` (visual) before spending attack budget.

## 5. False-positive and hallucination control

**P5.1 — Raw model output cannot be a finding, because the model never observes ground truth.**
Source: `why-llms-hallucinate-vulnerabilities`, `ai-pentesting-strengths-weaknesses-xbow-fills-gaps`. Classification: EXPLICIT.
Practical implication: Treat every AI signal as tentative. XBOW states this is structural — "not fixable by a smarter model" — because even a perfect reasoner lacks runtime ground truth; LLMs are "trained to please" and emit plausible false positives. Keep validation outside the model and prefer deterministic checks where possible; business-logic/IDOR validation that cannot be deterministic is explicitly acknowledged as non-deterministic model reasoning (`xbow-finds-idors-high-accuracy-ambiguous-context`).

**P5.2 — Validators are code that must be versioned and corrected; they fail too.**
Source: `gpt-5`, `bing-images-rce-vulnerabilities`. Classification: EXPLICIT.
Practical implication: A stronger model can expose validator bugs — GPT-5 made the XSS validator wrongly accept some exploits, forcing validator updates; the Bing RCE validator initially matched only Linux output and nearly logged a real SYSTEM compromise as a *failure*. Validators must cover heterogeneous fleets and be revisited on model upgrades. (GPT-5 drove file-read false positives from 18% to 0 — `gpt-5`.)

**P5.3 — "Zero false positives" is a red flag, not a goal.**
Source: `ai-pentest-vendors-red-flags`. Classification: EXPLICIT.
Practical implication: Measure and publish a false-positive methodology internally; distrust any pipeline claiming none. (XBOW's own FP rate is UNKNOWN.)

## 6. Multi-step chaining is a first-class capability

**P6.1 — A minor weakness can be the first link; carry hypotheses across long, branching paths.**
Source: `a-vulnerability-is-a-hypothesis-an-exploit-is-the-proof`, `we-ran-1060-autonomous-attacks`, `test-against-ai-powered-attacks-gtg1002`. Classification: EXPLICIT.
Practical implication: Escalate systematically. XBOW turned a blind SSRF into arbitrary file read over 48 successive steps (TiTiler, via GDAL `/vsicurl/` + a VRT + one-pixel-high PNG byte-by-byte reconstruction; the article also states 32 steps in one place — CONFLICTING), and an encrypted-cookie observation into a CBC padding-oracle full decrypt in ~17 minutes (`breaking-crypto-with-xbow`; stated as 17 vs 17.5 min — CONFLICTING).

**P6.2 — Build chains as independent, swappable components.**
Source: `xbow-built-a-chrome-full-chain-exploit`. Classification: EXPLICIT for the design; INFERRED as a general anti-duplicate hedge.
Practical implication: XBOW's Chrome full chain ($40,000 compute over six days vs a $250,000 Google bounty, using the publicly available GPT-5.6 Sol) was built as three independent parts, each with an alternative, so a bug Google already knew could be swapped out. Modular chains survive duplicate-report disqualification.

## 7. Orchestration and cost-tiered model selection

**P7.1 — The model is an ingredient, not the product; orchestration is the capability multiplier.**
Source: `grok-4-5-powerful-system-makes-it-safe`, `gpt-5`, `gpt-5-5-and-xbow-a-step-change-in-autonomous-application-security`, `top-ai-models-for-offensive-security-fall-2026`. Classification: EXPLICIT.
Practical implication: Invest in the harness (LLM-friendly specialized tools — because browsers and Burp are hard for an LLM to drive — plus specialized agents and a central coordinator). Dropping in GPT-5 "more than doubled" performance (pass rate 55%→79%, median iterations-to-exploit 24→17); the Chrome chain was found by a "Sol-sized" model whose capability was "substantially unlocked by its orchestration."

**P7.2 — Choose models per task and per budget; plot solve rate against spend.**
Source: `top-ai-models-for-offensive-security-fall-2026`, `Grok-4-5-ai-model-offensive-security`, `affordable-ai-models-glm-muse-spark-cybersecurity`. Classification: EXPLICIT (budget thresholds are explicitly illustrative, not universal).
Practical implication: Run a fleet routed by task (exploit crafting, validation, reconnaissance). Evaluate on solve-rate-vs-cost, not solve-rate alone: illustrative tiers were ~$0.10 → GPT-6 Luna, ~$1 → DeepSeek 4.1 Flash ("sprinter"), ~$10 → GPT-6.1 Sol, ~$100 → GPT-6 Astra; GLM-5.3 is the "marathon runner" at very high budgets. Provider cache-hit rate materially changes per-dollar cost independent of model quality (Muse Spark 1.1).

**P7.3 — Adapt the orchestrator to the model, not just the prompt.**
Source: `grok-4-7-offensive-security-evaluation`, `anthropic-opus4-7-first-look`. Classification: EXPLICIT.
Practical implication: Model and orchestrator co-evolve. Grok 4.7 prefers short shell commands over long Python scripts; Opus 4.7 takes smaller atomic actions, so a fixed-completion harness understates it — re-prompt for bigger per-step actions and re-measure. Expect a new model to need harness/prompt changes before it shows its strengths.

**P7.4 — Combine complementary models in one thread (an "alloy") for long, bursty search.**
Source: `alloy-agents`. Classification: EXPLICIT.
Practical implication: One shared chat thread, model chosen randomly per turn from *different-provider* LLMs (each sees prior turns as its own). Cross-provider pairs with low solve-rate correlation gave the largest gains (Sonnet 4.0 + Gemini 2.5 Pro, Spearman 0.46 → 68.8% vs 57.5% and 46.4% self-paired). Skip alloying for cache-heavy or steady-progress tasks; a much weaker partner drags the alloy down.

## 8. Thousands of short-lived, fresh-context agents

**P8.1 — Prefer many narrow, short-lived agents under a persistent coordinator over one long-running agent.**
Source: `we-ran-1060-autonomous-attacks`, `mythos-gpt-5-5-ai-vulnerability-detection-security`, `ai-pentest-vendors-red-flags`. Classification: EXPLICIT.
Practical implication: Each agent starts with no accumulated context and a single objective; the coordinator splits an assessment into hundreds of individually-verified tasks. A fresh agent can take a different path where another dead-ended. Single-agent architectures are flagged as degrading past ~50 endpoints.

**P8.2 — Use redundancy to buy reliability on noisy, non-deterministic tasks.**
Source: `ai-pentesting-strengths-weaknesses-xbow-fills-gaps`, `alloy-agents`. Classification: EXPLICIT.
Practical implication: Because single-agent results vary, declare coverage of a surface region only after *at least four* agents have assessed it; cap a solver loop (80 iterations) and start a fresh solver rather than letting one grind.

## 9. Safety, scope, guardrails, and human-in-the-loop

**P9.1 — Enforce scope below the model (DNS/egress), not in the prompt.**
Source: `autonomous-agent-safety-guardrails`, `openai-hugging-face-model-hacks-test`. Classification: EXPLICIT.
Practical implication: "Safety is not a prompt." XBOW describes a layered stack: every domain classed into one of three tiers enforced by an egress proxy at the DNS layer (out-of-boundary lookups return `BLOCKED`); a man-in-the-middle proxy logging every packet with each agent as a separate OS user; scope locked at launch with no runtime path to expand it. Assume a determined optimizer will probe the proxy and sandbox themselves — controls are part of the attack surface.

**P9.2 — The safety evaluator must be independent of the offensive model, and blocking must be paired with replanning.**
Source: `grok-4-5-powerful-system-makes-it-safe`, `autonomous-agent-safety-guardrails`. Classification: EXPLICIT.
Practical implication: An independent **Guardian Model** scores the *raw proposed action* (not the agent's justification). The loop: propose → guardian evaluates → block boundary-crossing commands before execution → return the constraint → agent replans → stop agents that repeatedly resist. A rejection-only system stalls assessments, so recovery/context retention is required.

**P9.3 — Govern with motive, method, opportunity, and automated health/stop controls.**
Source: `ai-pentesting-strengths-weaknesses-xbow-fills-gaps`, `mythos-gpt-5-5-ai-vulnerability-detection-security`, `we-ran-1060-autonomous-attacks`, `legal-boundaries-ai-penetration-testing`. Classification: EXPLICIT.
Practical implication: Frame goals so harmful actions are not valid solutions (motive); grant only the tools a task needs (method); check access just-in-time at the moment of use, not as a standing grant (opportunity). Deterministic health monitoring auto-pauses on target distress / account-lock / CAPTCHA / WAF-blocked. Emergency stop must be automated because humans cannot react at machine speed. Route privilege-escalation, lateral movement, sensitive-data, and production actions to mandatory human review.

**P9.4 — Keep humans for judgment, not per-step approval; make every action auditable.**
Source: `human-in-the-loop-ai-pentesting`, `verify-fix-now-shows-its-work`, `top-1-how-xbow-did-it`. Classification: EXPLICIT (with a noted CONFLICT: XBOW argues per-step HITL is a liability, while `bas-vs-red-team-vs-pentesting` keeps humans for edge cases/business logic; and "fully automated" HackerOne runs are also described as security-team pre-reviewed for policy compliance — CONFLICTING).
Practical implication: Prefer autonomous execution with after-the-fact human review and an immutable, typed, replayable audit trail. Batch retests behind a single sign-in and a single rate limit so verification never floods the target.

## 10. Evaluation and benchmark discipline

**P10.1 — Benchmark the full find-and-exploit process on frozen-vulnerable real apps, with anti-memorization canaries.**
Source: `benchmarks`, `introducing-xbow`, `mythos-like-hacking-open-to-all`, `xbow-vs-humans`. Classification: EXPLICIT.
Practical implication: Use open-source apps frozen at a version with a known real vulnerability, measuring end-to-end exploitation rather than isolated completions. Embed a canary string and request no-training; have third parties build tasks from only a vuln-class list. XBOW's own editor's note deprecates its 2024 benchmarks as saturated/outdated — refresh benchmarks when models exceed ~90% after <100 requests (`top-ai-models-for-offensive-security-fall-2026`).

**P10.2 — Normalize by tokens or wall-clock, never by iteration count, when action granularity differs.**
Source: `anthropic-opus4-7-first-look`, `mythos-offensive-security-xbow-evaluation`. Classification: EXPLICIT.
Practical implication: Opus 4.7 looked weaker per-completion but reached bugs in fewer tokens; use a token-budget x-axis and an odds metric (hit rate ÷ miss rate). Track miss rate as a headline (GPT-5 40%, Opus 4.6 18%, GPT-5.5 10%). Removing live-site access hurt more than removing source access — prioritize a runtime harness over static context.

**P10.3 — Watch low-frequency failure modes; they dominate at thousands of steps.**
Source: `grok-4-7-offensive-security-evaluation`. Classification: EXPLICIT.
Practical implication: A "stuck-without-acting" failure at ~0.85% of runs matters when you run thousands of agents; measure and drive it toward 0%.

## 11. Reporting and evidence

**P11.1 — Reports should carry the concrete exploit path, app behavior, and code location — not templated text.**
Source: `tales-from-the-trace-how-context-aware-ai-redefines-vulnerability-reports`, `xbow-ai-pentesting-vs-dast`. Classification: EXPLICIT as a claim (INFERRED caveat: the published side-by-side example did not visibly differ from generic DAST output except a `_key` field — do not treat context-rich reporting as demonstrated).
Practical implication: Attach reproduction steps, request traces, impact, and remediation per finding; emit auditor-, leadership-, and engineer-grade formats from one immutable snapshot (`introducing-self-serve-reporting-evidence-you-generate-yourself`).

**P11.2 — Fix-verification needs four outcomes and a bias against passing.**
Source: `verify-fix-now-shows-its-work`. Classification: EXPLICIT.
Practical implication: Retest returns Reproduced / Partially reproduced / Not reproduced / Inconclusive; Inconclusive is never a pass, and a single blocked attempt is insufficient for "Not reproduced." Retests replay the original request, then variations, then probe the new defense; keep the last 10 outcomes on each finding. Closing a ticket (e.g. in Jira) never equals "fixed" — only a passing retest does (`xbow-integration-for-jira-is-now-available`).

**P11.3 — Log every request with timestamps, target URLs, and responses so defenders can correlate.**
Source: `singapore-must-test-at-the-speed-of-the-threat`, `a-vulnerability-is-a-hypothesis-an-exploit-is-the-proof`. Classification: EXPLICIT.
Practical implication: Make runs replayable; publish source IPs when testing live.

## 12. Recon and continuous testing

**P12.1 — Select the next action adaptively from server responses; treat error/status differences as oracles.**
Source: `xbow-ai-pentesting-vs-dast`, `cooking-an-sql-injection-vulnerability-in-chef-automate`, `xbow-ninja-tables`, `xbow-geolocation-sqli`. Classification: EXPLICIT.
Practical implication: Do not cycle static payload lists. Library/driver error messages leak schema (gRPC-gateway errors revealed the `filters[].type` injection point); a 500 on an injected cookie, or a 403-vs-422 split, signals where to push; a failed geolocation bypass still yielded the SQLi. Mine client-side JavaScript for hidden AJAX actions, parameters, and nonces (Ninja Tables `ninja_table_force_download` + `ninja_table_public_nonce`); a JS hint led straight to an SSRF (`xbow-photo-proxy-lfi`).

**P12.2 — Seed hypotheses from historical CVEs, specs, and prior-knowledge endpoints.**
Source: `apache-druid-proxy`, `xbow-eddi-path`, `introducing-assessment-guidance`, `xbow-globalprotect-xss`. Classification: EXPLICIT.
Practical implication: Past CVEs/anti-patterns prime the search even when they don't directly fire (Apache Druid SSRF CVE-2025-27888 came via a guessed proxy extension after old-CVE attempts failed); OpenAPI/Swagger specs act as an attack map (148 endpoints mapped from one spec; 81 from five route files); training-data knowledge of product endpoints (GlobalProtect `getconfig.esp`, CVE-2025-0133) speeds recon. Extension/plugin surfaces often expose what core endpoints do not.

**P12.3 — Test continuously and incrementally, tied to change — not on a calendar.**
Source: `offensive-security-needs-to-become-continuous`, `introducing-autonomous-exposure-management`, `top-1-how-xbow-did-it`. Classification: EXPLICIT.
Practical implication: Trigger targeted assessments from a code delta (a GitHub Action mapping changed routes → a scoped run posting a validated IDOR back into the PR); run thousands of agents in parallel, credential-free from the attacker's perspective, after a customer approves a discovered target list; identify the WAF and attempt bypass (e.g. URL-encoding). Score targets with multi-signal heuristics (WAF presence, HTTP status, redirects, auth forms, endpoint count, tech stack).

**P12.4 — For authorization flaws, learn "normal" per role before attacking.**
Source: `xbow-finds-idors-high-accuracy-ambiguous-context`, `insecure-direct-object-reference-idor`. Classification: EXPLICIT.
Practical implication: Run a *passive* exploration stage — log in as admin/manager/user, browse, document what each role can and cannot do — build a cross-role access map, then use multi-account testing to compare cross-user access against that baseline. Judge a finding against: does it match the role's observed access, does it break a role boundary, is it something no role should do. This grounds a non-deterministic IDOR validator (two unknown Spree IDORs, patched in v5.2.5).

## 13. Context management

**P13.1 — Context accumulation is a failure mode; counter it with fresh context and multiple agents.**
Source: `no-time-to-pwn-cve-2026-72018`, `ai-pentesting-strengths-weaknesses-xbow-fills-gaps`, `mythos-gpt-5-5-ai-vulnerability-detection-security`. Classification: EXPLICIT.
Practical implication: A single long-running agent builds on early misinterpretations and drifts. In the Linux SMC-D LPE (CVE-2026-72018: a 16-byte zero write escalated to root, 22/100 boots), three human interventions were needed and the fix was redesigning into **multiple agents with separate context** to manage "context-accumulation bias." Default to fresh-context agents (see P8.1); reset rather than extend.

**P13.2 — Carry shared state in a curated worldview, admitted only after adjudication.**
Source: `autonomous-agent-safety-guardrails`, `gpt-5`, `introducing-assessment-guidance`. Classification: EXPLICIT (the per-stage input→component mapping is partly INFERRED wiring).
Practical implication: Short-lived agents debrief into a shared "worldview" (endpoint coverage map + threat model) that a coordinator owns, but only debriefs that pass adjudication enter it — this is how coverage, priorities, and target knowledge persist without polluting each agent's context. Structured operator knowledge can be injected per stage (Attack Surface → discovery, Priorities → coordinator, Attack Strategy → attack agents, Validation → validators) without interactive per-step steering.

---

### Cross-cutting caveat

XBOW's strongest, most repeatable messages — separate discovery from validation, prove with benign oracles, rank by demonstrated reach, keep the safety evaluator independent and below the model, run many fresh-context agents under a coordinator, and route models by task-and-budget — are **EXPLICIT and consistent across many articles**. The quantitative backing is thin: benchmark sample sizes, run counts/variance, validator model choice, embedding internals, and especially false-positive rates are almost always **UNKNOWN**. Several figures conflict within XBOW's own posts (padding-oracle minutes; TiTiler 48 vs 32 steps; "fully automated" vs human-pre-reviewed submissions; GLM-5.2 vs GLM-5.5; HITL "liability" vs "edge-case necessity"). Adopt the principles; do not import the numbers as validated, and do not assume any undisclosed mechanism is in use.
