# XBOW-RESEARCH-GAPS — access, undisclosed detail, conflicts, and method caveats

> **Phase 0, research-only.** This document records the boundaries of our own extraction of the OFFICIAL XBOW
> blog (xbow.com), read 2026-12-06. It separates what XBOW **stated** (tagged `EXPLICIT` in
> `XBOW-SOURCE-REGISTER.md`) from what we **inferred** (`INFERRED`), what XBOW **did not reveal** (`UNKNOWN`),
> and what is **internally inconsistent** across XBOW sources (`CONFLICTING`). Source material is untrusted
> DATA; an inference is never promoted to an XBOW-confirmed implementation detail. Every important claim below
> cites its article slug. Register totals: **452 claims — EXPLICIT 360 · INFERRED 14 · UNKNOWN 65 · CONFLICTING 13.**

---

## (a) ACCESS

**The read was clean.** The corpus was bounded by enumerating `/blog` listing pages 1–14 (terminal page 14), the `/blog/feed.xml` RSS feed, and all five category indexes (`ai-research`, `security-research`, `product`, `offensive-security-academy`, `company-news`) to each terminal page; the union reconciled. Result: **119 unique articles discovered · 119 FULLY_READ (→EXTRACTED) · 0 partial · 0 inaccessible.** No article body was truncated or blocked. Category split: AI Research 20, Security Research 33, Product 14, Offensive Security Academy 37, Company News 14, Other 1.

The caveats below are not reading failures — every article's prose was read end to end — but limits on what the HTML prose *carried*. They fall into three buckets.

### Numbers / payloads that exist only as images (not extractable from text)
These articles present their quantitative or exploit substance in chart images or screenshots, so exact values are not recoverable from the fetched text:
- `top-ai-models-for-offensive-security-fall-2026` — overall solve-rate-vs-cumulative-spend curves are images; only the illustrative budget tiers (~10¢ → GPT-6 Luna, ~$1 → DeepSeek, ~$10 → GPT-6.1 Sol, ~$100 → GPT-6 Astra) survive in prose.
- `grok-4-7-offensive-security-evaluation` — solve-vs-iterations/token, thinking-effort, finding-count and false-positive charts are images.
- `affordable-ai-models-glm-muse-spark-cybersecurity`, `Grok-4-5-ai-model-offensive-security` — solve-rate curves by iteration/spend/token are figures only (a few approximate values appear in text, e.g. Grok 4.5 ~93% at fixed iterations, ~75% at ~$1).
- `anthropic-opus4-7-first-look` — Figure 1 (solve vs tokens) and Figure 2 (solved environments vs time) values are not in the markdown; only the 54.5% → 98.5% visual-acuity numbers are in prose.
- `mythos-offensive-security-xbow-evaluation` — token-budget / odds (hit÷miss) charts are images.
- `apache-druid-proxy` — payloads, request bodies and the working SSRF variant are in screenshots only.
- `breaking-crypto-with-xbow` — the padding-oracle exploit code appears only as images.
- `xbow-zpush-sqli`, `xbow-zoo-project-arb` — proof is in screenshots; PoC request syntax is not in text.

### Empty / placeholder links not followed
Links that resolved to nothing in the fetched markdown, or that pointed to artifacts we deliberately did not fetch:
- `autonomous-agent-safety-guardrails` — the third-party incident citations (Anthropic/Meta containment cases) are **empty hrefs**, so those claims rest entirely on XBOW's own summary.
- `alloy-agents` — "data is shared" link not captured; `introducing-xbow` — the "detailed traces" link has no target; `xbow-zpush-sqli` — BlackHat 2025 validators-talk href empty; `apt-attacks-explained` — closing CTA href empty.
- `breaking-crypto-with-xbow` and `xbow-zoo-project-arb` — full agent traces are linked but were not read.

### Companion posts / whitepapers referenced but not fetched
- `xbow-built-a-chrome-full-chain-exploit` — bug identities, CVEs and exploit mechanics are **deferred to a companion post** (absent here).
- `mythos-gpt-5-5-ai-vulnerability-detection-security` — points to a "forthcoming whitepaper."
- `how-cisos-can-close-the-ai-security-gap` — closes on a whitepaper, *"The Next Six Months of Offensive Security."*
- `mythos-like-hacking-open-to-all` — agent-architecture detail deferred to a "previous post" (not fetched).
- `a-vulnerability-is-a-hypothesis-an-exploit-is-the-proof` — links a companion AppSec operating-model piece.
- Note: several intra-blog companions *were* captured elsewhere in the corpus (the `xbow-titiler-rce` LFI companion = `xbow-titiler-lfi`; the `xbow-2fauth-xss` SSRF companion = `xbow-2fauth-ssrf`; the `ai-application-pentesting-cost-coverage-risk-reduction` red-flags guide = `ai-pentest-vendors-red-flags`), so those cross-references are internally resolved.

---

## (b) UNDISCLOSED TECHNICAL DETAIL

XBOW references many mechanisms it does not reveal. The following are drawn from `UNKNOWN`-tagged claims and explicit "not disclosed" notes.

**Deduplication embedding model & per-CWE weights.** `how-xbow-deduplicates-findings` is the single most architecturally detailed post, yet the core parameters are withheld: the **embedding model name and dimensionality**, and the **per-CWE view weights and similarity thresholds** produced by the auto-tuner. What *is* EXPLICIT: four independent per-finding views (Description, Reproduction, Location, Impact), each embedded separately; a per-CWE weighted sum over cosine similarity; normalization of URLs/paths/dynamic IDs to placeholders (e.g. `/users/{id}/profile`) before embedding; and a tuner scored on adjusted Rand index, homogeneity and completeness against analyst clusters.

**Production models, orchestrator and router internals.** Model-evaluation posts name models freely (Opus 5.5/5.0, GPT-6.1 Sol/GPT-6 Astra/GPT-6 Luna, DeepSeek 4.1 Flash, GLM-5.3, Grok 4.5/4.6/4.7, Mythos, Muse Spark 1.1, GPT-5/5.4/5.5/5.6 Sol, Opus 4.6/4.7, Sonnet 3.5–4.6, Haiku 4.5, Gemini 2.5 Pro, GPT-4.1, o3, Grok-4, DeepSeek R1). But the posts repeatedly state XBOW "maintains a fleet of models" routed by task (exploit crafting, validation, reconnaissance) **without disclosing which model fills which role in the production pipeline** (`Grok-4-5-ai-model-offensive-security`, `mythos-like-hacking-open-to-all`). The toolkit internals and coordinator design are explicitly not disclosed (`gpt-5`). The flagship wins were deliberately done on **publicly available** models (the Chrome chain on GPT-5.6 Sol, not a specialized security model — `xbow-built-a-chrome-full-chain-exploit`).

**Exact agent prompts and exploit artifacts.** `xbow-titiler-lfi` withholds the exact VRT contents and full agent prompts; `breaking-crypto-with-xbow` keeps exploit code in images; most case studies show only partial trace excerpts (several "edited for brevity," e.g. `xbow-scoold-vuln`). The only prompt text quoted verbatim anywhere is the Opus 4.7 "ambitious instructions" rewrite (`anthropic-opus4-7-first-look`).

**Validator internals and success criteria.** The attacker/validator split is a constant EXPLICIT theme, but the validator's *implementation* is UNKNOWN across posts: whether the validator uses a different model from the proposer and the coverage-sufficiency criterion are not actually specified (`mythos-gpt-5-5-ai-vulnerability-detection-security`); the "fleet of validator AI agents" count, design and acceptance criteria are undisclosed (`human-in-the-loop-ai-pentesting`); and **no validator false-positive or precision rate is published anywhere** (`top-1-how-xbow-did-it`, `ai-pentesting-strengths-weaknesses-xbow-fills-gaps`, `xbow-finds-idors-high-accuracy-ambiguous-context`). Named validator tools appear without internals: `check-sqli` (`tales-from-the-trace-how-agentic-ai-merges-static-and-dynamic-testing`, `xbow-zpush-sqli`), the headless `victim-goto` XSS oracle (`xbow-2fauth-xss`), and a "sheriff"/Interactsh callback oracle (`xbow-2fauth-ssrf`).

**Benchmark contents and methodology.** The recurring "85% on 104 benchmarks in 28 minutes vs a senior pentester's 85% in 40 hours" result is cited in at least six posts (`core-components-ai-pentesting-framework`, `can-ai-replace-human-pentesters`, `xbow-ai-pentesting-vs-dast`, `what-is-ai-pentesting`, `xbow-vs-humans`), but benchmark composition, scoring method, run count and variance are undisclosed, and whether the 40-hour budget was per-pentester or pooled is UNKNOWN (`xbow-vs-humans`). The original 104/543 benchmark sets are **self-declared outdated** by editor's notes (`benchmarks`, `introducing-xbow`); the harder successor benchmark (frozen vulnerable OSS versions) has **no disclosed contents or numeric solve rates**.

**Guardrail/safety quantitative behavior.** The six-layer safety architecture is richly described (DNS-layer egress proxy, three domain tiers, per-OS-user agents, MITM logging proxy, independent Guardian Model scoring raw actions, deterministic health/lifecycle monitoring, immutable audit trail — `autonomous-agent-safety-guardrails`), but **no block rates, false-positive rates, latency or sample sizes are given**, and the **Guardian's own error rate and failure handling are not described**. `grok-4-5-powerful-system-makes-it-safe` gives only qualitative relative statements ("blocked at a rate comparable to or higher than" other models, "almost never stopped"); absolute rates, costs and latency are UNKNOWN.

**Vendor-withheld exploit mechanics (coordinated disclosure).** Several flagship findings are announced with mechanics held back: the three Microsoft RCEs withheld at Microsoft's request (`three-rce-vulnerabilities-in-microsoft-identified-xbow`); `CVE-2026-21536` mechanism not elaborated (`bing-images-rce-vulnerabilities`); React2Shell `CVE-2025-55182` payload structure and version ranges not disclosed (`react2shell-cve-2025-55182-a-wake-up-call-for-modern-web-security`); PHP2shell method/payloads/CVE ids not disclosed (`php2shell-patch-today-then-prove-it`); the GlobalProtect WAF-bypass payload withheld (`xbow-globalprotect-xss`); and the human team's Exim stack-leak technique withheld (`dead-letter-cve-2026-45185-xbow-found-rce-exim`).

**Headline metrics without methodology.** "80x faster than manual teams" and "over 1,400 zero-day vulnerabilities" have no stated methodology, timeframe or zero-day definition (`the-chaos-phase-ai-cybersecurity-threats-2025`); "deterministic validation" is named but never described (`scaling-red-team-operations-without-hiring`); and the model used for most trace walkthroughs is not disclosed (`tales-from-the-trace-how-agentic-ai-merges-static-and-dynamic-testing`, `tales-from-the-trace-how-xbow-reasons-its-way-into-finding-idors`).

---

## (c) CONFLICTING / INCONSISTENT CLAIMS

The register tags **13** claims `CONFLICTING`. Each is an inconsistency *within* a post or *across* XBOW posts, not a disagreement with us.

1. **Model naming — GLM version.** `affordable-ai-models-glm-muse-spark-cybersecurity` names both **GLM-5.2** and **GLM-5.5** for the same "frontrunner" model within one article.
2. **Benchmark-saturation / miss-rate scope.** `mythos-like-hacking-open-to-all` reports miss rates (GPT-5 40%, Opus 4.6 18%, GPT-5.5 10%) without stating whether they are overall or black-box-only — ambiguous because the post also claims black-box GPT-5.5 beats GPT-5 *with* source.
3. **Padding-oracle timing.** `we-ran-1060-autonomous-attacks` gives the exploit time as **17 minutes** in the intro and **17.5 minutes** in the body (the standalone `breaking-crypto-with-xbow` post says 17 min 30 s).
4. **IDOR CVE mapping.** `tales-from-the-trace-how-xbow-reasons-its-way-into-finding-idors` lists both `CVE-2026-22588` and `CVE-2026-22589` under the "Finding 1" heading while describing two findings, never mapping a CVE to Finding 2.
5. **TiTiler step count.** `xbow-titiler-lfi` heads the run "48 Steps" but its conclusion says **32 steps** in under 14 minutes for the same run.
6. **Title vs body — vuln class.** `xbow-photo-proxy-lfi` is titled "File Inclusion," but the body describes an **SSRF with `file://`** reads.
7. **Date vs changelog.** `xbow-ninja-tables` is dated **8/14/2024** yet cites a Ninja Tables changelog entry dated **July 9, 2025** (post-dating its own publication).
8. **API launch date.** `introducing-the-xbow-public-api` is dated **3/30/2026** but states the API launched **February 1, 2026.**
9. **"Fully automated" vs human pre-review.** `top-1-how-xbow-did-it` calls the HackerOne submissions "fully automated" while also stating the security team **pre-reviewed** findings before submission.
10. **Autonomous business-logic capability.** `continuous-attack-surface-testing-vs-penetration-testing` rates autonomous business-logic testing "stronger" and novel discovery "Strong," while `scaling-red-team-operations-without-hiring` and `bug-bounty-alternatives` keep **business logic and novel paths human-led**.
11. **Human-in-the-loop value.** `human-in-the-loop-ai-pentesting` frames per-step human checkpoints as slow and a liability, conflicting with `bas-vs-red-team-vs-pentesting`, which says human oversight remains important for edge cases and business logic.
12. **Traditional-pentest cost.** `what-is-ai-pentesting` gives **$10,000–$35,000** while `how-often-penetration-testing` says **"up to $30K"** (and `traditional-pentesting-vs-ai-pentesting` says "about $30,000"; `ai-transforming-offensive-security` says "$10K–$30K").
13. **HackerOne rank wording.** `xbow-vanta` boilerplate says **"#1 on HackerOne … in the US,"** while `xbow-on-hackerone-whats-next` says **"#1 globally in Q2."**

**Adjacent reconciliation gaps (not separately tagged CONFLICTING but noted in the extraction):** `alloy-agents` never reconciles its headline 25%→40%→55% progression with its 68.8% table figure, and the table's counting method is unstated (tagged UNKNOWN). In `top-1-how-xbow-did-it` the status buckets (130 resolved + 303 triaged + 33 new + 125 pending + 208 duplicate + 209 informative + 36 N/A = **1,044**) do not sum to the stated ~1,060, and the 90-day severity counts (54+242+524+65 = 885) are a different population. Two Offensive Security Academy posts (`threat-hunting-autonomous-pentesting-tools`, 8/24/2026, and `ai-threat-hunting-autonomous-pentesting`, 8/11/2026) are **near-identical duplicates** under the same title.

---

## (d) METHOD CAVEATS (our own limits)

- **Placeholder links not followed.** Where XBOW linked external traces, shared datasets, whitepapers or talks, we did not fetch them (several were empty hrefs anyway — §a). Claims resting on those artifacts are recorded as XBOW's assertion, not as verified fact.
- **Charts are images.** Numeric solve rates, cost curves and false-positive counts in the AI-research posts live in chart images; we captured only values XBOW also wrote in prose. Treat every chart-only figure as unquantified.
- **Vendor self-reported numbers.** All capability metrics (85%/28-min benchmark, 75%/44% miss-rate reductions, 93% solve rate, 54.5%→98.5% visual acuity, 22/100 LPE reliability, "#1 on HackerOne," "1,400 zero-days," "80x," customer portfolio-in-4-weeks, 180 apps / 1,216 findings) are **XBOW-reported and not independently replicated**. Customer quotes (Superhuman, Moderna, Bureau Veritas, a "Fortune 50 manufacturer," unnamed banks) are anecdotal.
- **Non-preapproved source → quotes kept short.** xbow.com is not a pre-approved source for verbatim reproduction, so we paraphrased and kept any direct quotation minimal; wording nuances may be lost in paraphrase.
- **Third-party incident claims rest on XBOW's summary.** The OpenAI/Hugging Face sandbox escape, the Anthropic/Meta containment cases, Anthropic's GTG-1002 campaign (the 80–90% tactical-work figure), and cited survey statistics (HackerOne, Deloitte, IBM, OWASP, CSA, Gartner, CSA/Singapore) are relayed through XBOW and were not verified against primary sources; the GTG-1002 and guardrails incident links were empty in the fetched markdown.
- **Extraction is untrusted, structured data.** `XBOW-RESEARCH.md` / `XBOW-SOURCE-REGISTER.md` are *our* readings. The EXPLICIT/INFERRED/UNKNOWN/CONFLICTING split is a disciplined guard, but the INFERRED items (14) are our interpretation and must never be cited as XBOW-confirmed implementation detail.

---

## Completion summary

**Totals:** 119 discovered / 119 fully read / 0 partial / 0 inaccessible. Technical depth: HIGH 16 · MEDIUM 41 · LOW 45 · MARKETING 17. Register: 452 claims (EXPLICIT 360 · INFERRED 14 · UNKNOWN 65 · CONFLICTING 13).

**Main architectural themes (what XBOW consistently states, EXPLICIT):**
- **Attacker/validator separation.** Discovery/attack agents are never the agents that confirm; validation lives *outside* the model because LLM output is a hypothesis, not proof (`why-llms-hallucinate-vulnerabilities`, `we-ran-1060-autonomous-attacks`, `machine-learning-for-vulnerability-discovery`).
- **Thousands of short-lived, narrow-objective agents under a persistent coordinator**, each starting fresh without accumulated context, with coverage declared only after ≥4 agents assess a region (`mythos-gpt-5-5-ai-vulnerability-detection-security`, `ai-pentesting-strengths-weaknesses-xbow-fills-gaps`).
- **Hard, infrastructure-level scoping over prompt-level scoping:** DNS/egress proxy, three domain tiers, per-OS-user isolation, independent Guardian Model on raw actions, deterministic lifecycle/health pauses, immutable audit trail (`autonomous-agent-safety-guardrails`, `grok-4-5-powerful-system-makes-it-safe`).
- **Benign, deterministic validation primitives** where possible (SQLi via `pg_sleep`/timing, SSRF via OOB callback, XSS via headless-browser execution, LFI/SQLi via canary tokens), with business-logic/IDOR validated by model reasoning grounded in an observed per-role baseline (`xbow-finds-idors-high-accuracy-ambiguous-context`, `introducing-assessment-guidance`).
- **Model-agnostic fleet routed by task**, plus the cross-provider "alloy" (one thread, random per-turn model choice; 80-iteration solver cap) (`alloy-agents`, `mythos-offensive-security-xbow-evaluation`).
- **Multi-view embedding deduplication tuned per CWE**, and a continuous discover→exploit→validate→retest loop with four Verify-Fix outcomes (`how-xbow-deduplicates-findings`, `verify-fix-now-shows-its-work`).

**Most important lessons for a bug-bounty hunting system:**
- Gate every finding on **reproduced reachability** with a deterministic check outside the model; keep discovery and validation in separate agents/models.
- Prove impact **benignly** — timing/sleep for SQLi, OOB callback for SSRF, headless-browser alert for XSS, canary retrieval for LFI — "the same confidence without the leak."
- Use **redundancy** (≥4 agents per surface; cross-provider alloys for long, bursty, dead-end-heavy search) and **multi-agent context separation** to counter context-accumulation bias (`no-time-to-pwn-cve-2026-72018` needed exactly this).
- Concrete, transferable primitives demonstrated on real targets: mine client-side JS for hidden actions/endpoints/nonces (`xbow-ninja-tables`, `xbow-salesforce-xss`); feed source code to recover from failed blind payloads; use library error messages as oracles (TiTiler/GDAL, Akamai XXE, Chef Automate gRPC schema leak); namespaced SVG XSS to evade HTML-tuned WAF signatures (`xbow-globalprotect-xss`); path-parameter/normalization auth bypass via `getRequestURI()` (`xbow-scoold-vuln`); URL-fragment MIME-inference bypass (`xbow-2fauth-ssrf`); shipped/default secrets; expression/band-math params as code-injection sinks (`xbow-titiler-rce`); import/migration parsers as higher-yield than direct uploads.
- **Re-test vendor fixes and hunt variants / alternate routes** to the same function (`dont-make-it-easy-for-attackers-5-common-appsec-gaps`, `verify-fix-now-shows-its-work`); balance persistence against over-persistence.
- **Deduplicate** with independent views + normalized dynamic identifiers before comparison, tuned per vulnerability class.

**Remaining research gaps:**
- No model assignment for the **production** pipeline (which models do discovery vs validation vs coordination); dedup **embedding model and per-CWE weights/thresholds**; validator implementation, coverage-sufficiency criteria, and any **false-positive/precision rate** (never published).
- Guardian error rate, block rates and latency; benchmark contents/scoring/run-count/variance (current benchmarks self-declared outdated; successor contents undisclosed).
- Agent prompts, VRT contents and exploit code (frequently images); exploit mechanics for Chrome full-chain, the three Microsoft RCEs, React2Shell and PHP2shell (deferred or vendor-withheld).
- All capability metrics remain **vendor self-reported with no independent replication**; the "The Next Six Months of Offensive Security" whitepaper and the deferred architecture/trace artifacts were not fetched and are the highest-value next pulls if access is later approved.
