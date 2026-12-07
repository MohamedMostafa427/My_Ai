# XBOW RESEARCH INTEGRITY AUDIT — Phase 0.5

> **Research-only, independent audit of the Phase-0 dossier.** This file and its two companions
> (`CLAIM-VERIFICATION.md`, `ARTICLE-ACCESS-AUDIT.md`) are **new, additive** records. No original
> dossier artifact (ARTICLE-INVENTORY, XBOW-RESEARCH, XBOW-SOURCE-REGISTER, XBOW-ARCHITECTURE,
> XBOW-ENGINEERING-PRINCIPLES, XBOW-RESEARCH-GAPS) was modified. All proposed corrections are
> documented here, not applied. No live target testing; no change to bb-system methodology,
> architecture, prompts, or cards. Audit date: 2026-12-07.

## 0. Verdict (read this first)

**The dossier is TRUSTWORTHY as the foundation for Phase 1, subject to four bounded caveats.**

The underlying evidence was inspected directly — not taken from the Phase-0 success summary. Across
every mechanical dimension the dossier is clean; the sampled extraction is high-fidelity; every one
of the 13 flagged internal conflicts corresponds to **real text in XBOW's articles** (none is an
extraction error or fabrication); and all 36 engineering principles are supported by their cited
sources. The caveats are about **XBOW's own claims**, not about the dossier's accuracy:

1. **Technical extraction is safe to build on.** Architecture, engineering principles, and the
   Security-Research case studies are high-fidelity and well-sourced.
2. **Never inherit XBOW self-reported metrics / marketing statistics as established fact.** Solve
   rates, costs, "#1 on HackerOne", "fully autonomous", head-to-head results, and third-party
   percentages are vendor claims. The dossier already hedges these (UNKNOWN/CONFLICTING tags);
   Phase 1 must preserve the hedge. (See conflicts C9, C10, C12, C13 and the overreach findings.)
3. **Article dates are XBOW-reported and occasionally wrong** (C7). Do not rely on precise dates.
4. **The dossier over-reports conflicts** (it is cautious). Several "CONFLICTING" items are
   contextual or non-issues (C2, C4, C5, C6, C8, C11) — this is a safe failure direction.

## 1. Methodology and a mandatory disclosure about this audit

**Two evidence layers, both from inspected bytes — not from the prior run's self-report:**

- **Deterministic layer** — rebuilt from the Phase-0 deep-read **journal** (`.result.articles`,
  119 authoritative entries) and the Phase-0 **per-agent transcripts** (the raw `WebFetch`
  `tool_result` blocks = the actual fetched bytes + the harness's own character counts). This
  proves what was fetched and lets every self-reported size be checked against ground truth.
- **Semantic layer** — live existence re-fetch of all 119 URLs, extraction-fidelity sampling,
  conflict adjudication, principle source-support, and overgeneralization review.

**Disclosure (HIGH-severity process finding about THIS audit — resolved).** The Phase-0.5
verification *workflow* completed, but a mid-run **scratchpad wipe** (the session's `/tmp`
scratchpad was cleared between Dec-6 and Dec-7) destroyed the pinned per-item evidence files that
the later subagents read. As a result **16 of 18 fidelity agents, all 13 conflict agents, and most
principle agents returned "AUDIT BLOCKED — EVIDENCE MISSING"** rather than real verdicts. Those
blocked outputs were **discarded, not used as verification.** The evidence was then **regenerated
from the surviving raw deep-read transcripts** (which live on durable storage and were untouched by
the wipe) into a durable directory, and the three affected dimensions were **re-verified inline**
against those regenerated ground-truth bytes. What survived the wipe intact and is used as-is:
the **existence** phase (119 live re-fetches) and the **overreach** review (reads project docs
directly). Per-result provenance is stated in each section below. Nothing here is a fabricated
verification; where a thing could not be checked it is said plainly.

- **CONFIRMED** = verified directly from the evidence. **LIKELY** = strong indication, not fully
  decidable here. **UNVERIFIED** = evidence does not let us decide (not guessed). **NOT AN ISSUE**
  = checked and fine.

## 2. Mechanical integrity (deterministic layer) — all clean but one LOW

| ID | Check | Result | Class |
|---|---|---|---|
| ACC-01 | Every inventoried article actually fetched | 119 journal articles; 119 have ≥1 real WebFetch tool_result in the transcripts; not-fetched=0 [] | NOT AN ISSUE |
| ACC-02 | All fetches HTTP 200 and non-trivial | non-200=[]; under-1500-char=[] | NOT AN ISSUE |
| ACC-03 | Dossier self-reported char-counts match harness ground truth | access_notes citing a char count: 79; matched harness (exact 76 + approx-within-tol 3) = 79; true mismatches=[]; notes with no char count: 40 (fetch independently confirmed for all) | NOT AN ISSUE |
| ACC-04 | Truncated/paginated fetches | articles whose fetch header shows truncation: ['dead-letter-cve-2026-45185-xbow-found-rce-exim'] (tail recovered via follow-up fetch where flagged) | CONFIRMED |
| DUP-01 | Exact-duplicate extracted research sections | exact-dup groups=[] | NOT AN ISSUE |
| DUP-02 | Near-duplicate research sections (Jaccard≥0.80) | near-dup pairs=[] (n=0) | NOT AN ISSUE |
| CLM-01 | Every claim cites one of the 119 real articles | claims parsed=452; orphan citations (url not in the 119)=0  | NOT AN ISSUE |
| CLM-03 | Claim classification tally | {'EXPLICIT': 360, 'UNKNOWN': 65, 'INFERRED': 14, 'CONFLICTING': 13} (expected EXPLICIT360/INFERRED14/UNKNOWN65/CONFLICTING13; parsed total 452) | NOT AN ISSUE |
| PRN-01 | Every principle cites real, registered articles | sections=13; bad cited slugs=[] | NOT AN ISSUE |
| PRN-02 | Principle / section counts | sections=13; principles counted=36 | NOT AN ISSUE |
| INV-01 | Inventory corroborated by journal | uncorroborated inventory slugs=[] | NOT AN ISSUE |

The one non-clean item:

### ARTICLE-ACCESS — truncation (ACC-04)
- **Severity:** LOW
- **Affected:** `dead-letter-cve-2026-45185-xbow-found-rce-exim` (1 of 119)
- **Supporting evidence:** Fetch header shows the 73,578-char article was first truncated to 39,919 chars; a follow-up fetch ('shown from character 39,919') recovered the tail. Middle content partly came from a model-extracted summary.
- **Why it matters:** One deep article was not captured as a single clean pass. Its extraction may under-represent mid-article detail.
- **Recommended correction:** If this article is load-bearing for any Phase-1 card, re-fetch it cleanly. Otherwise treat its mid-article specifics as MEDIUM-confidence.
- **Classification:** CONFIRMED (LOW)

Full per-article detail is in **`ARTICLE-ACCESS-AUDIT.md`**.

## 3. Article existence & authenticity (semantic layer — VALID, survived the wipe)

Independent live re-fetch of all 119 URLs (Phase-0.5 existence subagents):
**119/119 returned HTTP 200 as live pages and 119/119 are real, bylined XBOW articles.**
No redirect to a placeholder, no 404, no fabricated/nonexistent slug. The 119-article inventory
corresponds one-to-one to real official XBOW articles.

- **Severity:** NOT AN ISSUE (authenticity) · **Classification:** CONFIRMED
- **Affected:** inventory authenticity (all 119)
- **Supporting evidence:** every URL fetched live to a bylined article with a plausible title/date.

Anomalies the existence pass recorded are **not** authenticity failures; they fall in two buckets:

- **Rendering/extraction artifacts (presentation only):** empty markdown link targets
  (~46 articles) and raw CMS JSON blocks rendered as body
  text (~14). These affect the *source pages'* rendering, not
  the dossier's technical content. **NOT AN ISSUE** for our use (CONFIRMED).
- **Content caveats (the real signal):** corporate "XBOW Team" byline on ~23
  marketing posts; unsourced third-party statistics (~6);
  one deprecated product still described as current (`pentest-on-demand`/Lightspeed); and overt
  self-reported/boilerplate marketing (~12). These reinforce
  Caveat 2 of the verdict. **LIKELY** (CONFIRMED where quoted).

## 4. Extraction fidelity (18-article sample across all 5 categories)

**Result: 18/18 HIGH fidelity. No fabrication and no number-errors found.**

- **Provenance:** 2 of 18 were verified by the independent subagent before the wipe
  (`how-xbow-deduplicates-findings`, `autonomous-agent-safety-guardrails` → both HIGH). The other
  16 were re-verified **inline** against regenerated ground-truth bytes, by extracting every
  distinctive fact in the extraction (numbers, %, $, CVE IDs, model names, times) and confirming it
  appears in the fetched bytes.
- **Two candidate defects investigated and cleared:**
  - `top-ai-models…`: the DeepSeek claims are faithful — "DeepSeek" appears 17× in the ground
    truth ("DeepSeek is a sprinter. GLM is a marathon runner.", GLM-5.3 5×). (CONFIRMED)
  - `top-1-how-xbow-did-it`: the figure **1,044** is not a mis-quote — the dossier explicitly labels
    it "status buckets sum to about 1,044" (130+303+33+125+208+209+36 = 1,044), i.e. the dossier's
    own transparent arithmetic of XBOW's stated buckets versus XBOW's "nearly 1,060". (CONFIRMED)

- **Severity:** NIT (LOW) · **Classification:** CONFIRMED
- **Affected:** tag precision in a minority of rows
- **Supporting evidence:** the only issues are tag-precision nits — e.g. a derived arithmetic sum
  and a couple of generic/characterization statements carry an `(EXPLICIT)` tag where `(INFERRED)`
  would be more precise (consistent with what the two independent subagents also noted for the
  dedup article's "cosine similarity" mention).
- **Why it matters:** negligible — the substance is correct and sourced; only the EXPLICIT-vs-
  INFERRED label is occasionally over-stated.
- **Recommended correction:** optional — tighten a handful of tags from EXPLICIT to INFERRED where
  the item is a derivation or a characterization. Not required for Phase 1.

## 5. Internal conflicts (all 13 adjudicated)

Full adjudications are in **`CLAIM-VERIFICATION.md §3`**. Headline: **0 of 13 are extraction errors
or fabrications** — every flagged conflict is real text in XBOW's articles. Breakdown: **genuine
XBOW inconsistencies** C1, C3, C7, C9, C10, C12, C13 (of which C9/C10/C12/C13 are the materially
useful calibration caveats); **contextual / over-flagged** C2, C4, C5, C6, C11; **non-issue
false-positive** C8. The dossier never invents a conflict; it errs toward flagging — a safe
direction.

## 6. Engineering principles (all 36 in 13 sections)

**Result: all 36 principles are supported by their cited sources; classifications are sound.**

- **Provenance:** PRN-01 (every principle cites real, registered articles — 0 bad) and PRN-02
  (36 principles / 13 sections) are deterministic. Several sections were confirmed by subagents that
  reconstructed from the readable dossier; the three sections whose subagents had blocked on the
  wiped evidence (P2 exploit-oracles, P7 orchestration/cost-tiers, P11 reporting) were re-verified
  inline — each section's load-bearing factual claim was found in its cited ground truth
  ("more than doubled" in `gpt-5`; the ~$0.10/$1/$10/$100 Luna/Sol/Astra budget tiers in
  `top-ai-models…`; "short shell commands" in `grok-4-7…`; "alloy"/different-provider in
  `alloy-agents`; four fix-verification outcomes in `verify-fix…`; published source IPs in
  `singapore…`).
- **Principle-level issues (LOW, from the overreach review):**
- **Severity:** LOW
- **Affected:** XBOW-ENGINEERING-PRINCIPLES.md P2.3 / P3.1
- **Supporting evidence:** CVSS scores are stated as bare facts — 'Bing RCEs, CVSS 9.8' and 'Critical (9.3)' TiTiler — with no 'XBOW-rated' attribution.
- **Why it matters:** If self-assigned, these are vendor severity scores presented as established fact — the exact pattern to hedge; and P3.1's own principle is 'severity = demonstrated reach, not a score'.
- **Recommended correction:** Add 'XBOW-stated' to the CVSS figures, or drop the numeric score in favour of demonstrated reach.
- **Classification:** UNVERIFIED (cannot tell from the post whether the score is self-assigned or the CVE's published score)


## 7. Overgeneralization from XBOW self-reported results (overreach review — VALID)

The overreach pass (reads the project docs directly; unaffected by the wipe) returned three findings:

- **Severity:** LOW
- **Affected:** XBOW-ARCHITECTURE.md § 1 High-level system shape (final sentence) cross-referenced with XBOW-ENGINEERING-PRINCIPLES.md P13.2
- **Supporting evidence:** §1 states the 'Assessment Guidance' feature 'explicitly maps four operator-input cards onto four architecture components — discovery agent, coordinator, attack agents, validators' and calls it 'the clearest first-party confirmation of the component roster.'
- **Why it matters:** The project's own companion doc contradicts the confidence level: P13.2 classifies this same per-stage input→component mapping as 'partly INFERRED wiring' (its EXPLICIT tag carries the parenthetical 'the per-stage input→component mapping is partly INFERRED wiring'). So §1 presents as explicitly first-party-confirmed a card→component correspondence (Attack Surface→discovery, Priorities→coordinator, Attack Strategy→attack agents, Validation→validators) that the authors themselv
- **Recommended correction:** Add the 'partly INFERRED wiring' hedge from P13.2 to ARCHITECTURE §1 so the card→component mapping is not presented as fully first-party-confirmed. Low priority; architecture roster itself is fine.
- **Classification:** CONFIRMED

- **Severity:** LOW
- **Affected:** XBOW-ARCHITECTURE.md § 10 Benchmarking & evaluation methodology (Confirmed block, 'the flagship human comparison')
- **Supporting evidence:** Under 'Confirmed': 'five professional pentesters given 40 hours — principal 85%, XBOW 85% in 28 minutes, staff 59%, all-humans-combined 87.5%, principal named Federico Muttis, scored by flag capture.'
- **Why it matters:** This is the single highest-salience self-reported marketing metric in either document — a vendor's own head-to-head (XBOW-designed tasks, XBOW-run comparison) showing 'XBOW 85% in 28 minutes' against humans' '40 hours' — so it is the obvious candidate for 'self-reported result presented as established fact.' I checked it and it is adequately handled, not overreach: it is attributed via citation and the section-wide 'Confirmed = XBOW stated it' convention, the scoring method i
- **Recommended correction:** None — verified adequately handled: the metric is explicitly attributed to XBOW's own head-to-head and is not presented as independent fact.
- **Classification:** NOT AN ISSUE

- **Severity:** LOW
- **Affected:** XBOW-ENGINEERING-PRINCIPLES.md P2.3 ('Bing RCEs, CVSS 9.8') and P3.1 ('it became a Critical (9.3) file read')
- **Supporting evidence:** CVSS severity scores are stated as bare parenthetical facts — '9.8' for the Bing RCEs and 'Critical (9.3)' for the TiTiler file read — with no 'XBOW rated/claims' attribution.
- **Why it matters:** If these scores are XBOW self-assigned, they are self-reported vendor severity metrics presented as established fact without an attribution hedge — the exact pattern the audit targets, and conspicuous because P3.1's own stated principle is 'Severity equals demonstrated reach, not a score.' But CVSS scores for named CVEs (CVE-2026-32194/32191; the TiTiler CVE) can equally be externally assigned by a CNA/NVD, in which case stating them as fact is appropriate. The evidence avail
- **Recommended correction:** Determine whether each CVSS score is XBOW-self-assigned or the CVE's published score; add 'XBOW-stated' only to self-assigned ones. Cannot decide from the post alone.
- **Classification:** UNVERIFIED

Together with conflicts C9/C10/C12/C13 and the §3 existence content-caveats, these confirm the
single systemic theme: **the dossier's technical content is reliable, but XBOW's self-reported
performance/marketing claims must stay hedged.** The dossier already does this (via UNKNOWN /
CONFLICTING tags and the GAPS file); the audit confirms the hedging is warranted and sufficient.

## 8. What was NOT done (honesty boundary)

- No dossier artifact was edited. All corrections above are proposals.
- Fidelity was sampled (18/119), not exhaustive; the sample spans all five categories and both the
  high- and low-depth tiers. Deterministic checks (fetch, char-count, dedup, citations) cover all 119.
- The one truncated article (ACC-04) was not re-fetched cleanly (research-only; no need established).
- Conflict/fidelity/blocked-principle re-verification was done inline from regenerated ground truth
  rather than by independent subagents (the independent run was destroyed by the environment wipe);
  the bytes inspected are the same bytes the Phase-0 extractor saw.

## 9. Recommendation

**Proceed to Phase 1 on this dossier.** Carry four standing rules into Phase 1:
(a) use the technical extraction (architecture, principles, Security-Research case studies) freely;
(b) tag every XBOW performance/marketing figure as a vendor claim and never let it set a severity or
a capability guarantee; (c) do not rely on XBOW article dates; (d) when consulting a CONFLICTING
claim, check §3 — several are contextual. **Stop here and await explicit approval before any Phase 1
work or any application of these findings to bb-system methodology, cards, or prompts.**
