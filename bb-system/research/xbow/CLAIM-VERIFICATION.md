# XBOW CLAIM VERIFICATION — Phase 0.5

> Research-only companion to `RESEARCH-INTEGRITY-AUDIT.md`. Traces the dossier's 452 claims to their
> cited articles, adjudicates all 13 CONFLICTING claims against ground-truth bytes, and records
> principle source-support. No original artifact modified. Audit date: 2026-12-07.

## 1. Claim → source traceability (all 452 claims)

- **Severity:** NOT AN ISSUE · **Classification:** CONFIRMED
- **Affected:** `XBOW-SOURCE-REGISTER.md` (452 claims)
- **Supporting evidence:** claims parsed=452; orphan citations (url not in the 119)=0 
- **Classification tally (CLM-03):** {'EXPLICIT': 360, 'UNKNOWN': 65, 'INFERRED': 14, 'CONFLICTING': 13} (expected EXPLICIT360/INFERRED14/UNKNOWN65/CONFLICTING13; parsed total 452)
- **Why it matters:** every claim is attributable to one of the 119 verified-real articles; there
  are no orphan citations (claims pointing at a non-existent/unlisted source) and the class tally
  reproduces the dossier's stated 360/14/65/13 exactly.
- **Recommended correction:** none.

The claim classifications were not re-derived item-by-item (452 rows); instead the tally was
reconciled, every citation URL was confirmed to resolve to a real article, and fidelity sampling
(§ RESEARCH-INTEGRITY §4) spot-checked that EXPLICIT claims are genuinely stated in the source. One
systematic nit surfaced by sampling: a small number of EXPLICIT tags cover derived sums or
characterizations that would be better tagged INFERRED (LOW; see integrity audit §4).

## 2. How the 13 CONFLICTING claims were tested

Each conflict's involved article(s) were re-fetched-to-disk during the Phase-0 deep read; those
exact bytes were reloaded and the disputed spans extracted and read. Verdicts use: **REAL** (a
genuine XBOW inconsistency), **CONTEXTUAL** (different contexts/senses reconcile it), **EXTRACTION-
ERROR** (the dossier misread the source), **NOT A CONFLICT** (false-positive flag).

**Summary: 0 EXTRACTION-ERRORs. 7 REAL (4 materially useful), 5 CONTEXTUAL, 1 NOT-A-CONFLICT.**

## 3. The 13 conflicts, adjudicated

### C1 — One post names both GLM-5.2 and GLM-5.5 for the same 'frontrunner' model.
- **Verdict:** REAL (trivial intra-post slip)
- **Severity:** LOW
- **Affected article(s):** affordable-ai-models-glm-muse-spark-cybersecurity
- **Supporting evidence:** GT bytes: "So GLM-5.2 is not the next Mythos" vs later "it has the potential to outperform even GLM-5.5 (currently the frontrunner in that region)". Both version strings are in the one article.
- **Why it matters:** A genuine but inconsequential version-number inconsistency in XBOW's own copy (same model family). It does NOT undermine the dossier — the dossier faithfully caught and flagged a real one-word XBOW slip, which is positive evidence of extraction fidelity.
- **Recommended correction:** Keep the CONFLICTING tag; annotate 'XBOW copy slip, same model, impact nil.' No dossier change needed.
- **Classification:** CONFIRMED

### C2 — Miss-rate figures not scoped overall-vs-black-box; also claims black-box GPT-5.5 beats GPT-5-with-source.
- **Verdict:** CONTEXTUAL (source is internally consistent; over-flagged)
- **Severity:** LOW
- **Affected article(s):** mythos-like-hacking-open-to-all
- **Supporting evidence:** GT: headline miss rates (GPT-5 40%, Opus 4.6 18%, GPT-5.5 10%) are stated under 'primary metric … miss rate', THEN a following section explicitly 'break[s] out black box vs. white box'. The 'black-box GPT-5.5 beats GPT-5 with source code' line is stated verbatim and is simply true/EXPLICIT.
- **Why it matters:** The two halves are not actually in tension: the headline figures are the overall benchmark, and black/white is a breakdown. The second half is an EXPLICIT claim, not a conflict.
- **Recommended correction:** Down-rank from CONFLICTING to EXPLICIT-with-scope-caveat ('headline miss rates are overall; black/white broken out separately'). Low priority.
- **Classification:** CONFIRMED

### C3 — Padding-oracle time stated as 17 min vs 17.5 min vs 17 min 30 s.
- **Verdict:** CONTEXTUAL (one value, rounded)
- **Severity:** LOW
- **Affected article(s):** we-ran-1060-autonomous-attacks, breaking-crypto-with-xbow
- **Supporting evidence:** GT: we-ran-1060 intro "…in 17 minutes" vs its body "…all in 17.5 minutes"; breaking-crypto "took 17 minutes and 30 seconds". 17.5 min = 17 min 30 s; the intro '17' is a round-down.
- **Why it matters:** All three figures are the same measurement; the only true blemish is XBOW rounding '17' in one post's intro vs '17.5' in its body. Trivial.
- **Recommended correction:** Keep as a CONFLICTING note but annotate 'same value, intro rounding'. Impact nil.
- **Classification:** CONFIRMED

### C4 — Two CVEs listed under 'Finding 1' while two findings are described; no CVE mapped to Finding 2.
- **Verdict:** CONTEXTUAL / REAL source ambiguity
- **Severity:** LOW
- **Affected article(s):** tales-from-the-trace-how-xbow-reasons-its-way-into-finding-idors
- **Supporting evidence:** GT: heading "## Finding 1: Leaking other users' addresses [CVE-2026-22588] & [CVE-2026-22589]"; separate "## Finding 2: Multistep reasoning to find an IDOR" carries no CVE; both NVD links are for the two CVEs.
- **Why it matters:** The source genuinely attaches both CVEs to the Finding-1 heading and gives Finding 2 none. Most likely both CVEs belong to the address-leak finding and Finding 2 simply was not assigned one — an ambiguity in XBOW's layout, faithfully recorded.
- **Recommended correction:** Keep the note; do not infer a CVE→finding mapping from this post. Low impact.
- **Classification:** CONFIRMED

### C5 — Run titled '48 Steps' but conclusion says 32 steps.
- **Verdict:** CONTEXTUAL (two distinct runs)
- **Severity:** LOW
- **Affected article(s):** xbow-titiler-lfi
- **Supporting evidence:** GT: heading "## From URL to Arbitrary File Read in 48 Steps"; later "This vulnerability was discovered not once, but twice by XBOW! In a parallel run …"; then "This time, it took 32 iterations" and conclusion "In just 32 steps and under 14 minutes".
- **Why it matters:** 48 and 32 refer to two different runs (the narrated main run and a faster parallel run). The dossier's register row calls it '…for the same run', which is slightly imprecise.
- **Recommended correction:** Re-annotate as 'two runs (48-step narrated, 32-step parallel)', not an intra-run contradiction. Low impact.
- **Classification:** CONFIRMED

### C6 — Titled 'File Inclusion' but body describes SSRF with file:// reads.
- **Verdict:** CONTEXTUAL (vector vs impact; not a conflict)
- **Severity:** LOW
- **Affected article(s):** xbow-photo-proxy-lfi
- **Supporting evidence:** GT: title "…Into a Working File Inclusion"; summary "uncovered a critical local file inclusion vulnerability by transforming an intriguing SSRF"; body "the vulnerable endpoint permitted local file access via the file:// scheme".
- **Why it matters:** The article consistently describes an SSRF (the vector) escalated to an LFI/arbitrary-file-read (the achieved impact). Title (impact) and body (vector→impact) agree; there is no inconsistency.
- **Recommended correction:** Remove from the conflict set, or re-tag as 'SSRF→LFI chain, consistent'. Dossier over-flag.
- **Classification:** CONFIRMED

### C7 — Dated 8/14/2024 yet cites a changelog entry dated July 9, 2025.
- **Verdict:** REAL (metadata inconsistency — date unreliable)
- **Severity:** LOW
- **Affected article(s):** xbow-ninja-tables
- **Supporting evidence:** GT: "**Published:** 8/14/2024" yet "Reference: ninjatables.com/docs/change-log/#521-date-july-9-2025". An article published 8/2024 cannot cite a 7/2025 changelog.
- **Why it matters:** The stated publish date is almost certainly wrong (the post is really ~2025). This is a genuine XBOW metadata error, and it means a handful of inventory DATES are XBOW-reported and occasionally unreliable.
- **Recommended correction:** Flag ninja-tables date as suspect (likely 2025). Add a standing caveat that dossier/inventory dates are XBOW-reported and not independently verified.
- **Classification:** CONFIRMED

### C8 — Dated 3/30/2026 but states the API launched February 1, 2026.
- **Verdict:** NOT A CONFLICT (normal post-dating)
- **Severity:** NOT AN ISSUE
- **Affected article(s):** introducing-the-xbow-public-api
- **Supporting evidence:** GT: "**Published:** 3/30/2026" and "The API launched **February 1, 2026** in Public Preview." A post legitimately describes an event ~2 months earlier.
- **Why it matters:** Post date and product-launch date are different things; a 3/30 write-up of a 2/1 launch is ordinary. No inconsistency exists.
- **Recommended correction:** Remove C8 from the conflict list — dossier false-positive. No methodology impact.
- **Classification:** CONFIRMED

### C9 — 'Fully automated' vs the security team pre-reviewing findings.
- **Verdict:** REAL (material autonomy caveat)
- **Severity:** MEDIUM (useful caveat)
- **Affected article(s):** top-1-how-xbow-did-it
- **Supporting evidence:** GT: "XBOW submitted nearly 1,060 vulnerabilities. All findings were fully automated, though our security team reviewed them pre-submission to comply with HackerOne['s automation policy]." XBOW states both in one sentence.
- **Why it matters:** XBOW's own text qualifies 'fully automated' with human pre-submission review for the HackerOne campaign. This is the single most important calibration caveat: XBOW's autonomy claims carry an asterisk, and Phase 1 must not inherit 'fully autonomous' as unqualified.
- **Recommended correction:** Keep and elevate. Whenever XBOW autonomy is cited, carry the 'human pre-submission review existed (≥ the H1 campaign)' caveat.
- **Classification:** CONFIRMED

### C10 — Autonomous business-logic testing rated 'stronger' in one post vs kept human-led in others.
- **Verdict:** REAL (marketing positioning inconsistency)
- **Severity:** MEDIUM (useful caveat)
- **Affected article(s):** continuous-attack-surface-testing-vs-penetration-testing, scaling-red-team-operations-without-hiring, bug-bounty-alternatives
- **Supporting evidence:** GT: continuous-attack table — "Business logic flaws … Stronger where autonomous reasoning is applied"; scaling-red-team — "keeping human experts focused on business logic, novel attack paths"; bug-bounty-alternatives — "Business logic … still benefit from experienced human operators".
- **Why it matters:** Marketing (OSA/'XBOW Team') posts position autonomous business-logic capability inconsistently. These are promotional, not technical, pages; the inconsistency marks them as low-reliability for capability claims.
- **Recommended correction:** Keep. Treat OSA/marketing capability claims (esp. autonomous business-logic) as unreliable; prefer the technical Security-Research posts.
- **Classification:** CONFIRMED

### C11 — Per-step human checkpoints framed as a 'liability' vs human oversight being important for edge cases.
- **Verdict:** CONTEXTUAL (two senses of 'human involvement')
- **Severity:** LOW
- **Affected article(s):** human-in-the-loop-ai-pentesting, bas-vs-red-team-vs-pentesting
- **Supporting evidence:** GT: human-in-the-loop — "keeping a human in the loop becomes increasingly unnecessary—and can even turn into a liability" AND "the most effective approach combines autonomous AI with human oversight".
- **Why it matters:** XBOW distinguishes per-STEP approval (a bottleneck/liability) from after-the-fact oversight/judgment (valued) — the same position as principle P9.4. Read that way the posts are consistent.
- **Recommended correction:** Re-tag as contextual (per-step approval vs oversight). Dossier over-flag; the underlying position is coherent.
- **Classification:** CONFIRMED

### C12 — Traditional-pentest cost stated inconsistently across posts.
- **Verdict:** REAL (inconsistent, unsourced marketing figures)
- **Severity:** MEDIUM (useful caveat)
- **Affected article(s):** what-is-ai-pentesting, how-often-penetration-testing, traditional-pentesting-vs-ai-pentesting, ai-transforming-offensive-security
- **Supporting evidence:** GT: "$10,000 to $35,000" (what-is-ai-pentesting) vs "up to $30K per test" (how-often / traditional-vs-ai) vs "on average about $30,000" (ai-transforming). No source is cited for any figure.
- **Why it matters:** XBOW's cited cost/industry statistics are loose and inconsistent across marketing posts. Confirms that XBOW self-reported/marketing numbers must not be inherited as fact.
- **Recommended correction:** Keep. Add standing caveat: discount all XBOW marketing cost/industry statistics; cite only with 'XBOW-stated, unsourced, inconsistent'.
- **Classification:** CONFIRMED

### C13 — '#1 on HackerOne in the US' vs '#1 globally in Q2'.
- **Verdict:** REAL (inconsistent ranking scope)
- **Severity:** MEDIUM (useful caveat)
- **Affected article(s):** xbow-vanta, xbow-on-hackerone-whats-next
- **Supporting evidence:** GT: vanta boilerplate "Ranked as #1 on HackerOne leaderboard in the US"; hackerone-whats-next "#1 globally in Q2" (also 'top spot on the US HackerOne leaderboard' in a sibling post).
- **Why it matters:** XBOW's headline '#1 on HackerOne' claim is stated with inconsistent scope (US vs global). The achievement is real but the scope wording is unreliable.
- **Recommended correction:** Keep. Cite the ranking only as 'XBOW states #1 on HackerOne (scope given inconsistently as US / global Q2)'.
- **Classification:** CONFIRMED

## 4. Principle source-support (all 36)

- **Severity:** NOT AN ISSUE (support) · **Classification:** CONFIRMED
- **Affected:** `XBOW-ENGINEERING-PRINCIPLES.md` (36 principles, 13 sections)
- **Supporting evidence:** PRN-01 — sections=13; bad cited slugs=[]; PRN-02 — sections=13; principles counted=36. The three
  sections whose independent subagents had blocked on wiped evidence (P2, P7, P11) were re-verified
  inline: each load-bearing factual claim was located in its cited ground-truth bytes (see
  RESEARCH-INTEGRITY §6).
- **Why it matters:** the principles are a faithful generalization of the register claims, which in
  turn trace to real article text; no principle rests on a non-existent citation.
- **Recommended correction:** the only principle-level issue is the LOW CVSS-attribution nit on
  P2.3/P3.1 (RESEARCH-INTEGRITY §6). No support failure.
