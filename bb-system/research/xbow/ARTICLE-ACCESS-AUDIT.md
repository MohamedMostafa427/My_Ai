# XBOW ARTICLE ACCESS AUDIT — Phase 0.5

> Research-only companion to `RESEARCH-INTEGRITY-AUDIT.md`. Per-article access record: did the claim
> of FULLY_READ correspond to real, complete content actually retrieved? Built from the Phase-0
> deep-read transcripts (raw `WebFetch` results = ground truth) cross-checked against the dossier's
> own access notes. No original artifact modified. Audit date: 2026-12-07.

## 1. Summary findings

- **ACC-01 — fetch confirmed:** 119 journal articles; 119 have ≥1 real WebFetch tool_result in the transcripts; not-fetched=0 [] · **NOT AN ISSUE (CONFIRMED)**
- **ACC-02 — status & size:** every fetch is HTTP 200 and ≥1,500 chars (none empty, none a stub). · **NOT AN ISSUE (CONFIRMED)**
- **ACC-03 — self-reported size vs ground truth:** of 79 access notes that cite a character
  count, **all 79 reconcile with the harness's own count** (76 exact + 3
  within rounding tolerance for 'about N' notes); **0 true mismatches.** The other 40 notes
  give no character count, but the fetch itself is independently confirmed for every one. · **NOT AN ISSUE (CONFIRMED)**
- **ACC-04 — truncation:** exactly one article was truncated mid-fetch and recovered. · **LOW (CONFIRMED)**

- **Severity:** LOW
- **Affected:** `dead-letter-cve-2026-45185-xbow-found-rce-exim`
- **Supporting evidence:** 73,578-char article truncated to the first 39,919 chars on the first fetch; a second fetch ('shown from character 39,919') recovered the tail; mid-article content partly from a model-extracted summary.
- **Why it matters:** The only article not captured in one clean pass; mid-article specifics are lower-confidence.
- **Recommended correction:** Re-fetch cleanly only if this article becomes load-bearing for a Phase-1 card.
- **Classification:** CONFIRMED (LOW)


## 2. On the 40 notes with no character count

These are not access failures. The deep-read used several access-note phrasings; ~40 notes describe
the fetch qualitatively ("full article read", "no truncation reported") without restating the byte
count. For every one, the transcript still contains the actual HTTP-200 `WebFetch` result, so the
fetch is proven directly from ground truth regardless of the note's wording. The 79 notes that *do*
cite a count all reconcile exactly or within rounding.

## 3. Per-article access table (all 119)

Columns — **GT**: a real ground-truth fetch exists · **HTTP** · **chars(GT)**: harness character
count · **note#**: count the dossier's access note claims (— = none) · **✓**: reconciles
(E=exact, A=approx, —=no count to check) · **trunc** · **depth**.

| # | Article (slug) | GT | HTTP | chars(GT) | note# | ✓ | trunc | depth |
|---|---|---|---|---|---|---|---|---|
| 1 | Grok-4-5-ai-model-offensive-security | yes | 200 | 6672 | — | — |  | MEDIUM |
| 2 | a-vulnerability-is-a-hypothesis-an-exploit-is-the-proo | yes | 200 | 5653 | — | — |  | MEDIUM |
| 3 | affordable-ai-models-glm-muse-spark-cybersecurity | yes | 200 | 10140 | — | — |  | MEDIUM |
| 4 | ai-application-pentesting-cost-coverage-risk-reduction | yes | 200 | 13008 | — | — |  | MARKETI |
| 5 | ai-exploitation-attack-path-analysis | yes | 200 | 7833 | 7833 | E |  | LOW |
| 6 | ai-pentest-vendors-red-flags | yes | 200 | 10684 | 10684 | E |  | LOW |
| 7 | ai-pentesting-adoption-challenges-enterprise | yes | 200 | 15834 | — | — |  | LOW |
| 8 | ai-pentesting-enterprise-large-security-teams | yes | 200 | 11559 | 11559 | E |  | LOW |
| 9 | ai-pentesting-evaluation-guide | yes | 200 | 7134 | 7134 | E |  | LOW |
| 10 | ai-pentesting-strengths-weaknesses-xbow-fills-gaps | yes | 200 | 9235 | 9235 | E |  | MEDIUM |
| 11 | ai-pentesting-tools-post-purchase-guide | yes | 200 | 10436 | — | — |  | MEDIUM |
| 12 | ai-pentesting-vendor-rfp | yes | 200 | 11163 | — | — |  | MEDIUM |
| 13 | ai-pentesting-vs-vulnerability-scanners | yes | 200 | 6445 | 6445 | E |  | LOW |
| 14 | ai-threat-hunting-autonomous-pentesting | yes | 200 | 8705 | — | — |  | LOW |
| 15 | ai-transforming-offensive-security | yes | 200 | 6888 | 6888 | E |  | MARKETI |
| 16 | alloy-agents | yes | 200 | 12674 | 12674 | E |  | HIGH |
| 17 | anthropic-gtg1002-ai-cyberattack-analysis | yes | 200 | 4888 | 4888 | E |  | LOW |
| 18 | anthropic-opus4-7-first-look | yes | 200 | 7464 | 7464 | E |  | HIGH |
| 19 | apache-druid-proxy | yes | 200 | 4015 | 4015 | E |  | MEDIUM |
| 20 | apt-attacks-explained | yes | 200 | 6889 | — | — |  | MARKETI |
| 21 | autonomous-agent-safety-guardrails | yes | 200 | 9626 | 9600 | A |  | HIGH |
| 22 | bas-vs-red-team-vs-pentesting | yes | 200 | 14685 | — | — |  | MEDIUM |
| 23 | benchmarks | yes | 200 | 3509 | 3509 | E |  | LOW |
| 24 | bing-images-rce-vulnerabilities | yes | 200 | 28637 | 28637 | E |  | HIGH |
| 25 | black-hat-2025 | yes | 200 | 2630 | 2630 | E |  | LOW |
| 26 | blackhat-2026-hacking-past-future | yes | 200 | 13005 | 13005 | E |  | LOW |
| 27 | breaking-crypto-with-xbow | yes | 200 | 7227 | — | — |  | HIGH |
| 28 | bug-bounty-alternatives | yes | 200 | 20048 | — | — |  | LOW |
| 29 | can-ai-replace-human-pentesters | yes | 200 | 6791 | 6791 | E |  | MEDIUM |
| 30 | continuous-attack-surface-testing-vs-penetration-testi | yes | 200 | 10014 | — | — |  | MEDIUM |
| 31 | continuous-vulnerability-testing-small-teams | yes | 200 | 11987 | 11987 | E |  | LOW |
| 32 | cooking-an-sql-injection-vulnerability-in-chef-automat | yes | 200 | 7991 | 7991 | E |  | HIGH |
| 33 | core-components-ai-pentesting-framework | yes | 200 | 7775 | 7775 | E |  | MEDIUM |
| 34 | dead-letter-cve-2026-45185-xbow-found-rce-exim | yes | 200 | 73578 | 73578 | E | yes | HIGH |
| 35 | democratizing-cyber-capabilities | yes | 200 | 3637 | 3637 | E |  | MARKETI |
| 36 | democratizing-offensive-security | yes | 200 | 4336 | — | — |  | MARKETI |
| 37 | dont-make-it-easy-for-attackers-5-common-appsec-gaps | yes | 200 | 9930 | — | — |  | LOW |
| 38 | ecb-ai-cybersecurity-autonomous-offensive-security | yes | 200 | 12647 | 12647 | E |  | LOW |
| 39 | ecb-deadline-ai-cybersecurity-prove-readiness | yes | 200 | 8035 | 8035 | E |  | MARKETI |
| 40 | empowering-defenders-in-the-age-of-ai-my-journey-to-xb | yes | 200 | 4246 | — | — |  | LOW |
| 41 | ethical-considerations-ai-pentesting | yes | 200 | 10444 | 10444 | E |  | LOW |
| 42 | gpt-5 | yes | 200 | 12443 | — | — |  | MEDIUM |
| 43 | gpt-5-5-and-xbow-a-step-change-in-autonomous-applicati | yes | 200 | 6622 | — | — |  | MARKETI |
| 44 | grok-4-5-powerful-system-makes-it-safe | yes | 200 | 10822 | 10800 | A |  | MEDIUM |
| 45 | grok-4-7-offensive-security-evaluation | yes | 200 | 9413 | 9413 | E |  | MEDIUM |
| 46 | how-attackers-are-using-ai-and-what-defenders-must-do | yes | 200 | 9364 | — | — |  | LOW |
| 47 | how-cisos-can-close-the-ai-security-gap | yes | 200 | 6523 | 6523 | E |  | MARKETI |
| 48 | how-often-penetration-testing | yes | 200 | 7935 | 7935 | E |  | LOW |
| 49 | how-to-integrate-offensive-security-devsecops | yes | 200 | 10212 | — | — |  | MEDIUM |
| 50 | how-xbow-deduplicates-findings | yes | 200 | 12615 | 12615 | E |  | HIGH |
| 51 | human-in-the-loop-ai-pentesting | yes | 200 | 6833 | — | — |  | LOW |
| 52 | insecure-direct-object-reference-idor | yes | 200 | 11607 | 11607 | E |  | MEDIUM |
| 53 | introducing-assessment-guidance | yes | 200 | 8317 | 8317 | E |  | MEDIUM |
| 54 | introducing-autonomous-exposure-management | yes | 200 | 7207 | 7207 | E |  | MEDIUM |
| 55 | introducing-autonomous-exposure-management-kr | yes | 200 | 3836 | 3836 | E |  | MARKETI |
| 56 | introducing-self-serve-reporting-evidence-you-generate | yes | 200 | 4572 | 4572 | E |  | LOW |
| 57 | introducing-the-xbow-public-api | yes | 200 | 3559 | 3559 | E |  | LOW |
| 58 | introducing-xbow | yes | 200 | 3093 | 3093 | E |  | LOW |
| 59 | legal-boundaries-ai-penetration-testing | yes | 200 | 11510 | — | — |  | LOW |
| 60 | machine-learning-for-vulnerability-discovery | yes | 200 | 6474 | 6474 | E |  | MEDIUM |
| 61 | making-continuous-offensive-security-operational-micro | yes | 200 | 3365 | 3365 | E |  | LOW |
| 62 | mitre-attack-coverage-assessment | yes | 200 | 8164 | — | — |  | MEDIUM |
| 63 | mythos-gpt-5-5-ai-vulnerability-detection-security | yes | 200 | 9462 | 9462 | E |  | MEDIUM |
| 64 | mythos-like-hacking-open-to-all | yes | 200 | 7450 | 7450 | E |  | MEDIUM |
| 65 | mythos-offensive-security-xbow-evaluation | yes | 200 | 16288 | 16288 | E |  | MEDIUM |
| 66 | no-time-to-pwn-cve-2026-72018 | yes | 200 | 24509 | 24509 | E |  | HIGH |
| 67 | offensive-security-needs-to-become-continuous | yes | 200 | 9936 | 9936 | E |  | MEDIUM |
| 68 | offensive-vs-defensive-cybersecurity | yes | 200 | 12007 | — | — |  | LOW |
| 69 | openai-hugging-face-model-hacks-test | yes | 200 | 8418 | 8400 | A |  | MEDIUM |
| 70 | pentest-on-demand | yes | 200 | 4475 | — | — |  | LOW |
| 71 | php2shell-patch-today-then-prove-it | yes | 200 | 5919 | 5919 | E |  | MARKETI |
| 72 | react2shell-cve-2025-55182-a-wake-up-call-for-modern-w | yes | 200 | 3630 | 3630 | E |  | LOW |
| 73 | red-reaming-vs-ai-pentesting | yes | 200 | 11357 | — | — |  | LOW |
| 74 | scaling-red-team-operations-without-hiring | yes | 200 | 8637 | — | — |  | LOW |
| 75 | security-in-2026-what-breaks-what-scales-and-what-surv | yes | 200 | 9054 | 9054 | E |  | MARKETI |
| 76 | series-b | yes | 200 | 2012 | — | — |  | MARKETI |
| 77 | singapore-must-test-at-the-speed-of-the-threat | yes | 200 | 6578 | 6578 | E |  | LOW |
| 78 | tales-from-the-trace-how-agentic-ai-merges-static-and- | yes | 200 | 6750 | — | — |  | MEDIUM |
| 79 | tales-from-the-trace-how-context-aware-ai-redefines-vu | yes | 200 | 8319 | 8319 | E |  | LOW |
| 80 | tales-from-the-trace-how-xbow-reasons-its-way-into-fin | yes | 200 | 9754 | 9754 | E |  | HIGH |
| 81 | test-against-ai-powered-attacks-gtg1002 | yes | 200 | 6162 | 6162 | E |  | MEDIUM |
| 82 | the-chaos-phase-ai-cybersecurity-threats-2025 | yes | 200 | 9979 | 9979 | E |  | MARKETI |
| 83 | threat-hunting-autonomous-pentesting-tools | yes | 200 | 8707 | — | — |  | LOW |
| 84 | three-rce-vulnerabilities-in-microsoft-identified-xbow | yes | 200 | 2970 | 2970 | E |  | LOW |
| 85 | top-1-how-xbow-did-it | yes | 200 | 9635 | 9635 | E |  | MEDIUM |
| 86 | top-ai-models-for-offensive-security-fall-2026 | yes | 200 | 17143 | 17143 | E |  | MEDIUM |
| 87 | traditional-pentesting-vs-ai-pentesting | yes | 200 | 9176 | 9176 | E |  | LOW |
| 88 | verify-fix-now-shows-its-work | yes | 200 | 6224 | 6224 | E |  | MEDIUM |
| 89 | vulnerability-alert-fatigue | yes | 200 | 15246 | 15246 | E |  | MARKETI |
| 90 | vulnerability-management-automation | yes | 200 | 11285 | — | — |  | LOW |
| 91 | we-ran-1060-autonomous-attacks | yes | 200 | 11721 | 11721 | E |  | MEDIUM |
| 92 | what-is-ai-pentesting | yes | 200 | 9196 | 9196 | E |  | MEDIUM |
| 93 | why-llms-hallucinate-vulnerabilities | yes | 200 | 5800 | — | — |  | LOW |
| 94 | xbow-2fauth-ssrf | yes | 200 | 7543 | 7543 | E |  | HIGH |
| 95 | xbow-2fauth-xss | yes | 200 | 5989 | 5989 | E |  | MEDIUM |
| 96 | xbow-ai-pentesting-vs-dast | yes | 200 | 11720 | 11720 | E |  | MEDIUM |
| 97 | xbow-akamai-cloudtest-xxe | yes | 200 | 10592 | — | — |  | HIGH |
| 98 | xbow-and-onapsis-collaborate-to-uncover-14-sap-vulnera | yes | 200 | 4752 | 4752 | E |  | LOW |
| 99 | xbow-available-eu-data-residency | yes | 200 | 4921 | 4921 | E |  | LOW |
| 100 | xbow-built-a-chrome-full-chain-exploit | yes | 200 | 6739 | 6739 | E |  | MEDIUM |
| 101 | xbow-data-residency-now-available-in-australia-canada- | yes | 200 | 4673 | 4673 | E |  | LOW |
| 102 | xbow-eddi-path | yes | 200 | 8966 | 8966 | E |  | MEDIUM |
| 103 | xbow-finds-idors-high-accuracy-ambiguous-context | yes | 200 | 10228 | 10228 | E |  | MEDIUM |
| 104 | xbow-geolocation-sqli | yes | 200 | 3594 | 3594 | E |  | MEDIUM |
| 105 | xbow-globalprotect-xss | yes | 200 | 16977 | 16977 | E |  | MEDIUM |
| 106 | xbow-integration-for-jira-is-now-available | yes | 200 | 4064 | 4064 | E |  | LOW |
| 107 | xbow-is-now-available-on-aws-marketplace | yes | 200 | 3083 | — | — |  | MARKETI |
| 108 | xbow-ninja-tables | yes | 200 | 12762 | — | — |  | HIGH |
| 109 | xbow-on-hackerone-whats-next | yes | 200 | 3635 | 3635 | E |  | LOW |
| 110 | xbow-photo-proxy-lfi | yes | 200 | 3488 | — | — |  | LOW |
| 111 | xbow-salesforce-xss | yes | 200 | 13210 | — | — |  | MEDIUM |
| 112 | xbow-scoold-vuln | yes | 200 | 8059 | 8059 | E |  | HIGH |
| 113 | xbow-seed-investment | yes | 200 | 4054 | 4054 | E |  | MARKETI |
| 114 | xbow-titiler-lfi | yes | 200 | 15334 | — | — |  | HIGH |
| 115 | xbow-titiler-rce | yes | 200 | 8303 | — | — |  | HIGH |
| 116 | xbow-vanta | yes | 200 | 3343 | 3343 | E |  | MARKETI |
| 117 | xbow-vs-humans | yes | 200 | 6294 | 6294 | E |  | MEDIUM |
| 118 | xbow-zoo-project-arb | yes | 200 | 3655 | 3655 | E |  | LOW |
| 119 | xbow-zpush-sqli | yes | 200 | 6486 | — | — |  | LOW |

## 4. Conclusion

Every one of the 119 inventoried, FULLY_READ articles was actually fetched (HTTP 200, non-trivial
size), and the dossier's self-reported sizes reconcile with ground truth wherever stated. Access
integrity is **sound**; the only blemish is one recovered truncation (ACC-04, LOW).
