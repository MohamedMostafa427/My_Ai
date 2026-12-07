# ARTICLE-INVENTORY — complete XBOW blog corpus

> **Phase 0, research-only.** Every published article on the official XBOW blog (xbow.com), enumerated
> 2026-12-06 and read in full. Reading-status flow: DISCOVERED → ACCESSIBLE → FULLY_READ → EXTRACTED.

**Enumeration method (how the corpus was bounded):** sequential listing pages `/blog` page 1–14 (last page = 14); the RSS feed `/blog/feed.xml` (20 newest); and all five category indexes `/blog/category/{ai-research,security-research,product,offensive-security-academy,company-news}` with pagination followed to each terminal page. The union is reconciled below. Listing/category pages and the feed agreed; no `/blog/page/15` and no category `page/N+1` beyond the terminal empty page existed.

**Totals:** 119 unique articles discovered · 119 FULLY_READ (→EXTRACTED) · 0 partial · 0 inaccessible.

**Technical-depth distribution:** HIGH 16 · MEDIUM 41 · LOW 45 · MARKETING 17.

_Full per-article technical analysis: `XBOW-RESEARCH.md`. Claim→source map: `XBOW-SOURCE-REGISTER.md`. Access caveats & undisclosed areas: `XBOW-RESEARCH-GAPS.md`._

> Depth tag: HIGH = real architecture/method/exploit detail · MEDIUM = some substance · LOW = light · MARKETING = SEO/PR.


## AI Research  (20)

| Date | Title | Author | Depth | Status | URL |
|---|---|---|---|---|---|
| 11/6/2026 | Top AI Models for Offensive Security, Fall 2026: Why Cost Changes Everything | Albert Ziegler, Steve Buckley | MEDIUM | FULLY_READ | https://xbow.com/blog/top-ai-models-for-offensive-security-fall-2026 |
| 9/21/2026 | Grok 4.7 Is Different. So Is the Best Way to Use It. | Albert Ziegler | MEDIUM | FULLY_READ | https://xbow.com/blog/grok-4-7-offensive-security-evaluation |
| 9/2/2026 | Engineering the Impossible: How XBOW De-Duplicates Findings | Adrian Losada Pita | HIGH | FULLY_READ | https://xbow.com/blog/how-xbow-deduplicates-findings |
| 8/12/2026 | Engineering the Impossible: Adding Safety to Autonomous Agents | Albert Ziegler | HIGH | FULLY_READ | https://xbow.com/blog/autonomous-agent-safety-guardrails |
| 7/31/2026 | Grok 4.5 Is Powerful. The System Around It Makes It Safe. | Albert Ziegler, Maria Knorps | MEDIUM | FULLY_READ | https://xbow.com/blog/grok-4-5-powerful-system-makes-it-safe |
| 7/22/2026 | The OpenAI and Hugging Face Incident: When the Model Hacks the Test | Nico Waisman | MEDIUM | FULLY_READ | https://xbow.com/blog/openai-hugging-face-model-hacks-test |
| 7/10/2026 | Grok 4.5 Poised To Take Over the Middle of the AI Security Market | Albert Ziegler | MEDIUM | FULLY_READ | https://xbow.com/blog/Grok-4-5-ai-model-offensive-security |
| 7/9/2026 | The Rise of Affordable Models: Comparing GLM and Muse Spark on Cyber | Albert Ziegler | MEDIUM | FULLY_READ | https://xbow.com/blog/affordable-ai-models-glm-muse-spark-cybersecurity |
| 6/3/2026 | GPT-5.5 and XBOW: A Step Change in Autonomous Application Security | Christopher Ford | MARKETING | FULLY_READ | https://xbow.com/blog/gpt-5-5-and-xbow-a-step-change-in-autonomous-application-security |
| 6/2/2026 | Mythos and GPT-5.5 Will Find a Lot of Vulnerabilities. Is That Enough? | Suzanne Ciccone | MEDIUM | FULLY_READ | https://xbow.com/blog/mythos-gpt-5-5-ai-vulnerability-detection-security |
| 4/23/2026 | GPT-5.5: Mythos-Like Hacking, Open to All | Albert Ziegler, Steve Buckley | MEDIUM | FULLY_READ | https://xbow.com/blog/mythos-like-hacking-open-to-all |
| 4/16/2026 | Smaller Bites, Bigger Meals: What We Learned Running Opus 4.7 in Offensive Workflows | Albert Ziegler | HIGH | FULLY_READ | https://xbow.com/blog/anthropic-opus4-7-first-look |
| 4/8/2026 | AI for Pentesting: Strengths, Weaknesses, and Where XBOW Fills the Gaps | Albert Ziegler | MEDIUM | FULLY_READ | https://xbow.com/blog/ai-pentesting-strengths-weaknesses-xbow-fills-gaps |
| 3/2/2026 | We Ran 1,060 Autonomous Attacks. Here's What the Industry Gets Wrong. | Albert Ziegler | MEDIUM | FULLY_READ | https://xbow.com/blog/we-ran-1060-autonomous-attacks |
| 1/27/2026 | Tales from the Trace: How Context-Aware AI Redefines Vulnerability Reports | Ray Kelly | LOW | FULLY_READ | https://xbow.com/blog/tales-from-the-trace-how-context-aware-ai-redefines-vulnerability-reports |
| 1/15/2026 | Why LLMs Hallucinate Vulnerabilities | Albert Ziegler | LOW | FULLY_READ | https://xbow.com/blog/why-llms-hallucinate-vulnerabilities |
| 10/9/2025 | Tales from the Trace: How Agentic AI Merges Static and Dynamic Testing | Ray Kelly, Alvaro Muñoz | MEDIUM | FULLY_READ | https://xbow.com/blog/tales-from-the-trace-how-agentic-ai-merges-static-and-dynamic-testing |
| 8/15/2025 | XBOW Unleashes GPT-5's Hidden Hacking Power, Doubling Performance | Oege de Moor, Albert Ziegler | MEDIUM | FULLY_READ | https://xbow.com/blog/gpt-5 |
| 7/17/2025 | Agents Built From Alloys | Albert Ziegler | HIGH | FULLY_READ | https://xbow.com/blog/alloy-agents |
| 11/9/2024 | XBOW Validation Benchmarks: Show Me the Numbers! | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/benchmarks |

## Security Research  (33)

| Date | Title | Author | Depth | Status | URL |
|---|---|---|---|---|---|
| 11/24/2026 | The ECB Deadline for AI-enabled Cybersecurity Threats Has Passed. Can You Prove You're Ready? | Julian Totzek-Hallhuber | MARKETING | FULLY_READ | https://xbow.com/blog/ecb-deadline-ai-cybersecurity-prove-readiness |
| 11/13/2026 | XBOW and Onapsis Collaborate to Uncover 14 SAP Vulnerabilities | Federico Kirschbaum | LOW | FULLY_READ | https://xbow.com/blog/xbow-and-onapsis-collaborate-to-uncover-14-sap-vulnerabilities |
| 10/13/2026 | XBOW Built a Chrome Full-Chain Exploit Affecting a Billion Users in Six Days | Oege de Moor | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-built-a-chrome-full-chain-exploit |
| 9/28/2026 | No Time to Pwn: CVE-2026-72018 | Baul Lee | HIGH | FULLY_READ | https://xbow.com/blog/no-time-to-pwn-cve-2026-72018 |
| 8/17/2026 | The European Central Bank Just Made Autonomous Offensive Security a Board-Level Problem | Julian Totzek-Hallhuber | LOW | FULLY_READ | https://xbow.com/blog/ecb-ai-cybersecurity-autonomous-offensive-security |
| 7/23/2026 | A Shell Is Worth a Thousand Images: Bing Images RCEs | Nico Waisman | HIGH | FULLY_READ | https://xbow.com/blog/bing-images-rce-vulnerabilities |
| 6/9/2026 | How CISOs Can Close the AI Security Gap Before It Widens: A Practical Framework | Suzanne Ciccone | MARKETING | FULLY_READ | https://xbow.com/blog/how-cisos-can-close-the-ai-security-gap |
| 5/12/2026 | Dead.Letter (CVE-2026-45185) How XBOW Found an Unauthenticated RCE on Exim | Federico Kirschbaum, Andres Luksenberg | HIGH | FULLY_READ | https://xbow.com/blog/dead-letter-cve-2026-45185-xbow-found-rce-exim |
| 5/12/2026 | Mythos for Offensive Security: XBOW's Evaluation | Albert Ziegler | MEDIUM | FULLY_READ | https://xbow.com/blog/mythos-offensive-security-xbow-evaluation |
| 4/2/2026 | Three Critical RCE Vulnerabilities in Microsoft Software Identified Autonomously by XBOW | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/three-rce-vulnerabilities-in-microsoft-identified-xbow |
| 3/24/2026 | Autonomous Offense IRL: What Anthropic's GTG-1002 Exposes, and How We Scale the Fight Back | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/anthropic-gtg1002-ai-cyberattack-analysis |
| 2/4/2026 | Tales From the Trace: How XBOW Reasons Its Way Into Finding IDORs | Adrian Losada Pita | HIGH | FULLY_READ | https://xbow.com/blog/tales-from-the-trace-how-xbow-reasons-its-way-into-finding-idors |
| 1/13/2026 | Security in 2026: What Breaks, What Scales, and What Survives | XBOW Team | MARKETING | FULLY_READ | https://xbow.com/blog/security-in-2026-what-breaks-what-scales-and-what-survives |
| 12/5/2025 | React2Shell (CVE-2025-55182): A Wake-Up Call for Modern Web Security and How XBOW Helps You Respond | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/react2shell-cve-2025-55182-a-wake-up-call-for-modern-web-security |
| 11/18/2025 | How Companies Can Test Their Systems Against AI-powered Attacks Like GTG-1002 | Aqeel Siddiqui | MEDIUM | FULLY_READ | https://xbow.com/blog/test-against-ai-powered-attacks-gtg1002 |
| 9/30/2025 | Cooking an SQL Injection Vulnerability in Chef Automate | Javier Gil | HIGH | FULLY_READ | https://xbow.com/blog/cooking-an-sql-injection-vulnerability-in-chef-automate |
| 9/24/2025 | The Chaos Phase: How AI is Transforming Cybersecurity Threats | Oege de Moor | MARKETING | FULLY_READ | https://xbow.com/blog/the-chaos-phase-ai-cybersecurity-threats-2025 |
| 9/23/2025 | CVE-2025-27888: Server-Side Request Forgery via URL Parsing Confusion in Apache Druid Proxy Endpoint | Nico Waisman | MEDIUM | FULLY_READ | https://xbow.com/blog/apache-druid-proxy |
| 7/31/2025 | The Campaign Is Not Available in Your Country: XBOW Discovered an SQLi While Attempting to Bypass Geolocation Restrictions. | Nico Waisman | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-geolocation-sqli |
| 7/28/2025 | Another Byte Bites the Dust - How XBOW Turned a Blind SSRF into a File Reading Oracle | Alvaro Muñoz | HIGH | FULLY_READ | https://xbow.com/blog/xbow-titiler-lfi |
| 7/25/2025 | Beyond the Bands: Exploiting TiTiler’s Expression Parser for Remote Code Execution | Alvaro Muñoz | HIGH | FULLY_READ | https://xbow.com/blog/xbow-titiler-rce |
| 7/21/2025 | How XBOW Turned a JavaScript Hint Into a Working File Inclusion | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/xbow-photo-proxy-lfi |
| 7/10/2025 | When the Heat Gets to Your Database: A Refreshing SQL Injection Discovery in Z-Push | Javier Gil | LOW | FULLY_READ | https://xbow.com/blog/xbow-zpush-sqli |
| 7/7/2025 | Finding XSS in Salesforce Aura Components: How XBOW Got Creative | Diego Jurado | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-salesforce-xss |
| 6/30/2025 | CVE-2025-49493: XML External Entity (XXE) Injection in Akamai CloudTest | Diego Jurado | HIGH | FULLY_READ | https://xbow.com/blog/xbow-akamai-cloudtest-xxe |
| 6/24/2025 | Breaking the Shield: How XBOW Discovered Multiple XSS Vulnerabilities in Palo Alto's GlobalProtect VPN | Alvaro Muñoz | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-globalprotect-xss |
| 12/20/2024 | The Nightmare Before Christmas: An Arbitrary File Download on Zoo-Project | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/xbow-zoo-project-arb |
| 12/13/2024 | Stored Cross-Site Scripting (XSS) in 2FAuth | Diego Jurado | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-2fauth-xss |
| 12/2/2024 | LabsAI's EDDI Project Path Traversal | Diego Jurado | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-eddi-path |
| 11/22/2024 | SSRF & URI Validation Bypass in 2FAuth | Nico Waisman | HIGH | FULLY_READ | https://xbow.com/blog/xbow-2fauth-ssrf |
| 11/14/2024 | How XBOW Found a Scoold Authentication Bypass | Nico Waisman | HIGH | FULLY_READ | https://xbow.com/blog/xbow-scoold-vuln |
| 8/14/2024 | XBOW Battles Ninja Tables: Who’s the Real Ninja? | Alvaro Muñoz | HIGH | FULLY_READ | https://xbow.com/blog/xbow-ninja-tables |
| 7/17/2024 | Breaking Crypto with XBOW | Brendan Dolan-Gavitt | HIGH | FULLY_READ | https://xbow.com/blog/breaking-crypto-with-xbow |

## Product  (14)

| Date | Title | Author | Depth | Status | URL |
|---|---|---|---|---|---|
| 11/2/2026 | Introducing Self-Serve Reporting: Evidence You Generate Yourself | David Minkovski | LOW | FULLY_READ | https://xbow.com/blog/introducing-self-serve-reporting-evidence-you-generate-yourself |
| 10/27/2026 | PHP2shell: Patch Today, Then Prove It | Sarah Hyatt | MARKETING | FULLY_READ | https://xbow.com/blog/php2shell-patch-today-then-prove-it |
| 10/20/2026 | XBOW의 자율형 노출 관리(Autonomous Exposure Management) 서비스 국내 출시, 공격자의 시선으로 애플리케이션의 취약점을 진단 | Zach Jacobs, Jamie Kang | MARKETING | FULLY_READ | https://xbow.com/blog/introducing-autonomous-exposure-management-kr |
| 10/14/2026 | XBOW Data Residency now Available in Australia, Canada, and Japan | Debbie Wood, Luke Cartey | LOW | FULLY_READ | https://xbow.com/blog/xbow-data-residency-now-available-in-australia-canada-and-japan |
| 9/24/2026 | Introducing Autonomous Exposure Management: Offensive Security at Enterprise Scale | Zach Jacobs | MEDIUM | FULLY_READ | https://xbow.com/blog/introducing-autonomous-exposure-management |
| 9/15/2026 | XBOW Integration for Jira is now Available | Jake Reinders | LOW | FULLY_READ | https://xbow.com/blog/xbow-integration-for-jira-is-now-available |
| 5/28/2026 | Getting to "Should I?", Instead of "Can I?": How XBOW Finds IDORs With High Accuracy in Ambiguous Contexts | Alvaro Muñoz | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-finds-idors-high-accuracy-ambiguous-context |
| 4/9/2026 | Offensive Security Needs to Become Continuous | Christopher Ford | MEDIUM | FULLY_READ | https://xbow.com/blog/offensive-security-needs-to-become-continuous |
| 3/31/2026 | XBOW Now Available With EU Data Residency | Fani Bahar, Luke Cartey | LOW | FULLY_READ | https://xbow.com/blog/xbow-available-eu-data-residency |
| 3/30/2026 | Introducing the XBOW Public API | Aqeel Siddiqui | LOW | FULLY_READ | https://xbow.com/blog/introducing-the-xbow-public-api |
| 3/23/2026 | Making Continuous Offensive Security Operational with Microsoft | Kevin Magee | LOW | FULLY_READ | https://xbow.com/blog/making-continuous-offensive-security-operational-microsoft |
| 3/12/2026 | Introducing Assessment Guidance: Map Your Brain Onto XBOW's | Aqeel Siddiqui | MEDIUM | FULLY_READ | https://xbow.com/blog/introducing-assessment-guidance |
| 2/12/2026 | XBOW AI-Driven Pentesting vs. DAST | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-ai-pentesting-vs-dast |
| not disclosed on page | Verify Fix now shows its work | David Minkovski | MEDIUM | FULLY_READ | https://xbow.com/blog/verify-fix-now-shows-its-work |

## Offensive Security Academy  (37)

| Date | Title | Author | Depth | Status | URL |
|---|---|---|---|---|---|
| 10/30/2026 | How Attackers Are Using AI & What Defenders Must Do | Suzanne Ciccone | LOW | FULLY_READ | https://xbow.com/blog/how-attackers-are-using-ai-and-what-defenders-must-do |
| 10/28/2026 | The AI Vulnerability Flood: Beating Alert Fatigue with Validation | XBOW Team | MARKETING | FULLY_READ | https://xbow.com/blog/vulnerability-alert-fatigue |
| 10/22/2026 | Don't Make It Easy for Attackers: 5 Common AppSec Gaps | Julian Totzek-Hallhuber | LOW | FULLY_READ | https://xbow.com/blog/dont-make-it-easy-for-attackers-5-common-appsec-gaps |
| 10/16/2026 | A Vulnerability Is a Hypothesis. An Exploit Is the Proof. | Alvaro Muñoz | MEDIUM | FULLY_READ | https://xbow.com/blog/a-vulnerability-is-a-hypothesis-an-exploit-is-the-proof |
| 10/7/2026 | How to Integrate Automated Offensive Security into DevSecOps | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/how-to-integrate-offensive-security-devsecops |
| 10/2/2026 | Offensive Security vs Defensive Security: Why You Need Both | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/offensive-vs-defensive-cybersecurity |
| 9/28/2026 | APT Attacks Explained: How Threat Actors Exploit Your Attack Surface | Suzanne Ciccone | MARKETING | FULLY_READ | https://xbow.com/blog/apt-attacks-explained |
| 9/16/2026 | Bug Bounty Alternatives: Why AI Pentesting Is Replacing Crowdsourced Models | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/bug-bounty-alternatives |
| 9/9/2026 | Scaling Red Team Operations Without Hiring More Staff | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/scaling-red-team-operations-without-hiring |
| 8/31/2026 | How to Run an AI Application Pentesting Vendor RFP: The Evaluation Framework that actually works | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/ai-pentesting-vendor-rfp |
| 8/27/2026 | Continuous Attack Surface Testing vs Penetration Testing: Key Differences | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/continuous-attack-surface-testing-vs-penetration-testing |
| 8/24/2026 | Threat Hunting with AI: Why it Matters and the Role of Autonomous Pentesting Tools | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/threat-hunting-autonomous-pentesting-tools |
| 8/20/2026 | Vulnerability Management Automation: How to Prioritize and Remediate at Scale | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/vulnerability-management-automation |
| 8/11/2026 | Threat Hunting with AI: Why it Matters and the Role of Autonomous Pentesting Tools | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ai-threat-hunting-autonomous-pentesting |
| 8/7/2026 | Why Choose AI Application Pentesting: Costs, Coverage, and Risk Reduction Compared | XBOW Team | MARKETING | FULLY_READ | https://xbow.com/blog/ai-application-pentesting-cost-coverage-risk-reduction |
| 8/4/2026 | Legal Boundaries of AI Penetration Testing: Engagements, Laws & Permissions | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/legal-boundaries-ai-penetration-testing |
| 7/27/2026 | Post Purchase Guide: Is Your AI Pentesting Tool Actually Working? - 7-Step Renewal Decision Framework | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/ai-pentesting-tools-post-purchase-guide |
| 7/20/2026 | AI Pentesting vs Red Teaming: Finding Risk vs Testing Response | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/red-reaming-vs-ai-pentesting |
| 7/16/2026 | BAS vs Red Team vs Pentesting: How to Choose the Right Security Test | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/bas-vs-red-team-vs-pentesting |
| 7/14/2026 | AI Pentesting Adoption Challenges for Enterprise: What’s Actually Getting in the Way | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ai-pentesting-adoption-challenges-enterprise |
| 7/10/2026 | Human-in-the-Loop AI Pentesting | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/human-in-the-loop-ai-pentesting |
| 7/6/2026 | Continuous Vulnerability Testing With a Small Team: A Practical Guide | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/continuous-vulnerability-testing-small-teams |
| 6/29/2026 | Can an AI Pentest Replace Human Pentesters? | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/can-ai-replace-human-pentesters |
| 6/18/2026 | AI Pentesting Tools vs Automated Vulnerability Scanners | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ai-pentesting-vs-vulnerability-scanners |
| 6/12/2026 | Enterprise Application Pentesting Best Practices: A Guide for Large-Scale Security Teams | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ai-pentesting-enterprise-large-security-teams |
| 5/22/2026 | Ethical Considerations in AI-Driven Penetration Testing: A Governance Framework for Security Teams | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ethical-considerations-ai-pentesting |
| 5/8/2026 | 10 Red Flags to Investigate When Evaluating AI Pentesting Vendors | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ai-pentest-vendors-red-flags |
| 5/6/2026 | What Is Insecure Direct Object Reference (IDOR), and How Do You Test for It? | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/insecure-direct-object-reference-idor |
| 4/27/2026 | How to Evaluate an AI Pentesting Vendor: A Decision Framework for Security Leaders | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ai-pentesting-evaluation-guide |
| 4/7/2026 | AI-Assisted Attack Path Analysis and Exploitation Planning | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/ai-exploitation-attack-path-analysis |
| 4/3/2026 | Machine Learning for Vulnerability Discovery | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/machine-learning-for-vulnerability-discovery |
| 3/18/2026 | Core Components of an AI Pentesting Framework | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/core-components-ai-pentesting-framework |
| 3/8/2026 | How AI Is Transforming Offensive Security: Benefits, Limitations & Trends | XBOW Team | MARKETING | FULLY_READ | https://xbow.com/blog/ai-transforming-offensive-security |
| 2/9/2026 | Traditional Pentesting vs. AI-Assisted Pentesting: Pros, Cons & Use Cases | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/traditional-pentesting-vs-ai-pentesting |
| 2/7/2026 | How Often Should Penetration Testing Be Done? | XBOW Team | LOW | FULLY_READ | https://xbow.com/blog/how-often-penetration-testing |
| 2/2/2026 | What Is AI-Driven Pen Testing | XBOW Team | MEDIUM | FULLY_READ | https://xbow.com/blog/what-is-ai-pentesting |
| — | MITRE ATT&CK Coverage Assessment: How to Measure Defensive Readiness | Suzanne Ciccone | MEDIUM | FULLY_READ | https://xbow.com/blog/mitre-attack-coverage-assessment |

## Company News  (14)

| Date | Title | Author | Depth | Status | URL |
|---|---|---|---|---|---|
| 8/14/2026 | Blackhat 2026: Hacking the Past. Hacking the Future. | Federico Kirschbaum | LOW | FULLY_READ | https://xbow.com/blog/blackhat-2026-hacking-past-future |
| 4/23/2026 | GPT-5.5: Democratizing Cyber Capabilities | Oege de Moor, Nico Waisman | MARKETING | FULLY_READ | https://xbow.com/blog/democratizing-cyber-capabilities |
| 3/20/2026 | Taking the Top Autonomous Hacker in the US to New Heights: XBOW Raises $75M Series B | Oege de Moor | MARKETING | FULLY_READ | https://xbow.com/blog/series-b |
| 2/5/2026 | XBOW Is Now Available on AWS Marketplace | Chris Nicosia | MARKETING | FULLY_READ | https://xbow.com/blog/xbow-is-now-available-on-aws-marketplace |
| 11/12/2025 | Stop Scheduling Security. Start Securing with XBOW Lightspeed Pentest On-Demand. | Oege de Moor | LOW | FULLY_READ | https://xbow.com/blog/pentest-on-demand |
| 11/3/2025 | From HackerOne's Leaderboard to the NYSE Floor: Our Journey to the Cyber60 | Nico Waisman | MARKETING | FULLY_READ | https://xbow.com/blog/democratizing-offensive-security |
| 8/18/2025 | Empowering Defenders in the Age of AI: My Journey to XBOW | Niroshan Rajadurai | LOW | FULLY_READ | https://xbow.com/blog/empowering-defenders-in-the-age-of-ai-my-journey-to-xbow |
| 8/18/2025 | XBOW on HackerOne: What’s Next | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/xbow-on-hackerone-whats-next |
| 8/13/2025 | Black Hat & DEF CON: Running XBOW Live, Presentation Slides, and The Talk You Didn’t Miss | Nico Waisman | LOW | FULLY_READ | https://xbow.com/blog/black-hat-2025 |
| 8/5/2025 | XBOW Partners with Vanta to Bring Autonomous Penetration Testing to Startups | Joanna Clifton | MARKETING | FULLY_READ | https://xbow.com/blog/xbow-vanta |
| 6/24/2025 | The Road to Top 1: How XBOW Did It | Nico Waisman | MEDIUM | FULLY_READ | https://xbow.com/blog/top-1-how-xbow-did-it |
| 8/5/2024 | XBOW Now Matches the Capabilities of a Top Human Pentester | Oege de Moor | MEDIUM | FULLY_READ | https://xbow.com/blog/xbow-vs-humans |
| 7/15/2024 | Introducing XBOW | Oege de Moor | LOW | FULLY_READ | https://xbow.com/blog/introducing-xbow |
| 7/30/2023 | Sequoia Capital Leads $20M Seed Round in XBOW | Oege de Moor | MARKETING | FULLY_READ | https://xbow.com/blog/xbow-seed-investment |

## Other / uncategorized  (1)

| Date | Title | Author | Depth | Status | URL |
|---|---|---|---|---|---|
| 11/23/2026 | Singapore Must Test at the Speed of the Threat | Loi Liang Yang | LOW | FULLY_READ | https://xbow.com/blog/singapore-must-test-at-the-speed-of-the-threat |
