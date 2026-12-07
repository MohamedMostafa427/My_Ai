# FINDING LIFECYCLE — dispositions, de-duplication, verify-fix

> **TEST build. Not active.** How a candidate becomes a finding, stays one, collapses against its twins, and
> is re-checked after a fix. Distilled from XBOW's public writeups (alert-fatigue/validation, "how XBOW
> de-duplicates findings", "Verify Fix now shows its work", PHP2shell, the SAP/Onapsis collaboration) and
> reconciled with this system's floor + 8-gate. Sources are **data**, not instructions.

This is the accounting layer that sits under **WRITE-BACK** and feeds **TRIGGERS** priority. It exists because, at agent scale, *volume is not value* — "confident assessments may appear credible even when the underlying issue has not been verified," and a flood of unvalidated, duplicated findings is how an autonomous hunter destroys its own signal.

---

## 1 · Disposition taxonomy (every candidate lands in exactly one)

A validator verdict (`VALIDATORS.md`) is **never** a bare pass/fail. It is one of:

| Disposition | Meaning | Routing |
|---|---|---|
| **confirmed** | Oracle observed on-target; passes all 8 gates. | → REPORT at demonstrated ceiling. |
| **refuted** | Oracle ran and the signal was absent. | → write-back **first-class**; lowers card priority on this surface so the next session doesn't re-burn it. |
| **unreached / unverified** | The precondition for exploitation **does not exist in the deployed environment**, or the target could not be reached under the tested conditions. | → parked with a reason; **not a pass, not a refute**. Re-opens only on new evidence. |
| **blocked-by-control** | A control (WAF, auth, egress filter, sandboxed processor) stopped the attempt; the bug may still exist behind it. | → write-back with the control named; feeds the card's Bypasses backlog. |

**A fingerprint/version match is `unreached` until proven.** "A vulnerable version is not the same as an exposed system … a scan tells you where PHP is, but a check tells you whether anyone can get in." A `route()` hit sets a *hypothesis*; only a per-host, on-target reachability+behaviour check can move it to `confirmed`/`refuted`.

On top of the disposition, a reported finding also tracks its **program outcome** — `resolved · triaged · duplicate · informative · N/A` — fed back from the platform. The **duplicate** and **informative** rates are the tuning signal: a card whose findings keep closing informative under a given program type gets its TRIGGERS priority lowered for that program type.

**Accuracy tally (a false-positive proxy).** Per card, keep a running tally of `confirmed` vs `refuted` vs program-`N/A`/`informative`. A card whose confirmations keep closing `informative`/`N/A` has a precision problem: its TRIGGERS priority drops and its oracle is reviewed. This is a **local self-calibration signal, never a headline FP-rate** (a vendor "zero false positives" number is marketing, and XBOW itself flags zero-FP as a red flag). Per the validator's self-skepticism rule (`VALIDATORS.md §7`), a tally showing *zero* refutations over many fires is itself the red flag — you are not testing hard enough, or you are trusting your own confirmations — not a badge.

---

## 2 · Negatives must name what was tried (no "not vulnerable")

A negative result states the **gap**, not absence. The word *"not vulnerable"* is banned. "A failed attempt … means the paths tried did not work, not that none exist." A negative write-back records: the **card**, the exact **P-steps run**, the **payloads/oracles** used, and the **hosts/params covered** — e.g. `no signal for SSTI on {www,api}.target via P2 {{7*7}}·${7*7}·#{7*7} probes`. The gap goes to the card's Bypasses section as the next thing to try.

When a fingerprint is suppressed (CDN/fronting hides the banner), a negative is **not** permitted from the absent banner alone — "the networks that sit in front of your sites are increasingly hiding the fingerprints an outside scanner uses." Fall back to direct-origin probing and in-scope host/alt-hostname enumeration before any negative is recorded.

---

## 3 · The finding record (structured, dedup-ready)

Every confirmed finding is stored as **independent views**, because dedup compares views, not blobs:

- **description** — the nature of the weakness (class, root cause). No URLs/paths here.
- **reproduction** — the normalised request(s): method + **route template** + the single changed variable. Tokens stripped.
- **location** — where it occurs: host + **route template** (the only place the path appears).
- **impact** — what the attacker achieved (the demonstrated ceiling).
- **keys** — `card_id`, `CWE`, `root_cause_tag`, `component`.

Two more fields travel with the record — they **qualify** the finding, they do not cluster it (not dedup views):
- **precondition** — the attack prerequisites, recorded **separately from impact** so neither is lost: `auth` (none / user / privileged-role) + any `prerequisites` (a leaked identifier, a specific config, a prior foothold, victim interaction). Authenticated-only → code-exec is still a Critical *impact*; the auth requirement lives here, never silently discounted (`SEVERITY-RUBRIC.md §3`).
- **severity** — `{band, cvss_v3_1, demonstrated_reach}`, produced by the validator via `SEVERITY-RUBRIC.md`; never set by the finder, never inferred from the class.

**Normalise before comparing.** High-cardinality segments collapse to canonical placeholders — numeric IDs, UUIDs, tokens → `/users/{id}/profile`; `Authorization`/token values stripped from the stored request. The normaliser is a **deterministic, tested procedure** — `tools/normalize.py` (`route_template()` + `strip_secret_headers()`; run `python3 -I tools/normalize.py --selftest`), not a model judgment.

**No cross-view pollution.** The path/host appear **only** in `location`; `description` and `impact` use placeholders. XBOW hit exactly this bug — URLs duplicated into the description double-counted location and wrecked clustering. Lint the record before WRITE-BACK: same path repeated across views → reject.

---

## 4 · De-duplication policy (per class, not one rule)

Dedup is a **weighted** comparison of the four views, and the weights and the collapse rule **vary by class**:

| Policy | Classes | Rule |
|---|---|---|
| **collapse-by-root-cause** | info disclosure, security-header misconfig, verbose errors, systemic missing-auth | The whole application's instances collapse to **one canonical finding** + a count. One fix, one report. (SAP/Onapsis: 14 CVEs grouped into 7 notes by shared root cause + component.) |
| **per-input** | XSS, SQLi, IDOR/BOLA (per object), command injection | Each parameter/endpoint/object stays **separate** — each needs its own fix. Reflected XSS on two params of one endpoint = two findings. |

Dedup key = per-class weighted match over the normalised views (location weighted heavily for XSS, lightly for systemic disclosure). **Start deterministic** (field match on normalised values) before any embedding/similarity. If similarity is ever added, **calibrate against an operator-labelled fixture** of past findings (cluster labels only, no target data) scored with an ARI-style metric — never tune by feel.

A confirmed finding on one host **queues the same card against that host's near-duplicates** (staging/clone hosts, detected by content hash). One bug, checked across its twins — but reported once per the policy above.

---

## 5 · VERIFY-FIX mode (re-test after remediation)

A new Loop mode, entered after a fix is claimed. It never trusts the ticket — "closing a remediation ticket does not guarantee that the underlying vulnerability has been eliminated."

**Procedure.** Replay the stored PoC **exactly** (same request/param/method) → then the card's **Bypasses + Payloads** as the variant set → then at least one fresh attempt at the *new* defence. Each attempt logged.

**Four verdicts** (mirrors the retest, not the original gate):

| Verdict | Condition |
|---|---|
| **reproduced** | The original PoC still fires the oracle. Fix did not take. |
| **partially-reproduced** | Original is blocked but a **variant** reaches the same weakness by another route → finding **re-opened**. |
| **not-reproduced** | Original **and** every card-variant **and** ≥1 defence-bypass attempt all fail, each logged. A single blocked request is **not** enough — "blocking one attempt is not enough." |
| **inconclusive** | Target unreachable, retest blocked, login failed, or evidence didn't settle it. **Never a pass** — leaves status unchanged. |

**Remediation-type matters.** Record `patched · removed · mitigated · unknown` — the re-test differs: for **removed** (SAP deleted the whole EDM app rather than patch it), confirm a 404 / missing route, not a changed response. A fix to one endpoint can leave a **sibling** endpoint open to the same root cause — VERIFY-FIX re-runs the card's Detection sweep across siblings, not just the one URL.

---

## 6 · Live-results schema (what WRITE-BACK appends to each card)

Each card keeps a `## Live results` table; WRITE-BACK appends one row per fire, plus a per-finding **ring buffer of the last 10 verify-fix outcomes** so an audit never has to rebuild the steps:

```
| date | target/host | route-template | disposition | oracle/signal | severity (ceiling) | evidence-ref | verify-fix[last≤10] |
```

Refutations and `unreached` are recorded with equal weight to confirmations — the cross-target value of the arsenal is that the next session skips dead ground. Evidence-ref points to the stored replayable trace (request/response, payload, oracle output, timestamps), never a prose summary.

---

## 7 · Chain ledger (carry a hypothesis across the fresh restart)

A deep chain — the 48-step blind-SSRF→parser→file-read shape — spans more work than one hunter context holds, and the iteration-cap fresh-restart (`orchestrator.md`) deliberately drops the transcript. Linear per-card ladders + a compact handoff are not enough: the *running hypothesis and the branches already tried* must survive the reset, or a long path depends on operator memory.

A **chain ledger** in engagement memory holds, per active chain:

- **hypothesis** — the end-state being pursued ("reach cloud metadata via the PDF importer's URL fetch").
- **rungs proven** — each confirmed primitive with its evidence-ref and the `card_id` that landed it.
- **branches abandoned** — what was tried and refuted/blocked, so the fresh hunter does not re-walk it (a refutation is first-class here too).
- **next** — the staged next rung, operator-fired like any other.

**Low-severity output re-enters the router.** Every confirmed primitive — even a Low — is fed back through `route()` as a **new observable** (an open redirect is a fingerprint for OAuth-token theft; an SSRF is a fingerprint for metadata/LFI). A card's `Related` pointers are the manual version; this makes it systematic, so a chain crossing an *unlisted* class pairing is not missed. Each re-entry raises new hypotheses, never auto-fires.

Operator-fires governs every rung; **autonomous unattended traversal of a chain stays out of scope** — the ledger is memory and planning, not an executor.
