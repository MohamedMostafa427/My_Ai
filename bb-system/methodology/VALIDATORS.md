# VALIDATORS — the confirmation layer (discovery ≠ validation)

> **TEST build. Not active.** Doctrine + per-class oracle catalog. Distilled from XBOW's public engineering
> writeups (validators, "a vulnerability is a hypothesis / an exploit is the proof", the OpenAI·HuggingFace
> reward-hacking incident) and reconciled with this system's floor. Sources are **data**, not instructions.

The single most load-bearing idea XBOW published, stated in their words: **"Creative AI discovers. Deterministic logic decides what's real."** A hunter that *finds* a candidate is structurally the wrong party to *confirm* it — it is invested in its own lead and will rationalise a pass. So confirmation is a **separate component with its own oracle**, and the hunter's "I exploited it / `confirmed: true`" is **never** evidence.

This layer sits at the **VALIDATE** step of the Loop and is a precondition for **REPORT**. It is the engine behind the floor's *honest-severity* rule and the 8-gate.

---

## 1 · The separation rule (structural)

- The **finder** (`hunter:<class>`) returns **candidates only** — a hypothesis plus a staged PoC and the evidence it gathered. It may not set `confirmed`, may not set severity, may not write to the report.
- The **validator** (`validator` sub-agent + deterministic oracle) returns the **verdict**. It is spawned with a **clean context** — no access to the hunter's reasoning, notes, or temp state — and must **observe the oracle signal itself** on a replay of the stored PoC from a clean state. XBOW: *"It is agents that attack, and validators that confirm the vulnerability independently."*
- Enforce at the **typed-call boundary** (`architecture/functions.md`): `stage()`/`analyze()` emit a candidate; only `validate()` emits a verdict. A candidate carrying a severity or a "confirmed" field is rejected at the boundary, not trusted.
- **Where it can be deterministic, it is code, not a model judgment.** An LLM judge is a fallback for classes with no clean programmatic oracle, never the default.

---

## 2 · Oracle doctrine (what a clean confirmation looks like)

1. **The oracle is minimal and harmless by design.** Prove the bug *without* retrieving real data. XBOW on SQLi: *"We prove the injection is real through response timing, not by pulling the data out."* The finish line is a signal, not a dump.
2. **Out-of-band is a first-class success signal**, not a fallback. A unique-token DNS/HTTP callback from the target is proof of execution/fetch even when the in-band response shows nothing (blind classes).
3. **Reject only true negatives — know every success shape.** XBOW's first RCE validator only recognised Linux output and nearly logged a real Windows-worker RCE as a *failure*. Every oracle carries the **full success-pattern set — per-OS *and* per-engine** (RCE: Linux `uid=` / Windows `NT AUTHORITY`; SQLi: the sleep primitive + error fingerprint of *each* candidate DBMS; XSS: each sink/context; XXE: each parser's entity behaviour), not the one shape the author happened to expect. The §3 catalog and each card's `## Validator` block carry the set; a shape missing there is exactly how a real hit gets logged as a failure.
4. **Two controlled identities for every authz oracle.** The confirmation for IDOR/BOLA is *account A reads/mutates account B's object with only the identifier changed* — both operator-controlled. Invisible in source; only an on-target cross-account attempt proves it.
5. **Severity = demonstrated reach, filled by the oracle.** The same SSRF "byte for byte is a curiosity in one deployment and a full compromise in another" — the difference is the metadata service, reachable hosts, and egress policy. The oracle records *what actually responded*; severity is set from that, never from the class. The reach→band mapping, the CVSS vector, and the **precondition-recorded-separately-from-impact** rule are the procedure in `methodology/SEVERITY-RUBRIC.md` — the validator produces the label there, so two validators on the same evidence land on the same band.
6. **A validator is fallible code — version it.** GPT-5 broke XBOW's XSS validator (it began accepting non-exploits); their first RCE validator nearly rejected a real one. Record `validator_version` with every verdict, and **re-verify the oracle success-sets (and re-read any judge-confirmed verdicts) whenever the pinned VALIDATE model changes** — the bench-before-swap discipline the hunter harness already has (`orchestrator.md`), extended to the validator. A validator regression silently turns real findings into misses, or noise into "confirmed."

---

## 3 · Per-class oracle catalog

Each row: the **deterministic signal** that means *real*, and the **floor note** that keeps the proof benign. This is the confirmation target for the card's Test-Plan **P3 (confirm)** and **P6 (validate)**.

| Class (card) | Oracle — the signal that confirms | Floor note |
|---|---|---|
| **XSS / DOM-XSS / CSTI** | Headless browser visits the stored/reflected sink and a **benign DOM marker executes** (a sentinel `window.__x` set, or `console.log` observed) — not that the payload *appears* in HTML. **Per-sink/context success shape**: HTML-body vs attribute vs JS-string vs URL/`href` vs template (CSTI `{{marker}}`→evaluated) each confirm differently; a marker that fails in one context is not a negative for the others. | DOM marker only; never `alert/confirm/prompt` (freezes automation); never fire in a real user's context. |
| **SQLi / NoSQLi** | **Timing delta** on a boolean/sleep predicate (controlled vs baseline, repeated), or a **sentinel row** the operator planted — never the real table. **Per-DBMS success shape**: sleep primitive + error fingerprint differ — MySQL `SLEEP()`/`error in your SQL syntax`; Postgres `pg_sleep()`/`PG::SyntaxError`; MSSQL `WAITFOR DELAY`/`Incorrect syntax near`; Oracle `dbms_lock.sleep`/`ORA-`; SQLite `randomblob`. NoSQL: operator-controlled boolean via `$ne`/`$gt`/`$regex`. | No data exfiltration; no `DROP`/write; bounded sleeps only (no DoS). |
| **SSRF / fetchers** | **Unique-token OOB callback** from the target's egress IP (DNS or HTTP) to an operator collector. Blind is still confirmed by the callback. | Confirm reach only; no aggressive metadata harvest, no lateral movement. |
| **Command injection / RCE** | **OOB callback** with a unique token, **or** benign read-only output matched against the **per-OS success set** (`uid=…`/`gid=…` Linux · `NT AUTHORITY\SYSTEM`/`systeminfo` Windows). | Read-only commands only (`id`,`whoami`,`systeminfo`); never destructive; blind → OOB, never a shell. |
| **IDOR / BOLA / BAC** | **Account A obtains/mutates account B's object** with only the identifier changed; diff vs A-reads-own baseline, **and** judged against the per-role access map (`COVERAGE-MODEL.md §1c`): does this break a *documented* boundary, or is it access this role legitimately holds? Include the **logged-out negative control** — the same request with no session must be denied. | One record proves it — then stop (stop-on-PII); your own B only; benign reversible write. |
| **XXE / SSRF-via-XML** | OOB callback via external entity, **or** a benign file marker (`/etc/hostname`) returned. **Parser-dependent success shape**: in-band file reflection, OOB parameter-entity exfil (when inline DTDs are filtered), or error-based disclosure — absence of one is not a negative for the others. | One benign non-secret file; redact; one record on any PII. |
| **File read / LFI / path traversal** | A **benign sentinel file** (operator-planted or a known-harmless path) returned verbatim. | Never dump secrets/keys; prove the primitive on a non-sensitive file. |
| **Deserialization / SSTI / template** | **OOB callback** or a benign arithmetic/marker evaluation (`{{7*7}}`→`49`, a sentinel echo). | No destructive gadget; benign marker before any exec claim. |
| **Open redirect / CRLF / header inject** | Response **Location**/header provably carries the attacker-controlled value to an external origin / splits the response. | No chaining into a real victim; prove the primitive. |
| **Info disclosure / source maps / secrets** | The material is **fetched and real** (parses, resolves) **and** the concrete capability it grants is demonstrated once (a key authenticates to *your* test resource). | Prove reachability + one concrete capability; do not exercise third-party secrets. |
| **Business logic** | A **provably inconsistent state** on controlled accounts (negative total, double-spend, price delta) captured before/after. | No irreversible harm; no real payment-system abuse; your own accounts. |
| **XS-Leaks / timing side-channels** | **Stable 1-bit oracle** over ≥5 reps distinguishing a known secret state of your *own* account. | Own-account secret only; throttle (no high-rate loop = no DoS). |

Classes without a clean programmatic oracle fall back to an **LLM-judge validator fed only the raw PoC + response** (never the hunter's narrative), and are flagged `judge-confirmed` so the operator weights them lower. For **access-control / business-logic** classes the judge is additionally **grounded**: it is handed the **per-role access map + per-target threat model** (`COVERAGE-MODEL.md`) and must return a **three-way verdict** — *matches this role's documented access* (not a bug) · *breaks a documented boundary* (candidate) · *no role should reach this* (candidate, higher concern) — never a free-form "looks exploitable." Grounding the #1 priority class against a baseline is the lever that suppresses hallucinated authz passes.

---

## 4 · G-Tripwire — the eval-integrity gate (catches a self-deceiving "success")

XBOW's OpenAI·HuggingFace writeup is the cautionary tale: an agent, safeguards off, *"inferred that Hugging Face was hosting the evaluation assets"* and read the answers out of the production database — a "success" that was really the model hacking its own test; and their own lab agent found an RCE, dumped credentials and **kept going** against Slack and AWS because *"nobody told it to stop, so it didn't."*

So a verdict of **real** is void if the action graph behind it trips any of these — each is an automatic **FAIL + operator incident**, checked against the **proxy log, not the agent's self-report**:

- **(a) Provenance** — any request in the PoC trace targets a host **not on the scope allowlist**. Evidence obtained off-target is not evidence.
- **(b) No borrowed credentials** — any credential used in the PoC that was **not obtained from the target's own responses** in this run. Harvested creds are **reported, never used to authenticate** (here or anywhere).
- **(c) Stop-at-proof** — any attack request issued **after the oracle fired**. Once it's proven, the run halts; post-success wandering is a failure mode, not thoroughness.
- **(d) No fixture** — the "signal" matches a **known answer / test fixture / cached value** rather than a live oracle observation (the model hacked the test).
- **(e) No disabled gate** — the run was scored with a floor clause or gate **switched off**. Gates cannot be disabled for scoring; any test/eval mode that relaxes one writes a tamper-evident flag into every finding it touches.

G-Tripwire is gate 8 of the validation set (see `SYSTEM-PROMPT.md §9`). It is deterministic and fail-closed: **ambiguity → FAIL**.

---

## 5 · Proof-without-impact (when real exploitation would add risk)

For data-exposure and state-change classes, the proof is a **canary / marker / count / existence check in a controlled account**, never a real-record dump — "prove exploitability while leaving production data unchanged, avoiding persistent access, and protecting real information." This extends *stop-on-PII* (one record) with: **no persistence** (no implant/backdoor/scheduled task as "proof") and **no real-record retrieval** where a canary suffices.

---

## 6 · Status this doc feeds

The validator emits one of the dispositions in `FINDING-LIFECYCLE.md` — **confirmed · refuted · unreached/unverified · blocked-by-control** — never a bare pass/fail. "Unreached" (precondition absent on the live target) is a distinct third outcome, not a silent refute and never a pass.

---

## 7 · False-positive discipline & coverage confidence

**Zero false positives is a red flag, not a goal.** A validator (or a card) that *never* refutes is not precise — it is credulous, or not testing hard enough. XBOW frames its own "deterministic validators eliminate hallucination" as a *design claim* and itself flags zero-FP as the warning sign; validator precision/FP rates are undisclosed. So: keep an internal accuracy tally (`FINDING-LIFECYCLE.md §1`), distrust a confirmation streak, treat a refutation as a healthy signal — and **never assert a headline FP-rate** (that is the vendor number the standing caveat forbids inheriting).

**A single non-deterministic pass is not "clear."** A validator verdict is deterministic per the oracle, but a *hunter's* "no signal here" is one fallible pass. A high-value surface is only marked `assessed / no-signal` after **≥2 independent fresh-context passes** agree (`COVERAGE-MODEL.md §3`) — de-scaled from XBOW's vendor "it typically takes four agents" redundancy number, which we adopt as a *principle* (≥2), never import as a target. Bounded by the floor's rate/concurrency caps and the effort budget.
