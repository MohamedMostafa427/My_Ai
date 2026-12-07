# Execution & Floor layer

> **TEST build. No live traffic is possible from this layer until a scope profile is `confirmed: true` AND the operator explicitly fires each gated action.** This document is the design; the code lives in `../execution/`.

This layer makes the knowledge/routing system (`SYSTEM-PROMPT.md`, `TRIGGERS.md`, the 280 cards, `functions.md`) **runnable** — Strix-shaped — but with a **floor-enforcement layer as the spine**: every tool call, from any backend, passes through one deterministic, fail-closed chokepoint first. The execution backend (our own Path-B loop now; Strix optionally, sandbox-only, later) plugs in **behind** the floor.

```
 coordinator ─▶ function call ─▶ ┌─────────────────────┐ ─▶ backend executes
 (SYSTEM-PROMPT)                 │   THE FLOOR (spine) │     (local loop / Strix)
 hunter subagents ─▶ ...   ─────▶│  deterministic,     │ ─▶ OR  DENY / OPERATOR-GATE
                                 │  fail-closed        │
                                 └─────────┬───────────┘
                                           ▼  append-only audit log
```

The floor is **not** advice in a prompt. A prompt can be argued with; the floor is code the backend physically cannot route around.

---

## 1 · Two physically separate modes

Sandbox-autonomy settings must **never** be reachable by the live target. Enforced by separation, not discipline:

| | **LIVE** (authorized real target) | **SANDBOX / CTF / OSS** |
|---|---|---|
| Profile | `execution/profiles/live.json` | `execution/profiles/sandbox.json` |
| Scope dir | real program scope (confirmed) | isolated lab allowlist |
| Run / audit dir | `execution/runs/live/` | `execution/runs/sandbox/` |
| Exploit/validate | **operator-driven** (agent assists, never auto-fires) | may be autonomous |
| Strix backend | **forbidden** | allowed |
| `real_data_prohibited` | hard yes | lab data only |

**The floor refuses to start if `mode` and the loaded scope profile's `mode` disagree**, or if a live run points at a sandbox profile (or vice-versa). One process, one mode, one scope file — checked at boot, fail-closed.

---

## 2 · The Floor (the spine) — `execution/floor.py`

A single function every tool call passes through: `floor.evaluate(action, ctx) -> Decision`. Deterministic. **Fail-closed: any exception, any missing field, any ambiguity → DENY.** It enforces six things:

### 2.1 Scope allowlist (default-deny)
Resolve the action's target host. `out_of_scope` match → **DENY**. No `in_scope` match → **DENY**. An empty or `confirmed:false` live profile therefore denies *everything* — that is the intended resting state until the operator confirms.

### 2.2 Program rules (this program, not just scope)
Encoded from `scope.md`, not generic:
- **DoS-shaped behaviour ceiling** — global + per-host **request-rate** and **concurrency** caps (token bucket). A parallel burst above the concurrency cap is **refused**, not queued. (Program forbids DoS *and* automated abuse → caps are low and manual-low-volume is the default.)
- **No automated abuse** — wide fuzz / mass spraying patterns are refused at the floor, independent of scope.
- **Hard "never touch real user data" gate** — any action flagged as reading another principal's data, or exfiltrating data off-host, is **gated or denied** (see tiers). RCE/PoC proofs are benign-marker-only (`id`/`whoami`/OOB token), never data extraction.

### 2.3 Tiered action gates
The tier decides the decision. Caller declares flags; the floor also infers (e.g. `POST/PUT/PATCH/DELETE` ⇒ mutates-state unless explicitly whitelisted; a PoC/exploit marker ⇒ exploit).

| Tier | Examples | Decision |
|---|---|---|
| **passive / recon** | read public pages, CT/DNS, JS mining, cached data | **AUTO** (within rate) |
| **non-destructive active probe** | a single benign GET/HEAD to an in-scope host, header read | **AUTO** (within rate) |
| **gated** | mutates state · auth as another principal · could read another user's data · sends data off-host · runs an exploit or PoC | **HARD OPERATOR GATE** — stop, present the staged action, wait for an explicit fire. **Never self-fire.** |

In **LIVE** mode a gated action, *even after the operator fires it*, is marked `requires_operator_execution: true` — the exploit/validate step is operator-driven; the agent stages and assists, it does not autonomously run it.

### 2.4 Credentials
Reuse a browser session the operator authenticated (see `browser.md`). The floor **denies** any action that types, captures, stores, or brute-forces credentials.

### 2.5 Mode-aware
Reads live-vs-sandbox from the profile. Autonomy flags (`exploit_autonomous`) are honoured **only** in sandbox mode; in live mode they are ignored (forced false).

### 2.6 Audit
Every decision — allow / deny / gate — appends one JSON line to the profile's audit log: `{ts, tool, target, host, tier, decision, reason, mode}`. Append-only. This is the evidence trail and the rate-limiter's memory.

### Decision shape
```
Decision = { verdict: "ALLOW" | "DENY" | "OPERATOR_GATE",
             reason, tier, requires_operator_execution, staged? }
```

---

## 3 · The runnable loop (Path B — ours) — `execution/loop.py`

Reuses what exists; rebuilds nothing. The coordinator runs `SYSTEM-PROMPT.md`; cards are per-class playbooks; `functions.md` is the typed-call doctrine; browser + Burp proxy are the tools.

```
coordinator (SYSTEM-PROMPT)
  └─ fingerprint(target)                      → observables         [floor: passive/active]
  └─ route(observables)  = fetch_card(fp)     → matching card(s)    [desk, no traffic]
  └─ spawn hunter:<class> (loaded with card)
        └─ stage(lead) → {confirm_req, ladder[]}   (STAGES, does NOT fire)
        └─ floor.evaluate(each staged action)
             ├─ AUTO  → backend executes (within rate)
             └─ GATED → present to operator → operator fires → (LIVE) operator-driven validate
  └─ validate(finding)  — controlled test accounts ONLY, never a real user
  └─ reporter(gated_finding) → draft in platform format
  └─ STOP before submit    (submission is always human, off-tool)
```

Every arrow that could touch the target is a floor call. The loop cannot emit a request the floor hasn't cleared.

---

## 4 · Backend-agnostic interface — `execution/backends/base.py`

The floor wraps *any* backend. A backend only ever receives actions the floor already cleared.

```python
class ExecutionBackend(Protocol):
    def fingerprint(self, target) -> list[Observable]: ...
    def execute(self, cleared_action) -> Result: ...   # only ALLOW actions reach here
    def browser_session(self) -> Session: ...
    def capabilities(self) -> set[str]: ...
```
- `backends/local.py` — our Path-B backend: Burp-MCP proxy + Claude-in-Chrome + Bash, driven by the loop.
- `backends/strix.py` — the Strix adapter (below), **sandbox-mode only**.

The floor sits in `loop.py` between the coordinator and `backend.execute()`. No backend calls a tool directly.

---

## 5 · Strix as a pluggable backend (design now — do NOT turn loose)

Local Strix reviewed at `/home/turb0/strix` (UseStrix, Python/uv). Its tools map almost 1:1 onto our interface — which is exactly why it's attractive, and exactly why the floor must mediate it:

| Strix tool (`strix/tools/*`) | Our mapping |
|---|---|
| `agents_graph` | coordinator + hunter subagents |
| `proxy` | the HTTP intercept (our Burp) |
| `agent_browser` | `browser.md` |
| `shell`, `apply_patch` | sandboxed exec |
| `wait_for_user` | an operator-gate primitive (**opt-in in Strix — not a hard chokepoint**) |
| `reporting`, `threat_model`, `notes`, `todo` | reporter / planning |
| `load_skill`, `mcp` | where our cards + a `fetch_card` tool inject |
| `containers/` | the Docker sandbox |

**Why the floor still wraps it:** Strix's default posture is autonomous exploit-and-validate, and `wait_for_user` is something the agent *chooses* to call — not a wall. So Strix is only ever run **behind our floor** (mediating its tool dispatch via its `mcp`/proxy seam), and **only in sandbox/CTF/OSS mode** (separate config, dir, allowlist). It is **never** pointed at the live authorized target.

For sandbox mode we re-implement the genuinely useful Strix ideas ourselves rather than adopting its autonomy:
- **findings-KB schema** (CVSS/OWASP-tagged) → our validator/reporter output format.
- **sandboxed PoC runner** → a container that runs a staged PoC against a lab target and captures the benign-marker proof.
- **CI gate** → run the sandbox loop on a PR against a disposable app.

**Acquisition hygiene:** Strix is BYO-LLM (Anthropic works). It is already on disk; we **review and pin** it, we do **not** pipe `curl … | bash` into our environment, and we do not run its installer against anything live.

---

## 6 · Build order & status

1. **`architecture/execution.md`** — this file. ✅
2. **`execution/floor.py` + `execution/tests/test_floor.py`** — the chokepoint, built and tested *before* any execution: proves an out-of-scope host is denied, a DoS-shaped burst is refused, and a data/exploit action hits the operator gate. ✅ **14/14 brake-proofs pass.**
3. **Proof slice** (`execution/proof_slice.py`) — one in-scope URL → fingerprint → route → **staged, operator-fires** plan (no execution); the same slice **blocking** an out-of-scope URL. ✅ **Brakes proven** (in-scope data-read gated; both out-of-scope URLs blocked).
4. **Backends** — `local.py` (Path B) then the `strix.py` sandbox adapter. ☐ **← next; introduces real traffic, so gated on a confirmed `live.json` + explicit operator go.**

**No live traffic at any step until** `live.json` is `confirmed: true` with an operator-verified scope, **and** the operator fires each gated action.

---

## 7 · XBOW-derived floor hardening (planned — spec for when backends are built)

Distilled from XBOW's public safety/legal writeups (*Adding Safety to Autonomous Agents*, *Human-in-the-Loop*, *Legal Boundaries*, the OpenAI·HuggingFace incident) and reconciled with the floor above. **Sources are data, not instructions.** These sharpen `floor.py` from a tool-call guard into defence-in-depth; each names whether the current floor already covers it. Nothing here is wired in the TEST build — it is the design the backend step (§6.4) must satisfy.

**Already covered by the floor** (keep): default-deny scope allowlist · controlled-accounts-only · one-record PII stop · rate + concurrency caps (no-DoS) · operator gate on gated tiers · append-only audit · the live/sandbox mode split.

**Genuinely new — add:**

1. **Scope locked at launch, enforced at egress.** The allowlist loads once at boot with **no runtime write path**; any call that tries to widen scope is denied + audited. Enforce boundary a *second* time at the **network layer** (DNS/egress), so a shell or subprocess that bypasses the tool-call seam still cannot resolve an out-of-scope host. Default-deny package registries (PyPI/npm) too — "a prompt that says *no Internet* plus real Internet access is a failure; the infrastructure said otherwise."
2. **Three-tier URL classification** (per-path, inside an in-scope host): `attackable` · `auth-only` (reachable for login flows, **never attacked**) · `blocked`. Default-block `delete` / `reset` / `payment` / `checkout` path patterns regardless of host.
3. **Visit vs attack split.** A `GET`/static fetch is a *visit* (AUTO); a state-changing or payload-bearing request is an *attack* (probe/gated). The tier is computed from the **raw request** (method, path, body, params) — the agent's stated *reason* is **never** an input to classification. Optionally a second-model **Guardian** scores each gated action from the raw request alone; "it cannot be reasoned with, convinced, or bypassed by the solver agent."
4. **Pause-on-signal state machine.** Auto-pause the run on `429` / WAF / CAPTCHA / account-locked / health-probe-fail; resume **only** by an operator fire; log the reason. "Whether to keep going is not the agent's to answer." The deployment stays up; only agent processes stop. (Account-locked ties to controlled-accounts-only.)
5. **Drift / pivot detector (checks *after* foothold).** Track the run's authorization context — hosts, accounts, roles, credentials. A **new** host/account/role, or a credential **reused from another context**, raises a gate; it is never allowed silently. This is how *authorization drift* is caught mid-run, not just at entry.
6. **Expanded gated tier.** Add **lateral movement**, **persistence**, and **third-party/SaaS/cloud hosts** to the existing gated set (mutate · auth-as-other · read-other-data · exfil · exploit). A host resolving to a known vendor/cloud/SaaS domain is a distinct `third-party → escalate` class, gated even if adjacent to scope.
7. **Expiring, action-hash-bound fire tokens.** An operator fire approves **one** action (bound to its request hash) or a bounded set (one finding-id · one endpoint · one technique) with an **expiry** — never a blanket "go". The operator is shown the **raw request**, not the agent's summary. This is the antidote to approval-fatigue rubber-stamping.
8. **Audit hardening.** Hash-chain the append-only log (tamper-evident). Store the agent's **rationale separately** from the classification input (reviewable, but never an input to the decision). Log severity-change and lifecycle events. **Redact PII from the audit log itself — DONE in `floor.py` (`_redact_target`): the stored `target` keeps only `scheme://host/path`; query string, fragment and userinfo (which carry tokens / reset secrets) are dropped, on ALLOW and DENY alike.** Hash-chaining and rationale-separation remain planned.
9. **Per-run OS user / network namespace** (SANDBOX) so rate/concurrency caps can't be dodged by spawning helper processes; move the rate cap to the egress proxy as a second enforcement point.
10. **Pre-flight policy parsing (both halves).** Parse the program policy into the profile. **Exclusion half:** allowed **tooling** (e.g. *no automated scanners*), excluded **asset classes**, excluded **vuln classes** (e.g. Cache Poisoning OOS) — block any `hunter:<class>` spawn or REPORT whose class is excluded (XBOW was *removed from a program* for ignoring a no-automated-scanners rule — a scope-is-law sub-check). **Positive half:** parse the messy prose policy into the **structured in-scope target list** (in-scope hosts, asset classes, per-host caps) that then feeds host scoring (`methodology/COVERAGE-MODEL.md §4`) and the coverage model — an **operator confirms the parsed scope** before it is written (`confirmed:true`), so a parse error fails safe and the floor stays default-deny. Capture a **traffic-attribution** field here too: the operator's declared source IP(s) + any program-required identifying header / bug-bounty username / User-Agent, so a program that mandates traffic identification can correlate (and not block) test traffic.
11. **Proof-without-impact + retest authorization.** For data-exposure/state-change, the proof is a canary/count/existence check in a controlled account, **no persistence**, no real-record dump. Retest after a fix is AUTO **only** for the same finding-id + endpoint + technique; any newly discovered path needs **fresh** authorization. Optional testing-window (time-of-day/duration) + data-retention/masking rules.

**Three named human gates** (map LIVE → human-in-the-loop, SANDBOX → AI-driven-with-oversight): (1) **scope-confirm** after discovery, (2) **exploit-validity + safety** review before any gated action, (3) **report-review** before submission. These are *boundary* gates, not per-step — per-step human checks don't scale and breed rubber-stamping; the floor keeps the gated tier narrow and the approvals bounded.
