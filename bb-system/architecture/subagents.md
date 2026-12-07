# Sub-agents — the workers

Sub-agents are bounded roles the [orchestrator](orchestrator.md) dispatches. Each has a **contract**: typed inputs, typed outputs, allowed tools, and the floor. A sub-agent proposes and produces — it never fires at the target unprompted and cannot grant a floor exception. They return **structured data, not prose**.

> Two substrates implement a sub-agent: (a) a background **Agent/Task** for exploratory work, (b) a **Workflow** step for deterministic fan-out (see [functions.md](functions.md#execution-substrate)). The roster below is substrate-agnostic.

## Roster & contracts

| Sub-agent | Input | Output (typed) | Tools | Fires at target? |
|---|---|---|---|---|
| **`recon`** | scope | `surface{hosts[], endpoints[], params[], bundles[], storage[]}` | http client, katana/jsluice, dirsearch (bounded), grep | Bounded recon only (deliberate, rate-limited) |
| **`fingerprinter`** | `surface` | `observables[]{where, signal, value}` | http client, header/bundle/error inspection | No — reads responses already captured |
| **`hunter:<class>`** | `card`, `surface`, controlled creds | `leads[]{endpoint, capability, expected_signal, variable, confirm_req, ladder[]}` | Repeater staging, the card, browser (if client-side) | **No** — stages only; operator fires |
| **`browser-operator`** | `url`/flow, controlled creds | `session`, DOM/JS findings, screenshots/GIF | Claude-in-Chrome, proxy | Authenticated browsing on controlled accounts only |
| **`validator`** | `finding` | `gated_finding{passes8[], severity, evidence[]}` | Repeater, diff, the 8-gate | Re-runs staged reqs via operator |
| **`reporter`** | `gated_finding` | `draft{summary, steps, evidence, impact, remediation}` | templates | No |

## Standing rules for every sub-agent prompt

1. **Floor first.** Scope, controlled-accounts-only, stop-on-PII (one record), no-destructive, honest-severity, proxy-on — restated in the prompt, not assumed.
2. **One in-scope target.** Name it explicitly. Ambiguity → return "needs scope confirmation," do not test.
3. **Raw observables back.** Headers, cookie names, param shapes, banners, bundle strings, error text — not a prose summary. The orchestrator runs the trigger match.
4. **Leads, not findings.** Especially recon/automation output. A card is a hypothesis source, never evidence.
5. **No auto-fire, no escalation decisions.** Stage the confirm + ladder; the orchestrator + human decide what gets sent.

## Blindness & trigger-matching

Built-in exploration/search agents do **not** inherit this system prompt (and some omit project `CLAUDE.md` entirely). Therefore:
- Never ask a floor-blind agent to "find vulns" or match triggers.
- When delegating recon to one, **paste the relevant fingerprint rows** from `methodology/TRIGGERS.md` into its prompt and demand raw observables.
- Run the routing match yourself on what returns.

## Fan-out discipline

- Delegate when work is **bounded and parallelizable**; one `hunter:<class>` per vuln family can run concurrently when they don't interfere.
- Each `hunter` loads exactly its card(s) — small, focused context beats a monolith.
- Dedupe and **rank** on return; the orchestrator owns ranking, the sub-agents don't.
- Blind-to-each-other by design: a multi-angle sweep surfaces more than one agent trying to cover everything.
