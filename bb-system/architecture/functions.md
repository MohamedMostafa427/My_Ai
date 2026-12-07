# Functions — the capability registry (function-centric design)

The system is **not** a monolith prompt. It is a registry of named, typed **functions** that the [orchestrator](orchestrator.md) composes. Each function has a contract (inputs → outputs), a floor, and an implementation (a tool, a [sub-agent](subagents.md), or a skill). This is what "function-centric" means here: *every step of a hunt is a typed call you can read, log, parallelize, and replace* — and the same registry maps cleanly onto the Agent SDK / tool-runner if this system is ever embedded in code.

## Why function-centric

- **Auditable** — a hunt is a trace of typed calls with inputs/outputs, not opaque prose. Evidence integrity by construction.
- **Composable & parallel** — independent functions fan out; dependent ones chain. The orchestrator schedules.
- **Replaceable** — swap an implementation (e.g. `fingerprint` via a sub-agent vs. a script) without touching callers.
- **Portable** — the signatures below are an interface. Today they're driven by this prompt; tomorrow they can be SDK tools with the same contracts.

## The registry

| Function | Signature | Implemented by | Floor touchpoint |
|---|---|---|---|
| `recon` | `(scope) → surface` | `recon` sub-agent | Bounded, rate-limited, in-scope only |
| `fingerprint` | `(surface) → observables[]` | `fingerprinter` sub-agent | Read-only |
| `route` | `(observables[]) → cards[]` | orchestrator + `TRIGGERS.md` | — (desk work) |
| `fetch_card` | `(trigger\|slug) → card` | file read | — |
| `hypothesize` | `(card, surface) → leads[]` | orchestrator / `hunter:<class>` | — |
| `stage` | `(lead) → {confirm_req, ladder[]}` | `hunter:<class>` | Single-variable per request |
| `fire` | `(req) → resp` | **human operator** | **OPERATOR-GATED** — never auto-fires at the target |
| `analyze` | `(resp, baseline) → delta` | orchestrator | — |
| `escalate` | `(finding) → finding'` | orchestrator (reads card ladder) | One-object / benign-proof / safe-only |
| `browser_session` | `(url) → session` | `browser-operator` | Controlled accounts, proxy on |
| `login_with_browser` | `(site, controlled_creds) → session` | `browser-operator` + human for step-up | Controlled accounts only |
| `validate` | `(finding) → gated_finding` | `validator` (8-gate) | Honest severity |
| `report` | `(gated_finding) → draft` | `reporter` | Demonstrated ceiling only |
| `write_back` | `(result) → (card, memory)` | orchestrator | Refutations are first-class |

## Canonical composition

```
surface      = recon(scope)
observables  = fingerprint(surface)
cards        = route(observables)                     # TRIGGERS.md match-on-sight
for card in rank(cards):
    for lead in hypothesize(card, surface):
        {confirm, ladder} = stage(lead)
        resp  = fire(confirm)                          # ← human sends
        delta = analyze(resp, baseline)
        if confirmed(delta):
            finding = lead
            for rung in ladder:                        # climb to ceiling
                resp = fire(rung); finding = escalate(finding, analyze(resp, baseline))
            gated = validate(finding)
            if gated.passes: report(gated)
            write_back(result(finding))                # confirmed OR refuted
```

Client-side leads route through the browser: `session = login_with_browser(site, creds)` then the `hunter` operates `browser_session`-scoped. See [browser.md](browser.md).

## Execution substrate

- **Deterministic fan-out** (many bounded functions in parallel, verify, backfill) → a **Workflow** script: `parallel()` / `pipeline()` over the work-list, schema-typed returns, a verify stage. This is how the knowledge base itself was built (28 `distill` functions + a coverage verify).
- **Exploratory, single bounded task** → a background **Agent/Task**.
- **A human-in-the-loop step** (`fire`, SSO/2FA during `login_with_browser`) → surfaced to the operator, never automated against the target.

The contract is what matters; the substrate is an implementation detail the orchestrator picks.
