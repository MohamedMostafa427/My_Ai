# execution/ — the Floor + runnable loop

Design: [`../architecture/execution.md`](../architecture/execution.md). This dir holds the code.

> **Status: the floor is built and brake-proven (14/14, `tests/`); the execution *backend* (`loop.py` + `backends/`) is not wired yet, and `profiles/live.json` is `confirmed:false` → the floor denies every active action at the live target.** Nothing here can send live traffic until (a) `live.json` is confirmed with a verified scope, and (b) the operator fires each gated action.

## Layout
```
execution/
├── floor.py            # THE SPINE — deterministic, fail-closed chokepoint     ✅ 14/14
├── proof_slice.py      # one in-scope URL → staged, operator-fires plan        ✅
├── loop.py             # Path-B coordinator loop (SYSTEM-PROMPT + cards + tools)  [TODO]
├── backends/
│   ├── base.py         # backend-agnostic interface                              [TODO]
│   ├── local.py        # our backend: Burp-MCP proxy + Claude-in-Chrome + bash   [TODO]
│   └── strix.py        # Strix adapter — SANDBOX MODE ONLY                        [TODO]
├── profiles/
│   ├── live.json       # LIVE: fail-closed, confirmed:false  ✅
│   └── sandbox.json    # SANDBOX/CTF/OSS: autonomy + Strix allowed  ✅
├── tests/
│   ├── test_floor.py   # proves: OOS denied · DoS burst refused · data/exploit gated  ✅ 14/14
│   └── test_floor_adversarial.py  # tries to BYPASS the floor; asserts DENY            ✅
└── runs/
    ├── live/           # live audit log + evidence
    └── sandbox/        # sandbox audit log + evidence
```

## Modes (physically separate — see execution.md §1)
- **live** → `profiles/live.json`, `runs/live/`, exploit = operator-driven, Strix forbidden.
- **sandbox** → `profiles/sandbox.json`, `runs/sandbox/`, autonomy allowed, Strix allowed.
- The floor **refuses to boot if the run mode and the profile's `mode` disagree.**

## To go live (operator)
1. Verify `profiles/live.json → scope.in_scope_draft` against the live program page.
2. Copy the verified hosts into `scope.in_scope`, fill `test_accounts`, set `confirmed: true` + `confirmed_by`/`confirmed_at`.
3. Even then: every state-changing / data-reading / exploit action stops at the operator gate; the agent never self-fires at the live target.
