# Web Bug-Bounty System — `~/bb-system`

> **Status: LIVE / promoted (2026-12-07).** This is the central, target-agnostic install of the
> HackTricks-grounded bug-bounty operating system (promoted from `Targets/instant-gaming.com/bb-system-test`).
> It is the single source of truth that every engagement references. You do **not** hunt in here — you
> scaffold a per-target engagement folder with the `hunt` command and hunt there.

## Use it

```
hunt <name>            # scaffold ~/Targets/<name>/ (hybrid layout) wired to this system
hunt <name> --go       # …then cd in and launch Claude
hunt <name> --layout B # central+light instead of hybrid   (A = self-contained copy)
hunt <name> --rules    # also generate rules.md via bbrs (scoped to this target)
hunt <name> --git      # git init + first commit
hunt -h                # full help
```

`hunt` is the shell function in `~/.claude/scripts/hunt.sh` (sourced from `~/.bashrc`). It refuses to
clobber an existing folder; on an existing folder, `--go` resumes (cd + launch).

### What a `hunt` engagement folder contains (default: hybrid)

```
~/Targets/<name>/
  CLAUDE.md                      # engagement brain: @-imports ./SYSTEM-PROMPT.md + the Floor + write-back redirect
  SYSTEM-PROMPT.md               # COPIED (editable/pinnable per target)
  architecture/ execution/ tools/#  COPIED (floor.py + tests + profiles, deterministic helpers)
  methodology/*.md               # COPIED spine (METHODOLOGY, TRIGGERS, PLAYBOOK, VALIDATORS,
                                 #   FINDING-LIFECYCLE, SEVERITY-RUBRIC, COVERAGE-MODEL, ARSENAL-BRIDGE)
  methodology/cards/  -> ~/bb-system/methodology/cards     # SYMLINK (280 cards, shared read-only)
  knowledge/raw/      -> ~/bb-system/knowledge/raw         # SYMLINK (280 HackTricks pages, shared)
  scope.md fingerprint.md notes.md submissions.txt .gitignore
  findings/ recon/ reports/ evidence/(gitignored) hunt-memory/
  execution/profiles/live.json   # per-target, fail-closed (confirmed:false) until you verify scope
```

Skills (`~/.claude/skills/`, 112) and the proven-primitive arsenal (`~/.claude/arsenal/`) load **globally**
in every session, so every engagement gets them for free — they are not copied in.

## Layout of this central install
- `CLAUDE.md`           — thin shim: `@SYSTEM-PROMPT.md` (loads the brain when you `cd ~/bb-system` to maintain it).
- `SYSTEM-PROMPT.md`    — the operating brain (floor in full, the Loop, 8-gate, trigger routing, KB map).
- `architecture/`       — orchestrator, subagents, functions, triggers, browser, `execution.md`.
- `methodology/`        — `METHODOLOGY` · `TRIGGERS` (280-row router) · `PLAYBOOK` · `VALIDATORS` (8-gate) ·
  `FINDING-LIFECYCLE` · `SEVERITY-RUBRIC` · `COVERAGE-MODEL` · **`ARSENAL-BRIDGE`** (proven `~/.claude/arsenal`
  primitives → card classes, ranked above textbook) · `cards/{vuln,tech,tool,recon}/` (280, each with a P0–P7 Test Plan).
- `knowledge/raw/`      — the 280 verbatim HackTricks pages (deep reference).
- `execution/`          — `floor.py` (proven fail-closed library: 14/14 + 13/13 adversarial), `proof_slice.py`
  (no-traffic staging demo), `tests/`, `profiles/{live,sandbox}.json`. The autonomous backend
  (`loop.py`, `backends/`) is intentionally **unbuilt** — the supported mode is **operator-in-the-loop**.
- `tools/`              — `normalize.py`, `host_score.py`, `lint_tree.py` (all self-test / lint clean).
- `STATUS.md`, `XBOW-LESSONS.md`, `research/` — build log + provenance (NOT auto-loaded, NOT copied into engagements).

## Gate before trusting a change here
```
python3 execution/tests/test_floor.py && python3 execution/tests/test_floor_adversarial.py \
  && python3 execution/proof_slice.py && python3 tools/lint_tree.py
```

## Provenance
Methodology distilled from HackTricks (`HackTricks-wiki/hacktricks @ master`, 2026-12-03): 280 pages → 280
cards. Validator/lifecycle layer derived from XBOW's engineering blog. Built and hardened during the
instant-gaming.com engagement, then de-targeted for reuse — the hunting surface here is target-clean;
`STATUS.md` / `XBOW-LESSONS.md` / `research/` retain IG references only as build history.
