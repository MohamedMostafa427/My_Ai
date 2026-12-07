#!/usr/bin/env python3
"""Self-integrity lint for the bb-system-test knowledge tree
(methodology/COVERAGE-MODEL.md self-eval analog; gap A17).

Nothing else checks the tree for count drift, dangling refs, stale [TODO]s, or
doc/code drift — so those rot silently (this repo accumulated six such defects).
XBOW's discipline is self-evaluation; this is the cheap, floor-neutral analog.
Pure stdlib; no network; `python3 -I` safe. Exit 0 = clean, 1 = findings.

Run:  python3 -I tools/lint_tree.py
"""
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FAIL, WARN = [], []


def fail(msg): FAIL.append(msg)
def warn(msg): WARN.append(msg)


def _cards(cat: str) -> list[Path]:
    d = REPO / "methodology" / "cards" / cat
    return [p for p in d.glob("*.md")
            if p.name.lower() not in ("readme.md", "index.md")]


def check_card_counts():
    counts = {c: len(_cards(c)) for c in ("vuln", "tech", "tool", "recon")}
    total = sum(counts.values())
    expect = {"vuln": 198, "tech": 65, "tool": 9, "recon": 8}
    for cat, n in counts.items():
        if n != expect[cat]:
            fail(f"card-count: {cat} = {n}, expected {expect[cat]}")
    if total != 280:
        fail(f"card-count: total = {total}, expected 280")
    # the numbers SYSTEM-PROMPT / STATUS declare must match reality
    sp = (REPO / "SYSTEM-PROMPT.md").read_text(encoding="utf-8")
    m = re.search(r"\((\d+)\s*vuln\s*[·.]\s*(\d+)\s*tech\s*[·.]\s*(\d+)\s*tool\s*[·.]\s*(\d+)\s*recon\)", sp)
    if m:
        decl = dict(zip(("vuln", "tech", "tool", "recon"), map(int, m.groups())))
        for cat in expect:
            if decl[cat] != counts[cat]:
                fail(f"doc-drift: SYSTEM-PROMPT declares {decl[cat]} {cat} cards, tree has {counts[cat]}")
    else:
        warn("could not find the 'N vuln · N tech · …' declaration in SYSTEM-PROMPT.md")
    print(f"  cards: vuln={counts['vuln']} tech={counts['tech']} tool={counts['tool']} "
          f"recon={counts['recon']} total={total}")


def check_raw_page_count():
    raw = list((REPO / "knowledge" / "raw").rglob("*.md"))
    n = len(raw)
    print(f"  knowledge/raw pages: {n}")
    sp = (REPO / "SYSTEM-PROMPT.md").read_text(encoding="utf-8")
    # every "<num> ... HackTricks ... pages/web pages" claim must equal n
    for m in re.finditer(r"(\d+)\s+(?:verbatim\s+)?HackTricks\s+(?:web\s+)?pages", sp):
        if int(m.group(1)) != n:
            fail(f"doc-drift: SYSTEM-PROMPT says '{m.group(0)}' but knowledge/raw has {n} pages")


def check_card_raw_links():
    bad = 0
    for cat in ("vuln", "tech", "tool", "recon"):
        for card in _cards(cat):
            txt = card.read_text(encoding="utf-8")
            for m in re.finditer(r"\]\((\.\./[^)]+\.md)\)", txt):
                target = (card.parent / m.group(1)).resolve()
                if not target.exists():
                    bad += 1
                    fail(f"dangling-link: {card.relative_to(REPO)} -> {m.group(1)}")
    if not bad:
        print("  card→raw links: all resolve")


def check_stale_todo():
    rp = REPO / "execution" / "README.md"
    if not rp.exists():
        return
    for i, line in enumerate(rp.read_text(encoding="utf-8").splitlines(), 1):
        if "[TODO]" in line:
            # flag a [TODO] on a file that already exists on disk
            fm = re.search(r"([A-Za-z0-9_./-]+\.py)", line)
            if fm and (REPO / "execution" / fm.group(1)).exists():
                fail(f"stale-todo: execution/README.md:{i} marks existing file '{fm.group(1)}' [TODO]")
            if fm and fm.group(1) == "test_floor.py" and (REPO / "execution" / "tests" / "test_floor.py").exists():
                fail(f"stale-todo: execution/README.md:{i} marks existing 'test_floor.py' [TODO]")


def check_methodology_refs():
    sp = (REPO / "SYSTEM-PROMPT.md").read_text(encoding="utf-8")
    for m in re.finditer(r"`(methodology/[A-Za-z0-9_./-]+\.md)`", sp):
        if not (REPO / m.group(1)).exists():
            fail(f"dangling-ref: SYSTEM-PROMPT.md references missing {m.group(1)}")


def main():
    print("lint_tree.py — knowledge-tree integrity\n" + "-" * 44)
    for fn in (check_card_counts, check_raw_page_count, check_card_raw_links,
               check_stale_todo, check_methodology_refs):
        fn()
    print("-" * 44)
    for w in WARN:
        print(f"WARN  {w}")
    for f in FAIL:
        print(f"FAIL  {f}")
    print(f"\n{len(FAIL)} failures, {len(WARN)} warnings")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
