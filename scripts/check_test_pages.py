"""
scripts/check_test_pages.py

The structure of every test page: the ways its guarantee is violated, each in one place.

Section 1 lists, under "How it is violated.", the ways the test checks, each a bold label;
section 2.1 names, row by row, the labels each sub-test checks; the end of section 5, under
"Other ways the guarantee can be violated, not verified here:", lists the ways it does not
check. Every label of section 1 is checked by a sub-test; section 2.1 names no label that
section 1 lacks; no label is both checked and not verified.

Usage: python scripts/check_test_pages.py (part of hatch run dev:check; exit 1 on a problem)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parent.parent
PAGES: Path = ROOT / "docs" / "05-tests"
_VIOLATED: str = "**How it is violated.**"
_NOT_VERIFIED: str = "Other ways the guarantee can be violated, not verified here:"
_LABEL: re.Pattern[str] = re.compile(r"^- \*\*(.+?)\.?\*\*", re.MULTILINE)
_BOLD: re.Pattern[str] = re.compile(r"\*\*(.+?)\*\*")
_SECTION: re.Pattern[str] = re.compile(r"^## \d+\. ", re.MULTILINE)


def _section(text: str, heading: str) -> str:
    """The text of a section, from its heading to the next one of the same level."""
    start = text.index(heading)
    following = _SECTION.search(text, start + len(heading))
    return text[start : following.start() if following else len(text)]


def _labels(block: str) -> list[str]:
    """The bold labels that open the bullets of a block."""
    return [label.rstrip(".") for label in _LABEL.findall(block)]


def problems_of(page: Path) -> list[str]:
    """The structural problems of one test page."""
    text = page.read_text(encoding="utf-8")
    name = page.relative_to(ROOT)
    guarantee = _section(text, "## 1. Guarantee")
    if _VIOLATED not in guarantee:
        return [f"{name}: section 1 has no '{_VIOLATED}' list"]
    checked = _labels(guarantee[guarantee.index(_VIOLATED) :])
    sub_tests = text[text.index("### 2.1 ") : text.index("### 2.2 ")]
    named = {b.rstrip(".") for row in sub_tests.splitlines()[2:] for b in _BOLD.findall(row)}
    limitations = _section(text, "## 5. Limitations")
    note = limitations[limitations.index(_NOT_VERIFIED) :] if _NOT_VERIFIED in limitations else ""
    unverified = _labels(note)
    found = [
        f"{name}: '{label}' is in section 1 but no sub-test checks it"
        for label in checked
        if label not in named
    ]
    found += [
        f"{name}: section 2.1 names '{label}', not in section 1"
        for label in sorted(named - set(checked))
    ]
    found += [
        f"{name}: '{label}' is both checked and not verified"
        for label in set(checked) & set(unverified)
    ]
    found += [
        f"{name}: '{label}' is listed twice"
        for label in {x for x in checked if checked.count(x) > 1}
    ]
    return found


def main() -> int:
    """Check every test page; print each problem."""
    pages = [p for p in sorted(PAGES.rglob("*.md")) if p.name != "README.md"]
    problems = [problem for page in pages for problem in problems_of(page)]
    for problem in problems:
        sys.stderr.write(problem + "\n")
    sys.stdout.write(f"Test pages: {len(pages)}, problems {len(problems)}.\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
