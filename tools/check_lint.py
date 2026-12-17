"""Offline AST syntax and line-length linter (max 100 chars)."""
from __future__ import annotations

import ast
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
MAX_LINE_LENGTH = 100
EXEMPT_LINE_LENGTH = {
    "tools/render_diagrams.py",
    "tools/render_explorer.py",
}
SCAN_DIRS = ("src", "tests", "experiments", "tools")


def check_file(path: Path) -> list[str]:
    errors: list[str] = []
    rel = path.relative_to(ROOT).as_posix()
    text = path.read_text(encoding="utf-8")
    try:
        ast.parse(text, filename=rel)
    except SyntaxError as exc:
        errors.append(f"{rel}:{exc.lineno}: syntax error: {exc.msg}")
        return errors

    if rel not in EXEMPT_LINE_LENGTH:
        for idx, line in enumerate(text.splitlines(), start=1):
            if len(line) > MAX_LINE_LENGTH:
                errors.append(f"{rel}:{idx}: line exceeds {MAX_LINE_LENGTH} chars ({len(line)})")
    return errors


def main() -> int:
    failures: list[str] = []
    for folder in SCAN_DIRS:
        base = ROOT / folder
        if not base.exists():
            continue
        for py_file in sorted(base.rglob("*.py")):
            failures.extend(check_file(py_file))

    if failures:
        for err in failures:
            print(err)
        return 1
    print("Lint passed: AST valid and line lengths within 100 chars.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
