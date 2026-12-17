"""Verify that every anchored figure in docs/metrics.json appears verbatim in README.md."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    metrics_path = ROOT / "docs" / "metrics.json"
    readme_path = ROOT / "README.md"
    if not metrics_path.exists():
        print("FAIL: docs/metrics.json is missing")
        return 1
    if not readme_path.exists():
        print("FAIL: README.md is missing")
        return 1

    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    readme = readme_path.read_text(encoding="utf-8")
    anchors: list[str] = metrics.get("readme_anchors", [])
    missing = [anchor for anchor in anchors if anchor not in readme]
    if missing:
        print("FAIL: README.md is missing anchored metrics:")
        for item in missing:
            print(f"  - {item}")
        return 1

    print(f"Numbers check passed: all {len(anchors)} anchored phrases verified in README.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
