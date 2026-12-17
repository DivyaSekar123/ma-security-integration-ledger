"""Stdlib unittest runner with AST line coverage emitting junit.xml and coverage.json."""
from __future__ import annotations

import ast
import json
from pathlib import Path
import sys
import trace
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src" / "ma_ledger"
COVERAGE_FLOOR = 95.0


def executable_lines(py_path: Path) -> set[int]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                if isinstance(node.value.value, str):
                    continue
            if hasattr(node, "lineno"):
                lines.add(node.lineno)
    return lines


def write_junit(result: unittest.TestResult, tests_run: int, path: Path) -> None:
    suite = ET.Element(
        "testsuite",
        name="ma-security-integration-ledger",
        tests=str(tests_run),
        failures=str(len(result.failures)),
        errors=str(len(result.errors)),
    )
    for test_case, trace_text in result.failures:
        tc = ET.SubElement(suite, "testcase", name=str(test_case))
        fail = ET.SubElement(tc, "failure")
        fail.text = trace_text
    for test_case, trace_text in result.errors:
        tc = ET.SubElement(suite, "testcase", name=str(test_case))
        err = ET.SubElement(tc, "error")
        err.text = trace_text
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))

    def _discover_and_run() -> unittest.TestResult:
        loader = unittest.TestLoader()
        suite = loader.discover(str(ROOT / "tests"), pattern="test_*.py")
        runner = unittest.TextTestRunner(verbosity=1)
        return runner.run(suite)

    tracer = trace.Trace(count=True, trace=False)
    result = tracer.runfunc(_discover_and_run)
    counts = tracer.results().counts

    file_stats: dict[str, dict[str, float | int]] = {}
    total_exec = 0
    total_hit = 0
    for py_file in sorted(SRC_DIR.glob("*.py")):
        exec_lines = executable_lines(py_file)
        resolved = str(py_file.resolve())
        hit_lines = {
            lineno for (fname, lineno), cnt in counts.items()
            if cnt > 0 and Path(fname).resolve() == Path(resolved) and lineno in exec_lines
        }
        total_exec += len(exec_lines)
        total_hit += len(hit_lines)
        pct = round(100.0 * len(hit_lines) / len(exec_lines), 2) if exec_lines else 100.0
        file_stats[py_file.name] = {
            "executable_lines": len(exec_lines),
            "covered_lines": len(hit_lines),
            "coverage_pct": pct,
        }

    overall_pct = round(100.0 * total_hit / total_exec, 2) if total_exec else 100.0
    coverage_report = {
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "executable_lines": total_exec,
        "covered_lines": total_hit,
        "line_coverage_pct": overall_pct,
        "files": file_stats,
    }
    (ROOT / "coverage.json").write_text(json.dumps(coverage_report, indent=2), encoding="utf-8")
    write_junit(result, result.testsRun, ROOT / "junit.xml")

    print(
        f"Tests: {result.testsRun} passed={result.wasSuccessful()} | "
        f"Line coverage: {overall_pct:.2f}% ({total_hit}/{total_exec})"
    )
    if not result.wasSuccessful():
        return 1
    if overall_pct < COVERAGE_FLOOR:
        print(f"Coverage {overall_pct:.2f}% is below floor {COVERAGE_FLOOR:.2f}%")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
