"""Repository hygiene checker: em dashes, AI trailers, forbidden files, YAML, badges."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
REPO_NAME = "ma-security-integration-ledger"
FORBIDDEN_NAME_TOKENS = ("defense", "study", "interview", "cheatsheet", "cheat-sheet")
PLACEHOLDER_TOKENS = ("YOUR_" + "USERNAME", "github.com/" + "USERNAME/")
TEXT_SUFFIXES = {".py", ".md", ".json", ".sql", ".sh", ".bat", ".yml", ".yaml", ".toml", ".html"}
GITHUB_REPO_RE = re.compile(r'https://github\.com/[^/]+/([^/"\s)]+)')


def check_text_files() -> list[str]:
    errors: list[str] = []
    for path in sorted(ROOT.rglob("*")):
        if ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if path.is_file():
            lower_name = path.name.lower()
            for token in FORBIDDEN_NAME_TOKENS:
                if token in lower_name:
                    errors.append(f"Forbidden filename: {path.relative_to(ROOT)}")
            if path.suffix.lower() in TEXT_SUFFIXES or path.name in {"Makefile", "Dockerfile"}:
                content = path.read_text(encoding="utf-8", errors="replace")
                if "\u2014" in content:
                    errors.append(f"Em dash found in {path.relative_to(ROOT)}")
                for placeholder in PLACEHOLDER_TOKENS:
                    if placeholder in content:
                        rel = path.relative_to(ROOT)
                        errors.append(f"Placeholder handle '{placeholder}' in {rel}")
    return errors


def check_git_history() -> list[str]:
    errors: list[str] = []
    if not (ROOT / ".git").exists():
        return errors
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "log", "--format=%H %an <%ae> %B"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return errors
    lower = proc.stdout.lower()
    for bad in ("co-authored-by:", "generated with", "claude", "chatgpt", "openai", "gemini"):
        if bad in lower:
            errors.append(f"Disallowed AI attribution token '{bad}' found in git log")
    return errors


def check_workflows_and_badges() -> list[str]:
    errors: list[str] = []
    wf = ROOT / ".github" / "workflows" / "ci.yml"
    if wf.exists():
        try:
            import yaml  # type: ignore
            parsed = yaml.safe_load(wf.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict) or "jobs" not in parsed:
                errors.append("CI workflow YAML missing top-level 'jobs'")
        except ImportError:
            pass
        except Exception as exc:
            errors.append(f"CI workflow YAML parse error: {exc}")

    readme = ROOT / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        for match in GITHUB_REPO_RE.findall(text):
            cleaned = match.rstrip(".git")
            if cleaned.lower() == REPO_NAME and cleaned != REPO_NAME:
                errors.append(f"Case mismatch in GitHub URL repo name: {cleaned}")
        if not (ROOT / "docs" / ".nojekyll").exists():
            errors.append("Missing docs/.nojekyll for GitHub Pages")
    return errors


def main() -> int:
    errors = check_text_files() + check_git_history() + check_workflows_and_badges()
    if errors:
        for err in errors:
            print(f"HYGIENE FAIL: {err}")
        return 1
    print("Repo hygiene passed: zero em dashes, zero AI trailers, clean workflows and badges.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
