"""GitHub Action entry point. Reads INPUT_* env vars set by action.yml."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .cli import scan
from .report import to_badge, to_markdown, to_sarif
from .rules import WEIGHTS


def _env(name: str, default: str = "") -> str:
    return os.environ.get(f"INPUT_{name}", default).strip()


def _list(value: str) -> list[str]:
    return [p.strip() for chunk in value.splitlines() for p in chunk.split(",") if p.strip()]


def _set_output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main() -> int:
    result = scan(_list(_env("PATHS", ".")) or ["."], _list(_env("TOOLS")), _list(_env("IGNORE")))
    out = Path(_env("OUTPUT_DIR", "mcp-trust"))
    out.mkdir(parents=True, exist_ok=True)
    md = to_markdown(result)
    (out / "mcp-trust.md").write_text(md, encoding="utf-8")
    (out / "mcp-trust.json").write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    sarif_path = out / "mcp-trust.sarif"
    sarif_path.write_text(json.dumps(to_sarif(result, Path.cwd()), indent=2), encoding="utf-8")
    (out / "mcp-trust-badge.svg").write_text(to_badge(result), encoding="utf-8")

    for f in result.findings:
        kind = "error" if f.severity in ("critical", "high") else "warning" if f.severity == "medium" else "notice"
        print(f"::{kind} file={f.source},line={f.line},title={f.rule} {f.title}::[{f.server}] {f.detail}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    print(md)

    _set_output("score", str(result.score))
    _set_output("grade", result.grade)
    _set_output("findings", str(len(result.findings)))
    _set_output("sarif", str(sarif_path))

    fail_under = int(_env("FAIL_UNDER", "0") or 0)
    fail_on = _env("FAIL_ON", "none")
    if result.score < fail_under:
        print(f"::error::MCP trust score {result.score} is below {fail_under}")
        return 1
    if fail_on in WEIGHTS:
        order = list(WEIGHTS)
        if any(order.index(f.severity) <= order.index(fail_on) for f in result.findings):
            print(f"::error::found {fail_on} or worse findings")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
