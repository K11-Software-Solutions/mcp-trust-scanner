"""Trust score, plus Markdown, JSON, SARIF and badge output."""

from __future__ import annotations

from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any

from . import __version__
from .loader import Server, Tool
from .rules import RULES, WEIGHTS, Finding

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
GRADE_COLOR = {"A": "#1a7f37", "B": "#4c9a2a", "C": "#9a6700", "D": "#bc4c00", "F": "#cf222e"}


def grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def score_findings(findings: list[Finding]) -> int:
    # Repeats of the same rule on the same server count once: the fix is the same.
    seen: set[tuple[str, str]] = set()
    penalty = 0
    for f in findings:
        key = (f.rule, f.server)
        if key in seen:
            continue
        seen.add(key)
        penalty += WEIGHTS[f.severity]
    return max(0, 100 - penalty)


@dataclass
class ScanResult:
    servers: list[Server]
    tools: list[Tool]
    findings: list[Finding]
    files: list[str]

    @property
    def score(self) -> int:
        return score_findings(self.findings)

    @property
    def grade(self) -> str:
        return grade(self.score)

    def server_scores(self) -> dict[str, int]:
        names = [s.name for s in self.servers if not s.disabled]
        names += [t.server for t in self.tools if t.server not in names]
        return {n: score_findings([f for f in self.findings if f.server == n]) for n in dict.fromkeys(names)}

    def counts(self) -> dict[str, int]:
        return {sev: sum(1 for f in self.findings if f.severity == sev) for sev in WEIGHTS}

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts(),
            "files": self.files,
            "servers": self.server_scores(),
            "findings": [f.to_dict() for f in self.findings],
        }


def to_markdown(r: ScanResult) -> str:
    c = r.counts()
    lines = [
        f"## MCP trust score: {r.score}/100 (grade {r.grade})",
        "",
        f"Scanned {len(r.servers)} servers and {len(r.tools)} tools in {len(r.files)} files · "
        + " · ".join(f"{ICON[s]} {c[s]} {s}" for s in WEIGHTS),
        "",
    ]
    if r.server_scores():
        lines += ["| Server | Score | Grade |", "|---|---|---|"]
        for name, score in sorted(r.server_scores().items(), key=lambda kv: kv[1]):
            lines.append(f"| `{name}` | {score} | {grade(score)} |")
        lines.append("")
    if not r.findings:
        lines.append("No issues found.")
        return "\n".join(lines) + "\n"
    lines += ["| Severity | Rule | Server | Finding | Fix |", "|---|---|---|---|---|"]
    for f in r.findings:
        loc = f"{Path(f.source).name}:{f.line}" if f.source else ""
        lines.append(
            f"| {ICON[f.severity]} {f.severity} | {f.rule} {f.title} | `{f.server}` <sub>{loc}</sub> "
            f"| {f.detail.replace('|', '/')} | {f.fix} |"
        )
    return "\n".join(lines) + "\n"


def to_sarif(r: ScanResult, root: Path | None = None) -> dict[str, Any]:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    used = sorted({f.rule for f in r.findings})

    def uri(path: str) -> str:
        p = Path(path)
        if root:
            try:
                return p.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                pass
        return p.as_posix()

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "MCP Trust Scanner",
                "version": __version__,
                "informationUri": "https://github.com/K11-Software-Solutions/mcp-trust-scanner",
                "rules": [{
                    "id": rid,
                    "name": RULES[rid][1],
                    "shortDescription": {"text": RULES[rid][1]},
                    "help": {"text": RULES[rid][2]},
                    "defaultConfiguration": {"level": level[RULES[rid][0]]},
                    "properties": {"security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                         "low": "2.0"}[RULES[rid][0]]},
                } for rid in used],
            }},
            "results": [{
                "ruleId": f.rule,
                "level": level[f.severity],
                "message": {"text": f"[{f.server}] {f.detail}. {f.fix}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": uri(f.source)},
                    "region": {"startLine": max(1, f.line)},
                }}],
            } for f in r.findings if f.source],
        }],
    }


def to_badge(r: ScanResult) -> str:
    label, value = "MCP trust", f"{r.score} · {r.grade}"
    lw, vw = 74, 14 + 7 * len(value)
    color = GRADE_COLOR[r.grade]
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" height="20" role="img" '
        f'aria-label="{label}: {escape(value)}"><title>{label}: {escape(value)}</title>'
        f'<rect width="{lw}" height="20" fill="#555"/><rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
        f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">'
        f'<text x="{lw / 2}" y="14">{label}</text><text x="{lw + vw / 2}" y="14">{escape(value)}</text></g></svg>'
    )
