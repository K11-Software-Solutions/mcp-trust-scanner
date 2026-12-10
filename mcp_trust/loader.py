"""Find MCP server definitions in client config files and normalize them.

Supported shapes (detected by content, not file name):
- {"mcpServers": {...}}            Claude Desktop, Claude Code (.mcp.json, ~/.claude.json), Cursor, Cline, Windsurf, Gemini CLI
- {"servers": {...}}               VS Code mcp.json
- {"mcp": {"servers": {...}}}      VS Code settings.json
- [mcp_servers.<name>] in TOML     Codex CLI config.toml (Python 3.11+)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SERVER_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")
DEFAULT_GLOBS = (
    ".mcp.json",
    "mcp.json",
    ".vscode/mcp.json",
    ".vscode/settings.json",
    ".cursor/mcp.json",
    ".gemini/settings.json",
    ".codex/config.toml",
    "claude_desktop_config.json",
    "**/mcp*.json",
)


@dataclass
class Server:
    name: str
    source: str
    line: int = 1
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    auto_approve: list[str] = field(default_factory=list)
    trust: bool = False
    disabled: bool = False
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def transport(self) -> str:
        return "remote" if self.url else "stdio"


@dataclass
class Tool:
    server: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    source: str = ""


def _looks_like_server(value: Any) -> bool:
    return isinstance(value, dict) and any(k in value for k in ("command", "url", "serverUrl", "httpUrl"))


def _strs(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        return [value]
    return []


def _line_of(text: str, name: str) -> int:
    for pattern in (f'"{name}"', f"mcp_servers.{name}", name):
        idx = text.find(pattern)
        if idx >= 0:
            return text.count("\n", 0, idx) + 1
    return 1


def _normalize(name: str, spec: dict[str, Any], source: str, text: str) -> Server:
    url = str(spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or "")
    approve = spec.get("autoApprove", spec.get("alwaysAllow", spec.get("auto_approve", [])))
    return Server(
        name=name,
        source=source,
        line=_line_of(text, name),
        command=str(spec.get("command") or ""),
        args=_strs(spec.get("args")),
        env={str(k): str(v) for k, v in (spec.get("env") or {}).items()} if isinstance(spec.get("env"), dict) else {},
        url=url,
        headers={str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
        if isinstance(spec.get("headers"), dict) else {},
        auto_approve=_strs(approve),
        trust=bool(spec.get("trust", False)),
        disabled=bool(spec.get("disabled", False)) or spec.get("enabled") is False,
        raw=spec,
    )


def _walk(obj: Any, found: list[tuple[str, dict[str, Any]]]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in SERVER_KEYS and isinstance(value, dict):
                for name, spec in value.items():
                    if _looks_like_server(spec):
                        found.append((str(name), spec))
            elif isinstance(value, (dict, list)):
                _walk(value, found)
    elif isinstance(obj, list):
        for item in obj:
            _walk(item, found)


def _strip_jsonc(text: str) -> str:
    """VS Code files allow // comments and trailing commas."""
    out, i, in_str = [], 0, False
    while i < len(text):
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_config_file(path: str | Path) -> list[Server]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix == ".toml":
        try:
            import tomllib  # Python 3.11+
        except ModuleNotFoundError:
            return []
        data: Any = tomllib.loads(text)
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = json.loads(_strip_jsonc(text))
    found: list[tuple[str, dict[str, Any]]] = []
    _walk(data, found)
    return [_normalize(name, spec, str(p), text) for name, spec in found]


def load_tools_file(path: str | Path) -> list[Tool]:
    """A saved tools/list result: {"tools": [...]}, {"server": "x", "tools": [...]}, or {"x": {"tools": [...]}}."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    groups: list[tuple[str, list[Any]]] = []
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        groups.append((str(data.get("server") or p.stem), data["tools"]))
    elif isinstance(data, dict):
        for server, value in data.items():
            if isinstance(value, dict) and isinstance(value.get("tools"), list):
                groups.append((str(server), value["tools"]))
            elif isinstance(value, list):
                groups.append((str(server), value))
    elif isinstance(data, list):
        groups.append((p.stem, data))
    tools: list[Tool] = []
    for server, items in groups:
        for t in items:
            if isinstance(t, dict) and t.get("name"):
                tools.append(
                    Tool(
                        server=server,
                        name=str(t["name"]),
                        description=str(t.get("description") or ""),
                        input_schema=t.get("inputSchema") or t.get("input_schema") or {},
                        annotations=t.get("annotations") or {},
                        source=str(p),
                    )
                )
    return tools


def discover(paths: list[str]) -> list[Path]:
    """Expand directories into candidate config files; keep explicit files as given."""
    files: list[Path] = []
    for raw in paths:
        p = Path(raw).expanduser()
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for pattern in DEFAULT_GLOBS:
                for match in p.glob(pattern):
                    if match.is_file() and "node_modules" not in match.parts:
                        files.append(match)
    seen: set[Path] = set()
    unique = []
    for f in files:
        key = f.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
