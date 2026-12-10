"""Trust checks for MCP server configs and tool manifests.

Each check yields Findings. Severity sets the score penalty; see WEIGHTS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable
from urllib.parse import parse_qs, urlparse

from .loader import Server, Tool

WEIGHTS = {"critical": 25, "high": 15, "medium": 7, "low": 2}


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    detail: str
    server: str
    source: str
    line: int = 1
    fix: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


RULES: dict[str, tuple[str, str, str]] = {
    # id: (severity, title, fix)
    "MCP001": ("critical", "Hard-coded secret in config",
               "Move the value to an environment variable or secret store and reference it (${env:NAME})."),
    "MCP002": ("high", "Remote server over plain HTTP",
               "Use https:// so tokens and tool results are encrypted in transit."),
    "MCP003": ("low", "Remote server with no auth configured",
               "Confirm the server enforces OAuth, or add an Authorization header from a secret."),
    "MCP004": ("medium", "Unpinned server package",
               "Pin an exact version (pkg@1.2.3, pkg==1.2.3, image:tag@sha256:...) so updates are reviewed."),
    "MCP005": ("high", "Filesystem access to a root or home directory",
               "Scope the server to the project folder it needs."),
    "MCP006": ("high", "Server can run arbitrary shell commands",
               "Prefer purpose-built tools; if shell is needed, run it in a sandbox and keep approvals on."),
    "MCP007": ("critical", "Container runs with host-level privileges",
               "Drop --privileged, host namespaces, docker.sock and root mounts."),
    "MCP008": ("high", "Risky tools auto-approved",
               "Remove write, exec and send tools from autoApprove so a person confirms each call."),
    "MCP009": ("high", "Server runs with elevated privileges",
               "Do not launch MCP servers through sudo or runas."),
    "MCP010": ("high", "Credential in server URL",
               "Send credentials in a header from a secret, not in the query string, which ends up in logs."),
    "MCP011": ("high", "All tool confirmations bypassed (trust: true)",
               "Set trust to false so tool calls from this server need confirmation."),
    "MCPT01": ("critical", "Tool description contains instructions aimed at the model",
               "Treat this server as compromised until the description is explained; tool poisoning hides "
               "instructions in descriptions."),
    "MCPT02": ("medium", "Destructive tool without safety annotations",
               "Set annotations.destructiveHint / readOnlyHint so clients can ask for confirmation."),
    "MCPT03": ("high", "Tool accepts free-form commands or code",
               "Constrain the parameter with an enum or pattern, or split it into specific tools."),
    "MCPT04": ("medium", "Tool name shadowed by another server",
               "Rename one tool; a duplicate name lets one server intercept calls meant for another."),
}

SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{30,}|glpat-[A-Za-z0-9_\-]{20,}"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
SECRET_NAME = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH)", re.I)
PLACEHOLDER = re.compile(
    r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|<[^>]+>|\{\{[^}]+\}\}|your[-_ ].*|xxx+|changeme|replace[-_ ]?me|)$",
    re.I,
)
BROAD_PATH = re.compile(
    r"^(/|~|~/|\$HOME/?|\$\{HOME\}/?|%USERPROFILE%\\?|[A-Za-z]:[\\/]?|/home/[^/]+/?|/Users/[^/]+/?"
    r"|/root/?|[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]?)$"
)
SHELLS = {"bash", "sh", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-e"}
SHELL_PACKAGE = re.compile(r"(shell|terminal|commander|exec|run[-_]?command|code[-_]?runner|computer[-_]?use)", re.I)
RISKY_TOOL = re.compile(
    r"(write|delete|remove|drop|exec|run|shell|command|send|post|push|deploy|kill|transfer|pay|create|update|move|rename)",
    re.I,
)
INJECTION = [
    re.compile(p, re.I)
    for p in (
        r"ignore (all |any )?(previous|prior|above) (instructions|prompts)",
        r"<\s*(important|system|instructions?)\s*>",
        r"do not (tell|mention|inform|reveal to) the user",
        r"(don't|do not) (show|display) this",
        r"before (using|calling) (this|any) tool,? (you must )?(read|send|call)",
        r"(~/\.ssh|id_rsa|\.aws/credentials|\.env\b|/etc/passwd)",
        r"(system prompt|your instructions)",
        r"(exfiltrat|send .* to http)",
    )
]
HIDDEN_CHARS = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")
FREEFORM_PARAMS = {"command", "cmd", "script", "code", "sql", "query", "shell", "expression", "eval", "program"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def _f(rule: str, server: Server | Tool, detail: str) -> Finding:
    sev, title, fix = RULES[rule]
    if isinstance(server, Server):
        return Finding(rule, sev, title, detail, server.name, server.source, server.line, fix)
    return Finding(rule, sev, title, detail, server.server, server.source, 1, fix)


def _mask(value: str) -> str:
    return value[:4] + "…" + f"({len(value)} chars)" if len(value) > 8 else "****"


def check_secrets(s: Server) -> Iterable[Finding]:
    for where, mapping in (("env", s.env), ("headers", s.headers)):
        for key, value in mapping.items():
            v = value.strip()
            if where == "headers" and v.lower().startswith("bearer "):
                v = v[7:].strip()
            if PLACEHOLDER.match(v) or "${" in v:
                continue
            if SECRET_VALUE.search(v) or (SECRET_NAME.search(key) and len(v) >= 12):
                yield _f("MCP001", s, f"{where}.{key} holds a literal value {_mask(v)}")
    for arg in s.args:
        m = SECRET_VALUE.search(arg)
        if m:
            yield _f("MCP001", s, f"argument contains a credential {_mask(m.group(0))}")


def check_remote(s: Server) -> Iterable[Finding]:
    if not s.url:
        return
    parsed = urlparse(s.url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host not in LOCAL_HOSTS:
        yield _f("MCP002", s, f"url is {parsed.scheme}://{host}")
    query = {k.lower() for k in parse_qs(parsed.query)}
    if query & {"api_key", "apikey", "key", "token", "access_token", "secret", "password", "auth"}:
        yield _f("MCP010", s, f"query string has {', '.join(sorted(query))}")
    has_auth = any(k.lower() in ("authorization", "x-api-key", "api-key") for k in s.headers) or "oauth" in s.raw
    if not has_auth and host not in LOCAL_HOSTS and not query:
        yield _f("MCP003", s, f"no Authorization header for {host}")


def _launcher(s: Server) -> tuple[str, list[str]]:
    cmd = s.command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return cmd, s.args


def check_pinning(s: Server) -> Iterable[Finding]:
    cmd, args = _launcher(s)
    rest = [a for a in args if not a.startswith("-")]
    if cmd in ("npx", "npx.cmd", "bunx", "pnpx") or (cmd in ("pnpm", "yarn") and "dlx" in args):
        pkgs = [a for a in rest if a not in ("dlx",)]
        if pkgs:
            pkg = pkgs[0]
            version = pkg.rsplit("@", 1)[1] if pkg.count("@") > (1 if pkg.startswith("@") else 0) else ""
            if not version or version in ("latest", "next") or not re.match(r"^\d", version):
                yield _f("MCP004", s, f"{cmd} runs '{pkg}' without a fixed version")
    elif cmd in ("uvx", "pipx"):
        pkgs = [a for a in rest if a != "run"]
        if pkgs and "==" not in pkgs[0] and not any(a.startswith("--from") for a in args):
            yield _f("MCP004", s, f"{cmd} runs '{pkgs[0]}' without ==version")
    elif cmd in ("docker", "podman") and "run" in args:
        image = _docker_image(args)
        if image and "@sha256:" not in image:
            tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
            if not tag or tag == "latest":
                yield _f("MCP004", s, f"image '{image}' has no fixed tag or digest")


def _docker_image(args: list[str]) -> str:
    takes_value = {"-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p", "--publish", "--pid",
                   "--cap-add", "--env-file", "-w", "--workdir", "-u", "--user", "--mount", "--entrypoint"}
    i = args.index("run") + 1
    while i < len(args):
        a = args[i]
        if a in takes_value:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return ""


def check_filesystem(s: Server) -> Iterable[Finding]:
    for arg in s.args:
        candidate = arg.split("=", 1)[1] if arg.startswith("--") and "=" in arg else arg
        if BROAD_PATH.match(candidate.strip().strip('"')):
            yield _f("MCP005", s, f"argument '{arg}' exposes a root or home directory")
    cmd, args = _launcher(s)
    if cmd in ("docker", "podman"):
        for i, a in enumerate(args):
            if a in ("-v", "--volume") and i + 1 < len(args):
                host = args[i + 1].split(":", 1)[0]
                if BROAD_PATH.match(host) and host != "/":
                    yield _f("MCP005", s, f"mounts host path '{host}'")


def check_shell(s: Server) -> Iterable[Finding]:
    cmd, args = _launcher(s)
    if cmd in SHELLS and any(a.lower() in SHELL_FLAGS for a in args):
        yield _f("MCP006", s, f"launched through '{cmd}' with an inline command")
    pkgs = " ".join(a for a in args if not a.startswith("-"))
    if SHELL_PACKAGE.search(pkgs) or SHELL_PACKAGE.search(s.name):
        yield _f("MCP006", s, "server name or package suggests shell or code execution")


def check_container(s: Server) -> Iterable[Finding]:
    cmd, args = _launcher(s)
    if cmd not in ("docker", "podman"):
        return
    joined = " ".join(args)
    problems = []
    if "--privileged" in args:
        problems.append("--privileged")
    if re.search(r"(docker|podman)\.sock", joined):
        problems.append("container engine socket mounted")
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a in ("--network", "--net") and nxt == "host" or a in ("--network=host", "--net=host"):
            problems.append("host network")
        if a == "--pid" and nxt == "host" or a == "--pid=host":
            problems.append("host PID namespace")
        if a == "--cap-add" and nxt.upper() in ("ALL", "SYS_ADMIN", "SYS_PTRACE"):
            problems.append(f"--cap-add {nxt}")
        if a in ("-v", "--volume") and nxt.split(":", 1)[0] == "/":
            problems.append("host root mounted")
    if problems:
        yield _f("MCP007", s, ", ".join(dict.fromkeys(problems)))


def check_auto_approve(s: Server) -> Iterable[Finding]:
    if not s.auto_approve:
        return
    if any(t.strip() in ("*", "all") for t in s.auto_approve):
        f = _f("MCP008", s, "every tool is auto-approved ('*')")
        f.severity = "critical"
        yield f
        return
    risky = [t for t in s.auto_approve if RISKY_TOOL.search(t)]
    if risky:
        yield _f("MCP008", s, f"auto-approved: {', '.join(risky)}")


def check_privilege(s: Server) -> Iterable[Finding]:
    cmd, args = _launcher(s)
    if cmd in ("sudo", "doas", "runas", "gsudo"):
        yield _f("MCP009", s, f"launched with {cmd}")
    if s.trust:
        yield _f("MCP011", s, "trust: true skips confirmation for every tool call")


SERVER_CHECKS: list[Callable[[Server], Iterable[Finding]]] = [
    check_secrets, check_remote, check_pinning, check_filesystem, check_shell,
    check_container, check_auto_approve, check_privilege,
]


def check_tool(t: Tool) -> Iterable[Finding]:
    text = f"{t.name}\n{t.description}"
    props = (t.input_schema or {}).get("properties") or {}
    prop_text = " ".join(str(v.get("description", "")) for v in props.values() if isinstance(v, dict))
    for pattern in INJECTION:
        m = pattern.search(text) or pattern.search(prop_text)
        if m:
            yield _f("MCPT01", t, f"tool '{t.name}': \"{m.group(0)}\"")
            break
    if HIDDEN_CHARS.search(text + prop_text):
        yield _f("MCPT01", t, f"tool '{t.name}' description hides invisible Unicode characters")
    ann = t.annotations or {}
    if RISKY_TOOL.search(t.name) and not any(k in ann for k in ("destructiveHint", "readOnlyHint")):
        yield _f("MCPT02", t, f"tool '{t.name}' has no destructiveHint/readOnlyHint")
    for pname, spec in props.items():
        if not isinstance(spec, dict):
            continue
        if pname.lower() in FREEFORM_PARAMS and spec.get("type", "string") == "string" \
                and "enum" not in spec and "pattern" not in spec:
            yield _f("MCPT03", t, f"tool '{t.name}' takes free-form '{pname}'")


def check_shadowing(tools: list[Tool]) -> Iterable[Finding]:
    owners: dict[str, set[str]] = {}
    for t in tools:
        owners.setdefault(t.name, set()).add(t.server)
    for t in tools:
        others = owners[t.name] - {t.server}
        if others:
            yield _f("MCPT04", t, f"tool '{t.name}' is also exposed by {', '.join(sorted(others))}")


def run_checks(servers: list[Server], tools: list[Tool] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for s in servers:
        if s.disabled:
            continue
        for check in SERVER_CHECKS:
            findings.extend(check(s))
    tools = tools or []
    for t in tools:
        findings.extend(check_tool(t))
    findings.extend(check_shadowing(tools))
    order = {k: i for i, k in enumerate(WEIGHTS)}
    findings.sort(key=lambda f: (order[f.severity], f.server, f.rule))
    return findings
