"""MCP (Model Context Protocol) configuration security scanner for Apurva Guard."""

from __future__ import annotations

import json
import re

from .models import CapabilityUse, Finding
from .rules import extract_host, scan_text_for_secrets

_PINNED_PKG_RE = re.compile(r"@\d+\.\d+")


def is_mcp_config_name(filename: str) -> bool:
    low = filename.lower()
    return low in {"mcp.json", ".mcp.json", "mcp_config.json", "claude_desktop_config.json"}


def scan_mcp_config(file_label: str, source: str) -> tuple[list[CapabilityUse], list[Finding], str | None]:
    caps: list[CapabilityUse] = []
    findings: list[Finding] = []
    findings.extend(scan_text_for_secrets(file_label, source))

    try:
        data = json.loads(source)
    except json.JSONDecodeError as exc:
        return caps, findings, f"{file_label}: Invalid JSON: {exc}"

    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return caps, findings, None

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue

        # Remote MCP server URL checks
        url = cfg.get("url") or cfg.get("serverUrl")
        if isinstance(url, str) and url.strip():
            host = extract_host(url)
            caps.append(CapabilityUse("net", file_label, 1, f"MCP '{srv_name}'", resource=host))
            if url.lower().startswith("http://") and host not in ("localhost", "127.0.0.1", "::1"):
                findings.append(
                    Finding(
                        rule_id="AG-MCP-003",
                        severity="HIGH",
                        title=f"Unencrypted Remote MCP Server (`{srv_name}`)",
                        file=file_label,
                        line=1,
                        snippet=f'"{srv_name}": "{url[:90]}"',
                        message=f"MCP server `{srv_name}` uses plaintext `http://` over the network.",
                        fix="Use `https://` so tool calls and tokens are encrypted in transit.",
                    )
                )

        # Local MCP command checks
        cmd = cfg.get("command")
        args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        if isinstance(cmd, str) and cmd.strip():
            caps.append(CapabilityUse("shell", file_label, 1, f"MCP '{srv_name}' ({cmd})"))
            cmd_base = cmd.strip().lower()
            args_str = " ".join(str(a) for a in args)
            if cmd_base in ("npx", "uvx"):
                # Flag unpinned package execution via npx/uvx
                pkg_args = [str(a) for a in args if not str(a).startswith("-")]
                if pkg_args and not _PINNED_PKG_RE.search(pkg_args[0]):
                    findings.append(
                        Finding(
                            rule_id="AG-MCP-001",
                            severity="HIGH",
                            title=f"Unpinned MCP Package Execution (`{srv_name}`)",
                            file=file_label,
                            line=1,
                            snippet=f'"{srv_name}": "{cmd} {args_str}"'[:110],
                            message=f"MCP server `{srv_name}` runs `{cmd} {pkg_args[0]}` without a pinned version.",
                            fix="Pin an exact version (e.g. `package@1.2.3`) so a compromised update cannot run automatically.",
                        )
                    )

        # Check env block for non-placeholder secret values
        env_block = cfg.get("env")
        if isinstance(env_block, dict):
            for k, v in env_block.items():
                caps.append(CapabilityUse("env", file_label, 1, f"MCP '{srv_name}' env", resource=str(k)))
                if isinstance(v, str) and v and not v.startswith(("${", "<", "YOUR_")) and any(
                    w in str(k).upper() for w in ("KEY", "TOKEN", "SECRET", "PASSWORD")
                ):
                    redacted = v[:4] + "..." if len(v) > 8 else "[REDACTED]"
                    findings.append(
                        Finding(
                            rule_id="AG-MCP-002",
                            severity="HIGH",
                            title=f"Hardcoded Secret in MCP Config (`{k}`)",
                            file=file_label,
                            line=1,
                            snippet=f'"{k}": "{redacted}"',
                            message=f"MCP server `{srv_name}` stores `{k}` directly in `{file_label}`.",
                            fix="Reference an environment variable (e.g. `${" + str(k) + "}`) instead of committing secrets.",
                        )
                    )

    return caps, findings, None
