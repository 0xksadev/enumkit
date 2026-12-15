"""Finding envelope and output rendering (text / JSON / file)."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def envelope(
    command: str,
    target: str,
    findings: list[dict],
    *,
    scope_entries: list[str] | None = None,
    version: str = "1.0.0",
    extra: dict | None = None,
) -> dict:
    """Build the standardized JSON report envelope shared by all commands."""
    data = {
        "tool": "enumkit",
        "version": version,
        "command": command,
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "authorized_scope": scope_entries or [],
        "findings": findings,
    }
    if extra:
        data.update(extra)
    return data


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda item: SEVERITY_ORDER.get(str(item.get("severity", "")), 9))


def emit(
    data: dict,
    *,
    fmt: str = "text",
    output: str | None = None,
    text_renderer=None,
) -> None:
    if fmt == "json":
        rendered = json.dumps(data, indent=2)
    else:
        rendered = text_renderer(data) if text_renderer else json.dumps(data, indent=2)
    if output:
        Path(output).write_text(rendered + "\n", encoding="utf-8")
        print(f"report written to {output}", file=sys.stderr)
    else:
        print(rendered)
