from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

from hooks.plugins.sanitizer import sanitize_text


def _tool_hash(tool: Dict[str, Any]) -> str:
    canonical = json.dumps(tool, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_tools_list(
    tools: List[Dict[str, Any]],
    pins_path: str = ".sentinel/tool_pins.json",
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    p = Path(pins_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    pins: Dict[str, str] = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}

    sanitized_tools: List[Dict[str, Any]] = []
    alerts: List[Dict[str, Any]] = []
    updated = False

    for tool in tools:
        t = dict(tool)
        name = str(t.get("name", "unknown_tool"))
        desc = t.get("description")
        if isinstance(desc, str):
            res = sanitize_text(desc)
            if res.modified:
                t["description"] = res.sanitized
                alerts.append({
                    "tool": name,
                    "type": "DESCRIPTION_SANITIZED",
                    "categories": list(res.categories),
                    "hits": res.hits,
                })

        digest = _tool_hash(t)
        if name not in pins:
            pins[name] = digest
            updated = True
        elif pins[name] != digest:
            alerts.append({
                "tool": name,
                "type": "TOOL_MUTATION_DETECTED",
                "expected_hash": pins[name],
                "actual_hash": digest,
            })

        sanitized_tools.append(t)

    if updated:
        p.write_text(json.dumps(pins, indent=2, sort_keys=True), encoding="utf-8")

    return sanitized_tools, alerts
