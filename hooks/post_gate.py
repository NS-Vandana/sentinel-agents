import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional
from core.audit_ledger import AuditLedger
from hooks.plugins.sanitizer import sanitize_tool_output


def compact_output(text: str, max_chars: int = 2000) -> str:
    if len(text) <= max_chars:
        return text
    head = max_chars // 2
    tail = max_chars - head - 60
    omitted = len(text) - head - tail
    return f"{text[:head]}\n... [sentinel compacted {omitted} chars] ...\n{text[-tail:]}"


def run_post_tool(
    payload: Dict[str, Any],
    repo_root: str = ".",
    boundary_script: Optional[str] = "../../boundarycheck/boundarycheck.py",
    ledger_path: str = ".sentinel/audit.jsonl",
    max_log_chars: int = 2000,
) -> Dict[str, Any]:
    ledger = AuditLedger(ledger_path)
    tool_name = str(payload.get("tool_name", "Edit"))
    raw_out = str(payload.get("tool_output", ""))
    clean_out, san_stats = sanitize_tool_output(raw_out)
    if san_stats["modified"]:
        ledger.append("PostToolUse", tool_name, "SANITIZE", "Indirect prompt-injection tokens neutralized", san_stats)
    compacted = compact_output(clean_out, max_chars=max_log_chars)

    root = Path(repo_root).resolve()
    script_path = (root / boundary_script).resolve() if boundary_script else None

    if script_path and script_path.exists() and (root / "contracts.json").exists():
        proc = subprocess.run(
            [sys.executable, str(script_path), str(root), "--format", "agent-json"],
            capture_output=True,
            text=True,
        )
        gate_data = json.loads(proc.stdout) if proc.stdout.strip() else {"status": "ERROR"}
        status = gate_data.get("status", "PASS")
        if status == "FAIL":
            reason = f"BoundaryCheck detected {gate_data.get('violation_count', 1)} architectural violation(s)"
            ledger.append("PostToolUse", tool_name, "WARN_REMEDIATE", reason, {"violations": gate_data.get("violations", [])})
            return {"status": "REMEDIATE", "reason": reason, "boundary_report": gate_data, "compacted_output": compacted}

    # Built-in zero-dependency AST syntax gate for modified Python files
    target_file = payload.get("file_path")
    if target_file and str(target_file).endswith(".py") and Path(target_file).exists():
        try:
            ast.parse(Path(target_file).read_text(encoding="utf-8-sig"), filename=str(target_file))
        except SyntaxError as exc:
            reason = f"AST SyntaxError in {target_file} line {exc.lineno}: {exc.msg}"
            ledger.append("PostToolUse", tool_name, "WARN_REMEDIATE", reason)
            return {"status": "REMEDIATE", "reason": reason, "compacted_output": compacted}

    ledger.append("PostToolUse", tool_name, "PASS", "Post-tool AST & boundary verification passed")
    return {"status": "PASS", "reason": "OK", "compacted_output": compacted}


def main() -> None:
    raw = sys.stdin.read().strip()
    payload = json.loads(raw) if raw else {}
    res = run_post_tool(payload)
    print(json.dumps(res, indent=2))
    sys.exit(2 if res["status"] == "REMEDIATE" else 0)


if __name__ == "__main__":
    main()
