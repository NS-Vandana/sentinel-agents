from pathlib import Path
from core.audit_ledger import AuditLedger
from forge.compiler import compile_targets
from hooks.policy_gate import evaluate_pre_tool
from hooks.post_gate import compact_output, run_post_tool


def test_pre_tool_blocks_secrets_commands_and_loops(tmp_path: Path) -> None:
    ledger = str(tmp_path / "audit.jsonl")
    state = str(tmp_path / "loop.json")

    res_cmd = evaluate_pre_tool({"tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/data"}}, ledger_path=ledger, state_path=state)
    assert res_cmd["decision"] == "BLOCK"

    res_sec = evaluate_pre_tool({"tool_name": "Write", "tool_input": {"content": "API_KEY=sk-1234567890abcdefghijklmnop"}}, ledger_path=ledger, state_path=state)
    assert res_sec["decision"] == "BLOCK"

    for _ in range(2):
        assert evaluate_pre_tool({"tool_name": "Read", "tool_input": {"path": "README.md"}}, ledger_path=ledger, state_path=state)["decision"] == "ALLOW"
    assert evaluate_pre_tool({"tool_name": "Read", "tool_input": {"path": "README.md"}}, ledger_path=ledger, state_path=state)["decision"] == "BLOCK"
    assert AuditLedger(ledger).verify_chain() is True


def test_post_tool_compacts_logs_and_catches_syntax_errors(tmp_path: Path) -> None:
    bad_py = tmp_path / "broken.py"
    bad_py.write_text("def broken(:\n    pass\n", encoding="utf-8")
    res = run_post_tool({"tool_name": "Write", "file_path": str(bad_py), "tool_output": "x" * 3000}, repo_root=str(tmp_path), boundary_script=None, ledger_path=str(tmp_path / "audit.jsonl"), max_log_chars=500)
    assert res["status"] == "REMEDIATE"
    assert len(compact_output("x" * 3000, max_chars=500)) <= 500


def test_forge_compiler_generates_all_editor_configs(tmp_path: Path) -> None:
    skill_dir = tmp_path / "skills" / "demo-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("# Demo Skill\nEnforce clean layers.\n", encoding="utf-8")
    targets = compile_targets(str(tmp_path), profile="strict")
    assert Path(targets["claude_code"]).exists()
    assert Path(targets["cursor"]).exists()
    assert Path(targets["vscode"]).exists()