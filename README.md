# Sentinel Agents (`sentinel-agents`) — Cross-Editor AI Governance Harness

**Deterministic pre-execution, post-execution, and cross-editor policy enforcement for AI coding agents.**

`sentinel-agents` is a zero-dependency, 100% local-first Python governance harness that compiles a single declarative policy (`agent.yaml`) and modular `SKILL.md` library into native runtime hooks and rules across **Claude Code**, **Cursor**, and **VS Code Copilot**.

---

## Core Architecture

- **`PreToolUse` Policy Gate (`hooks/policy_gate.py`):** Blocks destructive shell commands (`rm -rf`, `git push --force`, `DROP TABLE`), protected paths (`.env`, `.git/`, `id_rsa`, `credentials.json`), secret leaks, and consecutive retry loops before tool execution.
- **`PostToolUse` Boundary & AST Gate (`hooks/post_gate.py`):** Verifies Python syntax and delegates architectural layer checks to `agent-boundary-gate` (`boundarycheck.py --format agent-json`) while compacting oversized tool outputs.
- **Hash-Chained Audit Ledger (`core/audit_ledger.py`):** Records every `ALLOW`, `BLOCK`, and `REMEDIATE` decision into a tamper-evident SHA-256 hash-chained `.sentinel/audit.jsonl` log.
- **Cross-Editor Forge Compiler (`forge/compiler.py` & `forge/cli.py`):** Compiles policies and skills into `.claude/settings.json`, `.cursor/rules/sentinel.mdc`, and `.github/copilot-instructions.md` with skill collision linting (`forge.cli lint`) and profile mounting (`forge.cli mount`).

---

## Quickstart

```bash
# 1. Compile policy and skills into Claude Code, Cursor, and VS Code
python -m forge.cli sync

# 2. Lint skills for naming collisions
python -m forge.cli lint

# 3. Verify hash-chained audit ledger integrity
python -m forge.cli audit

# 4. Run unit test suite
python -m pytest -v