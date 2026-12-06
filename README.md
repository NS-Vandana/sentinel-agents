# Sentinel Agents (`sentinel-agents`) — Cross-Editor AI Governance Harness

**Deterministic pre-execution, post-execution, and cross-editor policy enforcement for AI coding agents.**

`sentinel-agents` is a zero-dependency, 100% local-first Python governance harness that compiles a single declarative workspace policy (`agent.yaml`) and modular skill definitions into native runtime guardrails across **Claude Code**, **Cursor**, and **VS Code Copilot**.

---

## Core Capabilities

- **Pre-Execution Policy Gate (`PreToolUse`):** Intercepts agent tool invocations prior to execution—enforcing command allow/block rules, protected path isolation, secret-leak prevention, and consecutive loop circuit breakers.
- **Post-Execution AST & Boundary Verification (`PostToolUse`):** Validates Python AST integrity after file mutations, bridges architectural layer enforcement to `agent-boundary-gate`, and compacts verbose tool outputs to preserve context budget.
- **Cryptographic Audit Ledger:** Records every `ALLOW`, `BLOCK`, and `REMEDIATE` decision into an append-only, SHA-256 hash-chained local audit trail for deterministic tamper detection.
- **Cross-Editor Policy Compiler:** Synchronizes workspace policies and modular `SKILL.md` libraries across multiple AI coding editors from a single source of truth, complete with profile mounting and collision linting.

---

## Quickstart

```bash
# Synchronize governance policy and skills across configured editors
python -m forge.cli sync

# Lint skill definitions for naming collisions
python -m forge.cli lint

# Verify cryptographic integrity of the local audit chain
python -m forge.cli audit