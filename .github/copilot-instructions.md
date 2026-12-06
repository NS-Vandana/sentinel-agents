# Sentinel Agent Governance (default)

- Never modify `.env`, `.git/`, `id_rsa`, or `credentials.json`.
- Verify Python edits with `python hooks/post_gate.py`.

### Skill: boundary-guard
---
name: boundary-guard
description: Enforce architectural layer contracts and deterministic AST checks after code edits.
---
Always run `python hooks/post_gate.py` after modifying Python files to verify syntax and module layer boundaries.
