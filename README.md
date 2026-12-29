# Sentinel Agents (`sentinel-agents`)

[![Sentinel Agents CI](https://github.com/NS-Vandana/sentinel-agents/actions/workflows/ci.yml/badge.svg)](https://github.com/NS-Vandana/sentinel-agents/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-emerald)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-0%20%28stdlib%20only%29-gold)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

**Deterministic runtime governance, live MCP tool interception, and cross-editor policy enforcement for autonomous AI agents.**

`sentinel-agents` is a zero-dependency, sovereign local-first control plane that governs agent tool execution across **Claude Code**, **Cursor**, **VS Code Copilot**, and **Model Context Protocol (MCP)** clients from a single declarative policy (`agent.yaml`).

---

## Verified Performance Benchmarks

| Metric | Measured Result | Scope |
| :--- | :--- | :--- |
| **Pre-Execution Gate Latency** | **9.25 ms / call** | 200 sequential evaluations across policy rules, SQL/ambiguity/budget guards, and cryptographic ledger writes |
| **Context Token Reduction** | **87.0% savings** | Post-execution payload compaction (`3,800` → `495` estimated tokens per tool response) |
| **External Dependencies** | **0 packages** | Pure Python 3.10+ standard library runtime |

### Verification & Benchmark Run (`15/15` Passing)

![Sentinel Agents Pytest and Benchmark Verification](assets/verification-benchmark.png)

---

## Key Architectural Guarantees

- **In-Flight MCP Middleware Proxy:** Intercepts JSON-RPC 2.0 `tools/call` traffic across `stdio` MCP sessions to block policy violations prior to execution and compact verbose downstream payloads.
- **Deterministic Pre-Execution Guardrails:** Enforces command restrictions, protected path isolation, secret-leak detection, retry loop circuit breakers, destructive SQL/unbounded mutation prevention, placeholder/ambiguity gating, and session token/call caps.
- **Post-Execution AST & Boundary Verification:** Validates Python AST integrity after file mutations and enforces architectural layer contracts.
- **Tamper-Evident Audit Chain:** Records every governance decision into an append-only, SHA-256 hash-chained local audit ledger.
- **Unified Cross-Editor Policy Compilation:** Synchronizes workspace governance rules and modular skill policies across multiple AI coding environments from a single source of truth.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

## Scope & Verified Metrics
- **Protected:** Local `stdio` MCP sessions, IDE hooks (Claude Code, Cursor, VS Code Copilot), indirect prompt-injection defense, tool-manifest integrity checks, destructive command/SQL blocking, secret-leak prevention, and loop/budget caps.
- **Out of Scope:** Remote HTTP/SSE transport authentication (OAuth 2.1 / mTLS) and OS-level kernel sandboxing.
- **Latest Run:** **27/27 passing tests** ? **3.014 ms/call** avg `PreToolUse` overhead ? **87.0%** context token reduction ? **0 external dependencies**.
