# ai-siem — Zero-Dependency Rust AI-SOC Telemetry & Sigma Detection Engine

Ingests JSONL security audit streams from `promptwall` and `mcp-guard`, evaluates **AI Sigma detection rules** mapped to **MITRE ATLAS**, and outputs structured JSON alerts alongside a pre-built Grafana AI-SOC dashboard.

## Built-in Detection Rules (`rules/ai_sigma_rules.yaml`)
- `AI-SIGMA-001`: Repeated Prompt Injection / Jailbreak Probing (`AML.T0051`)
- `AI-SIGMA-002`: MCP Tool Poisoning / Rug-Pull Mutation (`AML.T0010`)
- `AI-SIGMA-003`: MCP Shell / SQLi / Path Traversal / SSRF (`AML.T0048`)
- `AI-SIGMA-004`: Google A2UI v1.0 Catalog Escape / XSS / Function Hijack (`AML.T0051`)
- `AI-SIGMA-005`: Token Budget Circuit Breaker / Model Extraction (`AML.T0029`)
- `AI-SIGMA-006`: Sensitive PII / Secret Egress Intercepted (`AML.T0024`)

## Quick Start
```bash
cargo test
cargo run -- --input audit.jsonl
```
