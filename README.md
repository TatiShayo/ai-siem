# ai-siem: detections over AI guard audit logs

Reads the JSONL audit events written by [`promptwall`](https://github.com/TatiShayo/promptwall) and [`mcp-guard`](https://github.com/TatiShayo/mcp-guard) and prints one JSON alert per detection. Two dependency-free engines share one rule set: Rust (`src/`) and Go (`internal/siem/`).

```bash
cargo run --release -- --input audit.jsonl
go run ./cmd/ai-siem --input audit.jsonl

tail -f audit.jsonl | cargo run --release      # live
```

## Rules

| ID | Detects | Fires after | MITRE ATLAS |
|---|---|---|---|
| `AI-SIGMA-000` | Audit line over 1 MiB, skipped | 1 | `AML.T0029` |
| `AI-SIGMA-001` | Repeated injection or jailbreak probing | 2 in 10 min | `AML.T0051` |
| `AI-SIGMA-002` | Tool poisoning or rug pull | 1 | `AML.T0110` |
| `AI-SIGMA-003` | Blocked tool, command, path, SQL or SSRF | 1 | `AML.T0053` |
| `AI-SIGMA-004` | A2UI catalog escape, XSS or function hijack | 1 | `AML.T0051` |
| `AI-SIGMA-005` | Token budget exhausted | 1 | `AML.T0034` |
| `AI-SIGMA-006` | PII or secret intercepted | 1 | `AML.T0057` |
| `AI-SIGMA-007` | Repeated malformed MCP or A2UI requests | 3 in 10 min | `AML.T0053` |
| `AI-SIGMA-008` | Repeated malformed proxy requests | 3 in 10 min | `AML.T0051` |
| `AI-SIGMA-009` | Tool approval without the admin token | 1 | `AML.T0053` |

Counts are per rule and per caller (client address, else user ID, else target), over event timestamps.

`rules/ai_sigma_rules.yaml` documents the rules in a Sigma-like layout. The engines compile the rules in; tests fail if either engine drifts from the YAML.

`dashboards/grafana-ai-soc.json` is a layout sketch. It has panel titles but no queries or data source.

See [WALKTHROUGH.md](WALKTHROUGH.md).
