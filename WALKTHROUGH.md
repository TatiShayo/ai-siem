# Walkthrough and audit notes

## Pipeline

```
line ─▶ size cap ─▶ parse JSON ─▶ take source, rule_id, caller, time
     ─▶ match rules ─▶ count hits inside the window ─▶ emit alert
```

| Area | Rust | Go |
|---|---|---|
| Engine and rules | `src/lib.rs` | `internal/siem/engine.go` |
| JSON parsing | `src/json.rs` | standard library |
| CLI | `src/main.rs` | `cmd/ai-siem/main.go` |
| Tests | `src/tests.rs` | `internal/siem/engine_test.go` |

`testdata/events.jsonl` and `testdata/expected_alerts.txt` are shared by both test suites.

## What the audit found

| Severity | Finding | Fix |
|---|---|---|
| Critical | One 70 KB identifier sent to mcp-guard made a log line that crashed the Go engine, ending detection | Skip over-long lines, raise `AI-SIGMA-000`, carry on |
| Critical | One invalid UTF-8 byte stopped the Rust engine, which then reported 0 events | Decode leniently and carry on |
| High | "Repeated probing" counted forever and across users: three people months apart raised it | Per-caller sliding window |
| Medium | ATLAS mappings were wrong (tool abuse filed as `AML.T0048`, External Harms) | Remapped |
| Medium | Nothing tied the two engines and the YAML together | Shared fixtures and drift tests |

## Changes you might notice

- Threshold rules now need their hits inside a time window.
- There are four more rules (`000` and `007`–`009`).

## Verify it

```bash
gofmt -l . && go vet ./... && go test -race ./...
cargo test --locked && cargo clippy --all-targets --locked -- -D warnings
```

## Known limits

- **Noisy.** Once a threshold is crossed, every further hit raises another alert. There is no deduplication or suppression.
- State lives in memory. A restart forgets every window.
- Memory is capped at 10,000 rule-and-caller pairs; past that an arbitrary one is dropped, so a caller with many addresses can push out another's history.
- Callers behind one proxy or gateway share an address and are counted together.
- It trusts the log. Anyone who can write to the file can forge events or drown real ones.

## Next

1. Suppress repeats: one alert per rule and caller per window, with a count.
2. Correlate across layers with a shared trace ID, matching sequences as well as counts.
3. Load rules from the YAML.
4. Keep one engine, unless showing both languages is the point.
5. Give the Grafana dashboard a real data source.
