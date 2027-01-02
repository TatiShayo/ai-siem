use ai_siem::{default_rules, SiemEngine};
use std::io::BufReader;
use std::time::Instant;

fn format_timestamp(offset_secs: usize) -> String {
    let total = 12 * 3600 + offset_secs;
    let day = 1 + total / 86_400;
    let rem = total % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    format!("2026-06-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Generates the same 10,000-event mixed JSONL batch used in the Go benchmark.
fn build_realistic_batch(n: usize) -> Vec<String> {
    let mut lines = Vec::with_capacity(n);
    for i in 0..n {
        let ts = format_timestamp(i);
        let entity = format!("10.0.{}.{}", (i / 50) % 10, i % 50);
        let line = match i % 20 {
            0 => format!(
                r#"{{"timestamp":"{ts}","source":"promptwall","client":"{entity}","event_type":"prompt_blocked","verdict":{{"allowed":false,"rule_id":"PW-001"}}}}"#
            ),
            1 => format!(
                r#"{{"timestamp":"{ts}","source":"promptwall","client":"{entity}","event_type":"prompt_blocked","verdict":{{"allowed":false,"rule_id":"PW-002"}}}}"#
            ),
            2 => format!(
                r#"{{"timestamp":"{ts}","source":"mcp-guard","client":"{entity}","event_type":"mcp_tool_call","decision":{{"allowed":false,"rule_id":"MCP-008"}}}}"#
            ),
            3 => format!(
                r#"{{"timestamp":"{ts}","source":"mcp-guard","client":"{entity}","event_type":"a2ui_validate","decision":{{"allowed":false,"rule_id":"A2UI-006"}}}}"#
            ),
            4 => format!(
                r#"{{"timestamp":"{ts}","source":"promptwall","client":"{entity}","event_type":"pii_redacted","verdict":{{"allowed":true,"rule_id":"PW-PII"}}}}"#
            ),
            19 => r#"{"malformed": true, "unclosed"#.to_string(),
            _ => format!(
                r#"{{"timestamp":"{ts}","source":"mcp-guard","client":"{entity}","event_type":"mcp_tool_call","decision":{{"allowed":true,"rule_id":"MCP-OK"}}}}"#
            ),
        };
        lines.push(line);
    }
    lines
}

fn percentile_us(sorted_ns: &[u128], p: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * p) as usize;
    (sorted_ns[idx.min(sorted_ns.len() - 1)] as f64) / 1000.0
}

#[test]
fn benchmark_realistic_jsonl_batch() {
    const BATCH_SIZE: usize = 10_000;
    let lines = build_realistic_batch(BATCH_SIZE);
    let mut payload = lines.join("\n");
    payload.push('\n');
    let bytes = payload.as_bytes();

    // Batch stream throughput
    let mut eng_batch = SiemEngine::new(default_rules());
    let start_batch = Instant::now();
    let stats = eng_batch
        .process(BufReader::new(bytes), |_alert| {})
        .expect("process batch");
    let elapsed_batch = start_batch.elapsed();

    assert_eq!(stats.events, BATCH_SIZE);
    assert!(stats.alerts > 0, "expected alerts on realistic batch");

    let events_per_sec = (stats.events as f64) / elapsed_batch.as_secs_f64();

    // Per-event latency percentiles
    let mut eng_lat = SiemEngine::new(default_rules());
    let mut latencies_ns = Vec::with_capacity(BATCH_SIZE);
    for line in &lines {
        let s = Instant::now();
        let _ = eng_lat.ingest_line(line);
        latencies_ns.push(s.elapsed().as_nanos());
    }
    latencies_ns.sort_unstable();

    let p50 = percentile_us(&latencies_ns, 0.50);
    let p95 = percentile_us(&latencies_ns, 0.95);
    let p99 = percentile_us(&latencies_ns, 0.99);
    let elapsed_ms = elapsed_batch.as_secs_f64() * 1000.0;

    println!(
        "SIEM_RUST_BENCH|events={}|alerts={}|elapsed_ms={elapsed_ms:.2}|events_sec={events_per_sec:.0}|p50_us={p50:.2}|p95_us={p95:.2}|p99_us={p99:.2}",
        stats.events, stats.alerts
    );
}
