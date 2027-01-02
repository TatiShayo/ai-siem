use super::*;
use std::io::BufReader;

fn ids(input: &[u8]) -> (Stats, Vec<String>) {
    let mut seen = Vec::new();
    let stats = SiemEngine::new(default_rules())
        .process(BufReader::new(input), |a| seen.push(a.sigma_id.clone()))
        .unwrap();
    (stats, seen)
}

#[test]
fn fires_on_repeated_prompt_injection() {
    let mut engine = SiemEngine::new(default_rules());
    let ev1 = r#"{"source":"promptwall","event_type":"prompt_blocked","verdict":{"allowed":false,"rule_id":"PW-001"}}"#;
    let ev2 = r#"{"source":"promptwall","event_type":"prompt_blocked","verdict":{"allowed":false,"rule_id":"PW-002"}}"#;

    assert!(engine.ingest_line(ev1).is_empty(), "threshold is 2");
    let alerts = engine.ingest_line(ev2);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].sigma_id, "AI-SIGMA-001");
    assert_eq!(alerts[0].hit_count, 2);
}

#[test]
fn fires_immediately_on_mcp_rug_pull_and_a2ui_xss() {
    let mut engine = SiemEngine::new(default_rules());
    let rug_pull = r#"{"source":"mcp-guard","event_type":"mcp_tool_verify","decision":{"allowed":false,"rule_id":"MCP-003"}}"#;
    let a2ui_xss = r#"{"source":"mcp-guard","event_type":"a2ui_validate","decision":{"allowed":false,"rule_id":"A2UI-006"}}"#;

    assert_eq!(engine.ingest_line(rug_pull)[0].sigma_id, "AI-SIGMA-002");
    assert_eq!(engine.ingest_line(a2ui_xss)[0].sigma_id, "AI-SIGMA-004");
}

#[test]
fn ignores_allowed_ok_events() {
    let mut engine = SiemEngine::new(default_rules());
    let ok = r#"{"source":"mcp-guard","event_type":"mcp_tool_call","decision":{"allowed":true,"rule_id":"MCP-OK"}}"#;
    assert!(engine.ingest_line(ok).is_empty());
}

#[test]
fn shared_fixture_matches_go_engine() {
    let mut got = String::new();
    SiemEngine::new(default_rules())
        .process(
            BufReader::new(&include_bytes!("../testdata/events.jsonl")[..]),
            |a| got.push_str(&format!("{}|{}|{}\n", a.sigma_id, a.hit_count, a.entity)),
        )
        .unwrap();
    let want = include_str!("../testdata/expected_alerts.txt").replace("\r\n", "\n");
    assert_eq!(got, want);
}

#[test]
fn bad_lines_do_not_stop_detection() {
    let mut input = vec![b'A'; MAX_LINE * 2];
    input.extend_from_slice(b"\n\xff\xfe\n");
    input.extend_from_slice(br#"{"source":"mcp-guard","decision":{"rule_id":"MCP-003"}}"#);
    let (stats, seen) = ids(&input);
    assert_eq!(stats, Stats { events: 3, alerts: 2 });
    assert_eq!(seen, ["AI-SIGMA-000", "AI-SIGMA-002"]);
}

#[test]
fn alerts_are_valid_json_even_with_hostile_entities() {
    let line = r#"{"source":"mcp-guard","client":"a\"b\\c\nd","decision":{"rule_id":"MCP-006"}}"#;
    let alert = &SiemEngine::new(default_rules()).ingest_line(line)[0];
    let parsed = parse(&alert.to_json()).expect("valid JSON");
    assert_eq!(parsed.get("entity").and_then(Json::as_str), Some("a\"b\\c\nd"));
}

#[test]
fn timestamps() {
    assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_rfc3339("2026-12-01T13:35:00.5+03:00"), Some(1_796_121_300));
    assert_eq!(parse_rfc3339("yesterday"), None);
    assert_eq!(parse_rfc3339("2026-02-31T00:00:00Z"), None);
    assert_eq!(parse_rfc3339("2026-01-01T00:00:00+01X00"), None);
    assert_eq!(parse_rfc3339("2026-01-01T00:00:00+25:00"), None);
    assert_eq!(parse_rfc3339("2026-01-01T00:00:00.Z"), None);
}

#[test]
fn json_numbers_follow_rfc8259() {
    for bad in ["+1", "01", ".5", "1.", "1e", "1e+", "-01", "-"] {
        assert_eq!(parse(bad), None, "should reject non-JSON number {bad}");
    }
    for good in ["0", "-0", "42", "-3.14", "1e10", "1.5E-2"] {
        assert_eq!(parse(good), Some(Json::Number), "should accept {good}");
    }
}

#[test]
fn rules_match_yaml() {
    let got: Vec<String> = default_rules()
        .iter()
        .map(|r| {
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}",
                r.id, r.title, r.severity, r.mitre_atlas, r.match_source,
                r.match_rule_ids.join(", "), r.threshold, r.window_secs
            )
        })
        .collect();
    let keys = ["- id", "title", "level", "mitre_atlas", "product", "rule_id", "threshold", "window_seconds"];
    let fields: Vec<&str> = include_str!("../rules/ai_sigma_rules.yaml")
        .lines()
        .filter_map(|l| l.trim().split_once(": "))
        .filter(|(k, _)| keys.contains(k))
        .map(|(_, v)| v.trim_matches(['[', ']']))
        .collect();
    let want: Vec<String> = fields.chunks(keys.len()).map(|c| c.join("|")).collect();
    assert_eq!(got, want);
}

#[test]
fn covers_quarantine_and_a2ui_dos() {
    let mut engine = SiemEngine::new(default_rules());
    let quarantine = r#"{"source":"mcp-guard","decision":{"allowed":false,"rule_id":"MCP-002"}}"#;
    let dos = r#"{"source":"mcp-guard","decision":{"allowed":false,"rule_id":"A2UI-004"}}"#;
    assert_eq!(engine.ingest_line(quarantine)[0].sigma_id, "AI-SIGMA-010");
    assert_eq!(engine.ingest_line(dos)[0].sigma_id, "AI-SIGMA-010");
}
