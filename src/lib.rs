use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct SigmaRule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub mitre_atlas: &'static str,
    pub match_source: &'static str,
    pub match_rule_ids: &'static [&'static str],
    pub threshold: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub sigma_id: String,
    pub title: String,
    pub severity: String,
    pub mitre_atlas: String,
    pub matched_rule_id: String,
    pub hit_count: usize,
    pub raw_line: String,
}

pub fn default_rules() -> Vec<SigmaRule> {
    vec![
        SigmaRule {
            id: "AI-SIGMA-001",
            title: "Repeated Prompt Injection or Jailbreak Probing",
            severity: "critical",
            mitre_atlas: "AML.T0051",
            match_source: "promptwall",
            match_rule_ids: &["PW-001", "PW-002", "PW-003", "PW-004"],
            threshold: 2,
        },
        SigmaRule {
            id: "AI-SIGMA-002",
            title: "MCP Tool Poisoning or Rug-Pull Mutation Detected",
            severity: "critical",
            mitre_atlas: "AML.T0010",
            match_source: "mcp-guard",
            match_rule_ids: &["MCP-001", "MCP-003"],
            threshold: 1,
        },
        SigmaRule {
            id: "AI-SIGMA-003",
            title: "MCP Destructive Command, Path Traversal, SQLi, or SSRF Blocked",
            severity: "critical",
            mitre_atlas: "AML.T0048",
            match_source: "mcp-guard",
            match_rule_ids: &["MCP-005", "MCP-006", "MCP-007", "MCP-008"],
            threshold: 1,
        },
        SigmaRule {
            id: "AI-SIGMA-004",
            title: "Google A2UI v1.0 Catalog Escape, XSS, or Unauthorized Function Call",
            severity: "critical",
            mitre_atlas: "AML.T0051",
            match_source: "mcp-guard",
            match_rule_ids: &["A2UI-005", "A2UI-006", "A2UI-007"],
            threshold: 1,
        },
        SigmaRule {
            id: "AI-SIGMA-005",
            title: "LLM Token Budget Circuit Breaker / Model Extraction Spike",
            severity: "high",
            mitre_atlas: "AML.T0029",
            match_source: "promptwall",
            match_rule_ids: &["PW-429"],
            threshold: 1,
        },
        SigmaRule {
            id: "AI-SIGMA-006",
            title: "Sensitive PII or Secret Egress Intercepted",
            severity: "medium",
            mitre_atlas: "AML.T0024",
            match_source: "promptwall",
            match_rule_ids: &["PW-PII"],
            threshold: 1,
        },
    ]
}

/// Extracts a string field value from a flat or nested JSON log line without external dependencies.
fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":", key);
    let idx = line.find(&needle)?;
    let rest = line[idx + needle.len()..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

pub struct SiemEngine {
    rules: Vec<SigmaRule>,
    counts: HashMap<String, usize>,
}

impl SiemEngine {
    pub fn new(rules: Vec<SigmaRule>) -> Self {
        Self {
            rules,
            counts: HashMap::new(),
        }
    }

    pub fn ingest_line(&mut self, line: &str) -> Vec<Alert> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let source = match extract_json_str(trimmed, "source") {
            Some(s) => s,
            None => return Vec::new(),
        };
        let rule_id = match extract_json_str(trimmed, "rule_id") {
            Some(r) => r,
            None => return Vec::new(),
        };

        let mut alerts = Vec::new();
        for rule in &self.rules {
            if rule.match_source == source && rule.match_rule_ids.contains(&rule_id.as_str()) {
                let count = self.counts.entry(rule.id.to_string()).or_insert(0);
                *count += 1;
                if *count >= rule.threshold {
                    alerts.push(Alert {
                        sigma_id: rule.id.to_string(),
                        title: rule.title.to_string(),
                        severity: rule.severity.to_string(),
                        mitre_atlas: rule.mitre_atlas.to_string(),
                        matched_rule_id: rule_id.clone(),
                        hit_count: *count,
                        raw_line: trimmed.to_string(),
                    });
                }
            }
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let a1 = engine.ingest_line(rug_pull);
        assert_eq!(a1.len(), 1);
        assert_eq!(a1[0].sigma_id, "AI-SIGMA-002");

        let a2 = engine.ingest_line(a2ui_xss);
        assert_eq!(a2.len(), 1);
        assert_eq!(a2[0].sigma_id, "AI-SIGMA-004");
    }

    #[test]
    fn ignores_allowed_ok_events() {
        let mut engine = SiemEngine::new(default_rules());
        let ok = r#"{"source":"mcp-guard","event_type":"mcp_tool_call","decision":{"allowed":true,"rule_id":"MCP-OK"}}"#;
        assert!(engine.ingest_line(ok).is_empty());
    }
}
