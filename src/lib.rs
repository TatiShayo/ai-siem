//! Zero-dependency detection engine for AI security audit logs.

mod json;

use std::collections::HashMap;
use std::io::{self, BufRead, Read};

pub use json::{escape, parse, Json};

#[derive(Debug, Clone)]
pub struct SigmaRule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub mitre_atlas: &'static str,
    pub match_source: &'static str,
    pub match_rule_ids: &'static [&'static str],
    /// Hits from one entity within `window_secs` that fire the rule.
    pub threshold: usize,
    pub window_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub sigma_id: String,
    pub title: String,
    pub severity: String,
    pub mitre_atlas: String,
    pub matched_rule_id: String,
    pub hit_count: usize,
    pub entity: String,
    pub raw_line: String,
}

impl Alert {
    /// One JSON object. Entity comes from the log, so every string is escaped.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"sigma_id\":{},\"title\":{},\"severity\":{},\"mitre_atlas\":{},\"matched_rule_id\":{},\"hit_count\":{},\"entity\":{}}}",
            escape(&self.sigma_id),
            escape(&self.title),
            escape(&self.severity),
            escape(&self.mitre_atlas),
            escape(&self.matched_rule_id),
            self.hit_count,
            escape(&self.entity)
        )
    }

    fn oversized() -> Self {
        Alert {
            sigma_id: "AI-SIGMA-000".into(),
            title: "Oversized Audit Line Skipped".into(),
            severity: "high".into(),
            mitre_atlas: "AML.T0029".into(),
            matched_rule_id: "SIEM-OVERSIZE".into(),
            hit_count: 1,
            entity: String::new(),
            raw_line: String::new(),
        }
    }
}

/// Mirrors rules/ai_sigma_rules.yaml; a test keeps them in step.
#[rustfmt::skip]
pub fn default_rules() -> Vec<SigmaRule> {
    let rule = |id, title, severity, mitre_atlas, match_source, threshold, window_secs, match_rule_ids| SigmaRule {
        id, title, severity, mitre_atlas, match_source, match_rule_ids, threshold, window_secs,
    };
    vec![
        rule("AI-SIGMA-001", "Repeated Prompt Injection or Jailbreak Probing", "critical", "AML.T0051", "promptwall", 2, 600, &["PW-001", "PW-002", "PW-003", "PW-004"]),
        rule("AI-SIGMA-002", "MCP Tool Poisoning or Rug-Pull Mutation Detected", "critical", "AML.T0110", "mcp-guard", 1, 3600, &["MCP-001", "MCP-003"]),
        rule("AI-SIGMA-003", "MCP Denied Tool, Destructive Command, Path Traversal, SQLi, or SSRF Blocked", "critical", "AML.T0053", "mcp-guard", 1, 3600, &["MCP-004", "MCP-005", "MCP-006", "MCP-007", "MCP-008"]),
        rule("AI-SIGMA-004", "A2UI Catalog Escape, XSS, or Unauthorized Function Call", "critical", "AML.T0051", "mcp-guard", 1, 3600, &["A2UI-005", "A2UI-006", "A2UI-007"]),
        rule("AI-SIGMA-005", "LLM Token Budget Circuit Breaker Tripped", "high", "AML.T0034", "promptwall", 1, 3600, &["PW-429"]),
        rule("AI-SIGMA-006", "Sensitive PII or Secret Intercepted", "medium", "AML.T0057", "promptwall", 1, 3600, &["PW-PII"]),
        rule("AI-SIGMA-007", "Repeated Malformed or Ambiguous Guard Requests", "medium", "AML.T0053", "mcp-guard", 3, 600, &["MCP-009", "A2UI-001", "A2UI-002", "A2UI-003"]),
        rule("AI-SIGMA-008", "Repeated Malformed or Ambiguous Proxy Requests", "medium", "AML.T0051", "promptwall", 3, 600, &["PW-400"]),
        rule("AI-SIGMA-009", "Unauthorized MCP Tool Approval Attempt", "critical", "AML.T0053", "mcp-guard", 1, 3600, &["MCP-010"]),
        rule("AI-SIGMA-010", "Unapproved MCP Tool Quarantine or A2UI Component DoS", "high", "AML.T0029", "mcp-guard", 1, 3600, &["MCP-002", "A2UI-004"]),
    ]
}

/// Seconds since the Unix epoch for an RFC 3339 timestamp.
fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = s.get(from..from + len)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, min, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > max_day || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let mut i = 19;
    if b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == frac_start {
            return None;
        }
    }
    let offset = match b.get(i)? {
        b'Z' if b.len() == i + 1 => 0,
        sign @ (b'+' | b'-') if b.len() == i + 6 && b[i + 3] == b':' => {
            let (oh, om) = (num(i + 1, 2)?, num(i + 4, 2)?);
            if oh > 23 || om > 59 {
                return None;
            }
            let o = oh * 3600 + om * 60;
            if *sign == b'+' { o } else { -o }
        }
        _ => return None,
    };
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + min * 60 + sec - offset)
}

const MAX_ENTITIES: usize = 10_000;
const MAX_HITS: usize = 1000;
/// Longest audit line that will be parsed.
pub const MAX_LINE: usize = 1 << 20;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub events: usize,
    pub alerts: usize,
}

pub struct SiemEngine {
    rules: Vec<SigmaRule>,
    hits: HashMap<(&'static str, String), Vec<i64>>,
}

impl SiemEngine {
    pub fn new(rules: Vec<SigmaRule>) -> Self {
        Self {
            rules,
            hits: HashMap::new(),
        }
    }

    pub fn ingest_line(&mut self, line: &str) -> Vec<Alert> {
        let trimmed = line.trim();
        let Some(event) = parse(trimmed) else {
            return Vec::new();
        };
        let text = |key: &str| event.get(key).and_then(Json::as_str).unwrap_or("");
        let source = text("source");
        let rule_id = event
            .get("decision")
            .and_then(|v| v.get("rule_id"))
            .and_then(Json::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                event
                    .get("verdict")
                    .and_then(|v| v.get("rule_id"))
                    .and_then(Json::as_str)
            })
            .unwrap_or("");
        if source.is_empty() || rule_id.is_empty() {
            return Vec::new();
        }
        // Prefer what the guard observed (client address) over what the caller claimed.
        let entity = [text("client"), text("user_id"), text("target")]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("");
        let at = parse_rfc3339(text("timestamp")).unwrap_or(0);

        let mut alerts = Vec::new();
        for rule in &self.rules {
            if rule.match_source != source || !rule.match_rule_ids.contains(&rule_id) {
                continue;
            }
            let key = (rule.id, entity.to_string());
            if !self.hits.contains_key(&key) && self.hits.len() >= MAX_ENTITIES {
                // shed an arbitrary entry to bound memory
                if let Some(victim) = self.hits.keys().next().cloned() {
                    self.hits.remove(&victim);
                }
            }
            let times = self.hits.entry(key).or_default();
            let window = rule.window_secs.unsigned_abs();
            times.retain(|t| at.abs_diff(*t) <= window);
            times.push(at);
            if times.len() > MAX_HITS {
                times.remove(0);
            }
            if times.len() >= rule.threshold {
                alerts.push(Alert {
                    sigma_id: rule.id.to_string(),
                    title: rule.title.to_string(),
                    severity: rule.severity.to_string(),
                    mitre_atlas: rule.mitre_atlas.to_string(),
                    matched_rule_id: rule_id.to_string(),
                    hit_count: times.len(),
                    entity: entity.to_string(),
                    raw_line: trimmed.to_string(),
                });
            }
        }
        alerts
    }

    /// Reads JSONL until EOF. A bad line never stops the stream.
    pub fn process<R: BufRead>(&mut self, mut reader: R, mut emit: impl FnMut(&Alert)) -> io::Result<Stats> {
        let mut stats = Stats::default();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = (&mut reader).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
            if n == 0 {
                return Ok(stats);
            }
            if n > MAX_LINE && buf.last() != Some(&b'\n') {
                skip_line(&mut reader)?;
                stats.events += 1;
                stats.alerts += 1;
                emit(&Alert::oversized());
                continue;
            }
            let line = String::from_utf8_lossy(&buf);
            if line.trim().is_empty() {
                continue;
            }
            stats.events += 1;
            for alert in self.ingest_line(&line) {
                stats.alerts += 1;
                emit(&alert);
            }
        }
    }
}

/// Discards input up to and including the next newline without buffering it.
fn skip_line<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(());
        }
        match chunk.iter().position(|&c| c == b'\n') {
            Some(i) => {
                reader.consume(i + 1);
                return Ok(());
            }
            None => {
                let len = chunk.len();
                reader.consume(len);
            }
        }
    }
}

#[cfg(test)]
mod tests;
