// Package siem evaluates AI security audit events against detection rules.
package siem

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
)

// SigmaRule defines an AI-SOC detection rule mapped to MITRE ATLAS.
type SigmaRule struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Severity     string   `json:"severity"`
	MitreAtlas   string   `json:"mitre_atlas"`
	MatchSource  string   `json:"match_source"`
	MatchRuleIDs []string `json:"match_rule_ids"`
	// Threshold hits from one entity within WindowSecs fire the rule.
	Threshold  int   `json:"threshold"`
	WindowSecs int64 `json:"window_secs"`
}

// Alert is a fired AI-SIEM detection alert.
type Alert struct {
	SigmaID       string `json:"sigma_id"`
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	MitreAtlas    string `json:"mitre_atlas"`
	MatchedRuleID string `json:"matched_rule_id"`
	HitCount      int    `json:"hit_count"`
	Entity        string `json:"entity"`
}

// DefaultRules mirrors rules/ai_sigma_rules.yaml; a test keeps them in step.
func DefaultRules() []SigmaRule {
	rule := func(id, title, severity, atlas, source string, threshold int, window int64, matches ...string) SigmaRule {
		return SigmaRule{ID: id, Title: title, Severity: severity, MitreAtlas: atlas, MatchSource: source,
			MatchRuleIDs: matches, Threshold: threshold, WindowSecs: window}
	}
	return []SigmaRule{
		rule("AI-SIGMA-001", "Repeated Prompt Injection or Jailbreak Probing", "critical", "AML.T0051", "promptwall", 2, 600, "PW-001", "PW-002", "PW-003", "PW-004"),
		rule("AI-SIGMA-002", "MCP Tool Poisoning or Rug-Pull Mutation Detected", "critical", "AML.T0110", "mcp-guard", 1, 3600, "MCP-001", "MCP-003"),
		rule("AI-SIGMA-003", "MCP Denied Tool, Destructive Command, Path Traversal, SQLi, or SSRF Blocked", "critical", "AML.T0053", "mcp-guard", 1, 3600, "MCP-004", "MCP-005", "MCP-006", "MCP-007", "MCP-008"),
		rule("AI-SIGMA-004", "A2UI Catalog Escape, XSS, or Unauthorized Function Call", "critical", "AML.T0051", "mcp-guard", 1, 3600, "A2UI-005", "A2UI-006", "A2UI-007"),
		rule("AI-SIGMA-005", "LLM Token Budget Circuit Breaker Tripped", "high", "AML.T0034", "promptwall", 1, 3600, "PW-429"),
		rule("AI-SIGMA-006", "Sensitive PII or Secret Intercepted", "medium", "AML.T0057", "promptwall", 1, 3600, "PW-PII"),
		rule("AI-SIGMA-007", "Repeated Malformed or Ambiguous Guard Requests", "medium", "AML.T0053", "mcp-guard", 3, 600, "MCP-009", "A2UI-001", "A2UI-002", "A2UI-003"),
		rule("AI-SIGMA-008", "Repeated Malformed or Ambiguous Proxy Requests", "medium", "AML.T0051", "promptwall", 3, 600, "PW-400"),
		rule("AI-SIGMA-009", "Unauthorized MCP Tool Approval Attempt", "critical", "AML.T0053", "mcp-guard", 1, 3600, "MCP-010"),
		rule("AI-SIGMA-010", "Unapproved MCP Tool Quarantine or A2UI Component DoS", "high", "AML.T0029", "mcp-guard", 1, 3600, "MCP-002", "A2UI-004"),
	}
}

const (
	maxEntities = 10000
	maxHits     = 1000
)

// Engine counts rule hits per entity. It is not safe for concurrent use.
type Engine struct {
	rules []SigmaRule
	hits  map[string][]int64 // rule ID + entity -> event times
}

// NewEngine builds an engine over rules.
func NewEngine(rules []SigmaRule) *Engine {
	return &Engine{rules: rules, hits: make(map[string][]int64)}
}

func mapString(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func nestedRuleID(m map[string]any, key string) string {
	sub, _ := m[key].(map[string]any)
	if sub == nil {
		return ""
	}
	return mapString(sub, "rule_id")
}

// IngestLine evaluates one JSONL event and returns any alerts it fires.
func (e *Engine) IngestLine(line string) []Alert {
	var raw map[string]any
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(line)))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return nil
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil
	}
	source := mapString(raw, "source")
	ruleID := nestedRuleID(raw, "decision")
	if ruleID == "" {
		ruleID = nestedRuleID(raw, "verdict")
	}
	if source == "" || ruleID == "" {
		return nil
	}
	// Prefer what the guard observed (client address) over what the caller claimed.
	entity := mapString(raw, "client")
	if entity == "" {
		entity = mapString(raw, "user_id")
	}
	if entity == "" {
		entity = mapString(raw, "target")
	}
	var at int64
	if t, err := time.Parse(time.RFC3339, mapString(raw, "timestamp")); err == nil {
		at = t.Unix()
	}

	var alerts []Alert
	for _, r := range e.rules {
		if r.MatchSource != source || !slices.Contains(r.MatchRuleIDs, ruleID) {
			continue
		}
		count := e.record(r.ID+"\x00"+entity, at, r.WindowSecs)
		if count >= r.Threshold {
			alerts = append(alerts, Alert{
				SigmaID:       r.ID,
				Title:         r.Title,
				Severity:      r.Severity,
				MitreAtlas:    r.MitreAtlas,
				MatchedRuleID: ruleID,
				HitCount:      count,
				Entity:        entity,
			})
		}
	}
	return alerts
}

func (e *Engine) record(key string, at, window int64) int {
	times, known := e.hits[key]
	if !known && len(e.hits) >= maxEntities {
		for k := range e.hits { // shed an arbitrary entry to bound memory
			delete(e.hits, k)
			break
		}
	}
	kept := times[:0]
	w := uint64(window)
	if window < 0 {
		w = 0
	}
	for _, t := range times {
		var diff uint64
		if at >= t {
			diff = uint64(at - t)
		} else {
			diff = uint64(t - at)
		}
		if diff <= w {
			kept = append(kept, t)
		}
	}
	kept = append(kept, at)
	if len(kept) > maxHits {
		kept = kept[len(kept)-maxHits:]
	}
	e.hits[key] = kept
	return len(kept)
}

// MaxLine is the longest audit line that will be parsed.
const MaxLine = 1 << 20

// Oversized is raised for a line longer than MaxLine, which is skipped.
var Oversized = Alert{SigmaID: "AI-SIGMA-000", Title: "Oversized Audit Line Skipped", Severity: "high", MitreAtlas: "AML.T0029", MatchedRuleID: "SIEM-OVERSIZE", HitCount: 1}

// Stats summarises a Process run.
type Stats struct{ Events, Alerts int }

// Process reads JSONL from r until EOF, calling emit for every alert. A bad
// line never stops the stream.
func (e *Engine) Process(r io.Reader, emit func(Alert)) (Stats, error) {
	var stats Stats
	br := bufio.NewReaderSize(r, 64<<10)
	var line []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) > MaxLine+1 {
			tooLong, line = true, line[:0]
		}
		if !tooLong {
			line = append(line, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if tooLong {
			stats.Events++
			stats.Alerts++
			emit(Oversized)
		} else if text := strings.TrimSpace(string(line)); text != "" {
			stats.Events++
			for _, a := range e.IngestLine(text) {
				stats.Alerts++
				emit(a)
			}
		}
		line, tooLong = line[:0], false
		if errors.Is(err, io.EOF) {
			return stats, nil
		}
		if err != nil {
			return stats, err
		}
	}
}
