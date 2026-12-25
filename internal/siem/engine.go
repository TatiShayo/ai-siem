package siem

import (
	"encoding/json"
	"strings"
)

// SigmaRule defines an AI-SOC detection rule mapped to MITRE ATLAS.
type SigmaRule struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Severity     string   `json:"severity"`
	MitreAtlas   string   `json:"mitre_atlas"`
	MatchSource  string   `json:"match_source"`
	MatchRuleIDs []string `json:"match_rule_ids"`
	Threshold    int      `json:"threshold"`
}

// Alert is a fired AI-SIEM detection alert.
type Alert struct {
	SigmaID       string `json:"sigma_id"`
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	MitreAtlas    string `json:"mitre_atlas"`
	MatchedRuleID string `json:"matched_rule_id"`
	HitCount      int    `json:"hit_count"`
}

func DefaultRules() []SigmaRule {
	return []SigmaRule{
		{
			ID:           "AI-SIGMA-001",
			Title:        "Repeated Prompt Injection or Jailbreak Probing",
			Severity:     "critical",
			MitreAtlas:   "AML.T0051",
			MatchSource:  "promptwall",
			MatchRuleIDs: []string{"PW-001", "PW-002", "PW-003", "PW-004"},
			Threshold:    2,
		},
		{
			ID:           "AI-SIGMA-002",
			Title:        "MCP Tool Poisoning or Rug-Pull Mutation Detected",
			Severity:     "critical",
			MitreAtlas:   "AML.T0010",
			MatchSource:  "mcp-guard",
			MatchRuleIDs: []string{"MCP-001", "MCP-003"},
			Threshold:    1,
		},
		{
			ID:           "AI-SIGMA-003",
			Title:        "MCP Destructive Command, Path Traversal, SQLi, or SSRF Blocked",
			Severity:     "critical",
			MitreAtlas:   "AML.T0048",
			MatchSource:  "mcp-guard",
			MatchRuleIDs: []string{"MCP-005", "MCP-006", "MCP-007", "MCP-008"},
			Threshold:    1,
		},
		{
			ID:           "AI-SIGMA-004",
			Title:        "Google A2UI v1.0 Catalog Escape, XSS, or Unauthorized Function Call",
			Severity:     "critical",
			MitreAtlas:   "AML.T0051",
			MatchSource:  "mcp-guard",
			MatchRuleIDs: []string{"A2UI-005", "A2UI-006", "A2UI-007"},
			Threshold:    1,
		},
		{
			ID:           "AI-SIGMA-005",
			Title:        "LLM Token Budget Circuit Breaker / Model Extraction Spike",
			Severity:     "high",
			MitreAtlas:   "AML.T0029",
			MatchSource:  "promptwall",
			MatchRuleIDs: []string{"PW-429"},
			Threshold:    1,
		},
		{
			ID:           "AI-SIGMA-006",
			Title:        "Sensitive PII or Secret Egress Intercepted",
			Severity:     "medium",
			MitreAtlas:   "AML.T0024",
			MatchSource:  "promptwall",
			MatchRuleIDs: []string{"PW-PII"},
			Threshold:    1,
		},
	}
}

type rawEnvelope struct {
	Source   string `json:"source"`
	Decision *struct {
		RuleID string `json:"rule_id"`
	} `json:"decision"`
	Verdict *struct {
		RuleID string `json:"rule_id"`
	} `json:"verdict"`
}

type Engine struct {
	rules  []SigmaRule
	counts map[string]int
}

func NewEngine(rules []SigmaRule) *Engine {
	return &Engine{
		rules:  rules,
		counts: make(map[string]int),
	}
}

func (e *Engine) IngestLine(line string) []Alert {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}
	var env rawEnvelope
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		return nil
	}
	var ruleID string
	if env.Decision != nil {
		ruleID = env.Decision.RuleID
	} else if env.Verdict != nil {
		ruleID = env.Verdict.RuleID
	}
	if env.Source == "" || ruleID == "" {
		return nil
	}

	var alerts []Alert
	for _, r := range e.rules {
		if r.MatchSource != env.Source || !contains(r.MatchRuleIDs, ruleID) {
			continue
		}
		e.counts[r.ID]++
		if e.counts[r.ID] >= r.Threshold {
			alerts = append(alerts, Alert{
				SigmaID:       r.ID,
				Title:         r.Title,
				Severity:      r.Severity,
				MitreAtlas:    r.MitreAtlas,
				MatchedRuleID: ruleID,
				HitCount:      e.counts[r.ID],
			})
		}
	}
	return alerts
}

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
