package siem_test

import (
	"testing"

	"github.com/TatiShayo/ai-siem/internal/siem"
)

func TestFiresOnRepeatedPromptInjection(t *testing.T) {
	eng := siem.NewEngine(siem.DefaultRules())
	ev1 := `{"source":"promptwall","event_type":"prompt_blocked","verdict":{"allowed":false,"rule_id":"PW-001"}}`
	ev2 := `{"source":"promptwall","event_type":"prompt_blocked","verdict":{"allowed":false,"rule_id":"PW-002"}}`

	if alerts := eng.IngestLine(ev1); len(alerts) != 0 {
		t.Fatalf("expected 0 alerts on first hit (threshold 2), got %+v", alerts)
	}
	alerts := eng.IngestLine(ev2)
	if len(alerts) != 1 || alerts[0].SigmaID != "AI-SIGMA-001" || alerts[0].HitCount != 2 {
		t.Fatalf("expected AI-SIGMA-001 hit_count=2, got %+v", alerts)
	}
}

func TestFiresImmediatelyOnMCPRugPullAndA2UIXSS(t *testing.T) {
	eng := siem.NewEngine(siem.DefaultRules())
	rugPull := `{"source":"mcp-guard","event_type":"mcp_tool_verify","decision":{"allowed":false,"rule_id":"MCP-003"}}`
	a2uiXSS := `{"source":"mcp-guard","event_type":"a2ui_validate","decision":{"allowed":false,"rule_id":"A2UI-006"}}`

	if alerts := eng.IngestLine(rugPull); len(alerts) != 1 || alerts[0].SigmaID != "AI-SIGMA-002" {
		t.Fatalf("expected AI-SIGMA-002, got %+v", alerts)
	}
	if alerts := eng.IngestLine(a2uiXSS); len(alerts) != 1 || alerts[0].SigmaID != "AI-SIGMA-004" {
		t.Fatalf("expected AI-SIGMA-004, got %+v", alerts)
	}
}

func TestIgnoresAllowedEvents(t *testing.T) {
	eng := siem.NewEngine(siem.DefaultRules())
	ok := `{"source":"mcp-guard","event_type":"mcp_tool_call","decision":{"allowed":true,"rule_id":"MCP-OK"}}`
	if alerts := eng.IngestLine(ok); len(alerts) != 0 {
		t.Fatalf("expected 0 alerts on MCP-OK, got %+v", alerts)
	}
}
