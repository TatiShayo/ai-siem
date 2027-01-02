package siem_test

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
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

func TestSharedFixtureMatchesRustEngine(t *testing.T) {
	want, err := os.ReadFile("../../testdata/expected_alerts.txt")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("../../testdata/events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got strings.Builder
	if _, err := siem.NewEngine(siem.DefaultRules()).Process(f, func(a siem.Alert) {
		fmt.Fprintf(&got, "%s|%d|%s\n", a.SigmaID, a.HitCount, a.Entity)
	}); err != nil {
		t.Fatal(err)
	}
	wantStr := strings.ReplaceAll(string(want), "\r\n", "\n")
	if got.String() != wantStr {
		t.Fatalf("got:\n%s\nwant:\n%s", got.String(), wantStr)
	}
}

func TestBadLinesDoNotStopDetection(t *testing.T) {
	event := `{"source":"mcp-guard","decision":{"rule_id":"MCP-003"}}`
	input := strings.Repeat("A", siem.MaxLine*2) + "\n\xff\xfe\n" + event
	var ids []string
	stats, err := siem.NewEngine(siem.DefaultRules()).Process(strings.NewReader(input), func(a siem.Alert) {
		ids = append(ids, a.SigmaID)
	})
	if err != nil || stats.Events != 3 || strings.Join(ids, ",") != "AI-SIGMA-000,AI-SIGMA-002" {
		t.Fatalf("err=%v stats=%+v ids=%v", err, stats, ids)
	}
}

func TestRulesMatchYAML(t *testing.T) {
	data, err := os.ReadFile("../../rules/ai_sigma_rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range siem.DefaultRules() {
		got = append(got, fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%d", r.ID, r.Title, r.Severity, r.MitreAtlas,
			r.MatchSource, strings.Join(r.MatchRuleIDs, ", "), r.Threshold, r.WindowSecs))
	}
	var want []string
	keys := []string{"- id", "title", "level", "mitre_atlas", "product", "rule_id", "threshold", "window_seconds"}
	var fields []string
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if ok && slices.Contains(keys, k) {
			fields = append(fields, strings.Trim(v, "[]"))
		}
		if len(fields) == len(keys) {
			want = append(want, strings.Join(fields, "|"))
			fields = nil
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("code and YAML differ:\n%v\n%v", got, want)
	}
}

func TestCoversQuarantineAndA2UIDoSAndEntityJSONParity(t *testing.T) {
	eng := siem.NewEngine(siem.DefaultRules())
	quarantine := `{"source":"mcp-guard","decision":{"allowed":false,"rule_id":"MCP-002"}}`
	dos := `{"source":"mcp-guard","decision":{"allowed":false,"rule_id":"A2UI-004"}}`
	if alerts := eng.IngestLine(quarantine); len(alerts) != 1 || alerts[0].SigmaID != "AI-SIGMA-010" {
		t.Fatalf("expected AI-SIGMA-010 for MCP-002, got %+v", alerts)
	}
	if alerts := eng.IngestLine(dos); len(alerts) != 1 || alerts[0].SigmaID != "AI-SIGMA-010" {
		t.Fatalf("expected AI-SIGMA-010 for A2UI-004, got %+v", alerts)
	}
	// Go JSON must emit "entity":"" even when empty, matching Rust Alert::to_json.
	b, err := json.Marshal(siem.Oversized)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"entity":""`) {
		t.Fatalf("expected empty entity field in JSON for Rust parity, got %s", b)
	}
}
