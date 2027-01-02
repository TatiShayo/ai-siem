package siem_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TatiShayo/ai-siem/internal/siem"
)

// buildRealisticBatch generates n deterministic JSONL audit events mixing
// benign allowed events, promptwall injection/PII/budget blocks, mcp-guard
// SSRF/path/shell/A2UI blocks, and occasional malformed lines across 50 entities.
func buildRealisticBatch(n int) []string {
	lines := make([]string, n)
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339)
		entity := fmt.Sprintf("10.0.%d.%d", (i/50)%10, i%50)
		switch i % 20 {
		case 0:
			lines[i] = fmt.Sprintf(`{"timestamp":"%s","source":"promptwall","client":"%s","event_type":"prompt_blocked","verdict":{"allowed":false,"rule_id":"PW-001"}}`, ts, entity)
		case 1:
			lines[i] = fmt.Sprintf(`{"timestamp":"%s","source":"promptwall","client":"%s","event_type":"prompt_blocked","verdict":{"allowed":false,"rule_id":"PW-002"}}`, ts, entity)
		case 2:
			lines[i] = fmt.Sprintf(`{"timestamp":"%s","source":"mcp-guard","client":"%s","event_type":"mcp_tool_call","decision":{"allowed":false,"rule_id":"MCP-008"}}`, ts, entity)
		case 3:
			lines[i] = fmt.Sprintf(`{"timestamp":"%s","source":"mcp-guard","client":"%s","event_type":"a2ui_validate","decision":{"allowed":false,"rule_id":"A2UI-006"}}`, ts, entity)
		case 4:
			lines[i] = fmt.Sprintf(`{"timestamp":"%s","source":"promptwall","client":"%s","event_type":"pii_redacted","verdict":{"allowed":true,"rule_id":"PW-PII"}}`, ts, entity)
		case 19:
			lines[i] = `{"malformed": true, "unclosed`
		default:
			lines[i] = fmt.Sprintf(`{"timestamp":"%s","source":"mcp-guard","client":"%s","event_type":"mcp_tool_call","decision":{"allowed":true,"rule_id":"MCP-OK"}}`, ts, entity)
		}
	}
	return lines
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func TestThroughputAndLatencyReport(t *testing.T) {
	const batchSize = 10000
	lines := buildRealisticBatch(batchSize)
	payload := []byte(strings.Join(lines, "\n") + "\n")

	// Measure batch Process() throughput
	engBatch := siem.NewEngine(siem.DefaultRules())
	startBatch := time.Now()
	stats, err := engBatch.Process(bytes.NewReader(payload), func(siem.Alert) {})
	elapsedBatch := time.Since(startBatch)
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}
	if stats.Events != batchSize {
		t.Fatalf("expected %d events, got %d", batchSize, stats.Events)
	}
	if stats.Alerts == 0 {
		t.Fatal("expected alerts on realistic batch, got 0")
	}
	eventsPerSec := float64(stats.Events) / elapsedBatch.Seconds()

	// Measure per-line latency percentiles using 50-event micro-batches so
	// sub-millisecond timings resolve cleanly on both Windows and Linux.
	engLat := siem.NewEngine(siem.DefaultRules())
	const chunk = 50
	latencies := make([]time.Duration, 0, batchSize/chunk)
	for i := 0; i < batchSize; i += chunk {
		s := time.Now()
		for j := i; j < i+chunk && j < batchSize; j++ {
			_ = engLat.IngestLine(lines[j])
		}
		latencies = append(latencies, time.Since(s)/chunk)
	}
	slices.Sort(latencies)
	p50 := float64(percentile(latencies, 0.50).Nanoseconds()) / 1000.0
	p95 := float64(percentile(latencies, 0.95).Nanoseconds()) / 1000.0
	p99 := float64(percentile(latencies, 0.99).Nanoseconds()) / 1000.0

	t.Logf("Go SIEM Batch: events=%d alerts=%d elapsed=%v throughput=%.0f events/sec p50=%.2fµs p95=%.2fµs p99=%.2fµs",
		stats.Events, stats.Alerts, elapsedBatch, eventsPerSec, p50, p95, p99)
	fmt.Printf("SIEM_GO_BENCH|events=%d|alerts=%d|elapsed_ms=%.2f|events_sec=%.0f|p50_us=%.2f|p95_us=%.2f|p99_us=%.2f\n",
		stats.Events, stats.Alerts, float64(elapsedBatch.Microseconds())/1000.0, eventsPerSec, p50, p95, p99)
}

func BenchmarkIngestLineAllowed(b *testing.B) {
	eng := siem.NewEngine(siem.DefaultRules())
	line := `{"timestamp":"2026-06-01T12:00:00Z","source":"mcp-guard","client":"10.0.0.1","event_type":"mcp_tool_call","decision":{"allowed":true,"rule_id":"MCP-OK"}}`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.IngestLine(line)
	}
}

func BenchmarkIngestLineAlert(b *testing.B) {
	eng := siem.NewEngine(siem.DefaultRules())
	line := `{"timestamp":"2026-06-01T12:00:00Z","source":"mcp-guard","client":"10.0.0.1","event_type":"mcp_tool_call","decision":{"allowed":false,"rule_id":"MCP-008"}}`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.IngestLine(line)
	}
}

func BenchmarkProcessBatch1000(b *testing.B) {
	payload := []byte(strings.Join(buildRealisticBatch(1000), "\n") + "\n")
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng := siem.NewEngine(siem.DefaultRules())
		if _, err := eng.Process(bytes.NewReader(payload), func(siem.Alert) {}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkProcessBatch10000(b *testing.B) {
	payload := []byte(strings.Join(buildRealisticBatch(10000), "\n") + "\n")
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng := siem.NewEngine(siem.DefaultRules())
		if _, err := eng.Process(bytes.NewReader(payload), func(siem.Alert) {}); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzIngestLine(f *testing.F) {
	seeds := []string{
		`{"timestamp":"2026-06-01T12:00:00Z","source":"promptwall","client":"10.0.0.1","verdict":{"rule_id":"PW-001"}}`,
		`{"timestamp":"2026-06-01T12:00:00Z","source":"mcp-guard","client":"10.0.0.2","decision":{"rule_id":"MCP-008"}}`,
		`{"source":"mcp-guard","decision":{"rule_id":"A2UI-006"}}`,
		`not json`,
		`{}`,
		``,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	eng := siem.NewEngine(siem.DefaultRules())
	f.Fuzz(func(t *testing.T, line string) {
		alerts := eng.IngestLine(line)
		for _, a := range alerts {
			if a.SigmaID == "" || a.HitCount < 1 {
				t.Fatalf("invalid alert emitted: %+v", a)
			}
		}
	})
}
