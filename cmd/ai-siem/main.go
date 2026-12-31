// Command ai-siem turns AI security audit logs into alerts.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/TatiShayo/ai-siem/internal/siem"
)

func main() {
	inputPath := flag.String("input", "", "JSONL audit log file path (defaults to stdin)")
	flag.Parse()

	var r io.Reader = os.Stdin
	if *inputPath != "" {
		f, err := os.Open(*inputPath)
		if err != nil {
			log.Fatalf("open input: %v", err)
		}
		defer f.Close()
		r = f
	}

	stats, err := siem.NewEngine(siem.DefaultRules()).Process(r, func(a siem.Alert) {
		b, _ := json.Marshal(a)
		fmt.Println(string(b))
	})
	if err != nil {
		log.Fatalf("read error: %v", err)
	}
	fmt.Fprintf(os.Stderr, "ai-siem processed %d events -> %d Sigma alerts fired.\n", stats.Events, stats.Alerts)
}
