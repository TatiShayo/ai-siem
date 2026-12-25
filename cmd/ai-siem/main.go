package main

import (
	"bufio"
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

	eng := siem.NewEngine(siem.DefaultRules())
	scanner := bufio.NewScanner(r)
	events, alertsCount := 0, 0

	for scanner.Scan() {
		line := scanner.Text()
		if len(line) == 0 {
			continue
		}
		events++
		for _, alert := range eng.IngestLine(line) {
			alertsCount++
			b, _ := json.Marshal(alert)
			fmt.Println(string(b))
		}
	}
	if err := scanner.Err(); err != nil {
		log.Fatalf("scan error: %v", err)
	}
	fmt.Fprintf(os.Stderr, "ai-siem processed %d events -> %d Sigma alerts fired.\n", events, alertsCount)
}
