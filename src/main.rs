use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader};

use ai_siem::{default_rules, SiemEngine};

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut engine = SiemEngine::new(default_rules());
    let mut total_events = 0usize;
    let mut total_alerts = 0usize;

    let reader: Box<dyn BufRead> = if args.len() >= 3 && args[1] == "--input" {
        let f = File::open(&args[2]).expect("failed to open audit log file");
        Box::new(BufReader::new(f))
    } else {
        Box::new(BufReader::new(io::stdin()))
    };

    for line in reader.lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        total_events += 1;
        for alert in engine.ingest_line(&line) {
            total_alerts += 1;
            println!(
                "{{\"sigma_id\":\"{}\",\"severity\":\"{}\",\"mitre_atlas\":\"{}\",\"matched_rule_id\":\"{}\",\"hit_count\":{},\"title\":\"{}\"}}",
                alert.sigma_id,
                alert.severity,
                alert.mitre_atlas,
                alert.matched_rule_id,
                alert.hit_count,
                alert.title
            );
        }
    }

    eprintln!("ai-siem processed {} events -> {} alerts fired.", total_events, total_alerts);
}
