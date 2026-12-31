use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::process::ExitCode;

use ai_siem::{default_rules, SiemEngine};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let reader: Box<dyn BufRead> = match args.as_slice() {
        [] => Box::new(BufReader::new(io::stdin())),
        [flag, path] if flag == "--input" => match File::open(path) {
            Ok(f) => Box::new(BufReader::new(f)),
            Err(e) => {
                eprintln!("open input: {e}");
                return ExitCode::FAILURE;
            }
        },
        _ => {
            eprintln!("usage: ai-siem [--input FILE]");
            return ExitCode::from(2);
        }
    };

    let mut out = io::stdout().lock();
    let result = SiemEngine::new(default_rules()).process(reader, |alert| {
        let _ = writeln!(out, "{}", alert.to_json());
    });
    match result {
        Ok(stats) => {
            eprintln!("ai-siem processed {} events -> {} alerts fired.", stats.events, stats.alerts);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("read error: {e}");
            ExitCode::FAILURE
        }
    }
}
