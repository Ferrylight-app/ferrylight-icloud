//! Linux release-mode driver for tests/performance.py.
use ferrylight_icloud::read_page;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Instant;

fn main() {
    let template = std::fs::read_to_string("target/big.json").unwrap();
    let mut samples = Vec::new();
    let mut digest = Sha256::new();
    let factor = if std::env::args().nth(1).as_deref() == Some("--paired") {
        5
    } else {
        1
    };
    for i in 0..1100 * factor {
        let input = template.replace("z0000", &format!("z{i:04}"));
        let start = Instant::now();
        let output = read_page(input);
        let ns = start.elapsed().as_nanos() as u64;
        digest.update(output.as_bytes());
        if i >= 100 * factor {
            samples.push(ns)
        }
    }
    let raw = samples.clone();
    samples.sort_unstable();
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let switches = status
        .lines()
        .filter(|line| line.contains("ctxt_switches:"))
        .collect::<Vec<_>>();
    println!(
        "{}",
        json!({"peak_KiB":peak,"switches":switches,"samples":raw,"digest":format!("{:x}",digest.finalize()),"metrics":[samples[500*factor-1],samples[950*factor-1],samples[990*factor-1],factor as f64*1e12/samples.iter().sum::<u64>() as f64,peak]})
    );
}
