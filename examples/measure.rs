//! Linux release-mode driver for tests/performance.py.
use ferrylight_icloud::read_page;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Instant;

// Both revisions compile this driver. The baseline predates the libc dependency.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn counters() -> [u64; 4] {
    #[repr(C)]
    #[derive(Default)]
    struct Usage {
        times: [i64; 4],
        data: [i64; 14],
    }
    extern "C" {
        fn getrusage(who: i32, usage: *mut Usage) -> i32;
        fn clock_gettime(id: i32, stamp: *mut [i64; 2]) -> i32;
    }
    let mut time = [0; 2];
    let mut usage = Usage::default();
    // SAFETY: Linux x86_64 ABI, writable aligned rusage and timespec of the exact size.
    unsafe {
        assert_eq!(getrusage(1, &mut usage), 0);
        assert_eq!(clock_gettime(3, &mut time), 0);
    }
    [
        (time[0] * 1_000_000_000 + time[1]) as u64,
        usage.data[13] as u64,
        usage.data[4] as u64,
        usage.data[5] as u64,
    ]
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn counters() -> [u64; 4] {
    panic!("Linux x86_64 only")
}

fn main() {
    let mode = std::env::args().nth(1);
    let diagnostic = matches!(mode.as_deref(), Some("--trace" | "--paired-trace"));
    let mut trace = Vec::<[u64; 4]>::new();
    let template = std::fs::read_to_string("target/big.json").unwrap();
    let mut samples = Vec::new();
    let mut digest = Sha256::new();
    let factor = if matches!(mode.as_deref(), Some("--paired" | "--paired-trace")) {
        5
    } else {
        1
    };
    if diagnostic {
        // Avoid growing the trace allocation in the middle of a measured run.
        // Fault in the diagnostic buffer before warmup. Keep the primary
        // samples vector and all primary timer boundaries unchanged.
        trace.resize(1000 * factor, [1; 4]);
        std::hint::black_box(&trace);
    }
    for i in 0..1100 * factor {
        let input = template.replace("z0000", &format!("z{i:04}"));
        let before = diagnostic.then(counters);
        let start = Instant::now();
        let output = read_page(input);
        let ns = start.elapsed().as_nanos() as u64;
        if let Some(before) = before {
            let after = counters();
            if i >= 100 * factor {
                trace[i - 100 * factor] = std::array::from_fn(|j| after[j] - before[j]);
            }
        }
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
        json!({"trace":trace,"peak_KiB":peak,"switches":switches,"samples":raw,"digest":digest.finalize().iter().map(|b|format!("{b:02x}")).collect::<String>(),"metrics":[samples[500*factor-1],samples[950*factor-1],samples[990*factor-1],factor as f64*1e12/samples.iter().sum::<u64>() as f64,peak]})
    );
}
