//! Single-threaded LLVM edge feedback for a bounded, reproducible parser corpus.
use ferrylight_icloud::{library::Catalog, read_page};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static EDGES: AtomicUsize = AtomicUsize::new(0);

/// # Safety
/// LLVM supplies a contiguous writable range of u32 guards during startup.
#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard_init(mut start: *mut u32, end: *mut u32) {
    while start != end {
        *start = 1;
        start = start.add(1);
    }
}

/// # Safety
/// Each guard belongs to the range above. This executable has a single thread.
#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    if *guard != 0 {
        *guard = 0;
        EDGES.fetch_add(1, Relaxed);
    }
}

fn exercise(s: &str) {
    let out = read_page(s.to_string());
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert!(parsed["items"].is_array() ^ parsed["error"].is_string());
    if let Ok(pages) = serde_json::from_str::<Vec<Value>>(s) {
        let mut c = Catalog::new("one", "SharedSync-test").unwrap();
        if c.refresh("one", &pages, || false).is_err() {
            assert_eq!(c.token(), None);
            assert_eq!(c.ids().count(), 0);
        } else {
            for id in c.ids() {
                let _ = c.sidecar(id, "xmp");
                let _ = c.sidecar(id, "exif");
                let _ = c.resource(id, "original");
            }
        }
    }
}

fn main() {
    let seed: Value = serde_json::from_str(include_str!("../fixtures/library.json")).unwrap();
    let pages: Value = serde_json::from_str(include_str!("../fixtures/pages.json")).unwrap();
    let mut corpus = vec![seed["libraries"][1]["pages"].to_string()];
    for p in pages.as_array().unwrap() {
        corpus.push(p["input"].to_string());
    }
    for s in &corpus {
        exercise(s);
    }
    let initial = EDGES.load(Relaxed);
    assert!(initial > 0);
    let mut state = 0x7401_u64;
    let mut next = |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize % limit
    };
    for _ in 0..1_000_000 {
        let mut sample = corpus[next(corpus.len())].as_bytes().to_vec();
        for _ in 0..1 + next(4) {
            if sample.is_empty() {
                break;
            }
            let i = next(sample.len());
            match next(4) {
                0 => sample[i] ^= 1 << next(8),
                1 => sample[i] = b"\x00{}[]:\",0123456789"[next(18)],
                2 => {
                    sample.remove(i);
                }
                _ => sample.insert(i, next(256) as u8),
            }
        }
        let text = String::from_utf8_lossy(&sample);
        let before = EDGES.load(Relaxed);
        exercise(&text);
        if EDGES.load(Relaxed) > before && corpus.len() < 4096 && text.len() <= 4096 {
            corpus.push(text.into_owned())
        }
    }
    assert!(EDGES.load(Relaxed) > initial);
    println!(
        "edges={} seeds={} initial={}",
        EDGES.load(Relaxed),
        corpus.len(),
        initial
    );
    println!("PASS 1000000 edge-guided page and transaction mutations");
}
