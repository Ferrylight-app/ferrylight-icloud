//! Identical driver built twice against separate locked Rust revisions.
use std::ffi::c_void;
use std::time::Instant;

#[cfg_attr(baseline, export_name = "Java_org_ferrylight_lab_offline_Check_baseNs")]
#[cfg_attr(not(baseline), export_name = "Java_org_ferrylight_lab_offline_Check_candidateNs")]
pub extern "system" fn sample(_: *mut c_void, _: *mut c_void) -> i64 {
    std::panic::catch_unwind(|| {
        let input = include_str!("input.json").trim_end().to_owned();
        let start = Instant::now();
        let output = ferrylight_icloud::read_page(std::hint::black_box(input));
        let elapsed = start.elapsed().as_nanos() as i64;
        if output != include_str!("expected.json").trim_end() {
            return -1;
        }
        elapsed
    })
    .unwrap_or(-1)
}

#[test]
fn golden() {
    assert!(sample(std::ptr::null_mut(), std::ptr::null_mut()) > 0);
}
