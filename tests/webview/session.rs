//! Test-only JNI adapter. Only integers cross this interface.
#[no_mangle]
pub extern "system" fn Java_test_projection_SessionProbe_mustClear(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    expiry: i64,
    now: i64,
    status: i32,
) -> u8 {
    u8::from(
        expiry < 0
            || now < 0
            || ferrylight_icloud::session::must_clear(expiry as u64, now as u64, status as u64),
    )
}
