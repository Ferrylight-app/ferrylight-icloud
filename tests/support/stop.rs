//! Linux CI only. Loaded solely in the disposable policy command tree.
#![no_std]
use core::ffi::{c_char, c_int, c_uint, c_void, CStr};
use core::sync::atomic::{AtomicU8, Ordering};

#[panic_handler]
fn abort(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: terminate only this disposable test process.
    unsafe { _exit(125) }
}

extern "C" {
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn getenv(key: *const c_char) -> *const c_char;
    fn raise(signal: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

type Rename = unsafe extern "C" fn(c_int, *const c_char, c_int, *const c_char, c_uint) -> c_int;
static MOVES: AtomicU8 = AtomicU8::new(0);

/// # Safety
/// Same directory descriptors and live C strings as glibc renameat2.
#[no_mangle]
pub unsafe extern "C" fn renameat2(
    a: c_int,
    src: *const c_char,
    b: c_int,
    dst: *const c_char,
    flags: c_uint,
) -> c_int {
    // SAFETY: RTLD_NEXT resolves the original libc ABI. Inspect names only
    // after a successful syscall, before control returns to the client.
    unsafe {
        let next = dlsym((-1isize) as *mut c_void, c"renameat2".as_ptr());
        if next.is_null() {
            _exit(125);
        }
        let call: Rename = core::mem::transmute(next);
        let rc = call(a, src, b, dst, flags);
        if rc == 0 && a == b && flags == 1 {
            let from = CStr::from_ptr(src).to_bytes().starts_with(b".hold-");
            let to = CStr::from_ptr(dst).to_bytes().starts_with(b".hold-");
            let stop = getenv(c"FL_STOP_MOVE".as_ptr());
            if from != to && !stop.is_null() {
                let step = MOVES.fetch_add(1, Ordering::Relaxed) + 1;
                if CStr::from_ptr(stop).to_bytes() == [b'0' + step] {
                    raise(9);
                    _exit(125);
                }
            }
        }
        rc
    }
}

/// # Safety
/// Same nul-terminated basename and ABI as libc unlink. Only used on
/// isolated synthetic .hold- files by the Linux package tests.
#[no_mangle]
pub unsafe extern "C" fn unlink(src: *const c_char) -> c_int {
    unsafe {
        let next = dlsym((-1isize) as *mut c_void, c"unlink".as_ptr());
        if next.is_null() {
            _exit(125);
        }
        let call: unsafe extern "C" fn(*const c_char) -> c_int = core::mem::transmute(next);
        let mode = getenv(c"FL_STOP_UNLINK".as_ptr());
        if mode.is_null() || !CStr::from_ptr(src).to_bytes().starts_with(b".hold-") {
            return call(src);
        }
        let step = b'1' + MOVES.fetch_add(1, Ordering::Relaxed);
        let when = CStr::from_ptr(mode).to_bytes();
        if when == [b'b', step] {
            _exit(247);
        }
        if when == [b'c', step] {
            raise(2);
            _exit(130);
        }
        let rc = call(src);
        if rc == 0 && when == [b'a', step] {
            _exit(247);
        }
        rc
    }
}
