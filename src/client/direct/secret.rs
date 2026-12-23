//! Linux Secret Service by libsecret's synchronous API. No command fallback.
use super::{Failure, Host, Result};
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::{
    linux::net::SocketAddrExt,
    unix::net::{SocketAddr, UnixListener},
};
use std::ptr::null_mut;
type Ptr = *mut c_void;
type Str = *const c_char;
type Schema = unsafe extern "C" fn(Str, c_int, ...) -> Ptr;
type Lookup = unsafe extern "C" fn(Ptr, Ptr, *mut Ptr, ...) -> *mut c_char;
type Save = unsafe extern "C" fn(Ptr, Str, Str, Str, Ptr, *mut Ptr, ...) -> c_int;
type Clear = unsafe extern "C" fn(Ptr, Ptr, *mut Ptr, ...) -> c_int;
type Release = unsafe extern "C" fn(Ptr);

pub struct SecretService {
    _lease: UnixListener,
    scope: CString,
    profile: CString,
    handle: Ptr,
    schema: Ptr,
    lookup: Lookup,
    save: Save,
    clear: Clear,
    free: Release,
    unref: Release,
    free_err: Release,
}
impl SecretService {
    pub fn open(scope: &str, profile: &str) -> Result<Self> {
        let key = format!(
            "fl-direct-{}",
            crate::hex(&Sha256::digest(format!("{scope}:{profile}")))
        );
        let addr = SocketAddr::from_abstract_name(key).map_err(|_| Failure)?;
        let lease = UnixListener::bind_addr(&addr).map_err(|_| Failure)?;
        let scope = CString::new(scope).map_err(|_| Failure)?;
        let profile = CString::new(profile).map_err(|_| Failure)?;
        // SAFETY: pinned libsecret-1 ABI. Check every symbol before use, retain
        // the handle for the process lifetime (GLib registers global types).
        unsafe {
            let handle = libc::dlopen(
                c"libsecret-1.so.0".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL | libc::RTLD_NODELETE,
            );
            if handle.is_null() {
                return Err(Failure);
            }
            macro_rules! sym {
                ($name:expr,$ty:ty) => {{
                    let p = libc::dlsym(handle, $name.as_ptr());
                    if p.is_null() {
                        libc::dlclose(handle);
                        return Err(Failure);
                    }
                    std::mem::transmute::<Ptr, $ty>(p)
                }};
            }
            let new = sym!(c"secret_schema_new", Schema);
            let lookup = sym!(c"secret_password_lookup_sync", Lookup);
            let save = sym!(c"secret_password_store_sync", Save);
            let clear = sym!(c"secret_password_clear_sync", Clear);
            let free = sym!(c"secret_password_free", Release);
            let unref = sym!(c"secret_schema_unref", Release);
            let free_err = sym!(c"g_error_free", Release);
            let schema = new(
                c"org.freedesktop.Secret.Generic".as_ptr(),
                1,
                c"application".as_ptr(),
                0i32,
                c"scope".as_ptr(),
                0i32,
                c"profile".as_ptr(),
                0i32,
                std::ptr::null::<c_char>(),
            );
            if schema.is_null() {
                libc::dlclose(handle);
                return Err(Failure);
            }
            Ok(Self {
                _lease: lease,
                scope,
                profile,
                handle,
                schema,
                lookup,
                save,
                clear,
                free,
                unref,
                free_err,
            })
        }
    }

    fn call(&self, op: Option<&str>) -> Result<Option<String>> {
        if let Ok(bus) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            if let Some(path) = bus.strip_prefix("unix:path=") {
                if !std::path::Path::new(path.split(',').next().ok_or(Failure)?).exists() {
                    return Err(Failure);
                }
            }
        }
        let mut err: Ptr = null_mut();
        macro_rules! invoke {($f:expr,$($arg:expr),*)=>{($f)(self.schema,$($arg,)*null_mut(),&mut err,c"application".as_ptr(),c"ferrylight-direct".as_ptr(),c"scope".as_ptr(),self.scope.as_ptr(),c"profile".as_ptr(),self.profile.as_ptr(),std::ptr::null::<c_char>())}}
        // SAFETY: schema and C strings live across synchronous calls. All
        // variadic arguments match declared string attributes and end in NULL.
        unsafe {
            let mut answer = None;
            let ok = match op {
                None => {
                    let p = invoke!(self.lookup,);
                    if !p.is_null() {
                        let text = CStr::from_ptr(p).to_str().map(str::to_owned);
                        (self.free)(p.cast());
                        answer = Some(text.map_err(|_| Failure)?);
                    }
                    true
                }
                Some("") => invoke!(self.clear,) != 0,
                Some(raw) => {
                    let data = CString::new(raw).map_err(|_| Failure)?;
                    invoke!(
                        self.save,
                        std::ptr::null(),
                        c"Ferrylight direct session".as_ptr(),
                        data.as_ptr()
                    ) != 0
                }
            };
            if !err.is_null() {
                (self.free_err)(err);
                return Err(Failure);
            }
            if !ok {
                return Err(Failure);
            }
            Ok(answer)
        }
    }
}
impl Drop for SecretService {
    fn drop(&mut self) {
        // SAFETY: one reference acquired in open, released once.
        unsafe {
            (self.unref)(self.schema);
            libc::dlclose(self.handle);
        }
    }
}
impl Host for SecretService {
    fn load(&self) -> Result<Option<String>> {
        self.call(None)
    }
    fn store(&self, data: &str) -> Result<()> {
        self.call(Some(data)).map(|_| ())
    }
    fn clear(&self) -> Result<()> {
        self.call(Some("")).map(|_| ())
    }
}
