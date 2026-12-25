//! Android library and JVM comparison bindings. The normal entry point always uses system-independent public trust roots.
uniffi::setup_scaffolding!();

#[uniffi::export]
pub fn project(input: String) -> String {
    ferrylight_icloud::read_page(input)
}

#[uniffi::export]
pub fn echo(input: String) -> String {
    input
}

#[uniffi::export]
pub fn ping() -> u32 {
    1
}

use ferrylight_icloud::client::direct::Result as StoreResult;
use ferrylight_icloud::client::direct::{Direct, Failure, Host};

#[uniffi::export(callback_interface)]
pub trait Vault: Send + Sync {
    fn realm(&self) -> String;
    fn upload_root(&self) -> String;
    fn receive_media(&self, bytes: Vec<u8>) -> bool;
    fn answer(&self, label: String) -> Option<String>;
    fn interrupted(&self) -> bool;
    fn load_session(&self) -> String;
    fn save_session(&self, data: String) -> bool;
    fn clear_session(&self) -> bool;
    fn deliver(&self, data: String) -> bool;
}
struct Store(Box<dyn Vault>);
impl Host for Store {
    fn upload_root(&self) -> Option<std::path::PathBuf> {
        Some(self.0.upload_root().into())
    }
    fn receive_media(&self, bytes: Vec<u8>) -> bool {
        self.0.receive_media(bytes)
    }
    fn cancelled(&self) -> bool {
        self.0.interrupted()
    }
    fn load(&self) -> StoreResult<Option<String>> {
        match self.0.load_session() {
            s if s.is_empty() => Ok(None),
            s if s.starts_with('{') => Ok(Some(s)),
            _ => Err(Failure),
        }
    }
    fn store(&self, data: &str) -> StoreResult<()> {
        self.0
            .save_session(data.to_owned())
            .then_some(())
            .ok_or(Failure)
    }
    fn clear(&self) -> StoreResult<()> {
        self.0.clear_session().then_some(()).ok_or(Failure)
    }
}
#[uniffi::export]
pub fn direct_session(profile: String, args: Vec<String>, vault: Box<dyn Vault>) -> u8 {
    execute(profile, args, vault, None)
}

/// This distinct realm cannot ask for arbitrary credentials or reuse a public session.
#[uniffi::export]
pub fn isolated_session(
    profile: String,
    args: Vec<String>,
    vault: Box<dyn Vault>,
    port: u16,
    certificate: Vec<u8>,
) -> u8 {
    if profile.len() != 32 || !profile.bytes().all(|c| c.is_ascii_hexdigit()) {
        return 1;
    }
    execute(profile, args, vault, Some((port, &certificate)))
}

fn execute(
    profile: String,
    args: Vec<String>,
    vault: Box<dyn Vault>,
    endpoint: Option<(u16, &[u8])>,
) -> u8 {
    if !matches!(
        args.first().map(String::as_str),
        Some(
            "login"
                | "restore"
                | "renew"
                | "original"
                | "upload"
                | "account"
                | "delta"
                | "catalog"
                | "create-folder"
                | "create-album"
                | "add-member"
                | "relogin"
                | "catalog-changes"
                | "smart"
                | "face"
                | "local-logout"
                | "favorite"
                | "plan-restore"
                | "restore-asset"
                | "plan-hide"
                | "hide-asset"
                | "plan-unhide"
                | "unhide-asset"
                | "plan-trash"
                | "trash-asset"
                | "rename-album"
        )
    ) {
        return 1;
    }
    // Reject a misrouted host callback before reading storage, credentials,
    // paths or media. Direct additionally binds each saved session to this scope.
    let scope = ferrylight_icloud::client::direct::scope(endpoint);
    if vault.realm() != format!("{scope}:{profile}") {
        return 1;
    }
    let store = Store(vault);
    let Ok(session) = Direct::new(&store, &profile, endpoint) else {
        return 1;
    };
    session.execute(
        &args,
        &mut |label| {
            let input = store.0.answer(label.to_owned())?;
            if endpoint.is_some() {
                let allowed = match label {
                    "Apple ID" => format!("{profile}@example.invalid"),
                    "Password" => format!("fixture-{profile}"),
                    "Verification code" => "123456".to_owned(),
                    _ => return None,
                };
                if input != allowed {
                    return None;
                }
            }
            Some(input)
        },
        &mut |data| store.0.deliver(data.to_owned()),
    )
}
