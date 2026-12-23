//! Android library and JVM comparison bindings. Test roots are compile-time fixtures only.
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
    if !matches!(
        args.first().map(String::as_str),
        Some(
            "login"
                | "restore"
                | "renew"
                | "original"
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
    let store = Store(vault);
    #[cfg(feature = "peer")]
    static FERRY_PEER_BUILD: &[u8] = include_bytes!(env!("FERRY_TEST_ROOT"));
    #[cfg(feature = "peer")]
    let endpoint = Some((
        env!("FERRY_TEST_PORT").parse::<u16>().expect("test port"),
        FERRY_PEER_BUILD,
    ));
    #[cfg(not(feature = "peer"))]
    let endpoint = None;
    let Ok(session) = Direct::new(&store, &profile, endpoint) else {
        return 1;
    };
    session.execute(
        &args,
        &mut |label| store.0.answer(label.to_owned()),
        &mut |data| store.0.deliver(data.to_owned()),
    )
}
