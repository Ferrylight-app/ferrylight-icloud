//! Standalone probe. Session requests are confined to loopback with a test root.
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
    fn load_session(&self) -> String;
    fn save_session(&self, data: String) -> bool;
    fn clear_session(&self) -> bool;
    fn deliver(&self, data: String) -> bool;
}
struct Store(Box<dyn Vault>);
impl Host for Store {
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
pub fn direct_session(
    port: u16,
    ca: String,
    profile: String,
    args: Vec<String>,
    answers: Vec<String>,
    vault: Box<dyn Vault>,
) -> u8 {
    if !matches!(
        args.first().map(String::as_str),
        Some("login" | "restore" | "account" | "delta" | "local-logout")
    ) {
        return 1;
    }
    let store = Store(vault);
    let Ok(session) = Direct::new(&store, &profile, Some((port, ca.as_bytes()))) else {
        return 1;
    };
    let mut answers = answers.into_iter();
    session.execute(&args, &mut |_| answers.next(), &mut |data| {
        store.0.deliver(data.to_owned())
    })
}
