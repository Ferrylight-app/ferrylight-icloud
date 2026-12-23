//! Test-only binding. No account, storage or network surface.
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
