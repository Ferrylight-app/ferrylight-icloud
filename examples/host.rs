//! Minimal Linux host reading a pre-provisioned Secret Service profile.
use ferrylight_icloud::client::{cloud::Cloud, Cancellation};
use std::path::PathBuf;

fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (profile, ca) = match args.as_slice() {
        [name] => (name, None),
        [name, flag, path] if flag == "--test-ca" => (name, Some(PathBuf::from(path))),
        _ => return Err("Expected profile [--test-ca PATH]"),
    };
    let mut client =
        Cloud::from_vault(profile, ca, Cancellation::default()).map_err(|_| "Vault unavailable")?;
    let zones = client.libraries().map_err(|_| "Cannot read libraries")?;
    for zone in &zones {
        let photo_count = client
            .snapshot(zone, false)
            .map_err(|_| "Cannot read snapshot")?
            .items()
            .filter(|a| !a.deleted && !a.hidden)
            .count();
        println!("{} {photo_count}", zone.name());
    }
    Ok(())
}
