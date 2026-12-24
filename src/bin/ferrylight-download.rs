//! Linux launcher for the packaged downloader. No source tree or temporary scripts.
#[cfg(target_os = "linux")]
fn main() {
    use std::{env, os::unix::process::CommandExt, process::Command};

    let exe = env::current_exe().expect("Cannot resolve installation");
    let bin = exe.parent().expect("Missing installation directory");
    let args: Vec<_> = env::args_os().skip(1).collect();
    if std::env::args_os().skip(1).eq(["--package-id"]) {
        println!(
            "{} {}",
            concat!("fl-role-v1-", env!("CARGO_BIN_NAME")),
            option_env!("FL_PACKAGE_ID").unwrap_or("unbound")
        );
        return;
    }
    if args.is_empty() || (args.len() == 1 && (args[0] == "--help" || args[0] == "-h")) {
        println!("ferrylight-download gateway|cloud|direct|sync|automation|retention|mirror [OPTIONS]\nUse gateway, cloud, direct or sync with a provisioned session. Automation and retention are fixture tools. Mirror uses local data. Backend help describes the compatibility target.");
        return;
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("ferrylight-icloud {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Some(package) = option_env!("FL_PACKAGE_ID") {
        // Validate the installed set before starting an interpreter or helper.
        // CI separately anchors the hashes. A marker alone is not a signature.
        for role in ["cloud", "fetch"] {
            let path = bin.join(format!("ferrylight-{role}"));
            let tag = format!("fl-role-v1-ferrylight-{role}");
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= 128 << 20)
                || !std::fs::read(path).is_ok_and(|bytes| {
                    let contains = |needle: &str| {
                        bytes
                            .windows(needle.len())
                            .any(|part| part == needle.as_bytes())
                    };
                    bytes.starts_with(b"\x7fELF")
                        && !package.is_empty()
                        && contains(package)
                        && contains(&tag)
                })
            {
                eprintln!("Inconsistent Ferrylight installation");
                std::process::exit(2);
            }
        }
    }
    // Only compile-time constants enter Python source. User input stays in argv/stdin.
    let scripts = serde_json::json!({
        "automation":include_str!("../../clients/automation.py"),
        "mirror":include_str!("../../clients/mirror.py"),
        "retention":include_str!("../../clients/retention.py")
    });
    let config = serde_json::to_string(include_str!("../../clients/options.json")).unwrap();
    let code = format!(
        "BUNDLED={scripts}\nOPTIONS={config}\nVERSION='{}'\n{}",
        env!("CARGO_PKG_VERSION"),
        include_str!("../../clients/downloader.py")
    );
    let _ = Command::new("/usr/bin/python3")
        .args(["-I", "-S", "-B", "-c", &code])
        .arg(bin)
        .args(args)
        .exec();
    eprintln!("Cannot start system Python");
    std::process::exit(1)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux required");
    std::process::exit(1)
}
