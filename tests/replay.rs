use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

const DATA: &str = include_str!("../fixtures/library.json");
fn run(args: &[&str], data: &str) -> Result<Value, String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ferrylight-replay"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(data.as_bytes());
    let result = child.wait_with_output().unwrap();
    if result.status.success() {
        Ok(serde_json::from_slice(&result.stdout).unwrap())
    } else {
        assert!(result.stdout.is_empty());
        Err(String::from_utf8(result.stderr).unwrap().trim().to_owned())
    }
}
#[test]
fn cli_list_read_verify_and_reject() {
    assert_eq!(
        run(&["--list-libraries"], DATA).unwrap(),
        json!(["PrimarySync", "SharedSync-test"])
    );
    assert_eq!(run(&[], DATA), Err("Indexing".into()));
    let base = ["--library", "SharedSync-test"];
    assert_eq!(run(&base, DATA).unwrap(), json!(["a"]));
    let args = [
        "--library",
        "SharedSync-test",
        "--id",
        "a",
        "--size",
        "original",
    ];
    assert_eq!(run(&args, DATA).unwrap(), json!({"verified":3}));
    assert_eq!(
        run(&args, &DATA.replace("\"bc\"", "\"xx\"")),
        Err("Integrity".into())
    );
    assert_eq!(run(&["--directory", "."], DATA), Err("Invalid".into()));
    assert_eq!(
        run(&["--username", "SENTINEL"], DATA),
        Err("Invalid".into())
    );
    assert_eq!(run(&args, "SENTINEL"), Err("Invalid".into()));
    assert_eq!(run(&["--library", "other"], DATA), Err("Missing".into()));
}
