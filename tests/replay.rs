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

#[test]
fn album_selection_filters_and_removals() {
    let mut manifest: Value = serde_json::from_str(DATA).unwrap();
    let pages = &mut manifest["libraries"][1]["pages"];
    pages[0]["albums"] = json!([{"id":"trip","name":"Trip","kind":"album","members":["b","a"]}]);
    pages.as_array_mut().unwrap().pop();
    let data = manifest.to_string();
    let query = ["--library", "SharedSync-test", "--album", "trip"];
    assert_eq!(run(&query, &data).unwrap(), json!(["b", "a"]));
    let filtered = [
        "--library",
        "SharedSync-test",
        "--album",
        "trip",
        "--skip-videos",
    ];
    assert_eq!(run(&filtered, &data).unwrap(), json!(["a"]));
    assert_eq!(
        run(&["--library", "SharedSync-test", "--skip-photos"], &data).unwrap(),
        json!(["b"])
    );
    assert_eq!(
        run(&["--library", "SharedSync-test", "--list-albums"], &data).unwrap()[0]["name"],
        "Trip"
    );
    assert_eq!(
        run(
            &["--library", "SharedSync-test", "--skip-photos", "--id", "a"],
            &data
        ),
        Err("Missing".into())
    );
}

#[test]
fn malformed_and_ambiguous_manifests() {
    let mut m: Value = serde_json::from_str(DATA).unwrap();
    m["libraries"][0]["zone"] = json!("SharedSync-test");
    assert_eq!(
        run(&["--list-libraries"], &m.to_string()),
        Err("Conflict".into())
    );
    assert_eq!(
        run(&["--library", "x", "--library", "y"], DATA),
        Err("Invalid".into())
    );
    assert_eq!(
        run(&["--skip-photos", "--skip-videos"], DATA),
        Err("Invalid".into())
    );
    assert_eq!(
        run(&[], &" ".repeat(4 * 1024 * 1024 + 1)),
        Err("Limit".into())
    );
}

#[test]
fn resume_binary_fixture_without_disk_access() {
    let mut m: Value = serde_json::from_str(DATA).unwrap();
    let args = ["--library", "SharedSync-test", "--id", "a"];
    m["partial"] = json!([97]);
    m["responses"].as_array_mut().unwrap().remove(0);
    m["responses"][0]["body"] = json!([98, 99]);
    assert_eq!(run(&args, &m.to_string()).unwrap(), json!({"verified":3}));
    m["partial"] = json!([256]);
    assert_eq!(run(&args, &m.to_string()), Err("Invalid".into()));
}

#[test]
fn visibility_metadata_and_smart_filters() {
    let mut m: Value = serde_json::from_str(DATA).unwrap();
    let row = &mut m["libraries"][1]["pages"][0]["changes"][0];
    row["asset"]["isFavorite"] = json!({"value":1});
    row["asset"]["assetDate"] = json!({"value":-1});
    row["asset"]["timeZoneOffset"] = json!({"value":3600});
    row["asset"]["location"] = json!({"value":{"lat":0.0,"lon":0.0}});
    let selection = ["--library", "SharedSync-test", "--collection", "favorites"];
    assert_eq!(run(&selection, &m.to_string()).unwrap(), json!(["a"]));
    let args = ["--library", "SharedSync-test", "--id", "a", "--metadata"];
    let meta = run(&args, &m.to_string()).unwrap();
    assert_eq!(meta["rating"], 5);
    assert_eq!(meta["localMillis"], 3599999);
    assert_eq!(meta["latitude"], 0.0);
    assert_eq!(meta["longitude"], 0.0);
    for (flag, collection) in [("isHidden", "hidden"), ("isDeleted", "recently-deleted")] {
        m["libraries"][1]["pages"][0]["changes"][0]["asset"][flag] = json!({"value":1});
        assert_eq!(run(&selection, &m.to_string()).unwrap(), json!([]));
        assert_eq!(run(&args, &m.to_string()), Err("Missing".into()));
        let mut explicit = args.to_vec();
        explicit.extend(["--collection", collection]);
        assert_eq!(run(&explicit, &m.to_string()).unwrap()["rating"], -1);
    }
    m["libraries"][1]["pages"][0]["changes"][0]["asset"]["isHidden"] = json!({"value":"0"});
    assert_eq!(run(&args, &m.to_string()), Err("Invalid".into()));
}

#[test]
fn discovery_never_requires_stdin_or_echoes_arguments() {
    for flag in ["--help", "-h", "--version"] {
        let out = Command::new(env!("CARGO_BIN_EXE_ferrylight-replay"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("ferrylight-replay"));
    }
    for flag in [
        "--delete-after-download",
        "--prune-orphans",
        "--password",
        "--notification-script",
        "--webui-api",
        "--smtp-password",
    ] {
        assert_eq!(run(&[flag, "SENTINEL"], DATA), Err("Invalid".into()));
    }
}

#[test]
fn groups_are_read_only_and_visibility_filtered() {
    let mut m: Value = serde_json::from_str(DATA).unwrap();
    let row = &mut m["libraries"][1]["pages"][0]["changes"][0];
    row["groups"] = json!([{"id":"pet","kind":"pet"}]);
    let args = ["--library", "SharedSync-test", "--list-groups"];
    assert_eq!(
        run(&args, &m.to_string()).unwrap(),
        json!([{"kind":"pet","id":"pet","cover":"a","members":["a"]}])
    );
    m["libraries"][1]["pages"][0]["changes"][0]["asset"]["isHidden"] = json!({"value":1});
    assert_eq!(run(&args, &m.to_string()).unwrap(), json!([]));
}

#[test]
fn usage_does_not_emit_identifiers() {
    let data = json!({"account":{"status":200,"owner":"one","capacity":100,"used":21,"participants":["SENTINEL"]}});
    assert_eq!(
        run(&["--storage", "one"], &data.to_string()).unwrap(),
        json!({"capacity":100,"used":21,"available":79})
    );
    assert_eq!(
        run(&["--storage", "other"], &data.to_string()),
        Err("Scope".into())
    );
}
