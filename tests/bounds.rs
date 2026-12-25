use ferrylight_icloud::read_page;
use serde_json::{json, Value};

fn read(v: &Value) -> Value {
    serde_json::from_str(&read_page(v.to_string())).unwrap()
}

#[test]
fn rejects_bad_fields_and_large_pages() {
    let bad = json!({"error":"invalid"});
    let base = json!({"status":200,"zone":"mine","records":[]});
    for (field, value) in [
        ("zone", json!(" ")),
        ("zone", json!("x".repeat(257))),
        ("cursor", json!("r:+4")),
        ("cursor", json!("c:1: ")),
        ("status", json!(600)),
        ("records", json!([{"recordType":"other"}])),
        (
            "records",
            json!([{"recordType":"CPLAsset","deleted":"true"}]),
        ),
    ] {
        let mut page = base.clone();
        page[field] = value;
        assert_eq!(read(&page), bad);
    }
    let input = base.to_string();
    assert_eq!(
        read_page(input.clone() + &" ".repeat(65537 - input.len())),
        bad.to_string()
    );
    assert_eq!(
        read_page(input.clone() + &" ".repeat(65536 - input.len())),
        read(&base).to_string()
    );
}

#[test]
fn follows_markers_preserving_duplicates_and_counting_tombstones() {
    let cases: Value = serde_json::from_str(include_str!("../fixtures/pages.json")).unwrap();
    let mut page = cases[0]["input"].clone();
    let first = read(&page);
    assert_eq!(first["items"][1], first["items"][2]);
    assert_eq!(first["items"][1]["live"], true);
    assert_eq!(first["items"][0]["live"], false);
    assert_eq!(first["next"], "c:4:a:b");
    page["cursor"] = first["next"].clone();
    page["continuationMarker"] = Value::Null;
    assert_eq!(read(&page)["next"], "r:8");
    page["records"] = json!([]);
    assert!(read(&page)["next"].is_null());
    page["continuationMarker"] = json!("a:b");
    assert_eq!(read(&page)["error"], "invalid");
}

#[test]
fn truncated_and_mutated_inputs_are_total() {
    let source = include_str!("../fixtures/pages.json");
    let cases: Value = serde_json::from_str(source).unwrap();
    let input = cases[0]["input"].to_string();
    for i in 0..input.len() {
        let prefix = &input[..i];
        assert_eq!(read_page(prefix.into()), r#"{"error":"invalid"}"#);
        let mut bytes = input.as_bytes().to_vec();
        bytes[i] = 0;
        assert_eq!(
            read_page(String::from_utf8(bytes).unwrap()),
            r#"{"error":"invalid"}"#
        );
    }
    for depth in [128, 512, 8192] {
        assert_eq!(
            read_page("[".repeat(depth) + &"]".repeat(depth)),
            r#"{"error":"invalid"}"#
        );
    }
}
