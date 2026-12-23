#[test]
fn golden() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/pages.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let got = ferrylight_icloud::read_page(case["input"].to_string());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&got).unwrap(),
            case["expected"],
            "{}",
            case["name"]
        );
    }
    assert_eq!(
        ferrylight_icloud::read_page("{".into()),
        r#"{"error":"invalid"}"#
    );
}

#[test]
fn rejects_broken_pairs_and_cursors_without_advancing() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/pages.json")).unwrap();
    let mut page = cases[1]["input"].clone();
    let invalid = |v: &serde_json::Value| {
        assert_eq!(
            ferrylight_icloud::read_page(v.to_string()),
            r#"{"error":"invalid"}"#
        );
    };
    for cursor in ["r:2147483647", "r:-1", "c:3:", "bad"] {
        page["cursor"] = serde_json::json!(cursor);
        invalid(&page);
    }
    page["cursor"] = serde_json::Value::Null;
    page["records"].as_array_mut().unwrap().remove(0);
    invalid(&page);
}
