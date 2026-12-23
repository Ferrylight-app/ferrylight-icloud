//! Reproducible, bounded mutation corpus for normalized page and change parsers.
use ferrylight_icloud::{library::Catalog, read_page};
use serde_json::{json, Value};

#[test]
fn mutations_are_deterministic_and_fail_atomically() {
    let seed: Value = serde_json::from_str(include_str!("../fixtures/library.json")).unwrap();
    let pages = seed["libraries"][1]["pages"].as_array().unwrap();
    let mutations = [
        Value::Null,
        json!(""),
        json!(false),
        json!([]),
        json!({}),
        json!(-1),
        json!(1.5),
        json!("\u{0}"),
        json!(u64::MAX),
    ];
    for key in [
        "changes", "token", "cursor", "base", "zone", "status", "next", "albums",
    ] {
        for mutation in &mutations {
            let mut input = pages.clone();
            input[1][key] = mutation.clone();
            let mut catalog = Catalog::new("one", "SharedSync-test").unwrap();
            let result = catalog.refresh("one", &input, || false);
            if result.is_err() {
                assert_eq!(catalog.token(), None);
                assert_eq!(catalog.ids().count(), 0);
            } else {
                assert_eq!(catalog.token(), Some("t2"));
            }
        }
    }

    let cases: Value = serde_json::from_str(include_str!("../fixtures/pages.json")).unwrap();
    let bytes = cases[0]["input"].to_string().into_bytes();
    for i in 0..2048 {
        let mut sample = bytes.clone();
        let n = sample.len();
        sample[(i * 131 + 17) % n] ^= 1 << (i % 8);
        let text = String::from_utf8_lossy(&sample).into_owned();
        let output = read_page(text.clone());
        assert_eq!(output, read_page(text));
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert!(parsed["items"].is_array() ^ parsed["error"].is_string());
    }
}

#[test]
fn inputs_cannot_expand_catalog_beyond_the_page_limit() {
    let mut c = Catalog::new("owner", "zone").unwrap();
    let pages = vec![Value::Null; 4097];
    assert!(matches!(
        c.refresh("owner", &pages, || false),
        Err(ferrylight_icloud::library::Error::Limit)
    ));
    assert_eq!(c.token(), None);
}
