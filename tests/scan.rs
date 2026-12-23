use ferrylight_icloud::scan::{Failure, Scan};
use serde_json::{json, Value};

fn personal() -> Value {
    let cases: Value = serde_json::from_str(include_str!("../fixtures/pages.json")).unwrap();
    cases[0]["input"].clone()
}

#[test]
fn isolated_atomic_scan() {
    let page = personal();
    let mut scan = Scan::new("A", page["zone"].as_str().unwrap()).unwrap();
    assert_eq!(
        scan.apply("B", &page.to_string(), || false),
        Err(Failure::Scope)
    );
    let mut other = page.clone();
    other["zone"] = json!("elsewhere");
    assert_eq!(
        scan.apply("A", &other.to_string(), || false),
        Err(Failure::Scope)
    );
    let mut calls = 0;
    assert_eq!(
        scan.apply("A", &page.to_string(), || {
            calls += 1;
            calls == 3
        }),
        Err(Failure::Cancelled)
    );
    assert_eq!(scan.snapshot("A").unwrap().len(), 0);
    assert_eq!(
        scan.apply("A", &page.to_string(), || false).unwrap(),
        Some("c:4:a:b")
    );
    assert_eq!(scan.snapshot("A").unwrap().len(), 2);
    assert_eq!(scan.snapshot("B").unwrap_err(), Failure::Scope);
    assert_eq!(
        scan.apply("A", &page.to_string(), || false),
        Err(Failure::Cursor)
    );
    let mut last = json!({"status":200,"zone":page["zone"],"cursor":"c:4:a:b","records":[]});
    last["continuationMarker"] = json!("new");
    scan.apply("A", &last.to_string(), || false).unwrap();
    last["cursor"] = json!("c:4:new");
    last["continuationMarker"] = json!("a:b");
    assert_eq!(
        scan.apply("A", &last.to_string(), || false),
        Err(Failure::Cursor)
    );
    last["continuationMarker"] = Value::Null;
    assert_eq!(scan.apply("A", &last.to_string(), || false).unwrap(), None);
    assert_eq!(
        scan.apply("A", &last.to_string(), || false),
        Err(Failure::Finished)
    );
}

#[test]
fn failures_never_contain_payload_and_do_not_advance() {
    let mut scan = Scan::new("SENTINEL", "zone").unwrap();
    for (status, error) in [
        (401, Failure::Expired),
        (429, Failure::Retry),
        (403, Failure::Denied),
        (700, Failure::Invalid),
    ] {
        let data = json!({"status":status,"token":"SENTINEL"});
        let got = scan.apply("SENTINEL", &data.to_string(), || false);
        assert_eq!(got, Err(error));
        assert!(!format!("{got:?}").contains("SENTINEL"));
    }
    assert_eq!(
        scan.apply(
            "SENTINEL",
            r#"{"status":200,"zone":"zone","records":[]}"#,
            || false
        ),
        Ok(None)
    );
}
