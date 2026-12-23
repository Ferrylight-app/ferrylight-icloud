use ferrylight_icloud::library::{Catalog, Error};
use serde_json::{json, Value};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../fixtures/library.json")).unwrap()
}

#[test]
fn scoped_pagination_delta_and_version_priority() {
    let input = fixture();
    let mut c = Catalog::new("one", "SharedSync-test").unwrap();
    let pages = input["libraries"][1]["pages"].as_array().unwrap();
    assert_eq!(c.refresh("two", pages, || false), Err(Error::Scope));
    assert_eq!(c.refresh("one", &pages[..1], || false), Err(Error::Cursor));
    assert_eq!(c.token(), None);
    c.refresh("one", &pages[..2], || false).unwrap();
    assert_eq!(c.token(), Some("t1"));
    assert_eq!(c.ids().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(c.resource("a", "original").unwrap().size, 3);
    assert_eq!(c.resource("a", "live-adjusted").unwrap().size, 3);
    assert_eq!(c.resource("a", "thumb").err(), Some(Error::Missing));
    assert_eq!(
        c.refresh("one", &pages[2..], || true),
        Err(Error::Cancelled)
    );
    assert_eq!(c.token(), Some("t1"));
    c.refresh("one", &pages[2..], || false).unwrap();
    assert_eq!(c.ids().collect::<Vec<_>>(), ["a"]);
    assert_eq!(c.token(), Some("t2"));
    assert_eq!(c.refresh("one", &pages[2..], || false), Err(Error::Stale));
}

#[test]
fn bad_page_never_commits() {
    let input = fixture();
    let pages = input["libraries"][1]["pages"].as_array().unwrap();
    for (key, value, error) in [
        ("zone", json!("other"), Error::Scope),
        ("cursor", json!("bad"), Error::Cursor),
        ("status", json!(401), Error::Expired),
        ("status", json!(503), Error::Retry),
        ("status", json!(403), Error::Denied),
        ("status", json!(410), Error::Stale),
        ("next", json!("p2"), Error::Cursor),
    ] {
        let mut copy = pages.clone();
        copy[1][key] = value;
        let mut c = Catalog::new("one", "SharedSync-test").unwrap();
        assert_eq!(c.refresh("one", &copy, || false), Err(error));
        assert_eq!(c.ids().count(), 0);
    }
}

#[test]
fn album_hierarchy_and_tombstones_are_atomic() {
    let source = fixture();
    let mut pages = source["libraries"][1]["pages"].as_array().unwrap().clone();
    pages[0]["albums"] = json!([
      {"id":"trip","name":"Travel","kind":"album","parent":"year","members":["b","a"]},
      {"id":"year","name":"2026","kind":"folder"}
    ]);
    let mut c = Catalog::new("one", "SharedSync-test").unwrap();
    c.refresh("one", &pages[..2], || false).unwrap();
    assert_eq!(c.members("trip").unwrap(), ["b", "a"]);
    let mut delta = pages[2].clone();
    for change in [
        json!({"id":"year","name":"Bad","kind":"folder","parent":"year"}),
        json!({"id":"year","deleted":true}),
        json!({"id":"other","name":"Invalid","kind":"album","members":["a","a"]}),
        json!({"id":"other","name":"Invalid","kind":"album","members":["missing"]}),
    ] {
        delta["albums"] = json!([change]);
        assert!(c.refresh("one", &[delta.clone()], || false).is_err());
        assert_eq!(c.token(), Some("t1"));
        assert_eq!(c.members("trip").unwrap(), ["b", "a"]);
    }
    c.refresh("one", &pages[2..], || false).unwrap();
    assert_eq!(c.members("trip").unwrap(), ["a"]);
    assert_eq!(c.members("year"), Err(Error::Missing));
}

#[test]
fn batched_refresh_observes_membership_removal_at_each_checkpoint() {
    let data = fixture();
    let mut pages = data["libraries"][1]["pages"].as_array().unwrap().clone();
    pages[0]["albums"] = json!([{"id":"trip","name":"Trip","kind":"album","members":["b","a"]}]);
    pages.push(json!({"status":200,"zone":"SharedSync-test","base":"t2","token":"t3","changes":pages[1]["changes"]}));
    let mut together = Catalog::new("one", "SharedSync-test").unwrap();
    together.refresh("one", &pages, || false).unwrap();
    let mut separate = Catalog::new("one", "SharedSync-test").unwrap();
    separate.refresh("one", &pages[..3], || false).unwrap();
    separate.refresh("one", &pages[3..], || false).unwrap();
    assert_eq!(together.members("trip"), separate.members("trip"));
    assert_eq!(together.members("trip").unwrap(), ["a"]);
}
