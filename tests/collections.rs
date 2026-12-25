use ferrylight_icloud::library::{Catalog, Error};
use serde_json::{json, Value};

#[test]
fn groups_keep_only_visible_assets_and_separate_kinds() {
    let data: Value = serde_json::from_str(include_str!("../fixtures/library.json")).unwrap();
    let mut pages = data["libraries"][1]["pages"].as_array().unwrap().clone();
    let subjects =
        json!([{"id":"s","kind":"person"},{"id":"s","kind":"pet"},{"id":"trip","kind":"memory"}]);
    pages[0]["changes"][0]["groups"] = subjects.clone();
    pages[1]["changes"][0]["groups"] = subjects;
    let mut c = Catalog::new("one", "SharedSync-test").unwrap();
    c.refresh("one", &pages[..2], || false).unwrap();
    let groups = c.groups().unwrap();
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0].members, ["a", "b"]);
    assert_eq!(groups[0].cover, "a");
    let mut hide = pages[0]["changes"][0].clone();
    hide["asset"]["isHidden"] = json!({"value":1});
    let delta =
        json!({"status":200,"zone":"SharedSync-test","base":"t1","token":"t2","changes":[hide]});
    c.refresh("one", &[delta], || false).unwrap();
    assert!(c
        .groups()
        .unwrap()
        .iter()
        .all(|g| g.members == ["b"] && g.cover == "b"));
    let mut bad = pages[1]["changes"][0].clone();
    bad["groups"][0]["kind"] = json!("other");
    let broken =
        json!({"status":200,"zone":"SharedSync-test","base":"t2","token":"t3","changes":[bad]});
    assert_eq!(c.refresh("one", &[broken], || false), Err(Error::Invalid));
    assert_eq!(c.token(), Some("t2"));
}
