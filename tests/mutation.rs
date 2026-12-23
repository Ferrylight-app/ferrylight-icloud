use ferrylight_icloud::{
    library::{Catalog, Error},
    mutation::{Action, Change},
};
use serde_json::Value;

fn catalog() -> Catalog {
    let mut c = Catalog::new("one", "SharedSync-test").unwrap();
    let data: Value = serde_json::from_str(include_str!("../fixtures/library.json")).unwrap();
    let pages = data["libraries"][1]["pages"].as_array().unwrap();
    c.refresh("one", &pages[..2], || false).unwrap();
    c
}
#[test]
fn explicit_changes_are_scoped_and_atomic() {
    let mut c = catalog();
    let apply = |c: &mut Catalog, from: &str, to: &str, action: Action, ids: &[&str]| {
        c.apply_local(Change {
            account: "one",
            zone: "SharedSync-test",
            base: from,
            token: to,
            action,
            ids,
        })
    };
    assert_eq!(
        apply(&mut c, "t1", "t2", Action::Hide, &["a", "missing"]),
        Err(Error::Missing)
    );
    assert_eq!(c.token(), Some("t1"));
    assert!(c.in_collection("a", "visible").unwrap());
    assert_eq!(
        apply(&mut c, "t1", "t2", Action::Expunge, &["a"]),
        Err(Error::Conflict)
    );
    apply(&mut c, "t1", "t2", Action::Hide, &["a"]).unwrap();
    assert!(c.in_collection("a", "hidden").unwrap());
    assert_eq!(
        apply(&mut c, "t1", "t3", Action::Unhide, &["a"]),
        Err(Error::Stale)
    );
    apply(&mut c, "t2", "t3", Action::Unhide, &["a"]).unwrap();
    apply(&mut c, "t3", "t4", Action::Trash, &["a", "b"]).unwrap();
    assert!(c.in_collection("b", "recently-deleted").unwrap());
    apply(&mut c, "t4", "t5", Action::Restore, &["b"]).unwrap();
    apply(&mut c, "t5", "t6", Action::Expunge, &["a"]).unwrap();
    assert_eq!(c.ids().collect::<Vec<_>>(), ["b"]);
    assert!(c.in_collection("b", "visible").unwrap());
}

#[test]
fn scope_and_duplicate_ids_rejected() {
    let mut c = catalog();
    for (account, zone, ids, error) in [
        ("two", "SharedSync-test", vec!["a"], Error::Scope),
        ("one", "other", vec!["a"], Error::Scope),
        ("one", "SharedSync-test", vec!["a", "a"], Error::Conflict),
    ] {
        assert_eq!(
            c.apply_local(Change {
                account,
                zone,
                base: "t1",
                token: "t2",
                action: Action::Trash,
                ids: &ids
            }),
            Err(error)
        );
        assert_eq!(c.token(), Some("t1"));
    }
}

#[test]
fn retention_only_plans_complete_old_items() {
    use ferrylight_icloud::mutation::Backup;
    let mut c = Catalog::new("one", "SharedSync-test").unwrap();
    let mut data: Value = serde_json::from_str(include_str!("../fixtures/library.json")).unwrap();
    let pages = data["libraries"][1]["pages"].as_array_mut().unwrap();
    pages[0]["changes"][0]["asset"]["assetDate"] = serde_json::json!({"value":1000});
    c.refresh("one", &pages[..2], || false).unwrap();
    let eligible = |cutoff, original: &[u8], companion: Option<&[u8]>| {
        c.retention_candidate(
            "one",
            "t1",
            "a",
            cutoff,
            &Backup {
                original,
                companion,
                additional: &[],
            },
        )
    };
    assert_eq!(eligible(1000, b"abc", Some(b"abc")), Ok(false));
    assert_eq!(eligible(1001, b"abc", None), Ok(false));
    assert_eq!(eligible(1001, b"abc", Some(b"bad")), Err(Error::Integrity));
    assert_eq!(eligible(1001, b"bad", Some(b"abc")), Err(Error::Integrity));
    assert_eq!(eligible(1001, b"abc", Some(b"abc")), Ok(true));
    let backup = Backup {
        original: b"abc",
        companion: Some(b"abc"),
        additional: &[("thumb", b"abc")],
    };
    assert_eq!(
        c.retention_candidate("one", "t1", "a", 1001, &backup),
        Err(Error::Missing)
    );
    assert_eq!(
        c.retention_candidate("one", "t1", "b", 1001, &backup),
        Ok(false)
    );
    assert_eq!(
        c.retention_candidate("other", "t1", "a", 1001, &backup),
        Err(Error::Scope)
    );
    assert_eq!(
        c.retention_candidate("one", "stale", "a", 1001, &backup),
        Err(Error::Stale)
    );
    assert_eq!(c.ids().count(), 2);
}

#[test]
fn album_edit_conflicts_leave_members_and_token_unchanged() {
    use ferrylight_icloud::mutation::AlbumEdit::*;
    let mut c = catalog();
    c.edit_album("one", "t1", "t2", "year", Folder("2026"))
        .unwrap();
    c.edit_album("one", "t2", "t3", "trip", Create("Trip", Some("year")))
        .unwrap();
    c.edit_album("one", "t3", "t4", "trip", Add(&["b", "a"]))
        .unwrap();
    assert_eq!(
        c.edit_album("one", "t4", "t5", "trip", Add(&["b"])),
        Err(Error::Conflict)
    );
    assert_eq!(
        c.edit_album("one", "t4", "t5", "year", Delete),
        Err(Error::Missing)
    );
    assert_eq!(
        c.edit_album("one", "t4", "t5", "trip", Remove(&["b", "unknown"])),
        Err(Error::Missing)
    );
    assert_eq!(c.members("trip").unwrap(), ["b", "a"]);
    c.edit_album("one", "t4", "t5", "trip", Remove(&["b"]))
        .unwrap();
    c.edit_album("one", "t5", "t6", "trip", Rename("Edited"))
        .unwrap();
    assert_eq!(c.members("trip").unwrap(), ["a"]);
    c.edit_album("one", "t6", "t7", "trip", Delete).unwrap();
    c.edit_album("one", "t7", "t8", "year", Delete).unwrap();
    assert_eq!(c.albums().count(), 0);
    assert_eq!(c.ids().count(), 2);
}
