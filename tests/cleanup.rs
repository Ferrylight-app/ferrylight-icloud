use ferrylight_icloud::{
    cleanup::{Observation, Tracker},
    library::Error,
};

#[test]
fn no_cleanup_without_two_complete_scans_and_unchanged_unique_copy() {
    let mut t = Tracker::new("one", "zone", "id", b"verified").unwrap();
    let observation = |scan| Observation {
        account: "one",
        zone: "zone",
        id: "id",
        scan,
        complete: true,
        present: false,
        recently_deleted: true,
        owners: 1,
        bytes: b"verified",
    };
    assert!(!t.observe(observation(1)).unwrap());
    assert_eq!(t.observe(observation(1)), Err(Error::Stale));
    assert_eq!(
        t.observe(Observation {
            account: "other",
            ..observation(2)
        }),
        Err(Error::Scope)
    );
    assert!(!t
        .observe(Observation {
            complete: false,
            ..observation(2)
        })
        .unwrap());
    assert!(!t.observe(observation(3)).unwrap());
    assert!(!t
        .observe(Observation {
            bytes: b"edited",
            ..observation(4)
        })
        .unwrap());
    assert!(!t
        .observe(Observation {
            owners: 2,
            ..observation(5)
        })
        .unwrap());
    assert!(!t
        .observe(Observation {
            present: true,
            ..observation(6)
        })
        .unwrap());
    assert!(!t.observe(observation(7)).unwrap());
    assert!(t.observe(observation(8)).unwrap());
    assert!(!t
        .observe(Observation {
            recently_deleted: false,
            ..observation(9)
        })
        .unwrap());
    assert!(!t.observe(observation(10)).unwrap());
}
