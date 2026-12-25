use ferrylight_icloud::{
    library::{Error, Resource},
    transfer::{download, publish, Reply},
};
use std::fs;

fn resource() -> Resource {
    Resource {
        size: 3,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
    }
}
fn reply(status: u64, offset: usize, bytes: &[u8]) -> Reply {
    Reply {
        status,
        offset,
        total: 3,
        bytes: bytes.to_vec(),
    }
}

#[test]
fn resume_restart_and_integrity() {
    let r = resource();
    for (status, offset, data) in [(206, 1, &b"bc"[..]), (200, 0, &b"abc"[..])] {
        let mut calls = vec![];
        let out = download(
            &r,
            vec![],
            |start| {
                calls.push(start);
                Ok(if start == 0 {
                    reply(200, 0, b"a")
                } else {
                    reply(status, offset, data)
                })
            },
            || false,
        )
        .unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(calls, [0, 1]);
    }
    assert_eq!(
        download(&r, b"abc".to_vec(), |_| panic!(), || false).unwrap(),
        b"abc"
    );
    for (status, offset, data, err) in [
        (206, 0, &b"bc"[..], Error::Range),
        (206, 1, b"bad", Error::Range),
        (206, 1, b"xx", Error::Integrity),
        (302, 0, b"", Error::Denied),
        (416, 1, b"", Error::Range),
        (206, 1, b"", Error::Range),
        (429, 1, b"", Error::Retry),
    ] {
        assert_eq!(
            download(&r, vec![97], |_| Ok(reply(status, offset, data)), || false),
            Err(err)
        );
    }
    assert_eq!(
        download(&r, vec![], |_| panic!(), || true),
        Err(Error::Cancelled)
    );
}
#[test]
fn publish_only_verified_bytes_without_clobbering() {
    let root = std::env::temp_dir().join(format!("ferrylight-test-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let r = resource();
    for name in [
        "..",
        "/a",
        "../file",
        "dir/file",
        "dir\\file",
        "c:foo",
        "CON.png",
        "a.",
        "a b",
        "NUL",
        "..hidden",
    ] {
        assert_eq!(
            publish(&root, name, &r, b"abc"),
            Err(Error::UnsafePath),
            "{name}"
        );
    }
    assert_eq!(publish(&root, "item", &r, b"cor"), Err(Error::Integrity));
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    publish(&root, "item", &r, b"abc").unwrap();
    assert_eq!(publish(&root, "item", &r, b"abc"), Err(Error::Conflict));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("item"), root.join("link")).unwrap();
        assert_eq!(publish(&root, "link", &r, b"abc"), Err(Error::Conflict));
        fs::remove_file(root.join("link")).unwrap();
    }
    assert_eq!(fs::read(root.join("item")).unwrap(), b"abc");
    fs::remove_file(root.join("item")).unwrap();
    fs::remove_dir(root).unwrap();
}

#[test]
fn refusal_limits_and_cancellation_during_transfer() {
    let r = resource();
    let mut replies = 0;
    let result = download(
        &Resource {
            size: 65,
            ..resource()
        },
        vec![],
        |offset| {
            replies += 1;
            Ok(Reply {
                total: 65,
                ..reply(206, offset, b"a")
            })
        },
        || false,
    );
    assert_eq!(result, Err(Error::Limit));
    assert_eq!(replies, 64);
    assert_eq!(
        download(&r, vec![0; 4], |_| panic!(), || false),
        Err(Error::Range)
    );
    let mut count = 0;
    assert_eq!(
        download(
            &r,
            vec![],
            |_| Ok(reply(200, 0, b"abc")),
            || {
                count += 1;
                count > 1
            }
        ),
        Err(Error::Cancelled)
    );
    assert_eq!(
        download(
            &r,
            vec![97],
            |_| Ok(Reply {
                status: 206,
                offset: 1,
                total: 4,
                bytes: b"bc".to_vec()
            }),
            || false
        ),
        Err(Error::Range)
    );
    assert_eq!(
        download(&r, vec![97], |_| Err(Error::Io), || false),
        Err(Error::Io)
    );
}

#[test]
fn reconnect_preserves_only_valid_ranges() {
    use ferrylight_icloud::transfer::resume;
    let r = resource();
    let mut buffer = Vec::new();
    assert_eq!(
        resume(
            &r,
            &mut buffer,
            |offset| if offset == 0 {
                Ok(reply(200, 0, b"a"))
            } else {
                Err(Error::Io)
            },
            || false
        ),
        Err(Error::Io)
    );
    assert_eq!(buffer, b"a");
    assert_eq!(
        resume(
            &r,
            &mut buffer,
            |_| Ok(reply(200, 0, b"oversize")),
            || false
        ),
        Err(Error::Range)
    );
    assert_eq!(buffer, b"a");
    resume(
        &r,
        &mut buffer,
        |offset| {
            assert_eq!(offset, 1);
            Ok(reply(206, 1, b"bc"))
        },
        || false,
    )
    .unwrap();
    assert_eq!(buffer, b"abc");
    buffer[1] = 0;
    assert_eq!(
        resume(&r, &mut buffer, |_| panic!(), || false),
        Err(Error::Integrity)
    );
    assert!(buffer.is_empty());
}

#[test]
fn ignored_range_can_restart_only_once() {
    use ferrylight_icloud::transfer::resume;
    for code in [200, 206] {
        let mut buffer = b"x".to_vec();
        let mut calls = 0;
        assert_eq!(
            resume(
                &resource(),
                &mut buffer,
                |_| {
                    calls += 1;
                    Ok(reply(code, 0, if calls == 1 { b"ab" } else { b"c" }))
                },
                || false
            ),
            Err(Error::Range)
        );
        assert_eq!(calls, 2);
        assert_eq!(buffer, b"ab");
        assert_eq!(
            download(
                &resource(),
                b"x".to_vec(),
                |_| Ok(reply(code, 0, b"abc")),
                || false
            )
            .unwrap(),
            b"abc"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn rejects_symlink_ancestors_and_parent_escape() {
    let root = std::env::temp_dir().join(format!("fl-symlink-{}", std::process::id()));
    fs::create_dir_all(root.join("real/nested")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    for path in ["link/nested", "real/../real/nested"] {
        assert_eq!(
            publish(&root.join(path), "a", &resource(), b"abc"),
            Err(Error::UnsafePath)
        );
    }
    assert!(!root.join("real/nested/a").exists());
    fs::remove_dir_all(root).unwrap();
}
