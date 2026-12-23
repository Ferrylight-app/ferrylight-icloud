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
