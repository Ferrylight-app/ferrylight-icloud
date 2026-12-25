//! All inputs are compiled into this test-only shared object.
use ferrylight_icloud::{
    library::{Catalog, Error},
    read_page, session,
    transfer::{download, Reply},
};
use serde_json::Value;

fn run() -> Result<(), Error> {
    let parse = |s: &str| serde_json::from_str::<Value>(s).map_err(|_| Error::Invalid);
    let list = parse(include_str!("../../fixtures/pages.json"))?;
    let cases = list.as_array().ok_or(Error::Invalid)?;
    if cases.len() < 10 {
        return Err(Error::Missing);
    }
    for case in cases {
        if parse(&read_page(case["input"].to_string()))? != case["expected"] {
            return Err(Error::Conflict);
        }
    }
    if read_page("{".into()) != r#"{"error":"invalid"}"# {
        return Err(Error::Invalid);
    }
    let data = parse(include_str!("../../fixtures/library.json"))?;
    let pages = data["libraries"][1]["pages"]
        .as_array()
        .ok_or(Error::Missing)?;
    let mut catalog = Catalog::new("one", "SharedSync-test")?;
    catalog.refresh("one", pages, || false)?;
    let before = catalog.token().map(str::to_owned);
    if before.is_none()
        || catalog.ids().collect::<Vec<_>>() != ["a"]
        || catalog.refresh("other", pages, || false) != Err(Error::Scope)
        || catalog.token() != before.as_deref()
    {
        return Err(Error::Scope);
    }
    for kind in ["original", "live-original"] {
        let spec = catalog.resource("a", kind)?;
        for chunk in [b"bc", b"xx"] {
            let result = download(
                &spec,
                b"a".to_vec(),
                |start| {
                    Ok(Reply {
                        status: 206,
                        offset: start,
                        total: 3,
                        bytes: chunk.to_vec(),
                    })
                },
                || false,
            );
            if (chunk == b"bc" && result != Ok(b"abc".to_vec()))
                || (chunk == b"xx" && result != Err(Error::Integrity))
            {
                return Err(Error::Integrity);
            }
        }
    }
    if session::must_clear(2, 1, 503)
        || !session::must_clear(2, 1, 421)
        || !session::must_clear(2, 2, 0)
    {
        return Err(Error::Expired);
    }
    Ok(())
}

#[no_mangle]
pub extern "system" fn Java_org_ferrylight_lab_offline_Check_runCore(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) -> u8 {
    u8::from(std::panic::catch_unwind(run).is_ok_and(|r| r.is_ok()))
}

#[test]
fn offline_fixture() {
    run().unwrap()
}
