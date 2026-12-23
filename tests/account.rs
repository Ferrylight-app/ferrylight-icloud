use ferrylight_icloud::library::{Account, Error};
use serde_json::json;

#[test]
fn usage_accounts_for_quota_and_owner() {
    let mut snapshot =
        json!({"status":200,"owner":"one","capacity":1000,"used":950,"participants":["p1","p2"]});
    let account = Account::read("one", &snapshot).unwrap();
    assert_eq!(account.available(), 50);
    assert_eq!(account.check_upload("one", &[32, 18]), Ok(()));
    assert_eq!(account.check_upload("one", &[32, 19]), Err(Error::Limit));
    assert_eq!(
        account.check_upload("one", &[u64::MAX, 1]),
        Err(Error::Limit)
    );
    assert_eq!(account.check_upload("other", &[1]), Err(Error::Scope));
    assert_eq!(Account::read("two", &snapshot).err(), Some(Error::Scope));
    snapshot["participants"] = json!(["p", "p"]);
    assert_eq!(Account::read("one", &snapshot).err(), Some(Error::Conflict));
    snapshot["participants"] = json!([]);
    snapshot["used"] = json!(1100);
    assert_eq!(Account::read("one", &snapshot).unwrap().available(), 0);
    snapshot["status"] = json!(403);
    assert_eq!(Account::read("one", &snapshot).err(), Some(Error::Denied));
}
