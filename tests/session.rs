use ferrylight_icloud::{
    library::Error,
    session::{Channel, Flow, Request, Stage},
};

#[test]
fn no_implicit_retries_or_unrequested_fallback() {
    let mut f = Flow::new("one").unwrap();
    assert_eq!(
        f.accept("other", Request::SignIn, 409, ""),
        Err(Error::Scope)
    );
    assert_eq!(f.stage(), Stage::SignedOut);
    assert_eq!(
        f.accept("one", Request::SignIn, 409, ""),
        Ok(Stage::Challenge)
    );
    assert_eq!(
        f.accept("one", Request::Send(Channel::Device), 503, ""),
        Err(Error::Retry)
    );
    assert_eq!(f.stage(), Stage::Challenge);
    assert_eq!(
        f.accept("one", Request::Verify, 204, ""),
        Err(Error::Conflict)
    );
    f.accept("one", Request::Send(Channel::Device), 202, "")
        .unwrap();
    assert_eq!(
        f.accept("one", Request::Send(Channel::Sms), 429, ""),
        Err(Error::Retry)
    );
    assert_eq!(f.stage(), Stage::Code(Channel::Device));
    assert_eq!(
        f.accept("one", Request::Verify, 400, ""),
        Err(Error::Denied)
    );
    assert_eq!(f.stage(), Stage::Code(Channel::Device));
    f.accept("one", Request::Verify, 204, "").unwrap();
    f.accept("one", Request::Trust, 204, "").unwrap();
    assert_eq!(f.accept("one", Request::Finish, 200, ""), Ok(Stage::Active));
    assert_eq!(
        f.accept("one", Request::Validate, 421, ""),
        Err(Error::Expired)
    );
    assert_eq!(f.stage(), Stage::SignedOut);
}
#[test]
fn sms_code_result_is_scoped_to_the_active_challenge() {
    for (code, body, ok) in [
        (409, r#"{"securityCode":{"valid":true}}"#, true),
        (409, "{}", false),
        (200, r#"{"securityCode":{"valid":false}}"#, false),
        (
            200,
            r#"{"securityCode":{"securityCodeLocked":true}}"#,
            false,
        ),
        (
            409,
            r#"{"securityCode":{"valid":true,"tooManyCodesValidated":true}}"#,
            false,
        ),
        (204, "", true),
        (302, r#"{"securityCode":{"valid":true}}"#, false),
        (200, "SENTINEL", false),
    ] {
        let mut f = Flow::new("one").unwrap();
        f.accept("one", Request::SignIn, 409, "").unwrap();
        f.accept("one", Request::Send(Channel::Sms), 200, "")
            .unwrap();
        let result = f.accept("one", Request::Verify, code, body);
        assert_eq!(result.is_ok(), ok);
        assert!(!format!("{result:?}").contains("SENTINEL"));
        f.cancel();
        assert_eq!(f.stage(), Stage::SignedOut);
        assert_eq!(
            f.accept("one", Request::Finish, 200, ""),
            Err(Error::Conflict)
        );
    }
}

#[test]
fn authenticated_revocation_and_expiry_are_terminal() {
    use ferrylight_icloud::session::must_clear;
    for status in [0, 200, 403, 429, 503] {
        assert!(!must_clear(100, 99, status));
        assert!(must_clear(100, 100, status));
    }
    for status in [401, 421] {
        assert!(must_clear(100, 1, status));
    }
}
