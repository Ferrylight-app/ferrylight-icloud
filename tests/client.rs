use ferrylight_icloud::{
    client::{Cancellation, Client, Session, Store},
    library::{Catalog, Error},
};
use std::{
    io::Read,
    net::TcpListener,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

struct Host {
    owner: &'static str,
    origin: String,
    clears: Arc<AtomicUsize>,
    fail: bool,
}
impl Store for Host {
    fn load(&mut self, _: &str) -> Result<Session, Error> {
        Ok(Session {
            owner: self.owner.to_string(),
            origin: self.origin.clone(),
            address: None,
            token: "synthetic-session-only".into(),
            expires: u64::MAX,
        })
    }
    fn clear(&mut self, owner: &str) -> Result<(), Error> {
        assert_eq!(owner, self.owner);
        self.clears.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
}
fn host(origin: &str) -> Host {
    Host {
        owner: "one",
        origin: origin.into(),
        clears: Arc::default(),
        fail: false,
    }
}
const TIMEOUT: Duration = Duration::from_secs(3);

#[test]
fn rejects_misbound_origins_and_sessions_before_io() {
    for origin in [
        "http://localhost:9000",
        "http://127.0.0.1:80",
        "http://127.0.0.1:8080/a",
        "http://127.0.0.1:8080@host",
        "https://example.invalid",
    ] {
        for local in [true, false] {
            assert!(matches!(
                Client::open(host(origin), "one", local, TIMEOUT, Cancellation::default()),
                Err(Error::Denied)
            ));
        }
    }
    let h = host("http://127.0.0.1:9999");
    assert!(matches!(
        Client::open(h, "two", true, TIMEOUT, Cancellation::default()),
        Err(Error::Scope)
    ));
}
#[test]
fn logout_is_terminal_even_on_store_failure() {
    let mut h = host("http://127.0.0.1:9999");
    h.fail = true;
    let clears = h.clears.clone();
    let mut c = Client::open(h, "one", true, TIMEOUT, Cancellation::default()).unwrap();
    let mut foreign = Catalog::new("two", "z").unwrap();
    assert_eq!(c.refresh(&mut foreign), Err(Error::Scope));
    assert!(matches!(
        c.fetch(&foreign, "a", "original"),
        Err(Error::Scope)
    ));
    assert_eq!(c.logout(), Err(Error::Io));
    assert_eq!(c.libraries(), Err(Error::Expired));
    assert_eq!(clears.load(Ordering::SeqCst), 1);
}
#[test]
fn cancellation_reaps_a_stalled_request_without_revoking_the_session() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let h = host(&format!("http://{}", listener.local_addr().unwrap()));
    let clears = h.clears.clone();
    let token = Cancellation::default();
    let mut c = Client::open(h, "one", true, TIMEOUT, token.clone()).unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut b = [0; 512];
        assert!(socket.read(&mut b).unwrap() > 0);
        token.cancel();
        while socket.read(&mut b).unwrap() > 0 {}
    });
    let start = Instant::now();
    assert_eq!(c.libraries(), Err(Error::Cancelled));
    peer.join().unwrap();
    assert!(start.elapsed() < TIMEOUT);
    assert_eq!(clears.load(Ordering::SeqCst), 0);
}

#[test]
fn refresh_uses_checkpoint_and_rolls_back_a_failed_transaction() {
    use std::io::{BufRead, BufReader, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let h = host(&format!("http://{}", listener.local_addr().unwrap()));
    let mut c = Client::open(h, "one", true, TIMEOUT, Cancellation::default()).unwrap();
    let peer = thread::spawn(move || {
        for (request, body) in [
            ("zone=z", r#""token":"a&b","changes":[]"#),
            (
                "zone=z&base=a%26b",
                r#""base":"a&b","next":"p 2","changes":[{"id":"x","kind":"image","master":{},"asset":{}}]"#,
            ),
            (
                "zone=z&base=a%26b&cursor=p%202",
                r#""base":"a&b","cursor":"wrong","token":"b","changes":[]"#,
            ),
            (
                "zone=z&base=a%26b",
                r#""base":"a&b","token":"b","changes":[]"#,
            ),
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, format!("GET /pages?{request} HTTP/1.1\r\n"));
            for line in reader.lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(
                socket,
                "HTTP/1.0 200 OK\r\n\r\n{{\"owner\":\"one\",\"zone\":\"z\",\"status\":200,{body}}}"
            )
            .unwrap();
        }
    });
    let mut catalog = c.read("z").unwrap();
    assert_eq!(c.refresh(&mut catalog), Err(Error::Cursor));
    assert_eq!(catalog.token(), Some("a&b"));
    assert_eq!(catalog.ids().count(), 0);
    c.refresh(&mut catalog).unwrap();
    assert_eq!(catalog.token(), Some("b"));
    peer.join().unwrap();
}

#[test]
fn checkpoint_keys_partition_identical_resources_by_owner_and_origin() {
    fn key(owner: &'static str, origin: &str) -> String {
        let mut h = host(origin);
        h.owner = owner;
        let c = Client::open(h, owner, true, TIMEOUT, Cancellation::default()).unwrap();
        let mut catalog = Catalog::new(owner, "z").unwrap();
        let item = serde_json::json!({"id":"a","kind":"image","asset":{},"master":{"resOriginalRes":{"value":{"size":2,"sha256":"0".repeat(64)}}}});
        catalog
            .refresh(
                owner,
                &[serde_json::json!({"zone":"z","status":200,"token":"t","changes":[item]})],
                || false,
            )
            .unwrap();
        c.partial_key(&catalog, "a", "original").unwrap()
    }
    let first = key("one", "http://127.0.0.1:8080");
    assert_ne!(first, key("two", "http://127.0.0.1:8080"));
    assert_ne!(first, key("one", "http://127.0.0.1:8081"));
}
