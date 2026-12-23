use ferrylight_icloud::{
    client::{Cancellation, Client, Session, Store},
    library::Error,
};
use std::{
    net::TcpListener,
    sync::{mpsc, Arc, Barrier},
    thread,
    time::{Duration, Instant},
};
struct TestProfile(String);
impl Store for TestProfile {
    fn load(&mut self, owner: &str) -> Result<Session, Error> {
        Ok(Session {
            owner: owner.to_owned(),
            origin: self.0.clone(),
            address: None,
            token: "synthetic-concurrency-probe".to_owned(),
            expires: u64::MAX,
        })
    }
    fn clear(&mut self, _: &str) -> Result<(), Error> {
        panic!("cancellation revoked profile")
    }
}

#[test]
fn concurrent_budget_survives_cancellation_waves() {
    const WAIT: Duration = Duration::from_secs(8);
    for _ in 0..10 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let cancel = Cancellation::default();
        let (send, recv) = mpsc::channel();
        let barrier = Arc::new(Barrier::new(25));
        let mut threads = Vec::new();
        for _ in 0..24 {
            let mut client = Client::open(
                TestProfile(origin.clone()),
                "profile",
                true,
                WAIT,
                cancel.clone(),
            )
            .unwrap();
            let ready = barrier.clone();
            let notify = send.clone();
            threads.push(thread::spawn(move || {
                ready.wait();
                notify.send(client.libraries().err()).unwrap();
            }));
        }
        barrier.wait();
        let start = Instant::now();
        let mut peers = Vec::new();
        while start.elapsed() < WAIT / 2 && peers.len() < 9 {
            if let Ok((conn, _)) = listener.accept() {
                peers.push(conn)
            } else if peers.len() == 8 {
                break;
            } else {
                thread::sleep(Duration::from_millis(5))
            }
        }
        let mut refused = 0;
        while refused < 16 && recv.recv_timeout(Duration::from_secs(1)) == Ok(Some(Error::Limit)) {
            refused += 1
        }
        let stopped = Instant::now();
        cancel.cancel();
        for worker in threads {
            worker.join().unwrap()
        }
        assert_eq!(peers.len(), 8);
        assert_eq!(refused, 16);
        assert!(stopped.elapsed() < WAIT / 2);
        drop(send);
        let results: Vec<_> = recv.into_iter().collect();
        assert_eq!(results.len(), 8);
        assert!(results.iter().all(|e| *e == Some(Error::Cancelled)));
    }
}
