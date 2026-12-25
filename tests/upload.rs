use ferrylight_icloud::{
    library::Error,
    upload::{send, Manifest, Receipt, Slot, Transport},
};

use sha2::{Digest, Sha256};

#[derive(Default)]
struct Mock {
    data: Vec<Vec<u8>>,
    committed: Option<Manifest>,
    reservation: Option<Manifest>,
    uncertain: bool,
    calls: usize,
}
impl Transport for Mock {
    fn reserve(&mut self, manifest: &Manifest) -> Result<Slot, Error> {
        if let Some(stored) = &self.committed {
            return Ok(Slot::Complete(stored.clone()));
        }
        if self
            .reservation
            .as_ref()
            .is_some_and(|prior| prior != manifest)
        {
            return Err(Error::Scope);
        }
        self.reservation = Some(manifest.clone());
        self.data.resize(manifest.parts.len(), Vec::new());
        Ok(Slot::Pending(self.data.iter().map(Vec::len).collect()))
    }
    fn append(&mut self, index: usize, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        if self.data[index].len() != offset {
            return Err(Error::Range);
        }
        self.data[index].extend(bytes);
        Ok(())
    }
    fn commit(&mut self, manifest: &Manifest) -> Result<Manifest, Error> {
        self.calls += 1;
        let actual: Vec<_> = self
            .data
            .iter()
            .map(|b| (b.len(), Sha256::digest(b).into()))
            .collect();
        if self.reservation.as_ref() != Some(manifest) || actual != manifest.parts {
            return Err(Error::Integrity);
        }
        self.committed = Some(manifest.clone());
        if self.uncertain {
            return Err(Error::Retry);
        }
        Ok(manifest.clone())
    }
    fn lookup(&mut self, _: &Manifest) -> Result<Option<Manifest>, Error> {
        Ok(self.committed.clone())
    }
}
#[test]
fn paired_upload_resume_and_uncertain_commit() {
    let original = vec![42; 65537];
    let parts = [original.as_slice(), b"movie"];
    let mut transport = Mock {
        uncertain: true,
        ..Mock::default()
    };
    let mut calls = 0;
    assert_eq!(
        send(&mut transport, "owner", "zone", &parts, || {
            calls += 1;
            calls == 3
        }),
        Err(Error::Cancelled)
    );
    assert_eq!(transport.data[0].len(), 65536);
    assert_eq!(
        send(&mut transport, "other", "zone", &parts, || false),
        Err(Error::Scope)
    );
    assert_eq!(transport.calls, 0);
    assert_eq!(
        send(&mut transport, "owner", "zone", &parts, || false),
        Ok(Receipt::Reconciled)
    );
    assert_eq!(transport.data[0], original);
    assert_eq!(transport.data[1], b"movie");
    assert_eq!(
        send(&mut transport, "owner", "zone", &parts, || false),
        Ok(Receipt::Duplicate)
    );
    assert_eq!(transport.calls, 1);
}

#[test]
fn refuse_out_of_bounds_offsets_and_mismatched_evidence() {
    let mut transport = Mock {
        data: vec![vec![0; 4]],
        ..Mock::default()
    };
    assert_eq!(
        send(&mut transport, "owner", "zone", &[b"abc"], || false),
        Err(Error::Range)
    );
    assert_eq!(transport.calls, 0);
    assert_eq!(
        send(&mut transport, "owner", "zone", &[], || false),
        Err(Error::Invalid)
    );
    assert_eq!(
        send(&mut transport, "owner", "zone", &[b""], || false),
        Err(Error::Invalid)
    );
    assert_eq!(
        send(&mut transport, "owner", "zone", &[b"a", b"b", b"c"], || {
            false
        }),
        Err(Error::Invalid)
    );
}
#[test]
fn scoped_duplicate_must_match_all_evidence() {
    struct WrongOwner;
    impl Transport for WrongOwner {
        fn reserve(&mut self, manifest: &Manifest) -> Result<Slot, Error> {
            let mut other = manifest.clone();
            other.account = "elsewhere".into();
            Ok(Slot::Complete(other))
        }
        fn append(&mut self, _: usize, _: usize, _: &[u8]) -> Result<(), Error> {
            panic!()
        }
        fn commit(&mut self, _: &Manifest) -> Result<Manifest, Error> {
            panic!()
        }
        fn lookup(&mut self, _: &Manifest) -> Result<Option<Manifest>, Error> {
            panic!()
        }
    }
    assert_eq!(
        send(&mut WrongOwner, "owner", "zone", &[b"x"], || false),
        Err(Error::Integrity)
    );
}
#[test]
fn quota_denial_and_expiry_abort_before_commit() {
    struct Denied(bool);
    impl Transport for Denied {
        fn reserve(&mut self, _: &Manifest) -> Result<Slot, Error> {
            if self.0 {
                Err(Error::Limit)
            } else {
                Ok(Slot::Pending(vec![0]))
            }
        }
        fn append(&mut self, _: usize, _: usize, _: &[u8]) -> Result<(), Error> {
            Err(Error::Expired)
        }
        fn commit(&mut self, _: &Manifest) -> Result<Manifest, Error> {
            panic!()
        }
        fn lookup(&mut self, _: &Manifest) -> Result<Option<Manifest>, Error> {
            panic!()
        }
    }
    assert_eq!(
        send(&mut Denied(true), "owner", "zone", &[b"x"], || false),
        Err(Error::Limit)
    );
    assert_eq!(
        send(&mut Denied(false), "owner", "zone", &[b"x"], || false),
        Err(Error::Expired)
    );
}

#[test]
fn corrupt_partial_cannot_commit() {
    let mut transport = Mock {
        data: vec![vec![0]],
        ..Mock::default()
    };
    assert_eq!(
        send(&mut transport, "owner", "zone", &[b"abc"], || false),
        Err(Error::Integrity)
    );
    assert!(transport.committed.is_none());
}
