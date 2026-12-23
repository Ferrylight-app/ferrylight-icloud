//! Secret Service adapter. Provision via a trusted host, outside the CLI.
use super::{Error, Session, Store};
use std::process::{Command, Stdio};

pub struct Vault {
    application: &'static str,
    owner: Option<String>,
    #[cfg(target_os = "linux")]
    lease: Option<std::os::unix::net::UnixListener>,
}

impl Vault {
    pub fn gateway() -> Self {
        Self::new("ferrylight-fetch")
    }
    pub(super) fn cloud(test: bool) -> Self {
        Self::new(if test {
            "ferrylight-cloud-test"
        } else {
            "ferrylight-cloud"
        })
    }
    fn new(application: &'static str) -> Self {
        Self {
            application,
            owner: None,
            #[cfg(target_os = "linux")]
            lease: None,
        }
    }

    fn call(&self, action: &str, owner: &str) -> Result<Vec<u8>, Error> {
        let helper = if self.application == "ferrylight-cloud-test" {
            "secret-tool"
        } else {
            "/usr/bin/secret-tool"
        };
        let out = Command::new("/usr/bin/timeout")
            .args([
                "-k",
                "1",
                "8",
                helper,
                action,
                "application",
                self.application,
                "profile",
                owner,
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| Error::Denied)?;
        if !out.status.success() || out.stdout.len() > 4096 {
            return Err(Error::Denied);
        }
        Ok(out.stdout)
    }
}

impl Store for Vault {
    fn load(&mut self, owner: &str) -> Result<Session, Error> {
        #[cfg(target_os = "linux")]
        {
            use sha2::{Digest, Sha256};
            use std::os::{
                linux::net::SocketAddrExt,
                unix::net::{SocketAddr, UnixListener},
            };
            let scope = format!("{}-{:x}", self.application, Sha256::digest(owner));
            let addr = SocketAddr::from_abstract_name(scope).map_err(|_| Error::Invalid)?;
            self.lease = Some(UnixListener::bind_addr(&addr).map_err(|_| Error::Conflict)?);
            let session: Session =
                serde_json::from_slice(&self.call("lookup", owner)?).map_err(|_| Error::Invalid)?;
            if session.owner != owner {
                return Err(Error::Scope);
            }
            self.owner = Some(owner.to_owned());
            Ok(session)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = owner;
            Err(Error::Denied)
        }
    }
    fn clear(&mut self, owner: &str) -> Result<(), Error> {
        if self.owner.as_deref() != Some(owner) {
            return Err(Error::Scope);
        }
        self.call("clear", owner)?;
        self.owner = None;
        Ok(())
    }
}
