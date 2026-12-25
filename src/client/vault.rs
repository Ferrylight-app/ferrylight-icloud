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
    pub(super) fn gateway_local() -> Self {
        Self::new("ferrylight-fetch-local")
    }
    fn helper(&self) -> &'static str {
        match self.application {
            "ferrylight-cloud-test" | "ferrylight-fetch-local" => "secret-tool",
            _ => "/usr/bin/secret-tool",
        }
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

    fn profile(&self, owner: &str) -> Result<String, Error> {
        if self.application == "ferrylight-cloud-test" && owner == "fixture-login" {
            if let Some(raw) = std::env::var_os("FERRYLIGHT_TEST_NAMESPACE") {
                let key = raw.to_str().ok_or(Error::Invalid)?;
                if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::Invalid);
                }
                return Ok(format!("{owner}-{key}"));
            }
        }
        Ok(owner.to_owned())
    }

    pub(super) fn claim(&mut self, owner: &str) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        {
            use sha2::{Digest, Sha256};
            use std::os::{
                linux::net::SocketAddrExt,
                unix::net::{SocketAddr, UnixListener},
            };
            let scope = format!(
                "{}-{}",
                self.application,
                crate::hex(&Sha256::digest(self.profile(owner)?))
            );
            let addr = SocketAddr::from_abstract_name(scope).map_err(|_| Error::Invalid)?;
            self.lease = Some(UnixListener::bind_addr(&addr).map_err(|_| Error::Conflict)?);
            self.owner = Some(owner.to_owned());
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = owner;
            Err(Error::Denied)
        }
    }

    pub(super) fn save_fixture(&self, session: &Session) -> Result<(), Error> {
        if self.application != "ferrylight-cloud-test"
            || session.owner != "fixture-login"
            || self.owner.as_ref() != Some(&session.owner)
        {
            return Err(Error::Scope);
        }
        self.save(session)
    }

    pub(super) fn save_gateway(&self, session: &Session) -> Result<(), Error> {
        if !matches!(
            self.application,
            "ferrylight-fetch" | "ferrylight-fetch-local"
        ) || self.owner.as_ref() != Some(&session.owner)
        {
            return Err(Error::Scope);
        }
        self.save(session)
    }

    fn save(&self, session: &Session) -> Result<(), Error> {
        use std::io::Write;
        let raw = serde_json::to_vec(&serde_json::json!({"owner":session.owner,"origin":session.origin,"token":session.token,"expires":session.expires,"address":session.address})).map_err(|_| Error::Invalid)?;
        if raw.len() > 4096 {
            return Err(Error::Limit);
        }
        let mut child = Command::new("/usr/bin/timeout")
            .args([
                "-k",
                "1",
                "8",
                self.helper(),
                "store",
                "--label=Ferrylight session",
                "application",
                self.application,
                "profile",
                &self.profile(&session.owner)?,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Denied)?;
        let sent = child.stdin.take().ok_or(Error::Io)?.write_all(&raw);
        if !child.wait().map_err(|_| Error::Io)?.success() || sent.is_err() {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn call(&self, action: &str, owner: &str) -> Result<Vec<u8>, Error> {
        let helper = self.helper();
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
                &self.profile(owner)?,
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
            self.claim(owner)?;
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
