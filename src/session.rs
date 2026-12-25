//! Offline state transitions for sanitized response transcripts. This does not authenticate anyone.
//! Never expose Flow as an authorization decision or pass it passwords, codes, cookies or tokens.
use crate::{label, library::Error, MAX_PAGE};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Device,
    Sms,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    SignedOut,
    Challenge,
    Code(Channel),
    Verified,
    Trusted,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    SignIn,
    Send(Channel),
    Verify,
    Trust,
    Finish,
    Validate,
}

pub struct Flow {
    owner: String,
    stage: Stage,
}

impl Flow {
    pub fn new(owner: &str) -> Result<Self, Error> {
        if owner.len() > 256 || label(&Value::from(owner)).is_none() {
            return Err(Error::Scope);
        }
        Ok(Self {
            owner: owner.into(),
            stage: Stage::SignedOut,
        })
    }
    pub fn stage(&self) -> Stage {
        self.stage
    }
    pub fn cancel(&mut self) {
        self.stage = Stage::SignedOut;
    }

    /// Replay one caller-initiated operation. Errors preserve the previous route unless expired.
    /// The caller must separately authenticate and verify the source of every transcript.
    pub fn accept(
        &mut self,
        owner: &str,
        request: Request,
        status: u16,
        body: &str,
    ) -> Result<Stage, Error> {
        if self.owner != owner {
            return Err(Error::Scope);
        }
        if body.len() > MAX_PAGE {
            return Err(Error::Limit);
        }
        match status {
            401 | 421 => {
                self.cancel();
                return Err(Error::Expired);
            }
            429 | 500..=599 => return Err(Error::Retry),
            100..=499 => (),
            _ => return Err(Error::Invalid),
        }
        let next = match (self.stage, request) {
            (Stage::SignedOut, Request::SignIn) if status == 409 => Stage::Challenge,
            (Stage::SignedOut, Request::SignIn) if status == 200 => Stage::Trusted,
            (Stage::Challenge | Stage::Code(_), Request::Send(channel))
                if matches!(status, 200 | 202 | 204) =>
            {
                Stage::Code(channel)
            }
            (Stage::Code(channel), Request::Verify) => {
                if !verified(channel, status, body)? {
                    return Err(Error::Denied);
                }
                Stage::Verified
            }
            (Stage::Verified, Request::Trust) if matches!(status, 200 | 204) => Stage::Trusted,
            (Stage::Trusted, Request::Finish) | (Stage::Active, Request::Validate)
                if status == 200 =>
            {
                Stage::Active
            }
            _ if !(200..300).contains(&status) => return Err(Error::Denied),
            _ => return Err(Error::Conflict),
        };
        self.stage = next;
        Ok(next)
    }
}

fn verified(channel: Channel, status: u16, body: &str) -> Result<bool, Error> {
    let success = matches!(status, 200 | 204);
    if !(success || status == 409 && channel == Channel::Sms) {
        return Ok(false);
    }
    if body.is_empty() {
        return Ok(status == 204);
    }
    let data: Value = serde_json::from_str(body).map_err(|_| Error::Invalid)?;
    let fields = data.as_object().ok_or(Error::Invalid)?;
    let Some(code) = fields.get("securityCode") else {
        return Ok(false);
    };
    let code = code.as_object().ok_or(Error::Invalid)?;
    for key in ["securityCodeLocked", "tooManyCodesValidated"] {
        if code.get(key).is_some_and(|flag| flag != false) {
            return Ok(false);
        }
    }
    Ok(code.get("valid") == Some(&Value::Bool(true)))
}

/// Whether a host must discard the session after an authenticated response.
/// Use status zero for a local expiry check. Never pass an anonymous CDN response.
pub fn must_clear(expires: u64, now: u64, status: u64) -> bool {
    now >= expires || revoked(status)
}

/// Only authenticated requests may revoke a host session.
pub(crate) fn revoked(status: u64) -> bool {
    matches!(status, 401 | 421)
}
