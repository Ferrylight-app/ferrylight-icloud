//! Host-driven sign-in for the authenticated TLS web protocol. Keep both
//! proofs on that connection. A proof is not an authenticated session.
use crate::library::Error;
use pbkdf2::pbkdf2_hmac_array;
use sha2::{Digest, Sha256};
use srp::{ClientG2048, EphemeralSecret};
use zeroize::Zeroizing;

/// One fresh handshake per attempt. No Debug, Clone or serialization.
pub struct SignIn {
    secret: Zeroizing<EphemeralSecret>,
    public: Vec<u8>,
    identity: String,
}

/// Send only as m1 and m2 to the initiating authentication origin over TLS.
pub struct Proofs {
    pub m1: Zeroizing<[u8; 32]>,
    pub m2: Zeroizing<[u8; 32]>,
}

impl SignIn {
    pub fn begin(identity: &str) -> Result<Self, Error> {
        if identity.is_empty() || identity.len() > 4096 || identity.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        let mut secret = Zeroizing::new([0; 48]);
        getrandom::getrandom(&mut secret[..]).map_err(|_| Error::Denied)?;
        let public =
            ClientG2048::<Sha256>::new_with_options(false).compute_public_ephemeral(&secret[..]);
        Ok(Self {
            secret,
            public,
            identity: identity.to_owned(),
        })
    }

    /// The public value for signin/init, before base64 encoding.
    pub fn public_value(&self) -> &[u8] {
        &self.public
    }

    /// Consume the attempt exactly once. The caller owns and clears the password buffer.
    pub fn complete(
        self,
        protocol: &str,
        salt: &[u8],
        iterations: u32,
        server: &[u8],
        password: &[u8],
    ) -> Result<Proofs, Error> {
        if !(1..=128).contains(&salt.len())
            || !(1..=256).contains(&server.len())
            || !(1..=1_000_000).contains(&iterations)
            || !(1..=16384).contains(&password.len())
        {
            return Err(Error::Invalid);
        }
        // Both Apple variants require SHA-256 inside the negotiated password preparation.
        // Never export or persist this intermediate as a password verifier.
        let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(password)));
        let mut hex = Zeroizing::new(String::with_capacity(64));
        let input = match protocol {
            "s2k" => &digest[..],
            "s2k_fo" => {
                use std::fmt::Write;
                for b in digest.iter() {
                    write!(hex, "{b:02x}").map_err(|_| Error::Invalid)?;
                }
                hex.as_bytes()
            }
            _ => return Err(Error::Invalid),
        };
        let prepared = Zeroizing::new(pbkdf2_hmac_array::<Sha256, 32>(input, salt, iterations));
        let verifier = ClientG2048::<Sha256>::new_with_options(false)
            .process_reply(
                &self.secret[..],
                self.identity.as_bytes(),
                &prepared[..],
                salt,
                server,
            )
            .map_err(|_| Error::Denied)?;
        let m1: [u8; 32] = verifier.proof().try_into().map_err(|_| Error::Invalid)?;
        // Unlike a two-message verifier exchange, signin/complete sends both proofs.
        let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(verifier.key())));
        let m2 = srp::utils::compute_m2::<Sha256>(&self.public, &m1.into(), &key[..]);
        Ok(Proofs {
            m1: Zeroizing::new(m1),
            m2: Zeroizing::new(m2.into()),
        })
    }
}
