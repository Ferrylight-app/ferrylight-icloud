# Direct Linux web session and media preview

Use disposable synthetic identities only. No live service was contacted.
The installed Linux CLI uses the public Rust `client::signin::SignIn` API
for the SRP handshake. The API accepts a negotiated challenge, returns the
two web proofs and consumes the ephemeral state. The embedded Python
front end uses an anonymous socket to that Rust code. Python still handles
terminal input, HTTPS, cookies, OTP, Secret Service and media operations.
Neither the gateway nor MCP has access. A full Rust session, Android cloud
API and Kotlin binding remain open.

## Installation and verification

From the extracted crate on Linux with Python 3.12, OpenSSL, Secret Service,
libsecret tools and a locked Cargo cache, prepare a private installation.
Keep the installation prefix writable only by its owner. No Python
package installation is needed for the client.

```sh
cargo install --locked --offline --path . --root "$PWD/local"
```

Only the independent test peer uses the Python wheels in tests/direct.lock.
CI runs tests/direct.py inside tests/vault.sh with a new D-Bus service,
a temporary keyring, fresh TLS certificate and randomly generated data.
Run the package checks with bash ci/package.sh from a clean checkout in
the preview workflow environment. The test only changes the network peer
and credential store environment. It never uses a real session.

The command grammar is
`ferrylight-cloud direct --local-ca CA --port PORT PROFILE OPERATION`.
The two local arguments must be supplied together. They route all sockets
to 127.0.0.1 with the given CA, require an @example.invalid identity and
partition the store by certificate digest and port. Omitting both selects
external endpoints. Do not do that during testing. The credential prompts
cannot tell synthetic secrets from real ones.

* login reads ID and password, then a six-digit code when challenged.
  Supply one line per entry on a private pipe or use the hidden terminal
  prompts. Use --resend to request another trusted-device code or --sms ID
  for a known phone selector. Each failed attempt ends the process.
* restore validates the session and compares the owner. renew calls
  accountLogin using the saved token and persists the rotated credentials.
  account requests storageUsageInfo and reports quota and family usage
  without names. Add --shared SharedSync-ID OWNER_RECORD to count unique
  user identities from the zone-wide share. Use synthetic identifiers.
* logout removes the local profile first and attempts revocation.
  A revocation-uncertain error leaves the remote outcome unknown.
* delta ZONE reads private changes, resolves sparse CPLAsset records,
  and returns a map of updated flags and versions, with null for removals.
  A cursor in the protected session is scoped to the profile, DSID, host
  and zone. It advances only after the final validated page and lookups.
  A CHANGE_TOKEN_EXPIRED zone answer triggers one replay from the beginning
  with reset=true. The consumer must replace its view after a reset.
  This is a bounded change feed, not a durable downstream queue. A crash
  after saving but before consuming stdout can require a fresh crawl.
* favorite ZONE ASSET CHANGE_TAG checks the version and confirms the
  resulting flag and new version through the delta. plan-restore ZONE ASSET
  returns a confirmation for a currently trashed, visible, unexpunged item.
  restore-asset ZONE ASSET CONFIRMATION checks that owner, profile, zone,
  record and version still match before requesting isDeleted=0.
  A failed verification after a write has uncertain outcome. Read before
  retrying. These commands do not implement deletion or permanent erasure.
* catalog ZONE projects album membership and person-to-crop relationships
  from changes/zone. It omits names, merged people and deleted entries.
  rename-album PrimarySync ALBUM TAG reads a new name on stdin. It checks
  the tag, then verifies by lookup and skips an already matching title.
* download ZONE MASTER OUTPUT SHA256 checks the original against a trusted
  digest. Add --motion SHA256 to also request resOriginalVidComplRes and
  publish OUTPUT.mov. Use a private, exclusively controlled directory.
  Interrupted bytes are kept in mode-0600 part files. Each retry resolves
  fresh URLs, requires exact range and length and rehashes the full content.
  Both resources must verify before publication. Linking separate files
  cannot guarantee atomicity across a power loss. Clear stale private
  partials manually if abandoning the operation.
* upload PrimarySync JOB_UUID INPUT SHA256 sends one JPEG, MOV or MP4 up
  to 16 MiB. Use a regular private basename. It reserves via createUploadUrl,
  posts raw bytes without cookies, registers the receipt via putAsset and
  rereads the linked master and asset. A repeated completed job verifies
  instead of registering again. Pending jobs block automatic re-registration
  after a lost response. No resumable upstream write or Live pair creation
  protocol has been verified. Upload and download are separate contracts.

The output is one JSON object. Check exit status (0 success, 1 failure,
130 cancellation), ok, stage, authenticated and codeAccepted separately.
An accepted code can still leave the client unauthenticated. No raw server
error is forwarded. Only a trusted, owner-bound account with a secure
web cookie is stored. Local session material stays in Secret Service.
If saving fails after remote rotation, recovery may require a new login.

The sign-in sequence follows the public [icloudpd 1.36.2 reference](https://github.com/icloud-photos-downloader/icloud_photos_downloader/tree/7c6eb78437be996e15adb8716e23d187387dc518/src/pyicloud_ipd)
and its [MIT notice](../clients/icloudpd-LICENSE.md). The RustCrypto SRP library is pinned
to 0.7.0-rc.3, a prerelease with the Apple identity option. Interoperability
tests use a separate Python srp 1.0.22 verifier with six 1.17.0, ASCII and
Unicode inputs, both variants and 12000 and 17001 iterations. The protocol
SHA-256 prehash feeds PBKDF2 only. The client never returns it to Python.
Explicit Rust buffers are cleared on drop. This does not guarantee erasure
of interpreter, OS or third-party library copies. No plaintext password fallback.
The local test negotiates s2k and s2k_fo and independently verifies proofs.
Device enrollment, security keys, ADP approval, region-specific domains,
repair and phone discovery remain unsupported. The quota, remote logout,
Photos write schema and signed media transport are experimental assumptions.
The pinned downloader supplies no end-to-end photo upload oracle. Success
against a local peer does not establish compatibility with Apple.
