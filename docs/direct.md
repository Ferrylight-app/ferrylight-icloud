# Direct Linux web session and media preview

Use disposable synthetic identities only. No live service was contacted.
This is a distinct command in the installed Rust executable. It runs its
embedded Python implementation under isolated system Python. Neither the
gateway, the pre-provisioned CloudKit reader nor MCP receives these secrets.
There is no public Rust or Kotlin API to this session yet.

## Installation and verification

From the extracted crate on Linux with Python 3.12, OpenSSL, Secret Service,
libsecret tools and a locked Cargo cache, prepare a private installation.
The second command needs a wheel cache or PyPI access for two MIT packages.
Each upstream wheel retains its license. The program checks both hashes
against the embedded lock before importing. Keep the installation prefix
writable only by its owner.

```sh
prefix="$PWD/local"
cargo install --locked --offline --path . --root "$prefix"
python3 -m pip download --only-binary=:all: --require-hashes --no-deps -r clients/direct.lock -d "$prefix/lib/ferrylight-direct"
```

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
  account additionally requests quota. It returns counts only.
* logout removes the local profile first and attempts revocation.
  A revocation-uncertain error leaves the remote outcome unknown.
* download ZONE MASTER OUTPUT SHA256 checks the original against a trusted
  digest and publishes without overwriting an existing file. Use a private
  working directory. OUTPUT must be a basename.
* upload ZONE NEW_ASSET INPUT SHA256 sends one new JPEG up to 16 MiB.
  Supply a regular single-link basename and expected digest. The client
  requests a CloudKit asset slot, sends multipart data without cookies and
  requests atomic creation of a master and asset. It checks both records
  again. Do not retry an uncertain commit blindly. No Live pairing, range
  resume or orphan cleanup is implemented.
* favorite ZONE ASSET CHANGE_TAG checks the version before setting the flag
  and rereads the record. It does not update the existing snapshot cache.

The output is one JSON object. Check exit status (0 success, 1 failure,
130 cancellation), ok, stage, authenticated and codeAccepted separately.
An accepted code can still leave the client unauthenticated. No raw server
error is forwarded. Only a trusted, owner-bound account with a secure
web cookie is stored. Local session material stays in Secret Service.
If saving fails after remote rotation, recovery may require a new login.

The sign-in sequence follows the public [icloudpd 1.36.2 reference](https://github.com/icloud-photos-downloader/icloud_photos_downloader/tree/7c6eb78437be996e15adb8716e23d187387dc518/src/pyicloud_ipd)
and its [MIT notice](../clients/icloudpd-LICENSE.md). The SRP implementation
comes from srp 1.0.22 with six 1.17.0. No plaintext password fallback.
The local test negotiates s2k and s2k_fo and independently verifies proofs.
Device enrollment, security keys, ADP approval, region-specific domains,
repair and phone discovery remain unsupported. The quota, remote logout,
Photos write schema and signed media transport are experimental assumptions.
The pinned downloader supplies no end-to-end photo upload oracle. Success
against a local peer does not establish compatibility with Apple.
