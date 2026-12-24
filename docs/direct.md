# Direct Rust web session and media preview

Use disposable synthetic identities only. No live service was contacted.
The installed Linux direct command calls the public Rust `client::direct::Direct`
API. The same process handles terminal input, RustCrypto SRP, rustls HTTPS,
cookie validation, challenge, reads and writes. The host implements `Host`
for one serialized profile. The Linux adapter uses the libsecret-1 shared
library with no plaintext fallback. Earlier Python preview sessions must be
cleared and recreated. Neither gateway nor MCP receives these credentials.

The [Android AAR](../clients/android/README.md) exposes a scoped subset through
UniFFI. It encrypts state with Android Keystore AES-GCM, with the profile as
authenticated data. CI creates a test CA, disposable synthetic inputs and
a peer accessible via adb reverse, checks cancellation and trust denial,
rejects one delta delivery, accepts the replay, force-stops the probe and
checks restore, quota, the next delta and local logout. The test APK needs
INTERNET and is discarded. This is separate from the offline kit and Gallery.
The production-flavor AAR has no test root. Phone compatibility is unverified.

## Installation and verification

From the extracted crate on Linux with Secret Service, libsecret-1 and a locked Cargo cache, prepare a private installation.
Keep the installation prefix writable only by its owner. No Python
package installation is needed for the client.

```sh
cargo install --locked --offline --path . --root "$PWD/local"
```

The separate test peer uses Python 3.12, OpenSSL, secret-tool and the Python wheels in tests/direct.lock.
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
  It requires explicit success, then probes validate with the original cookie
  and reports only rejection
  of that cookie on 401. A live cookie after HTTP 200, transport failure
  or ambiguous result gives revocation-uncertain. This cannot establish
  revocation of any other token. local-logout clears storage with no network
  call and returns remote=not-requested.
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
  Sparse acknowledgements without a zone or changed field require a
  separate scoped lookup and a matching new tag before delta confirmation.
  If isDeleted is still absent after lookup, write-uncertain blocks a replay
  of that same confirmation in this protected session. Clearing the profile
  discards this protection. Reconcile independently before taking more action.
* plan-hide, plan-unhide and plan-trash take ZONE ASSET. Supply the returned
  confirmation to hide-asset, unhide-asset or trash-asset with ZONE ASSET.
  The token binds the operation and current change tag to this profile and
  zone. Trash is a conditional isDeleted update. No permanent erasure is
  implemented. Only use the loopback test peer with disposable data.
* catalog ZONE projects album membership and person-to-crop relationships
  from changes/zone. Album items use position then ID, with duplicate
  membership collapsed. Person merges resolve across pages with a 64-hop
  bound. Cycles fail. Deleted crops, unassigned crops and names are omitted.
  Add --labels to include album, memory and person names in private output.
  The hierarchy rejects cycles and missing parents. Memory links are limited
  to UUIDs embedded as text. Binary plist decoding is incomplete.
  catalog-changes ZONE uses a separate checkpoint for invalidations and
  returns a replacement snapshot when the cursor expires.
* smart ZONE KIND pages through ALL, HIDDEN, DELETED, BURST, FAVORITE, VIDEO,
  LIVE, PANORAMA, SCREENSHOT, SLOMO or TIMELAPSE. face-file ZONE PERSON CROP
  SHA256 OUTPUT checks ownership and writes a new private file on a digest match.
* create-folder PrimarySync JOB and create-album PrimarySync JOB [FOLDER]
  read a name from stdin. Reuse an opaque job ID of at least 16 characters
  to check the original result. An unknown ID after an ambiguous write
  blocks further creation for that job. add-member PrimarySync ALBUM ASSET
  verifies membership by lookup. Removed members are not auto-restored.
  rename-album PrimarySync ALBUM TAG reads a new name on stdin. It checks
  the tag, then verifies by lookup and skips an already matching title.
* download ZONE MASTER OUTPUT SHA256 checks the original against a trusted
  digest. Add --motion SHA256 to also request resOriginalVidComplRes and
  publish OUTPUT.mov. Use a private, exclusively controlled directory.
  Interrupted bytes are kept in mode-0600 part files. Each retry resolves
  fresh URLs and rehashes the full content. A full HTTP 200 response
  to a range request restarts at byte zero. HTTP 206 must match the exact
  range and length. A retry can finish an interrupted first hard link
  only when the verified staging file and destination are the same inode.
  Both resources must verify before publication. Linking separate files
  cannot guarantee atomicity across a power loss. Clear stale private
  partials manually if abandoning the operation.
* check-retention ZONE ASSET MASTER OUTPUT CUTOFF_MS requires an asset
  date strictly before the UTC Unix cutoff in milliseconds, at most now.
  check-cleanup ZONE ASSET MASTER OUTPUT omits the date filter. Both are
  **read-only preflights**. They require a protected download receipt,
  explicit live state, matching versions and a complete local digest check,
  including the movie for a Live Photo. They repeat lookup to detect changes.
  Receipts use a hash of the zone binding, master and output name. Up to 32
  are kept per profile before rotating the set. A changed or missing file,
  stale receipt or incomplete response fails closed. Neither command
  authorizes removal or establishes a complete library baseline.
* Linux policy operations require a fresh download receipt, an exclusively
  controlled private working directory and PrimarySync. For one explicit
  ASSET MASTER OUTPUT triple run `plan-retention PrimarySync ASSET MASTER OUTPUT CUTOFF_MS`.
  Inspect the selection and keep its confirmation private. Only
  `apply-retention PrimarySync ASSET MASTER OUTPUT CUTOFF_MS CONFIRMATION`
  requests a conditional move to Recently Deleted. It checks the resulting
  version and both copies again. An error after a write requires inspection.
  Never infer deletion from a missing item. Each selection reads the asset
  feed from the beginning with a limit of 64 pages of 200 records. Missing
  completion flags, duplicate assets, shared masters and ambiguous states fail.
* After a recorded active baseline and an explicit deleted version, run
  `plan-cleanup PrimarySync ASSET MASTER OUTPUT`. Keep this second confirmation
  for both `quarantine PrimarySync ASSET MASTER OUTPUT CONFIRMATION` and
  `restore-local PrimarySync ASSET MASTER OUTPUT CONFIRMATION`. Quarantine
  rechecks the full feed around remote and local digest checks. Each verified
  component moves to a hidden sibling without replacement. This does not free
  space. For an interrupted pair, repeat the same operation or restore with
  the original confirmation, profile and directory. Restore requires a valid
  session and the protected journal. Preserve both until restoration.
  No permanent removal, batch policy or concurrent writers are supported.
* upload PrimarySync JOB_UUID INPUT SHA256 sends one JPEG, HEIC, MOV or MP4 up
  to a 16 GiB input bound. Use an exclusively controlled regular file. It
  validates before and after transmission, requires quota and a FINISHED
  CheckIndexingState response, reserves via createUploadUrl,
  posts raw bytes without cookies, registers the receipt via putAsset and
  rereads the linked master and asset around a fresh streaming SHA-256
  verification of the full signed original, including on duplicate responses.
  The protected queue retains acknowledged IDs even if indexing delays
  lookup. Repeating the job verifies those IDs without sending the file again.
  A transport I/O failure before
  registration allows one automatic restart from byte zero with a fresh
  reservation. The protected queue retains the UUID, name, digest and
  phase across restarts. Rerun the same command after a process exit.
  The synthetic tests cover a JPEG and 17 MiB and 2 GiB + 65537 byte streams,
  including a disconnect after 32768 bytes. The per-request timeout is
  300 seconds for bulk uploads and 12 seconds for control calls. A completed job verifies
  instead of registering again. Pending jobs block automatic re-registration
  after a lost response (commit-uncertain). Supply a matching candidate via
  recover-upload PrimarySync JOB_UUID MASTER ASSET to verify the linked
  records, full original content and unchanged tags before accepting it.
  verify-live PrimarySync MASTER ASSET STILL_SHA256 MOVIE_SHA256 checks
  both existing resources. The isolated peer also supports the experimental
  `upload-live PrimarySync JOB_UUID STILL.jpg SHA256 SLOT_UUID MOVIE.mov MOVIE_SHA256`.
  Both reservations must fit the quota. One registration carries both receipts.
  Recovery checks both digests, including on replay. The reference does not
  establish this two-receipt schema. Production pair creation stays disabled.
  No resumable upstream write protocol has been verified.

## Mobile command adapter on Linux

Use `ferrylight-cloud --mobile --local-ca CA --port PORT COMMAND --profile PROFILE`
against the isolated peer. Commands include session login, status, refresh and
logout (local only), live-check with --storage, --relogin, --albums or --people,
and contract-check --session PROFILE for a visible snapshot count and a
first-page sync token, positive asset date, linked master size and Base64
filename checks. The thumbnail must return HTTP 206 with a consistent byte
range for bytes 0 through 1023 (or EOF), then a bounded complete JPEG with
the same prefix. The reported digest covers the complete thumbnail. Add
--upload FILE JOB_UUID SHA256 --confirm-write to upload after this check.
A bare live-check lists private and shared zones, walks the visible primary
index, probes a JPEG, counts non-folder albums and reads the primary delta.
The first page supplies a cursor for the initial delta. Later runs use a
separate diagnostic cursor. For the first HEIC, video and Live companion found,
the client requests bytes 1024 through 2047, requires 206 and validates the
range, length and total against the linked master. Missing kinds are absent
from ranges. This samples the primary library only. The album and people views project
distinct fields without committing a shared cursor. People are provider
labels and memory links. The client does no face recognition.
For live-check writes use --write FILE JOB_UUID SHA256, --album-create FOLDER JOB
or --folder-create JOB with the title on stdin, or --album-add ALBUM ASSET
followed by up to 63 more distinct asset IDs. Append --confirm-write before
--profile. Batch membership reports the verified prefix as completed. After
a partial failure retry the whole list to recheck existing links and add missing
ones. The batch is not atomic. For an earlier album create, insert
--since-stdin immediately before --confirm-write and supply the title followed
by the prior change token on separate lines. This only reconciles an unambiguous
matching album with a fresh lookup. Missing or conflicting results stop the
operation without a create. Keep both inputs out of the command line.

Use --write DIR for one to 64 distinct JPEG, HEIC, MOV or MP4 files.
The contract-check --session PROFILE --upload DIR form accepts JPEG and MP4.
Both require a private relative directory and reject duplicate content.
With an explicit --profile the directory syntax accepts a line containing
WRITE on stdin in place of --confirm-write. Names are sorted and all sources
are checked before the first registration. Each name and digest identifies
one job. Retrying checks previous registrations by reading the remote bytes
and linked records. After a lost registration response use --recover-upload
with a verified pair of provider identifiers and the original job. The
directory job is the first 32 hex characters of SHA-256 over UTF-8
`mobile-v1/NAME/LOWERCASE_SHA256`, hyphenated as a UUID with hex characters
13 and 17 (one-based) set to 8 and a. The CLI rejects symlinks, extra
unrecognized files and unconfirmed writes. The session
subcommands also work without --mobile with an explicit --profile. Use synthetic
inputs only. A terminal prompts without echo. Never put secrets in arguments.
This adapter does not implement every legacy fixture command or its text output.
For pipes, specify the profile explicitly to select Direct. The separate
compatibility harness is not direct service evidence.

The output is one JSON object. Check exit status (0 success, 1 failure,
130 cancellation), ok, stage, authenticated and codeAccepted separately.
Contract checks additionally return status, exitCode, step, reason and a
value-free sequence of HTTP phases. Exit 3 signals an invalid response or
an unresolved registration, 4 an unavailable or rejected session and 5 a
transport failure, HTTP 429 or server error. Usage errors return 2.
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
of host, OS or third-party library copies. No plaintext password fallback.
The local test negotiates s2k and s2k_fo and independently verifies proofs.
Device enrollment, security keys, ADP approval, regional media access,
repair and phone discovery remain unsupported. The quota, remote logout,
Photos write schema and signed media transport are experimental assumptions.
The pinned downloader supplies no end-to-end photo upload oracle. Success
against a local peer does not establish compatibility with Apple.


The pinned ring TLS provider lacks hybrid post-quantum key exchange.
Only a secure root-path web token from setup is supported. Browser cookie
jar parity, regional sign-in and live token expiry behavior remain unverified.
The required protocol prehash is a blocking CodeQL finding pending resolution.
The synthetic verifier checks both protocols and watches request bodies,
the protected session and output for password, digest and derived key bytes.
The Rust and Python positive controls use isolated databases. No alert is waived.

## Installed Direct profiles on Linux

Use `ferrylight-download direct --help` for the supported subset. With a
provisioned Secret Service profile, select --auth-only, --list-libraries or --list-albums.
The launcher uses system Python and the installed Rust client. Supply up to
eight distinct -u names. Media operations require PrimarySync and domain com.
For authentication only, --domain cn selects fixed regional HTTPS origins
and a separate Secret Service namespace. Supplying an arbitrary host or
combining this realm with ADP access fails before credentials are read.
The default --password-provider keyring restores a saved profile.
For a single saved owner, --auth-only --password-provider console
[--mfa-provider console] permits reauthentication. Use a private terminal
or a dedicated input pipe. Watch, mail and scripts cannot share this path. The launcher writes one JSON line per profile with a one-based
index. Missing profiles do not prevent checking subsequent ones. Credentials are never command-line arguments. --watch-with-interval takes 0 to 86400 seconds and exits on a
failed cycle. --no-progress-bar or --log-level error suppresses progress.
An optional --notification-script must point to a trusted, owner-only
executable with an absolute path. It runs with no arguments, no vault
environment and a two-second timeout only after a validation HTTP 401.
Both the web UI and local SMTP are opt-in. For an isolated peer supply
both --local-ca and --port. Omitting both selects provider routing.


## Profile monitoring

Run `ferrylight-download direct --local-ca CA --port PORT -u PROFILE --auth-only
--watch-with-interval 60 --webui-api --webui-host 127.0.0.1` with a disposable
session. The first stdout line gives a loopback URL. Subsequent lines contain
JSON per profile. Use the form to resume or stop. Requests require the
original Host, matching Origin and the per-process token. No account data
or credentials are collected by the UI. Quiet error logging uses port 8080.
The UI can also approve or cancel console reauthentication with
--webui-api. Passwords and MFA codes stay on the console. Use --list-libraries instead of --auth-only for
private and shared zone names, or --list-albums for primary membership.
For local expiry notices see below.

## Local expiry mail

Use a disposable local SMTP listener with --smtp-host 127.0.0.1, --smtp-port
(1024 to 65535) and --notification-email target@example.invalid. Optionally
set --notification-email-from source@example.invalid. Only addresses in the
reserved example.invalid domain are allowed. The message identifies the
profile by ordinal only. STARTTLS requires TLS 1.3 and certificate validation.
The local test CA supplied with --local-ca also applies to the mail listener.
For SMTP authentication set --smtp-username user@example.invalid and
--smtp-password - with a single synthetic ASCII password line on a pipe.
The --smtp-no-tls switch requires the isolated local peer and forbids SMTP
credentials. The CLI reports notified separately from the profile failure.
A successful notice still exits 1. This does not demonstrate external mail
delivery, provider-specific login or account recovery.

### Isolated write diagnostic

Use only disposable fixtures with the local HTTPS peer. The diagnostic
`live-check --verify-write FILE.jpg JOB_UUID SHA256 --confirm-write` deliberately
transmits the same JPEG twice. It expects one new record, a change for that
asset, then a 409 referring to the original linked records. Both originals
must match the input digest. Do not run this on user data. A provider that
accepts the second copy will cause failure and may retain both copies.

Retrying an ambiguous initial registration reads a separate account-bound
delta. Only one visible candidate with a stable link and matching bytes can
be reconciled. This does not reconstruct the lost status or trigger the
second upload. Ambiguous changes require separate inspection.
`live-check --observe-cleanup JOB_UUID` is read-only. Run it after an
external removal event. It requires a deletion in the delta and a confirming
lookup. Neither a missing row nor the absence of a change is proof of cleanup.

On relogin an existing trust token is offered only for the same account
binding. A rejected cookie on contract-check permits one token exchange,
without forwarding the failed cookie. The first query exposes a bounded
summary of known field types alongside the HTTP trace. No values are copied.

## Deterministic mobile diagnostics

The installed tests use tests/mobile_dataset.py to construct fresh independent
catalogs and a timestamped 8×8 JPEG. The fixed epoch controls media metadata
and file times. Login nonces, TLS keys, protected profiles and elapsed time
remain fresh. No raw session data or transcripts are shipped. Every deployment
run must supply mobile-installed.json bound to the archive, installed binary,
revision and attempt. The consumer checks each stream separately, the two
storage hosts, ordered HTTP observations, content hashes and unchanged files.
Ten primary cases and two additional probes (HTTP truncation and delayed MP4
metadata) are mandatory. Their input hashes are pinned together with the
reference source revision and local JAR digest. The public job checks the
installed client against these reviewed synthetic expectations. That job
alone cannot pass commands.mobile_cli.
A comparison also requires a separately sourced reference run with the same
case input. No private reference executable is included or run in public CI.

The storage diagnostic checks setup.icloud.com and p00-setup.icloud.com.
A discrepancy in the projected totals, category amounts, family amounts or
flags fails the check. Catalog diagnostics report only known field names and
types. The mobile --albums and --people commands enumerate both private and
shared databases before reading PrimarySync. They expose zone counts and
distinguish JSON representation, declared wire types and reference targets.
The album check reads one sample outside the index. Only an explicit
NOT_FOUND for that ID counts as missing. A denied, empty, ambiguous or
foreign response fails. This sample does not classify every unindexed item.
No additional zones are crawled. Diagnostic counters exclude deleted records.
Person links use provider metadata and perform no recognition.

The installed probe requires one canonical JSON line for each operational
command and checks each exit and stream. Terminal prompts go to stderr.
Human help and the pre-network pipeline rejection have separate exact byte
checks. The public report contains digests and sanitized route observations.
Wire hosts, session prompts and JSON formatting are checked independently
of content effects. The fixed HTTP 200 probe advertises 15 bytes and sends
14. Both clients must fail at the index, with network status 5. The MP4
probe uses the packaged pattern, one registration, a later change with the
same ID and date, and an external synthetic tombstone. The JVM adapter uses
a response stream ending in EOF and the installed client uses a loopback TLS
socket. Only the latter tests the network stack.

Index statistics count repeated records across main, hidden and
deleted pages. Contract and operational queries retain strict ID checks.

A private directory with exactly capture-epoch and one ferrylight-live-*.jpg
selects a deliberate duplicate audit with live-check --write. It requires the
fixture's little-endian EXIF DateTimeOriginal and OffsetTimeOriginal, then
checks server capture time within two seconds and exact stability on the
duplicate readback. The server may already have registered the first asset
if metadata validation fails. Keep the profile for reconciliation. Never use
personal media for this diagnostic. The separate --observe-cleanup JOB
performs reads only. For a registered MP4, --observe-location JOB checks
the linked asset, capture date and revision across at most six ten-second
delta polls and reports presence only. It never writes location data.

### Direct profile switches and comparison scope

With `ferrylight-download direct --auth-only --username PROFILE`, use
`--password -` only with a private input pipe containing the account,
password and optional verification code on separate lines. Literal passwords
in arguments are rejected. For terminal input use `--password-provider console`.
Adding `--mfa-provider console` requests a verification push unless
`--mfa-no-auto-push` is set. Acceptance of a code still requires the final
account login. For one profile, `--cookie-directory PRIVATE` selects a
separate keyring namespace. The private directory holds a random namespace
marker. Keep the directory for subsequent restores and omit the password
option. No session cookies are imported from disk. On restore only,
`--adp-web-access` explicitly requests access for the saved account and
requires provider consent. The client cannot grant that permission.

For mobile contract-check, `--compat-json` provides the compact failure
report with allowlisted shape and reason. Use the default mode for extended
diagnostics. Both modes keep credentials and response bodies private.

The preview includes a diagnostic matrix of 33 switches with baseline and
flag runs for both the installed launcher and pinned icloudpd. Reference
traffic uses loopback adapters. The launcher exercises both the gateway
media interface and direct profile operations. SMTP and browser checks use
local peers. A rejection, a silent no-op, or identical output without the
required effect earns no credit. These measurements do not certify the 66
option groups or replace the separate delivery comparisons.


## Explicit backup policies in the installed launcher

Use an exclusively controlled private directory on Linux. Start with
`ferrylight-download direct -u PROFILE -d DIR --asset-id ASSET --master-id MASTER --downloaded-name FILE --dry-run`
and one policy below. Inspect the selection and replace --dry-run with
--confirm-write HASH only after verifying the backup. The preview can
record a protected baseline. Confirmations expire when the selection,
identity, file or cutoff changes.

* --delete-after-download and --keep-icloud-recent-days N operate on a verified
  receipt for a completed download. Delete-after-download retains its
  midnight UTC guard. For --keep-icloud-recent-days N, Direct requires
  at least N days by local wall time, including the exact boundary. This
  follows icloudpd across daylight-saving changes. Ambiguous or missing
  local cutoff times fail closed.
  Zero still excludes future and unknown dates. The optional --as-of
  EPOCH_SECONDS sets an earlier evaluation instant. Omit it for current
  time. Use the same value at approval. Old midnight-based approvals are
  invalid. Changes to the policy, UTC day, ordered targets, revisions or
  receipts require a new plan. Never append newly eligible rows to a plan.
* --delete-list TSV checks the original filename, byte count and UTC timestamp
  (epoch seconds or ISO with timezone). --delete-list-allow-undated explicitly
  permits missing dates. --delete-list-max defaults to 50. The explicit Direct batch bound is 32,
  even when a higher TSV limit is specified. Exceeding either limit fails
  before network access. Repeat the three identity options in TSV order.
  Direct requires exact timestamps and unique names, assets and masters.
  The two time-based policies also support ordered batches. All items
  must pass preflight before the first change. Writes are conditional and
  sequential. On failure, inspect the server for the first unconfirmed row
  and replan only outstanding items. A confirmed prefix is never rolled back.
  The JSON completed count excludes unconfirmed writes.
* --prune-orphans --prune-orphans-adopt-existing can establish ownership
  of an existing private copy after verifying the remote original and
  any paired video, then checking the full selection again.
* For a managed download, use ferrylight-cloud direct PROFILE baseline
  ZONE ASSET MASTER FILE in the private directory before the item disappears.
  In a shared zone put --shared-owner OWNER immediately after ZONE for
  both download and baseline. Adoption records its own baseline upon consent.
* --auto-delete and primary --prune-orphans require explicit remote trash
  state, a recorded baseline and the same owner. In a shared library use
  --prune-orphans --library SharedSync-ID --shared-owner OWNER. Direct
  verifies membership, a previously managed copy and complete nonempty
  zone feeds with identical remaining members at preview and confirmation.
  A partial feed, hidden target or changed owner blocks the move.
  Only local reversible quarantine is supported. Add --restore with the
  same confirmation to undo. No shared server writes are allowed.
  Adoption never claims unrelated files or sidecars.

The paired policy diagnostics compare installed Direct with icloudpd 1.36.2
using disposable mirrors, a local HTTPS peer and the upstream test adapter.
In these runs upstream auto-delete unlinks both Live components, adoption
moves an unmatched JPG and XMP, and an interrupted batch can return zero.
Direct retains recoverable copies, skips unmatched files and exits nonzero
on partial completion. No unattended equivalence is inferred.

These operations require explicit identifiers and approval. The unattended
gateway forms remain unsupported.
In gateway mode --keep-unicode-in-filenames supports safe original media
basenames from STRING metadata. For --folder-structure '{:%Y/%B}',
--use-os-locale selects the system month name. Month components must be
alphabetic and at most 48 bytes. Matrix results and the additional Direct
policy observations are separate diagnostics. A successful policy exercise
does not qualify an unsupported gateway invocation.

### Installed automation checks

For a single Direct profile select ordered providers with
`--auth-only --password-provider keyring --password-provider console --mfa-provider console`.
A missing entry permits a prompt. A server rejection does not authorize a new login.
For fresh enrollment use `--auth-only --password-provider webui --mfa-provider webui --webui-host 127.0.0.1`.
Open the printed, temporary local URL on the same trusted machine. Submit the account and
password, follow Continue for the verification code, and check the final CLI result.
The form expires after two minutes. Use only a trusted local browser and host. The form
uses loopback HTTP and checks Host, Origin and a rotating nonce. The native process reads
through a terminal with echo off. Reopen with just `--auth-only`. Logout clears local state.

File automation uses the separate gateway transport with its own credentials.
Use private, non-overlapping directories and a separate session for each owner.
A single pass stops at the failed profile. Restart the list to fetch outstanding files.
In multi-owner watch, a denied profile loses its cached cursor. While other
profiles remain active, each interval rechecks access with that owner's session.
When all profiles are denied, watch exits with an error. The paired test checks file hashes, preservation
of existing inodes and modification times, and request order across restart.
Direct profile refresh by itself does not sync files. A temporary SMTP DATA refusal
can trigger one retry while the original authorization failure still exits 1.
The reference needs another invocation. A permanent or ambiguous refusal cannot be
retried safely. These observed differences remain separate from compatibility credit.

For cleanup, a 409 stops the batch with an explicit completed count. Recheck the
remaining items before a fresh plan. Never replay a partially applied batch blindly.
Absence from an index does not prove deletion. Auto-delete uses reversible quarantine.
Adoption skips unowned files, including unrelated sidecars and files added later.
A primary-zone observation cannot establish shared-zone completeness.

### Explicit login and notice options

For a fresh Direct profile, use an opaque profile name and enter account data
only at the prompts. With the web password provider, omitting the MFA provider
selects console verification. A pipe supplies just the code in this mixed mode.
Selecting the web MFA provider sends the second prompt to the same browser.
During enrollment, --webui-api enables read-only GET requests to /api/status
and /api/activity. No transfer jobs exist during enrollment. The form and API
stop when enrollment ends. A missing keyring entry with ordered console fallback
requests a code unless --mfa-no-auto-push is set.

Direct enrollment and the disposable SMTP sink accept the exact IPv4 loopback
addresses 127.0.0.1 and 127.0.0.2. The profile monitor remains on 127.0.0.1.
An omitted SMTP endpoint, missing recipient or incomplete authentication pair
fails before processing any profile. Anonymous delivery requires omitting both
credentials. The CLI never treats a supplied password as permission to fall
back to anonymous delivery. Supply synthetic passwords on stdin using the
dash marker. The pinned upstream interprets that marker literally for account
login. Do not pass real passwords on the command line.

### Migrating an icloudpd job

An empty gateway command still prints help. With just directory defaults
and no owner, the launcher exits 0 with empty streams and performs no work.
The same applies to Direct auth-only defaults with keyring or console and
no profile. Check the owner in your scheduler before launching. A missing
operand after `-u` remains an error. For example, compare these first two
commands with an explicit enrollment and a subsequent restore.

```sh
ferrylight-download gateway --help
ferrylight-download gateway --directory out --folder-structure none
ferrylight-download direct -u home --auth-only --password-provider console --mfa-provider console
ferrylight-download direct -u home --auth-only --password-provider keyring
```

For unattended enrollment, have a trusted supervisor supply a private pipe
on descriptor 3 with account, password and code on separate lines. Create
the namespace directory once. Do not copy upstream session files or put
credentials into arguments. Upstream interprets a dash as a literal
password. Direct interprets it as the pipe selector. To submit a literal
dash, the second line of the pipe must itself be a dash.

```sh
mkdir -m 700 private
ferrylight-download direct --auth-only -u home --cookie-directory private --password-provider parameter --password - --mfa-provider console <&3
ferrylight-download direct --auth-only -u home --cookie-directory private --password-provider keyring
```

For a managed private backup with a recorded baseline, these are separate
Bash steps. Substitute verified IDs, an absolute private directory and
the local receipt name. Stop after preview and inspect the plan. Use only
its confirmation for the move and any subsequent local undo.

```bash
item=(direct -u home -d /private/mirror --asset-id ASSET --master-id MASTER --downloaded-name asset.JPG)
ferrylight-download "${item[@]}" --auto-delete --dry-run
ferrylight-download "${item[@]}" --auto-delete --confirm-write "$approval"
ferrylight-download "${item[@]}" --auto-delete --confirm-write "$approval" --restore
```

For a shared mirror, preview adoption of a particular matched file, then
repeat with its own approval in place of `--dry-run` only if intended.
Later preview a missing managed asset separately. Never reuse the adoption
approval for that operation. Unmatched files and sidecars stay in place.

```bash
zone=(--library SharedSync-ID --shared-owner OWNER --prune-orphans)
ferrylight-download "${item[@]}" "${zone[@]}" --prune-orphans-adopt-existing --dry-run
ferrylight-download "${item[@]}" "${zone[@]}" --dry-run
```

For a conditional trash operation, preview each ordered batch explicitly.
If the second write conflicts, stop, inspect remote state and keep both
local copies. A result of one completed item does not authorize replaying
the first. After confirming the second item still needs work, prepare a
fresh single-row TSV with its filename, size and timestamp, then preview
only that row. These examples only plan the operations.

```bash
second=(--asset-id SECOND --master-id MASTER2 --downloaded-name second.JPG)
ferrylight-download "${item[@]}" "${second[@]}" --delete-after-download --dry-run
ferrylight-download direct -u home -d /private/mirror "${second[@]}" --delete-list /private/pending.tsv --dry-run
```

### Explicit input and reversible mirror selection

For a fresh Direct profile use a private pipe on file descriptor 3. Supply
account, password and optional verification code on separate lines. Empty
input cancels the command. An empty password fails before the proof is sent.
An existing profile is never replaced by this command. The existing
`--password -` input convention remains available. Neither form interprets
a password on the command line.

```bash
ferrylight-download direct --auth-only -u home --password-stdin --mfa-provider console <&3
```

Append `--show-quarantine` to an auto-delete or prune preview to see
`quarantine.files` (local basenames and lengths), total logical bytes and
the undo flag. This is retained data, including any Live Photo companion.
Moving files within the directory does not reclaim this space. Keep the
output private. Preserve the profile, approval and directory for undo.

In a dedicated shared mirror only, the owner can explicitly include up to
eight additional private, single-link JPEG files and their named
`.JPG.xmp` sidecars with a missing managed asset. Use the item and zone
arrays above after the managed baseline. Review the full list and sizes,
then set approval from that preview. Keep the exact ordered arguments.

```bash
extras=(--mirror-file extra.JPG --mirror-file extra.JPG.xmp)
ferrylight-download "${item[@]}" "${zone[@]}" "${extras[@]}" --dry-run
ferrylight-download "${item[@]}" "${zone[@]}" "${extras[@]}" --confirm-write "$approval"
ferrylight-download "${item[@]}" "${zone[@]}" "${extras[@]}" --confirm-write "$approval" --restore
```

Explicit selection is the owner's assertion about those additional paths.
It proves no remote match. A nonempty complete shared inventory is required,
and is read twice on apply. The plan binds zone, owner, directory, managed
receipt, inventory and the additional names, inodes and byte digests.
Unlisted arrivals remain untouched. Each move is individually durable.
If interrupted, use the same approval to resume or restore without replacing
existing names. There is no multi-file atomic rename. Do not run another
writer concurrently. No automatic discovery or permanent deletion is added.

For batch stage `inspect` the process exits 1. `completed` counts confirmed
writes. `unconfirmed` includes the ambiguous or conflicting row and any
unattempted suffix. Inspect remote state before planning outstanding work.
