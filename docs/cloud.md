# Direct CloudKit Photos listing

This read-only subset speaks CloudKit-shaped HTTPS directly. The integration suite uses a disposable loopback server
and synthetic accounts. Live service compatibility is unverified. This reader is separate from the [direct session command](direct.md). This reader has no login, credential acquisition,
2FA, token refresh, remote logout, production write operation or verified production CDN compatibility. The separate [fetch](network.md) command
still requires its own gateway. MCP has no access to either client or its sessions.

## Run the synthetic test

Use Ubuntu 24.04 x86_64 with Rust 1.91.1, Python 3.12, curl, timeout, OpenSSL and dbus-run-session.
The helper downloads checksum-pinned GNOME Keyring and libsecret packages to a temporary directory.
It requires no administrator privileges. With the dependencies already installed use tests/vault.sh instead.
Only use the test namespace with synthetic secrets and a temporary isolated D-Bus.

~~~sh
cargo build --locked
bash ci/keyring.sh target/debug/ferrylight-cloud
bash ci/reference.sh
~~~

The last command checks a pinned icloudpd checkout. The parser suite checks the aliases of all 66 groups and compares 26 exit codes with the upstream engine
stubbed. Separately, tests/behavior.py runs the real where_builder predicate in 16 cases and compares the selected IDs
to CLI output from the HTTPS server. This covers inclusive UTC dates, filename patterns, screenshots and media filters.
It does not establish parity for the complete CLI or storage effects.

## Host contract and trust boundaries

The Rust entry point is client::cloud::Cloud. The host provisions an existing session via the Store trait.
The Linux CLI looks up a Secret Service item with attributes application=ferrylight-cloud and profile=lowercase-alias.
The secret payload is a JSON object with owner (same alias), origin, token, expires (Unix seconds) and address.
Use opaque aliases. Never supply passwords, session values or cookies on the command line.
The current request model carries one X-APPLE-WEBAUTH-TOKEN cookie. Production origins must be HTTPS
ckdatabasews.icloud.com or a pNN or pNNN shard followed by -ckdatabasews.icloud.com.
The host supplies an approved public IPv4 address. The client pins it for resolution and verifies system TLS roots
and the host name. Other auth headers, region variants and service discovery are outside this model.

The separate --test-ca mode requires application=ferrylight-cloud-test, an HTTPS localhost origin with an explicit
nonprivileged port and no address field. It pins 127.0.0.1 and trusts only the supplied test CA for that request.
It uses secret-tool from the isolated test PATH. Normal mode requires /usr/bin/secret-tool. Both require
/usr/bin/timeout and a functioning Secret Service. Missing, inaccessible or malformed sessions fail closed.
No credential file, environment token, password prompt or plaintext fallback exists in ferrylight-cloud.
The CLI takes a per-application, per-profile Linux abstract socket lease. The host must provide a unique item,
protect its collection and avoid replacing it while in use. Logout, expiry and authenticated 401 or 421 clear
the corresponding entry. A failed clear invalidates the handle and must be reconciled by the host.
A second session cannot reuse the previous session's zone or snapshot, even with the same alias.
The caller must discard cached data on logout. The client never follows redirects.

## Reads

Run ferrylight-cloud --help to inspect options. With a provisioned synthetic profile the test harness runs
`ferrylight-cloud -u alice --test-ca CA --list-libraries` and
`ferrylight-cloud -u alice --test-ca CA --library SharedSync --refresh`.

* Discover private and shared databases separately via zones/list. Preserve the owner of invited zones.
  Skip deleted and failed entries. A duplicate display name makes CLI selection ambiguous.
* Check indexing unless explicitly bypassed. records/query requests up to 200 rows per page.
  Advance startRank by asset count even with shared masters or duplicate IDs. Carry continuation markers.
  An empty asset page without a marker ends the scan. Duplicate markers fail. Look up absent masters in batches of 50.
* With --refresh apply changes/zone from the snapshot token. Follow moreComing, reject cycles, and look up full
  assets and masters through records/lookup. Honor tombstones, expunged records and explicit missing asset replies.
  Missing rows, expired checkpoints and foreign zones fail before committing staged data.
* A client allows 1024 requests, 1 MiB per reply, 32 MiB aggregate replies, eight seconds per attempt and a
  five-minute lifetime. The default scan uses memory only. This preview queries visible assets and returns a JSON array
  of IDs and selected metadata. Hidden and deleted entries stay out of CLI output. Treat the output as sensitive.
* --recent selects newest items before filtering. --skip-created-before and --skip-created-after accept YYYY-MM-DD
  at UTC midnight or YYYY-MM-DDTHH:MM:SS with optional 1–3 fractional digits and a required Z or ±HH:MM offset. Equal endpoints select that instant. Undated records fail active date filters. --skip-screenshots uses assetSubtypeV2 equal to 3.
  Repeated --exclude-filename patterns support ASCII case-insensitive literals, * and ? on STRING filenameEnc.
  Reject bracket patterns, unsupported encodings and missing names when required. Names are never printed.
  --skip-live-photos drops the companion indication. The listing modes do not fetch media bytes.
* Status 0 indicates success, 1 a runtime error, 2 invalid arguments. Unexpected diagnostics are reduced to fixed categories.

## Synthetic edit and reconciliation

Only the loopback test namespace accepts --test-ca PATH --test-favorite ID with -u PROFILE.
The CLI checks visibility, obtains the current change tag, sends one conditional atomic update,
checks the zone, record identity and changed tag, then refreshes the snapshot and verifies the
favorite flag. A missing or ambiguous response fails without retry. Rescan before any further edit.
The production profile remains read-only. No credentials or test CA are bundled.

## Inventory and cache

Use --inspect-libraries for per-zone visible counts and indexing status. An unindexed zone has
a null count. Private endpoints can include an owned shared library. An invited library is
served by the shared endpoint and needs an owner ID. A revoked invitation disappears on
rediscovery. This client never accepts an invitation on a user's behalf.

--crawl returns ordered visible, hidden, deleted and video IDs. --list-albums returns smart
names and user paths. Repeat --album PATH for independent membership lists in argument order.
Component names containing slashes, ambiguous names, cycles and stale pages fail closed.
Every strict listing checks the index count before and after paging and validates distinct
IDs, master joins and visibility. Listing explicitly includes sensitive IDs.

Use a separate empty mode 0700 Linux directory per account and library for --cache DIR.
The first read fetches the visible projection. Subsequent reads use the durable copy.
--offline forbids network requests. --queue-refresh records a single coalescing read intent
without network access. The next ordinary invocation with that directory drains it.
--refresh forces a feed read. Offline use still requires a valid local Secret Service profile.
An invalid state, missing zone, failed lookup or stale cursor stops the operation. For a full
rescan select a new empty directory. Reconcile or remove stale directories separately.

The local state contains IDs, flags, dates and the opaque change cursor in plaintext, mode 0600.
No cookie or signed media URL is saved. The checksum detects damage, not deliberate edits by
the same UID. Locking, file sync, atomic replacement and directory sync bind the cursor, queue bit
and snapshot together. A killed writer can leave an unused private staging file. The 16 MiB
state limit and 32 MiB request budget apply. Only read refreshes can be queued.

## Signed media reads

Use --download ID repeatedly (up to 100 unique IDs), --directory DIR and optionally --size with
original, alternative, medium, thumb, adjusted, live-original, live-adjusted, live-medium or live-thumb.
The existing Linux directory must be owned by the caller, mode 0700, and dedicated to one account and zone.
The host can pin one separate HTTPS endpoint using --media-origin and --media-ip together. The test CA
namespace accepts only localhost on an explicit nonprivileged port and 127.0.0.1. Normal profiles require
a validated public IPv4 address. Without a pin only the profile origin is eligible. Never derive the pin
from a listing. The tests run two separate loopback TLS servers. No production service was queried.

The adapter expects the selected resource to contain size, a 64-digit hexadecimal sha256 and downloadURL.
Only the bounded /media/ path syntax in [the adapter](../src/client/cloud/media.rs) is accepted.
An opaque fileChecksum is insufficient. Real provider URL, checksum and authentication compatibility remain
unverified. Requests for media never send the account cookie, follow redirects or print the signed URL.
Batch responses are joined by record name before claiming any names. For a 401 or 403, refresh that asset
once and require the original name, digest and length before retrying. Require exact HTTP 206 ranges,
at most 1 MiB per request and 512 MiB total planned per invocation. Backoff and retries are bounded.

Name-size matching reserves an alternate size suffix on collision. --file-match-policy name-id7
uses the upstream seven-character Base64 prefix when filesystem-safe. Unsafe names and ambiguous
collisions fail closed. Empty extensions never borrow dots from ancestor paths. The CLI retains
ferrylight.scope and per-name .claim files. Reuse requires matching ownership evidence and a full digest.
Distinct IDs with equal content retain independent claims. A damaged existing final file is never replaced.
Private partial files use .fl-<key>.part. A new process resumes at their actual length and checks the full
file before linking it without replacement. Files already published before a later batch failure remain valid.
No deletion of unrelated files is supported.

## Stateful loopback operations

Use only with disposable fixture data. `ferrylight-cloud -u alice --test-ca CA --test-operation`
reads one JSON object from stdin (64 KiB maximum). Only a test Secret Service profile for pinned
localhost and its private PrimarySync zone are eligible. The [fixture](../tests/operations.py)
defines the wire format. These are synthetic endpoints. Real Apple writes, face recognition and
account access are outside the evidence. Both an installed package and the development binary
run against independent instances of this in-memory server over TLS. The server survives CLI restarts.

* `{"op":"account"}` reads participant IDs and quota. Over-quota storage has zero available bytes.
* `{"op":"people"}` projects person, pet and memory groups. Only visible members are included.
  An absent cover returns null artwork. A denied or expired crop or bad digest fails the read.
* `{"op":"edit","key":"a","confirm":"a","tag":"v1","action":"hide"}` requires the exact ID twice.
  Use hide, unhide, trash, restore or expunge. Expunge is a fixture tombstone for a trashed record.
  Folder and album actions are folder, create, rename (name), add and remove (member), and drop.
  Creation uses tag absent and an optional parent folder for albums. Each change uses a conditional
  record write. Acknowledgement loss triggers a feed read and lookup. No write is retried implicitly.
  An unchanged result means the desired state was already observed. Resolve competing edits against
  a fresh tag. Conflicting or partial results fail closed and may require a new read.
* With `--directory DIR`, `{"op":"upload","names":["photo","video"]}` sends an original and optional
  companion (16 MiB per file) in 64 KiB chunks. Use a dedicated private input directory. The server
  keys the reservation by ordered lengths, hashes, owner and zone. Repeat the command with unchanged
  inputs to resume a broken chunk transfer. A lost commit triggers a lookup and proof comparison.
* In the private download directory use `{"op":"retention","names":["pair.HEIC"],"before":200,"limit":1}`.
  Names are exact and case sensitive, time is an exclusive UTC millisecond cutoff, limit is 1–100.
  The preview returns IDs and a confirm value. Resubmit with that value to trash only the reviewed
  candidates. A complete unfiltered scan, unique ownership and verified receipts for every listed
  resource including Live companions are required. Missing copies exclude the item. Each write
  rechecks the record and files. Earlier successful items stay trashed on a later failure. Preview
  again before continuing. This bounded fixture accepts one complete page of at most 200 records.
* `{"op":"cleanup","key":"pair","confirm":"pair","name":"pair.HEIC","restore":false}` moves the
  original to a deterministic reserved hold name in the same private directory. Use true to restore.
  Requires two matching complete scans, matching owner, scope, claim, digest and a unique regular file.
  Quarantine requires a recently deleted record. The atomic Linux rename cannot replace an existing file.
  Repeat after interruption to verify the destination. A failed post-move scan leaves the bytes in place.
  No purge is provided. Directory locks coordinate clients. Do not share with untrusted same-UID writers.

## Disposable sign-in integration

Only use `--test-sign-in` and `--test-refresh` with `-u fixture-login --test-ca CA` in the
throwaway D-Bus created by tests/vault.sh. The [local provider](../tests/auth_wire.py) defines
the synthetic exchange. Production sign-in remains out of scope. Never provide a real password,
token, account, verification code or certificate key. The test command replaces the dedicated
fixture profile on successful completion.

The sign-in command reads one JSON object of up to 4096 bytes on stdin. The fields are port
(localhost above 1023), region (com or cn), proof (40 synthetic hex digits), channel (device
or sms), code (literal fixture-code), approve, trust and resend (explicit booleans).
The client pins the test address and sends no cookie during sign-in. It checks the returned
owner and sign-in frame at each stage. The web approval, second send and device trust require
explicit consent. A requested resend respects a one-to-five-second provider cooldown.
Only the final response can provision a short-lived Secret Service session. No plaintext fallback
is available. A refresh with unverifiable credentials clears the local fixture. Revocation is
observed on the next authenticated request. Tests use separate processes sharing one Linux
vault. Independent host stores, mobile logout and production trust protocols remain unverified.

### Noninteractive fixture commands

Use only with disposable Secret Service profiles and the local test CA. The positional
`session login|status|refresh|logout -u fixture-login --test-ca PATH` forms use the existing
fixture protocol. Login takes bounded JSON on stdin. The other three commands require no input.
The tests compare exit status, output, diagnostics and the complete server trace across the flag
and positional forms, including revocation, login after revocation and logout.

For a synthetic profile use `storage` or `people` before `-u PROFILE --test-ca PATH`.
The read commands select their own request and never consult stdin. `upload --confirm-write`
requires `--directory DIR` and JSON containing the names array. `edit --confirm-write` takes the
existing test edit fields including the exact key, confirmation and change tag. Both consume
bounded stdin JSON without the op field. The operation comes from the command. Unknown or
duplicate fields are rejected. A missing opt-in or invalid argument combination exits 2.
These commands cannot target the production service. Compare the synthetic probes with
`bash ci/keyring.sh target/debug/ferrylight-cloud` on a disposable Linux host.

### Mobile command and retention checks

The direct test client accepts `live-check --storage`, `live-check --people` and
`live-check --albums` only with a profile and a pinned test CA. A bare `session login`
returns 1 with an unavailable-interactive-session diagnostic. Check the noninteractive boundary
with `python3 -B tests/mobile_contract.py target/debug/ferrylight-cloud`. A second argument may
point to an independently supplied executable on an isolated offline reference host. This
comparison checks exit status and stream presence. Exact output is reported separately.
No reference binaries or output transcripts belong in the repository.

The [fixture retention adapter](../clients/retention.py) requires a disposable vault, explicit
`--client`, `--test-ca`, owner and private backup directory. A plan uses `--dry-run`.
To apply it, pass its exact digest with `--confirm-write` instead. Test dates use Unix
milliseconds. Size and date constraints participate in the approval digest. TSV entries use
filename, size and Unix seconds or offset-aware ISO time. The tolerance is 120 seconds.
Undated list entries require explicit opt-in. The strict profile skips undated cloud records,
rejects duplicate names and limits input to 64 KiB and 100 entries with a default of 50.
Only assets with a unique, visible record and verified copies of every part are eligible.
`--delete-after-download` and `--keep-icloud-recent-days` operate on named downloads supplied
by the host. A day starts at UTC midnight. `--auto-delete` requires one exact asset ID,
a second confirmation and its downloaded name. It quarantines the verified original.
Use `--restore` to reverse that operation. This is a separate manual confirmation boundary.

### Disposable automation

Run `clients/automation.py` with a disposable Secret Service in tests/vault.sh.
Use `--auth-only` for fixture login or `--directory PRIVATE_CACHE` for
a snapshot refresh. A watch interval in seconds repeats the latter operation.
Retryable reads wait for the next interval. Expiry stops that profile and triggers
the configured notification. Use `--webui-api` to print the loopback dashboard
address with read-only progress and nonce-protected cancellation. SIGTERM exits
130 and reaps an active child. Quiet Web UI mode (`--log-level error`) uses
127.0.0.1:8080 without printing the address. Reserve this port on an isolated
test host before use. The provider acknowledgement pages adapt public
icloudpd templates under the MIT license in clients/icloudpd-LICENSE.md. No remote browser mode is supported.

Repeated `--password-provider` values define fallback order. Keyring probes the
existing disposable vault. Parameter requires `-p -` and reads the fixture proof
from bounded JSON stdin. Console uses the same stream. Web UI requires explicit
approval without receiving credentials. The cookie-directory option leases a
private existing directory during the operation. Session data remains in the OS
vault. This does not read or write icloudpd cookie files or accept passwords in argv.

### Multiple disposable profiles

For a single watch command, repeat `-u alice -d /private/a -u bob -d /private/b`.
Use a separate absolute private cache per profile and, if requested, one
`--cookie-directory` per profile. Paths must be disjoint. The CLI pairs the
nth occurrence of each flag, runs in order, and acquires all profile leases
before starting any child. An expired profile stops and notifies once.
Other profiles continue. A transient failure retries on the next interval.
The UI exposes ordered status and cycle counts only. Stop cancels the batch.

For authentication repeat `-u fixture-login --cookie-directory PRIVATE_DIR`
with distinct directories. Give stdin a JSON object with a `profiles` array
in the same order. Each item holds the test server port, 40 hexadecimal digits
of synthetic proof and a channel of device or sms. An empty object requests
a cached keyring check. The provider chain is shared but resolved separately
per vault namespace. Up to eight profiles and 4096 bytes of JSON are accepted.
No user password, real token, mobile snapshot or browser cookie is accepted.
An expired session may trigger both a private script and a loopback SMTP test.
A script failure still attempts mail. Either failure returns a nonzero result.

### Mobile fixture syntax

After `ferrylight-cloud --mobile`, append `-u PROFILE --test-ca PATH` to
one of these commands, only in the isolated test vault. The suffix selects
localhost HTTPS and a synthetic profile. With no suffix the tool retains its
offline diagnostic behavior.

* `login PROFILE` and `session login` use the fixture challenge JSON on stdin.
  Use `session status`, `session refresh` or `session logout` for lifecycle checks.
  `live-check --relogin` exercises refresh. `contract-check --session PROFILE`
  verifies the stored session by reading zones, scanning the private library
  and verifying a bounded thumbnail range against the declared size and SHA-256.
  A read failure stops the check before any upload. The fixture also serves
  `/validate` under the same pinned authority. Service URLs are never followed.
  After success the command reports status, exitCode, step, reason and an
  ordered list of field types from the validate, query and lookup responses.
  Arbitrary field names and values are excluded. The report is deferred until
  an optional upload succeeds.
* `live-check` lists libraries. Add `--albums`, `--storage` or `--people`
  to select a read.
* `live-check --album-create FOLDER TITLE --confirm-write` derives a stable
  synthetic ID from the owner, folder and title. `live-check --album-add ALBUM
  ID... --confirm-write` validates at most 64 members before a single conditional
  update. Repeating an acknowledged operation leaves membership unchanged.
* `live-check --write DIR --confirm-write` and `contract-check --session PROFILE
  --upload DIR --confirm-write` take a JSON object such as
  `{"names":["photo","video"]}` on stdin. The transfer cap is 16 MiB per part.
  A live-check fixture write probes the library and thumbnail before and
  after upload. It resubmits the same immutable manifest for reservation
  and requires confirmation that the object already exists. Only the
  loopback probe then transfers the same bytes in duplicate-only mode.
  The server compares every offset and byte and accepts a second commit
  only as a duplicate. Missing, lost and inconsistent receipts stop the
  probe. The number of submissions and number of publications are tested
  separately. Ordinary uploads still skip already complete objects.

These fixture actions use a normalized protocol. Live login, legacy snapshot
import, the external large video generator and live mutations remain
unsupported. The help explicitly reports these boundaries.
