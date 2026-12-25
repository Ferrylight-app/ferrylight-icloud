# Read a host-provisioned gateway

This experimental client reads a normalized HTTP API. The host supplies the gateway, credentials and account mapping.
An Apple service URL, iCloud cookie or Apple password cannot be used with this API. There is no direct Apple
authentication, challenge or delete operation. The [gateway account extension](gateway-account.md)
adds gateway login, renewal, quota, classified people, writes and remote logout. MCP cannot invoke this client.

## Run locally

Use Linux with Rust 1.91.1, Python 3.12 and a patched system curl at /usr/bin/curl (tested with 8.5.0).
The smoke test creates a short-lived session and local server, launches the CLI repeatedly and checks the files.

~~~sh
cargo build --locked
python3 tests/network.py target/debug/ferrylight-fetch
cargo test --locked --test client
~~~

For HTTPS the CLI requires a gateway-created or preprovisioned Linux Secret Service item with application=ferrylight-fetch and profile
equal to the lowercase owner alias. It uses /usr/bin/secret-tool with no file fallback. See [session isolation](cloud.md).
Only the explicit --allow-loopback test mode accepts --session. It requires a regular file
of at most 4096 bytes with no group or world permissions and a single hard link. It obtains an exclusive advisory
lock. Keep it separate from downloads. The file holds no bearer token. Use a private,
dedicated account and library directory with trusted ancestors. Keep the host store and directory stable during use.
The CLI reads the JSON file below. This example is for a synthetic local server only. Replace the port and expiry.

~~~json
{"owner":"alice","origin":"http://127.0.0.1:8080","expires":1900000000}
~~~

Pipe a JSON array of synthetic [owner, exact origin, marker] triples once per
invocation, including for watch and multi-user runs. Limit input to 64 unique
owners and 65536 bytes. Missing, mismatched and repeated entries fail closed.
Old files containing token fields are rejected. Only use artificial markers.

~~~sh
bin=target/debug/ferrylight-fetch
fixture() { printf '%s' '[["alice","http://127.0.0.1:8080","synthetic-session-only"]]'; }
fixture | "$bin" --allow-loopback --session ./private/session -u alice --list-libraries
fixture | "$bin" --allow-loopback --session ./private/session -u alice --list-albums
fixture | "$bin" --allow-loopback --session ./private/session -u alice -d ./private/photos --recent 5 --dry-run
fixture | "$bin" --allow-loopback --session ./private/session -u alice -d ./private/photos --recent 5
fixture | "$bin" --allow-loopback --session ./private/session -u alice --logout
~~~

Never send real credentials to loopback. This explicit mode accepts only literal 127.0.0.1 ports 1024–65535.
Otherwise the host must supply an HTTPS origin with a DNS name only and a separate address field containing the
trusted public IPv4 address. The system curl resolves that name to the supplied address and verifies the certificate
against system roots. Only port 443 is supported. HTTPS has no live acceptance evidence. The gateway must authenticate
every private request and scope all data to the session owner.

## Session ownership

Implement [Store](../src/client.rs) with a host vault that leases one authenticated session for one unique account.
Use a distinct owner key for every account and origin. A token contains 16–2048 ASCII letters, digits or ._~-+/=.
Expiry is Unix time in seconds. Client::open checks the binding. Client::check detects local expiry, cancellation and
the client deadline. Local expiry and authenticated responses 401 or 421 invalidate the handle and call Store::clear.
Logout also clears the host entry. If removal fails, discard the handle and resolve the vault error before reopening.
The host owns renewal and revocation. Drop the client and any catalogs before reprovisioning. Invalidation clears the vault entry or removes the explicit loopback fixture. It never writes a replacement or logs its contents. Clone Cancellation before
opening the client and call cancel from another thread to interrupt a request without clearing the session.
See [host and cancellation tests](../tests/client.rs).

## Wire contract

* GET /libraries returns an object with owner and libraries, each containing zone and indexed as in [replay](replay.md).
* GET /pages?zone=Z returns a normalized replay page with an extra owner field. Subsequent requests append
  &cursor=C. Client::refresh appends &base=T before the cursor for the last committed token. Query values are
  percent-encoded. The terminal response sets token. A failed transaction preserves the previous catalog.
* GET /media?zone=Z&id=I&size=V carries a Range beginning at byte zero or the last completed chunk.
  Return 206 with an exact Content-Range and total, or 200 with the entire object. A restart from zero is allowed
  once. A failed connection retries the same range. One same-origin redirect to /public/KEY is permitted for media.
  KEY contains 1–256 ASCII letters, digits, underscores or hyphens. The new request carries no Authorization header.
  Absolute destinations, additional redirects and redirects on metadata requests fail.
* Each private GET sends a Bearer token through curl configuration on stdin. The child environment is empty.
  Redirects, proxies, cookie jars and user curl configuration are disabled in curl. HTTP/1.x and identity encoding only.
  The client accepts at most 16 KiB of headers, 1 MiB per JSON response, 8 MiB of normalized pages per refresh,
  1024 pages, 16 MiB per resource, 64 chunks, 4096 attempts per client and a five-minute client lifetime.
  Default per-attempt timeout is 5000 ms, configurable from 50 through 30000 with --timeout-ms.
  GET retries selected connection failures, 429 and 5xx up to three total attempts with 25 and 50 ms delays.
  Redirects count toward the same budget. This preview does not implement Retry-After.

## Interrupted downloads

Pass --resume on both invocations to save the first successful ranges when a retriable failure exhausts the budget.
The private destination reserves ferrylight-<digest>.part for these checkpoints. The digest covers origin, owner, zone,
asset ID, rendition, length and manifest digest. Each checkpoint contains a 32-byte SHA-256 followed by the partial
bytes. The prefix detects accidental corruption. A complete file must still match the authenticated manifest.
The next invocation continues at the cached offset. It only removes a loaded checkpoint after verified publication.
A further interruption retains the older checkpoint. Corrupt checkpoints require manual inspection. Concurrent writers,
crash durability, automatic cleanup after logout and restart while a chunk is in flight are outside this preview.

## CLI behavior

Use --help for the supported flags. Status 0 indicates success, 1 a runtime failure, 2 invalid arguments.
Diagnostics are fixed categories. Use an opaque owner alias for -u or --username. ASCII letters are lowercased.
--auth-only checks gateway access through discovery. Libraries print one name per line. Album titles follow an Albums header.
Choose --library (default PrimarySync) and optionally repeated -a or --album titles. Ambiguous names fail.
Album selection preserves membership order and removes duplicates. Otherwise visible records are sorted by descending
assetDate with undated items last. --recent limits this sequence before media filtering.
--skip-photos and --skip-videos are exclusive. --size accepts original, alternative, medium, thumb and adjusted.
Repeat for multiple versions. Missing sizes fall back to original unless --force-size requests skipping that rendition. Missing originals and
skipped forced sizes print Missing and continue. A successful command can therefore have skipped files.
An available Live companion is included unless --skip-live-photos is supplied. --live-photo-size defaults to original.
--dry-run plans without writing. --only-print-filenames checks existing files and prints missing paths without writing.
The gateway rejects directories containing the current session token or terminal controls before requesting the library.
--ignore-indexing-state explicitly allows incomplete discovery. --threads-num accepts an integer and always uses one worker. --no-progress-bar
is accepted since there is no progress display. The CLI uses flat safe ID.version filenames. It verifies existing files
by length and SHA-256, skips matches and refuses conflicts. --until-found stops after N consecutive complete items
when N is positive. Successful files remain if a later item fails. There is no cross-file atomic commit.
The output layout, fallback semantics, unsupported flags, authentication and multiple-user behavior differ from icloudpd.
See [local evidence](contract.md) and [the target inventory](options.md).

## Reference comparison

Use an isolated Python environment and the upstream checkout at 7c6eb78437be996e15adb8716e23d187387dc518.
Install the test dependencies from tests/reference.lock. Set PYTHONPATH to that checkout's src directory.
The CLI comparison replaces the upstream engine before invoking its parser. It checks status codes only.
The Linux benchmark compares JSON projection with an adapter using PhotoAsset.versions on the same template.
Run from the root with the default Cargo target directory.

~~~sh
python3 -B tests/cli_reference.py target/debug/ferrylight-fetch
python3 tests/reference.py target/debug/ferrylight-replay
CARGO_PROFILE_RELEASE_OPT_LEVEL=s cargo build --locked --release --example measure
python3 tests/performance.py > target/baseline.json
~~~

The upstream comparison is diagnostic. Use `bash ci/paired.sh` from a checkout containing baseline
781d0d9e6de5c9c14fc67b740839247524f35e2a for regression checks. It builds baseline and candidate with the same
driver and opt-level=s. All processes inherit one fixed CPU from the allowed set. Each process warms up
on 500 pages and measures 5000 pages of 128 assets. The report retains every observation and context switch counts.
The full ordered JSON output digest must match the pinned expectation. Digest computation is outside timing.
The script interleaves six A/A pairs and two batches of six A/B pairs, reversing process order every pair.
target/paired.json includes raw ns samples, process order, executable hashes and p50/p95/p99, pages per second
and peak resident memory in KiB. target/revisions.txt records revisions and the common driver digest.
Pairwise relative changes are summarized by median and median absolute deviation. Spread is the larger coefficient
of variation of the two groups. A/A drift, deviation or spread over 10%, high A/B variation or inconsistent
threshold crossings produce status 2 (inconclusive). A stable slowdown over 10% in both A/B batches yields
status 1. Either blocks release. This measures native JSON projection only. TLS, disk, FFI and device timings
require separate evidence.

## Linux publication boundary

Use a private per-account directory. The fetch CLI binds it to a digest of origin, owner and zone
in the Linux directory attribute `user.ferrylight.scope` before saving data. Changing any of these
requires a different directory. Preserve user attributes on backup and restore. New destinations
require xattr support. Existing ferrylight.scope files remain binding and any disagreement blocks
publication. The adapter adds ownership metadata even when the file inventory matches upstream.
Directory handles pin each component without following links. Publication uses a synced 0600 inode,
exclusive link and directory sync. On filesystems without anonymous temporary files, a crash may
leave a private .fl-*.tmp file. Such files never count as a checkpoint or a completed download.
Inspect them only with the client stopped. Writers require Linux procfs and link support.
Other platforms reject publication. A malicious process with the same UID and write privileges
inside the private directory is outside this boundary.

### Fixed repetition protocol

Starting with the successor of 31231cc, run **three complete series** per runner, each with the same six
A/A, six A/B and six confirmation pairs. Keep the 500 warmup and 5000 timed inputs per process.
Swap the starting side of the middle series. Record all 540000 durations, context switches, process CPU
time and elapsed time. The same 10% limit applies independently in every series. Run all series even
when an earlier one is noisy or regresses. No trimming, retries until pass, pooling away a noisy batch
or substituting results from another SHA. Any inconclusive series blocks admission. Confirmed loss in a
series also blocks admission. Scheduling statistics are diagnostic only. They never excuse an outlier.

## Concurrent requests

A process admits at most eight active HTTP exchanges and at most 34 MiB of combined reserved response
capacity, including bounded headers. Exhaustion returns Limit without launching another curl process.
A cancelled exchange kills and reaps its child and returns the reservation. These limits apply to active
transport buffers, not the resident memory of the entire application or other processes.

### Runner preflight after 6afcde4

Before the first pair, capture two snapshots of the allowed Linux CPU counters three seconds apart.
Select the largest idle fraction with highest index as a deterministic tie breaker, then pin the process
tree and run a fixed five-second CPU warmup. This keeps build teardown and initial frequency ramp
outside the measurement. Store both snapshots and recompute the choice in the verifier. No candidate
or control timings enter the choice. Never change CPU within a run. Keep all three series, all wall
clock samples and the original 10% budgets. A shared runner can still be interrupted or throttled.

### Watching a gateway directory

`ferrylight-fetch --watch-with-interval N` repeats a successful directory pass after N seconds
and opens a fresh session on every pass. Zero runs once. A positive interval conflicts with
list operations, auth-only and only-print-filenames. Invalid combinations return 2 before I/O.
On Linux a watched pass observes SIGINT and SIGTERM during HTTP and sleep, stops the transport
and exits 130 without clearing the session. A failed pass stops the watch. This is a serial
worker. See the separate local automation fixture for notifications and web approval. The gateway lacks upstream retry parity.

### Separate compilation and timing jobs

Use `bash ci/paired.sh build` on a clean checkout and `bash ci/paired.sh measure` on a second
checkout of the same commit, after copying target/timers intact. In CI two regular hosted Ubuntu
jobs separate compilation from timing. The first job exports a checksum manifest digest via job
outputs. The second verifies it, the two binaries, compiler identity file, revisions and driver hash
before enabling execution. No compilation or installation runs in the timing job. For local replay
set BUILD_DIGEST to the SHA-256 of target/timers/SHA256SUMS from the trusted build. Running
ci/paired.sh without an argument executes both phases locally without machine isolation.

The raw bundle records the kernel, CPU model, allowed mask, effective affinity, logical siblings,
governor and cgroup quota when exposed. The verifier recomputes CPU selection and checks the fixed
preflight and series. Runtime scheduling, virtual host contention and frequency changes remain
outside the client's control. Preserve the entire bundle on every outcome.

### Serial account batches

Repeat `-u OWNER` with its own `-d DIR` and, for explicit loopback tests, its own `--session FILE`.
Options before the first user supply defaults. Scalar values can be overridden per user. Albums and
sizes accumulate. Watch, thread count, timeout, loopback, filename output and progress switches
are global. The pinned upstream deprecates the thread count and uses one worker even with a
larger value. The gateway also runs serially. It accepts up to 64 distinct normalized owners.
Batch destinations must already exist. Writes require disjoint canonical paths. Read-only
`--only-print-filenames` allows nested, distinct directories with separate sessions and
matching ownership metadata. The compatibility launcher uses date folders by default
for filename previews. Specify `--folder-structure none` for a flat inventory. Shared test profiles
and batch logout are rejected. The command never prompts for credentials.

All groups are parsed before the first request. Stores are opened in declaration order on every
pass. An error stops the batch and leaves earlier completed downloads intact. After correcting the
failure, rerun the same arguments. Verified existing files need no media request. Linux termination
or interrupt cancels a batch with status 130. The command provides no cross-owner transaction.
Run `python3 -B tests/batch.py target/debug/ferrylight-fetch` after building the CLI.

### Routed outputs and companions

Gateway paths can be routed to existing private directories with `--video-directory`,
`--screenshot-directory` and `--live-photo-directory`. The screenshot override takes priority over
video. Each output gets the same account and library ownership checks. Conflicting skip switches
fail before requesting a page. An explicit `--temp-suffix` selects resumable downloads with
`.part`, `.tmp`, `.partial`, `.temp`, `.download`, `.downloading`, `.incomplete` or `.crdownload`. A checkpoint includes a scoped resource digest.
`--xmp-sidecar` writes a verified companion beside each main rendition, including on restart
when the original already exists. `--xmp-sidecar-only` skips media and Live companion requests.
The public gateway asks fetch to keep pre-existing XMP with `--keep-existing-xmp`.
A bounded, single-link regular file owned by the current user with different bytes
and no publication marker is skipped with a warning and exit 0 if all other work
succeeded. No sidecar completion is claimed. This includes empty files and files
with an icloudpd toolkit prefix. The prefix cannot authorize replacement.
Standalone fetch defaults to failing on differing bytes.

New XMP carries a create-only `user.ferrylight.xmp` attribute set before publication.
A mismatch on a marked file, a symbolic or hard link, an oversized file, or
a race during publication fails the command. The bound is the generated XMP length.
Removing the marker, copying without attributes or using legacy files can make a
changed file indistinguishable from an unrelated file. It is still never overwritten.
The marker only prevents a skip and never grants write access.
 XMP groups properties by RDF namespace and identifies Ferrylight as the writer.
The pinned upstream source embeds a development version placeholder in its writer field.
It also uses this field to decide which files to overwrite. The strict byte comparison
retains that difference. Both XMP switches apply the same serialization rules.
An existing companion must match the generated bytes. Empty files, malformed XML
and foreign or stale writer tags do not establish ownership. On conflict the launcher
warns without disclosing the path or writer and preserves the file. The original
may already have been published before this conflict.

A dry run reports a proposed original only after a successful media probe.
Setting an inline EXIF timestamp is logged before insertion without the time
or file name. If indexing was bypassed after 15 checks the download summary
warns that the listing may be incomplete.

### Local automation fixture

Run `bash ci/keyring.sh target/debug/ferrylight-cloud` for the integrated test. The Python 3
[adapter](../clients/automation.py) requires a disposable vault, the test CA and an explicit
path to the Rust CLI. It accepts a bounded stdin fixture with a loopback port, synthetic proof
and explicit device or SMS channel. The fixture never selects SMS automatically. The flag
`--mfa-no-auto-push` refuses device initiation in this adapter. Web UI selections provide a
single localhost approval or cancellation with a 30 second window and optional status endpoint.
They cannot collect passwords or MFA codes. Do not use shared hosts or real credentials.

An expired challenge can invoke a trusted absolute hook owned by the caller with owner-only
permissions and a two-second timeout. The hook runs with the caller's OS privileges, a minimal
environment and no diagnostic forwarding. It is not a sandbox. SMTP is restricted to literal
loopback and example.invalid addresses. TLS uses the supplied test CA unless explicitly disabled.
For TLS-only fixture authentication use --smtp-username fixture@example.invalid and --smtp-password - with a fresh 32-hex smtp_fixture field on stdin. This fixture covers expiry, rejected STARTTLS, a local mail
sink, denial, cancellation, hook timeouts and recovery. It does not implement a production
password manager, general SMTP provider support, general web account management or unattended login.

The gateway accepts numeric date layouts `{:%Y}`, `{:%Y/%m}`, `{:%Y/%m/%d}` and `none`.
It descends via pinned directory handles, refuses symlinks, and uses the captured local date.
Named inputs default to year/month/day. Anonymous resource IDs stay flat. Explicit RAW alignment changes which underlying rendition is
requested when both are available. Live naming supports explicit original and suffix policies
using safe IDs.

For a newly downloaded .jpg or .jpeg file, --set-exif-datetime verifies the
source SHA-256, adds the three second-resolution UTC date tags, and publishes
the result once at the requested name. A neutral JFIF header with no thumbnail
or density can be replaced by EXIF. Other APP0 payloads remain intact.
On restart the client validates the source digest by reversing the insertion
and checks that re-encoding produces the same file. An existing unmodified
original is left untouched. A conflicting file, an existing EXIF segment in
a new download, an invalid JPEG or an output above 16 MiB fails closed.
Anonymous JPEG resources still use a separate .dated.jpg derivative.

In filename-only mode an unavailable optional size with --force-size excludes
a named asset silently when its original exists. Missing originals and
transfer failures still report errors. Session paths and account identifiers
remain private even when the upstream logger prints them.

### Disposable automation profiles and watch

With `--auth-only`, `--cookie-directory` selects a private existing absolute directory.
A random 32-byte marker bound to the directory's device and inode selects the
fixture login entry in Secret Service. Copying that marker to a different
directory leaves the two entries independent. No session is written there.
The adapter accepts `-p -` only for a synthetic stdin proof. Repeated
`--password-provider` entries are tried in order, with fallback on missing
or expired keyring state. The adapter does not read an upstream cookie jar.

With `--directory`, a preprovisioned test account reads into a cache. The
cookie directory provides an exclusive lease only. Watch waits 1–86400 seconds
between cycles, including after a retryable failure. Expiry sends a notification
and terminates. Progress reports states and completed cycles on stderr.
The local dashboard allows checking progress and cancelling a child. It exposes
no cache or session contents. Cancellation returns 130. A subsequent invocation
reopens the last committed cache. See [integration tests](../tests/automation_wire.py).

### Disposable mirror

Use an exclusive Linux directory with mode 0700, no concurrent writers and only
synthetic media. Supply two complete, identically ordered inventory scans on
stdin. The adapter can compare the scans and counts but cannot establish their
authenticity or completeness independently. Never use a personal directory.

```sh
export FERRYLIGHT_TEST_MIRROR=disposable
mirror=$(mktemp -d)
printf demo > "$mirror/old.jpg"
python3 -I clients/mirror.py -u fixture-user -d "$mirror" --library SharedSync-one \
  --folder-structure none --prune-orphans --prune-orphans-adopt-existing --dry-run <<'JSON'
{
  "before":{"cursor":"v1","visible":{"count":1,"records":[{"record":"r","id":"a","names":["one.jpg"]}]},"hidden":{"count":0,"records":[]}},
  "after":{"cursor":"v1","visible":{"count":1,"records":[{"record":"r","id":"a","names":["one.jpg"]}]},"hidden":{"count":0,"records":[]}}
}
JSON
```

For the first inventory only, adoption considers every supported media file
and XMP companion. Otherwise add top-level `receipts` mapping present inventory
filenames to SHA-256 hex of their downloaded bytes. A filename can contain
Unicode with `--keep-unicode-in-filenames`. The default strips non-ASCII
characters from supplied names. Keep the same policy for later passes.
The scan permits 1 MiB JSON, 1024 records per section, eight filenames per
record, 2048 directory entries, 16 MiB per checked file and 128 MiB total.

Review the proposed names before replacing `--dry-run` with `--confirm-write`
and the returned digest on identical input. Unchanged orphans move to a new
private .ferrylight-orphans-* directory. Changed files stay in place.
A crash can leave a partial batch. Inspect previous batches and repeat the
preview to account for completed moves. Restoring is manual. This adapter does
not traverse subfolders, purge quarantines or synchronize with a remote service.

### Mobile fixture boundary

On Linux, `ferrylight-cloud --mobile fixtures sample` creates a private directory
in the current working directory or accepts an existing private directory. It
prints the generated basename after publishing a synthetic 320×240 gray JPEG
and a capture-epoch file. The filename uses current UTC and the EXIF capture
time is one day earlier at offset +05:00. No GPS coordinates are embedded.
An existing epoch or filename blocks replacement. An interrupted write may
leave a JPEG without the final epoch marker. Inspect that directory and retry
in a fresh one. The two outputs are published individually.

Other `--mobile` commands provide noninteractive diagnostics. The mode cannot
import mobile sessions, log in or change remote assets. Help documents the
actual subset. Use a disposable working directory for tests.

The gateway labels an explicitly typed public.jpeg original with the asset ID
and .JPG. Untyped originals keep .original. It never trusts a remote filename
as a path. Existing .original files are left untouched when type metadata
changes. A zero value of --until-found stops before the first item.

[CLI engine comparisons](../tests/engine.py) execute the pinned upstream
entry point with an in-memory authenticated account and media transport.
They compare both streams at upstream log level error, status, indexing,
on-disk bytes and repeated downloads on an aligned one-asset library.
The upstream dry run requests media for selected items. This client avoids
those requests. Its gateway uses bounded ranges and a local account scope
marker. These differences are checked separately from exact output matches.

The gateway writes timestamped progress messages to stdout by default.
Use `--log-level error` to suppress progress. The legacy `--no-progress-bar`
also selects that default unless a level is specified. Filename-only mode
keeps stdout available for filenames. Debug messages omit owner identifiers,
session paths and transfer URLs. The compatibility check still compares the
original streams including these differences.

An explicit null index state is polled at four-second intervals for up to
15 observations. A subsequent FINISHED permits transfer. Ignoring indexing
allows an incomplete listing only for an uninterrupted sequence of RUNNING
observations. Unknown state never authorizes a transfer.

In public gateway mode the first blocking wait emits one debug event.
With the ignore flag a RUNNING state uses the existing bounded partial-listing
warning if still pending after the last poll. A null state still blocks.
Exhausting the checks without a reliable result after null logs an error
on stdout and exits 1. Malformed input, missing fields and filename-only
errors retain the diagnostic channel. An interrupt during the wait terminates
the process by the original signal, without printing private stack frames.

### Preauthorized local backup and soft trash

The optional loopback extension accepts
`ferrylight-download gateway --allow-loopback --session SESSION -u OWNER -d DIR --folder-structure none --delete-after-download`.
Use only disposable media and synthetic markers. A normal read session cannot
authorize this operation. HTTPS accounts, other libraries, watch, selection
flags, compound originals and transformed renditions are excluded. This does
not use Direct credentials or accept a Direct approval.

The trusted host must add a nonempty `trash` array to the private session
before the run. The existing session size limit still applies. Each entry is
the lowercase SHA-256 of the compact UTF-8 JSON tuple
`["trash-v1",origin,owner,"PrimarySync",[device,inode],id,backupVersion,basename,size,sha256]`.
Use the locked private directory's identity and the exact visible single
JPEG original. The gateway must issue an immutable version for each asset,
invalidate it on any edit or restore, limit the bearer to approved versions
and enforce the preconditions atomically. The digest binds the reviewed
manifest. It is not a credential. Never derive authorization automatically
from a listing returned by an untrusted peer.

The client reads all pages first and validates all entries against the
approvals. Existing identical files are skipped, including on repeat. A new
file is published without replacement, synced, reopened and verified. Only
then does the client POST to /assets/trash with owner, zone, base, asset,
version, approval and trash=true. Only reversible trash is supported. A 200
must echo owner, zone, asset and version with trashed=true and a new token.
The client rereads the full listing and checks the exact change and token.
A 409 with TRY_AGAIN_LATER, {}, null, empty or truncated body requires a
fresh unchanged listing before continuing. These are unconfirmed operations,
even when the process exits 0. Other conflicts stop the batch. No POST is
retried. On incomplete acknowledgment, inspect the remote state separately.
Do not remove the copy to retry. Keep the directory private and stable
throughout the process. There is no transaction spanning the two systems.

### Gateway event output

With debug logging enabled, an authorized pass checks the local session
expiry and cancellation before inspecting output paths. The subsequent
authenticated library request checks whether the server accepts the
session. Both checks are logged. They do not imply two network calls.
A denied backup without grants still stops before this sequence.

For original downloads the debug start precedes the transfer and the
informational completion follows publication. A verified existing copy
has its own debug event. A dry run and a sidecar-only pass do not claim
publication of an original. Diagnostics omit owners, destination paths,
resource names, cookies and provider error bodies. A request to move an
item to trash does not count as confirmation. The gateway reports the
verification outcome separately. These differences remain observable
when comparing the complete streams against icloudpd.

### Gateway cleanup limits

The Linux loopback gateway supports a flat, private destination with
`--folder-structure none` and a single session for `--auto-delete` or
`--prune-orphans` only when there is **nothing to remove**. It holds the
corresponding gallery lock, checks the existing originals against the visible
catalogue and verifies the full set of local bytes against a second, stable
snapshot after downloading missing originals. An unexpected dotted filename,
a sidecar, links, subdirectories, incomplete resources or a changed snapshot
prevent completion. Extensionless non-media files remain untouched.
`--prune-orphans-adopt-existing` grants no ownership or removal rights here.
The lock persists. New files can remain after a failed final verification.
Use the separate Direct review workflow for actual cleanup or adoption.

The gateway can validate a bounded, owner-controlled TSV leaf in the current
directory before authentication. It redacts filenames in diagnostics.
Neither a valid list nor an age threshold authorizes a remote write. Both
are denied before network access. The separately granted backup operation
retains its own scope, version and complete-copy requirements.
