# Behavioral differences at 5429ade

The following observations precede the next comparison. They are separate from missing evidence.
The reference for downloader behavior is icloudpd 1.36.2 at 7c6eb78437be996e15adb8716e23d187387dc518.
Only synthetic data and disposable services are allowed.

## Mobile CLI

* An isolated Kotlin runner matched status and stream selection for 36 noninteractive
  calls, with byte differences on help. Another 24 edge cases matched. The reference
  documents real login and large video. Our help describes fixture limitations.
* JPEG dimensions, time, offset, epoch and decoding matched. The reference embeds
  coordinates and follows a directory symlink. Rust omits coordinates and rejects
  symlink writes. These differences must remain visible.
* Loopback login uses a profile and synthetic proof. Relogin refreshes the session.
  Contract checking reads zones or uploads explicitly named synthetic parts. The
  mobile session file, full check shape, album since query and large video are absent.
* Missing evidence includes matching successful and failed interactive sessions,
  media outputs and exact side effects for every mutation against the isolated
  mobile executable. A Rust alias comparison cannot replace this evidence.

## Downloader options

* The installed ledger covers all 66 names. It establishes invocation, with no
  proof of reference equality. The parser engine was bypassed in the 26 status
  cases. The separate engine test uses a real entry point with a synthetic
  account and response. Its 36 reads and two media passes match streams and codes
  at error log level. The local 216 combination grid covers one JPEG only.
* Reference dry runs open a media response. Gateway previews skip media requests.
  Rust uses a scope marker, bounded ranges, ID-based names and a separate EXIF
  derivative. Upstream consumes original names and has different temp files.
  Invalid native arguments emit one generic message. Help and version identify the
  actual program. Adapter commands require isolated test inputs and explicit
  confirmation of writes. Native and adapter options cannot all be combined.
* Missing checks include per-flag success, malformed input, conflicting options,
  aliases, repeated user groups, default progress, ordering, error text and
  filesystem effects across mixed RAW, video and Live Photo inventories.
  See [all flags](options.md).

## Automation

* The fixture UI provides approval, stop and a custom status response. The
  reference exposes /api/status, /api/activity, resume, cancel, password and code
  forms. Origin and anti-forgery checks must remain enforced locally.
* The watch refreshes snapshots serially with per-profile retry and cache restart.
  It lacks a live per-file progress feed and activity history. Approval substitutes
  for collecting a real password. The adapter limits SMTP to localhost, synthetic
  recipients and TLS for authenticated delivery. Its subject, headers, body,
  fallback sender and failure reporting differ from upstream.
* Missing checks include an upstream UI comparison, delivery to an authorized
  loopback mailbox, failed authentication, concurrent retries, interrupted
  transfers, per-profile expiry and cleanup after cancellation.

## Evidence at the starting revision

The old release contract places the three groups and performance in a static gap
map. Only security can be removed at runtime. Passing more tests alone cannot
change this result. Any replacement must preserve all existing required cases,
reject incomplete or mismatched observations, and distinguish CI execution from
actual parity. No screen captures, reference source, credentials or private logs
belong in this repository.

## Replaying with a single entry point

From the unpacked source preview after local installation, run
`python3 -I clients/downloader.py /absolute/trusted/bin gateway --help`.
The first argument selects the trusted directory containing the installed
executables. Never use a location supplied by an untrusted profile. The second
argument explicitly selects one of the following transports.

* `gateway` runs ferrylight-fetch with the provisioned gateway session.
* `cloud` selects ferrylight-cloud for the direct read and download subset.
* `automation` and `retention` run the disposable HTTPS profile adapters.
  These require a test CA, disposable vault and synthetic input.
* `mirror` reads a synthetic inventory on stdin for a private flat directory.
  The mirror guard and confirmation protocol still apply.

The launcher handles the downloader option vocabulary, then replaces itself
with the selected backend so signals, stdin, exit codes and both output streams
are preserved. The backend validates supported combinations. The launcher
neither attempts a login on parse failure nor retries with another backend.
Missing values use the upstream option labels. Invalid switch operands remain
redacted, even though upstream quotes them. Password flags accept a dash only.
Subcommands and backend-specific extensions outside the downloader vocabulary
remain available through the original commands.

The reference engine now exercises this path for reads, transfers and conflicts.
The native and adapter rejection suites still run independently. The package
job exercises the launcher against the installed watch, notification, mirror
and retention scenarios, except direct interruption injection in the mirror.
The original reference job also tests the underlying adapters directly.
