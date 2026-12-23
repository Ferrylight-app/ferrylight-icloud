# Behavioral differences and reference evidence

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
  Contract checking reads zones, pages and a thumbnail before optional upload.
  The mobile session file and full write sequence are absent.
  A supplied album retry cursor is checked against the current zone before creation.
  A unique surviving match is reused, ambiguous or incomplete results fail closed.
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
The adapter's top-level help explains backend selection. Backend help renders
the target vocabulary from the MIT-licensed parser metadata in clients/options.json.
With the pinned reference on PYTHONPATH run `python tests/option_schema.py --verify`
to compare each action, alias, choice, default and description. See docs/options.md
for implementation coverage. Version output identifies the actual adapter package.
Missing values use the upstream option labels. Switch and provider errors quote only
a closed set of public boolean and validation words. All other operands
remain redacted, even though upstream quotes them. Password flags accept a dash only.
Subcommands and backend-specific extensions outside the downloader vocabulary
remain available through the original commands.

The reference engine now exercises this path for reads, transfers and conflicts.
The native and adapter rejection suites still run independently. The package
job exercises the launcher against the installed watch, notification, mirror
and retention scenarios, except direct interruption injection in the mirror.
The original reference job also tests the underlying adapters directly.

## Differential run inventory after fe050ab

Of the 84 original differences, 46 counted a media open during a preview
(32 grid cells, 13 engine cases and a dedicated option invocation). The
downloader now issues a bounded first-byte Range request on the gateway
transport after checking filters and existing files. An ignored Range, a
short body, a mismatched length or an unsafe redirect fails the preview.
The standalone fetch client retains catalog-only dry runs. A range probe
tests availability. It does not establish whole-object integrity.

The other differences were two file inventories with a local ownership
marker, 30 malformed switches with upstream operand disclosure, two unsafe
profile combinations, three identity or help strings, and mobile help.
Gateway downloads bind a directory attribute, checked separately from file
inventory. The transport comparison uses the same full 200 and length as
the pinned reference. The mandatory segmented download control still checks
the two original 206 ranges, exact bytes and a zero-request restart. Nested
filename previews require separate profiles. The shared-session refusal
and overlapping write refusal are checked before the positive comparison.

The inventory includes 88 mobile, 412 option and 32 automation pairs.
Each row binds both dispatch identifiers, checkout, input and argument
digests, visible option names, status, streams and effects. The gate checks
unique dispatch identifiers across cases, requested aliases on both sides,
matching input digests and pinned mobile commands and results. The workflow
anchors this file with its own digest. The per-row hash detects accidental
changes and does not authenticate a producer on its own.

An attempted positive case that exits unsuccessfully in the reference
remains unverified even when both refusals match. In particular, a
noninteractive mobile attempt cannot demonstrate a successful authenticated
operation. The gateway compares a JPEG library. Retention and mirror cases
run on separate copies, in dry-run mode with error-only logging. The
retention client requires prior verified receipts. Without error-only
logging it returns a review plan. A cleanup preview verifies the source,
checks the destination and never authorizes a move.

The automation tests compare HTTP responses and observed actions, mail
receipts, provider and retry activity, and hook outcomes. Synthetic
approval uses an origin-bound nonce. Real password and MFA fields are
never submitted to the adapter. A successful auth-only invocation with
SMTP options establishes quiet startup and absence of unexpected mail.
Delivery and refusal are exercised separately. Empty unauthenticated
watch actions, swallowed notification failures and cancellation statuses
remain subject to the same differential checks.

After the six normal cross-runtime series, six additional cohorts each
launch six JVMs in alternating order. They pair ping (boundary call) and
echo (UTF-8 round trip) with default tiered compilation, C1 only and
synchronous compilation (-Xbatch). Each JVM keeps its 1,000 observations after 100 warmups in
`ffi-cost.json`. The gate recomputes all metrics and checks the payload
digests and cohort order. These data help diagnose JVM warmup effects.
Only the original unmodified series determine the 10% stability decision.

For retention the downloader library and the HTTPS fixture share the same
media type and bytes. A separate control retains the original mismatched
input from ed83b7a. Advertising a JPEG resource with a HEIC filename caused
icloudpd to look for a JPG sibling and open media even though the HEIC file
already existed. The control checks both types for each retention policy.

## Isolated mobile reference

The CLI and core Kotlin source trees from revision
`6cc05a48c0224d1d80d6fbcc3aee131a13fba2af` were exported with git archive
(SHA-256 `3e5a8486d4251fcf9220df6844f96da7645d3137af70d2f4ee453975974b9417`).
Kotlin 2.4.21 on Java 21 rebuilt a byte-identical CLI JAR
(`184e3809ce69ebdcb13653c81006c86ed8845ae87f9dfb9d97d96dab45672dee`).
An isolated JVM agent supplied a synthetic HTTP transport and temporary
session backing. The command ran in a fresh terminal with socket operations
denied. Thirteen successful command observations include exact stream hashes
and counters for storage, validation, range, upload and mutation events.
The original noninteractive refusals remain mandatory controls.
Public CI checks frozen reference digests and runs the candidate against
a disposable Secret Service and local TLS fixtures. It cannot rebuild
or execute the private reference. The fixture dialects and authentication
paths differ. For example, an account refresh does not reproduce an
interactive login and a zone lookup does not prove a media range read.

The large video switch belongs to a separate integration script. The direct
CLI invocation still fails and is retained as a separate negative control.
The positive case uses the CLI contract upload with a 1,049,353 byte
synthetic H.264 MP4. Both transports measured the received bytes. The
input digest and receiver digest are required independently. This tests
a bounded video transfer only. The restore field records an authenticated
session validation event. Missing evidence is invalid even for false.
These event counts do not establish equality of the authentication protocols.
JPEG byte counts can vary between reference launches.

## Outcome and timing checks

Nine automation cases have explicit status and event contracts in
`tests/outcomes.py`. Interrupted watch runs require two completed cycles,
an interrupt and process termination. The retry case also needs a measured
outage. Notification functions return normally on a delivery failure and
the adapter reports failure to its caller. The CLI continues to return
a nonzero status. Unauthenticated control requests remain forbidden.

After all uninstrumented JVM cohorts, six more pairs measure the same
ping and echo payloads in alternating order. Each retained tuple contains
wall ns, thread CPU ns, compiler time delta in ms and collection count
delta. CPU includes timer overhead. JIT and GC counters are process-wide
and indicate overlap only. The report counts overlap and low thread CPU
in the ten slowest samples per process. None of these diagnostics changes
the primary comparison, its warmup, sample count or 10% limit.

A transient watch failure emits `unavailable` even with the progress
display disabled. A completed expiry notification emits `expired`.
A completed hook with nonzero status returns false to the caller. During
authentication it preserves the primary expiry diagnostic and nonzero exit.
Unsafe hooks, timeout and failed SMTP delivery still fail independently. Run
disposable-vault suites sequentially on a given host. The abstract
socket lease prevents concurrent use of the same application and profile
across separate D-Bus sessions.

## Isolated control and profile transport

An empty-body POST to /cancel or /resume requires a same-origin request and
the local page nonce in X-CSRF-Token. The pinned app accepts empty requests
without that proof. Tests first require rejection of missing or incorrect
proof and a different origin, with no change to the worker. They then compare
the two applications' authorized empty-body operations and measure event
flags before teardown. The upstream behavior for unauthenticated callers
remains different.

A repeated profile is checked with independent, pre-existing cache roots.
A local offline read verifies every snapshot's scope before a batch refresh.
The former foreign-cache attempt must still fail before any HTTP request.
The retry comparison injects a single unavailable cycle on both transports,
then requires two successful cycles and interruption. Additional watch tests
keep the service unavailable through multiple intervals and exercise restart.

## Literal and functional comparisons

Run `python -B ci/compatibility.py PREVIEW START END` at the matching
checkout after verifying the preview archive. START and END are UTC Unix
seconds covering the reference job step (maximum one hour). This report
rechecks the 532 observations and their bindings. The gate reports every
literal difference. It requires exact equality except for two typed checks.
For version output it reconstructs both complete lines from package metadata.
The reference job reads the pinned Git objects and checks the runtime
module against them. The 1.36.2 project ships source defaults of 0.0.1,
abcdefgh and Unix second 1234567890 before packaging. The candidate must
identify its own name and version from Cargo.toml and Cargo.lock and state
the compatibility target separately. For clocked failures the gate rebuilds
both timestamped outputs within each process window in UTC.
The accepted log lines include the level, spacing, account alias and
continuation message when applicable. Timestamps must fall in the step.
The two lines of one retry must use the same second or adjacent seconds.
Each launcher test also bounds the timestamp by that invocation's lifetime.
Raw stream digests, status, phases and effects remain mandatory.

The pinned parser configures logging only when the root logger lacks a
handler. The harness now isolates handlers for every call so output cannot
leak into an earlier capture. With no Web UI, failures appear on stdout
with local time. Web UI reserves stdout for its control URL. Arbitrary
account identifiers and server responses are never logged. Only disposable
profile aliases can appear in the continuation message.

The color fixture uses 320 by 240 baseline JPEG with 4:2:0 sampling,
independent per-component DC predictors and EXIF capture time at UTC+05.
Random tiles produce different sizes. Byte counts stay in the comparison.
A failed destination never prints the path or an upstream stack trace.

Six additional pairs of JVMs measure Linux thread run-queue delay before
and after each timed call. Each JVM repeats the entire input stream,
giving 100 and 1200 preceding calls for identical 1000-sample windows.
The scheduling counters include measurement overhead and may be disabled
on a host. Zero counts alone cannot rule out scheduling delays. These
traces do not replace the original cohorts, A/A or the 10% threshold.


The retry case records the three reference scheduler ticks through
interruption and two monotonic intervals between three TLS requests.
With controlled clocks both implementations must also start cycles at
0, 1, 2 and at 0, 3, 6 seconds. The reference sleeps in one-second slices.
The candidate waits for a whole period. The last interrupted wait contributes
no extra attempt. Comparing wall time between separate processes would
measure launch order.

The scheduler diagnostic alternates each instrumented process pair with
a control pair using the same inputs, digests and warmup windows without
reading schedstat. All samples stay in ffi-cost.json. A zero in a control
delay column denotes disabled observation.

Mobile comparisons still require exact stream and effect digests. The
session adapter confirms successful fixture sign-in and refresh using the
actual vault backend. It cannot promise interactive account prompts.
The fixture test decodes the complete baseline scan and rejects corruption.
Album recovery checks both sides of a numeric change token, ambiguous
matches and idempotent membership. These local checks cannot certify
identical reference output or JPEG byte lengths.
