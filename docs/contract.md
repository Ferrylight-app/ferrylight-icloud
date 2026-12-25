# Release acceptance matrix

The release target combines the mobile photo client and the
[icloudpd 1.36.2 CLI](https://github.com/icloud-photos-downloader/icloud_photos_downloader/tree/7c6eb78437be996e15adb8716e23d187387dc518).
The 35 groups below track regression coverage. They cannot establish product readiness.
The mandatory delivery job reads the SHA-bound preview and verifies independent
installed-client observations from [a fresh HTTPS provider](../tests/delivery.py).
It checks the package hash, process outcomes, endpoint order, resume offsets,
source and received bytes, album membership, change revision and revocation.
[Gateway operations](gateway-account.md) cannot supply evidence for direct Apple
operations. The [direct client](direct.md) has a separate synthetic account,
readback and conditional write exercise. Its local-only logout must leave the
profile unusable without sending a request. Remote revocation remains a
gateway requirement. Direct upload restarts from zero before registration,
while the gateway must also prove byte-offset continuation.
The pinned mobile contract covers creation of single photos and videos.
The downloader covers both components of an existing Live Photo. Creating
a new Live Photo is a separate, unverified loopback experiment. Its regression
tests remain mandatory and cannot supply single-file delivery evidence.
Full installed mobile, options and automation coverage also remains outstanding.
A failed or skipped delivery job blocks release even with all 532 comparisons.
Adding a capability requires an installed exercise and a validator for its
actual effects. A declaration or an expected JSON document cannot earn it.
 Each pending ID requires a differential test
with that name, synthetic success and fault transcripts, and side-effect assertions before release.
The [option inventory](options.md) expands CLI inputs. Keep private reference builds and traces outside this repository.

ID | Inputs | Required result and effects | Failure behavior | Evidence | Local scope | Remaining evidence
---|---|---|---|---|---|---
page | normalized visible photo page | ordered zone-scoped items, duplicates, Live pairs, tombstone rank, continuation | invalid, retry, expired, denied | regression report | [Visible normalized pages](../tests/pages.rs) | Revalidate on each SHA and attempt
stdio | initialized client, named fixture | one text block, no external IO | reject unknown tools and arguments | regression report | [Read-only client lifecycle](../tests/sdk.py) | Revalidate on each SHA and attempt
login | region, account, credential provider | authenticated session or challenge, ADP approval | throttling, bad credentials, service unavailable | regression report | [Local HTTPS, synthetic challenges and Secret Service](../tests/auth_wire.py) | Revalidate the synthetic protocol on each SHA and attempt
challenge | trusted device, SMS, resend, web prompt | validate code, trust or cancel | expired, locked, invalid, push unavailable | regression report | [Local HTTPS, synthetic challenges and Secret Service](../tests/auth_wire.py) | Revalidate the synthetic protocol on each SHA and attempt
sessions | persist, validate, refresh, re-login, sign out | scoped secure store, clear on logout | corrupt, expired, offline, storage failure | regression report | [Secret Service](../tests/vault_pair.py), [rotation](../tests/auth_wire.py) and [Android Keystore](../tests/android_sessions.py) | Require both Linux builds and the emulator on the same SHA
account | owner, participants, quota | identity, usage and available storage | forbidden, quota exceeded | regression report | [Stateful loopback HTTPS and installed CLI](../tests/operations.py) | Revalidate the synthetic protocol on each SHA and attempt
zones | owned and invited shared, personal | list libraries, counts, indexing status | missing zone, partial index, timeout | regression report | [Synthetic HTTPS and restart evidence](../tests/wire.py) | Revalidate on each SHA and attempt
albums | folder hierarchy, smart and user albums | memberships, ordering, album cursors | missing parent, stale token | regression report | [Synthetic HTTPS and restart evidence](../tests/wire.py) | Revalidate on each SHA and attempt
album_writes | create folder or album, rename, delete, add or remove members | refresh changes after acknowledged mutation | conflict, partial batch | regression report | [Stateful loopback HTTPS and installed CLI](../tests/operations.py) | Revalidate the synthetic protocol on each SHA and attempt
people | faces, crops, people, pets, memories | groups, cover art, metadata | absent references, expired URL | regression report | [Stateful loopback HTTPS and installed CLI](../tests/operations.py) | Revalidate the synthetic protocol on each SHA and attempt
crawl | main, hidden, deleted, videos, master batches | complete listing, dedup per zone | inconsistent counts, missing masters, repeated page | regression report | [Synthetic HTTPS and restart evidence](../tests/wire.py) | Revalidate on each SHA and attempt
delta | token, cursor, changes, tombstones | atomic checkpoint and replay | expired token, interrupt, rollback | regression report | [Synthetic HTTPS and restart evidence](../tests/cloud.py) | Revalidate on each SHA and attempt
variants | original, adjusted, alternative, RAW, JPEG, HEIC, thumbnails, video, Live pairs | select resources and signed URLs singly and in batches | missing variant, refresh expired link | regression report | [Executable evidence](../tests/media_wire.py) | Revalidate on each SHA and attempt
metadata | EXIF, XMP, GPS, time zones, captions, favorites | preserve timestamps, optional sidecars | invalid dates, XML controls, missing fields | regression report | [Executable evidence](../tests/sidecars.py) | Revalidate on each SHA and attempt
download | selected variants, Range, partial file | bounded stream, verify size and digest, atomic rename | 416, short read, changed entity, disk full | regression report | [Executable evidence](../tests/media_wire.py) | Revalidate on each SHA and attempt
upload | single photo or video, original evidence | check indexing, reserve, stream, commit once, verify bytes and reconcile | duplicate, expired slot, quota, uncertain commit | regression report | [Stateful loopback HTTPS and installed CLI](../tests/operations.py) | Revalidate the synthetic protocol on each SHA and attempt
dedup | IDs, filename, size, hash, collision | deterministic suffixes, distinct copies | ambiguous evidence prevents deletion | regression report | [Executable evidence](../tests/media_wire.py) | Revalidate on each SHA and attempt
mutations | hide, unhide, trash, restore, expunge | explicit scoped confirmation and reconciliation | permission, stale change tag, partial failure | regression report | [Stateful loopback HTTPS and installed CLI](../tests/operations.py) | Revalidate the synthetic protocol on each SHA and attempt
retention | age, delete list, downloaded variants | dry run, unique matches, limits, require complete copies | missing Live companion or date keeps asset | regression report | [Stateful loopback HTTPS and installed CLI](../tests/operations.py) | Revalidate the synthetic protocol on each SHA and attempt
cleanup | complete scans, ownership, recently deleted | baseline, quarantine or remove verified files | filtered or incomplete scans preserve data | regression report | [Stateful loopback HTTPS and installed CLI](../tests/operations.py) | Revalidate the synthetic protocol on each SHA and attempt
offline | cached library, queued work, reconnect | resume per account without double writes | conflict, invalid cache, lost connectivity | regression report | [Synthetic HTTPS and restart evidence](../tests/cloud.py) | Revalidate on each SHA and attempt
mobile_cli | session login, storage, albums, people, upload, write probes | scoped output, explicit mutation opt-in | bad args fail before IO | pending | [Session commands](../tests/auth_wire.py), [storage, people and writes](../tests/operations.py) and [replay](../tests/replay.rs) | Full command execution, help and stream parity
options | global and per-user options, repeated groups | parity of defaults, conflicts, stdout, stderr, status | reject invalid combinations before IO | pending | [Installed invocations](../tests/option_runs.py), [Two profiles](../tests/batch.py), [59 native refusals](../tests/unsupported.py), [173 malformed invocations](../tests/reference_options.py), [mirror effects](../tests/mirror.py), [26 parser statuses and 120 read-only modes](../tests/cli_reference.py) and [16 filter cases and a 108-combination grid](../tests/behavior.py) | Complete option combinations and output parity
automation | watch, threads, progress, SMTP, scripts, web UI | bounded workers, explicit notifications | cancellation, interval, provider errors | pending | [Watch](../tests/network.py) and [loopback automation](../tests/automation_wire.py) | Per-user provider overrides, per-file progress, interactive browser and notification parity
isolation | two accounts with overlapping IDs and zones | isolate caches, credentials, temp files and retries | refuse cross-owner access | regression report | [Reject wrong session and foreign catalog](../tests/client.rs) | Revalidate on each SHA and attempt
redaction | sentinel secrets in headers, payloads, paths, errors | no leaks in logs, reports or artifacts | fail closed on unknown error | regression report | [Sentinel on errors and reflected JSON](../tests/network.py) | Check both streams and archive contents on each attempt
paths | absolute, traversal, symlinks, device names | writes under chosen root only | reject escaping or racing links | regression report | [Private stable root, no replacement](../tests/transfer.rs) | Revalidate on each SHA and attempt
redirects | allowed hosts, redirects, DNS, credentials | HTTPS allowlist, strip credentials | reject private destinations, downgrade and loops | regression report | [Direct TLS, wrong CA, expiry, hostname and redirects](../tests/cloud.py) | Revalidate on each SHA and attempt
resources | hostile pages, bodies, retries, deadlines | cap bytes, depth, concurrency and backoff | cancel promptly, no partial success | regression report | [Executable evidence](../tests/limits.rs) | Revalidate on each SHA and attempt
integrity | injected crash at every write boundary | previous data or verified complete commit | rollback and idempotent restart | regression report | [Hash and exclusive publication](../tests/transfer.rs) | Revalidate on each SHA and attempt
fuzz | malformed JSON, cursors, CLI, metadata | bounded property and fuzz runs | no crash or secret echo | regression report | [Executable evidence](../ci/fuzz.rs) | Revalidate on each SHA and attempt
security | dependency and secret scans, reviewed findings | zero open high or critical issues and leaks | block on missing report | regression report | [Scan validation](../ci/security.py) and [fixture disposition](../ci/review.py) | Independent assessment of the final SHA before publication
platform | isolated JVM, Android ABIs, emulator, WebView, Chromium | parity, disabled by default, offline restart, clear, CORS | fallback and denied external access | regression report | [Emulator](../ci/platform.sh) and [UniFFI](../ci/binding/build.sh) | Require both JVM and emulator direct calls on the same SHA
performance | release Rust, UniFFI, Kotlin, upstream on identical large libraries | p50/p95/p99, throughput, peak RSS, FFI overhead | block confirmed regressions over 10% | pending | [Paired release builds with A/A controls](../tests/paired.py) | [GC and scheduler diagnostics](../ci/jitter.py), stable control, JVM and device budgets
package | locked source package, clean install, SDK client | verify checksums and smoke test from archive | no publication on mismatch | regression report | [Clean local installation and smoke tests](../ci/package.sh) | Revalidate on each SHA and attempt

## Reference changes

1.36.2 adds the sign-in frame header and 16 KiB streaming. Include 1.36.1 regressions for
extensionless Live pairs, out-of-range dates, unavailable originals, redaction and indexing retries.
[Subsequent upstream changes](https://github.com/icloud-photos-downloader/icloud_photos_downloader/compare/v1.36.2...5b97d5cc7b359f4c67dbc53e18125c109692b41b)
cover incomplete scan diagnostics, suffixed delete-list matches and dry-run near matches.
Keep those cases separate from the pinned baseline.

Benchmark with identical fixture hashes, host, toolchains and warmup. Alternate execution order over
at least five independent processes per implementation. Freeze median metrics from a reviewed baseline.
Repeat any greater than 10% increase in latency or memory or decrease in throughput in a second batch.
A confirmed regression or absent comparable measurements blocks release. Measure native projection,
binding-only echo and end-to-end parsing separately. Never test against live accounts.

## Hosted verification

Verify runs read-only on pull requests, main and manual dispatch. The preview checks the installed source package
including MCP, local HTTP, synthetic CloudKit TLS and a temporary Secret Service. The separate performance job
uploads raw paired measurements even when noise blocks acceptance. The release-contract job fails while requirements
lack evidence. No job publishes a release. See [direct read boundaries](cloud.md) and [benchmark protocol](network.md).

## Partial offline evidence

The following checks exercise normalized input only. The table above and the per-attempt gate determine acceptance.

* zones, albums, crawl, delta, isolation and variants use tests/library.rs and tests/replay.rs.
* variants and metadata also use tests/reference.py against the pinned upstream, described in [replay](replay.md).
* download, paths, integrity, resources and redirects use tests/transfer.rs and the installed CLI in ci/package.sh.
* cancellation and redaction use tests/scan.rs and tests/replay.rs.
* upload, dedup and offline retry use tests/upload.rs against an injected transport. The paired upload test cancels after
  one 64 KiB chunk, resumes from the reserved offset and resolves a lost commit reply by checking remote evidence.
* mutations and retention use tests/mutation.rs on detached catalogs. The [loopback adapter](cloud.md) additionally checks
  ownership receipts, deletion lists and reconciliation. Production writes remain unsupported.
* tests/properties.rs runs deterministic mutations of page bytes and transaction fields.
  The bounded campaign below adds coverage feedback.
* login, challenge and sessions have sanitized response tests in tests/session.rs. The offline transition
  model accepts explicit user-selected routes, expires on 401/421 and requires separate trust and completion.
  It cannot authenticate a user, validate a token, store credentials or authorize any operation.
  For structured SMS responses it requires explicit positive validity, including HTTP 409, and rejects lockouts.
  This intentionally rejects ambiguous success bodies accepted by the upstream fallback.
* people uses tests/collections.rs for visible, preclassified person, pet and memory groups.
  The loopback service supplies synthetic cover and crop records.
* account uses tests/account.rs for normalized usage, scope checks, participant IDs, quota and overflow.
* album_writes uses tests/mutation.rs for detached edits. The loopback adapter checks tags against a stateful service.
* cleanup uses tests/cleanup.rs for a read-only candidate filter on two consecutive complete scans.
  It requires matching scope, Recently Deleted evidence and unchanged unique ownership.
  The separate opt-in Linux adapter can reversibly quarantine one claimed file.

## Admission protocol

[Requirements and outstanding tests](../ci/contracts.py) bind every row to named harness cases.
Every row requires fresh regression evidence. See [the installed paths and outstanding
product checks](delivery.md) before interpreting any result.
[The gate](../ci/gate.py) independently hashes the raw files, extracts exact harness and installed
test results, validates package contents against checkout and recomputes all paired metrics and budgets.
It compares each envelope against a separate job output and checks the producer result, repository,
checked-out commit, run ID and attempt. Rerun all jobs together. Missing or inconsistent evidence blocks
admission. The trust boundary includes reviewed workflow code and GitHub runners. These checks do not
provide independent signing or authorize publication.

The Linux path and integrity checks cover seven process exit points through directory sync, parent
replacement and replay. Power-loss tests on other filesystems are outside the supported writer.
The network tests use separate CLI processes, private mock profiles and a disposable Secret Service.
The platform runner checks Chromium cache reuse and CORS, two Android targets, isolated WebView cache and CORS and a standalone emulator
consumer. No mobile app source or account material is required.

[Capture](../ci/capture.py) supplies disposable canaries for the network and vault fixtures.
It checks both process streams, file names and unpacked archive members before exposing a fixed list
of successful test lines. Unknown output cannot be relayed as diagnostics. Only these jobs receive
canaries. Rust harness output and performance and platform data have no access to the fixtures'
runtime credentials. [Archive fault checks](../ci/test_archive.py) corrupt the package, checksums
and source revision independently in a temporary copy before the preview can be sealed.

## Reading and robustness evidence

[Loopback fixtures](../tests/wire.py) compare real upstream PhotosService, PhotoLibrary and PhotoAlbum
results with the direct CLI. A test kills the CLI between feed pages and checks the reloaded cursor.
The [media fixture](../tests/media_wire.py) interrupts a large video twice, enforces an output size limit,
expires its signed path and checks the final bytes after restarting the installed CLI.
The acceptance scope is synthetic protocol behavior. It excludes live-service certification, unsupported
checksum formats, in-place metadata editing and a general-purpose offline write queue.

Run cargo build --locked then bash ci/fuzz.sh on Linux with Rust 1.91.1. Only the test library uses LLVM
SanitizerCoverage edge guards. A deterministic seed feeds one million mutations to normalized page, cursor,
transaction and sidecar consumers. Inputs that hit fresh edges extend the mutation pool. The driver
checks that the campaign increases coverage and reports the counts. Another 512 bounded subprocess cases
cover CLI and metadata handling. The gate checks both outcomes and coverage growth. This bounded campaign
does not replace independent security review. The [concurrency stress test](../tests/limits.rs) drives ten
waves of 24 clients through an isolated listener. The platform job compares replay outputs and failures
on Linux and Android. Mobile app fallback and Kotlin/UniFFI acceptance remain separate.

The package verifier reconstructs the normalized Cargo manifest from the checked-out package,
dependency tables and enumerated targets. A test modifies the build hook in the operative
manifest and recomputes the archive checksums. Acceptance requires rejection of that archive.
The Android replay comparison includes album order, group membership, quota, account mismatch,
missing albums and invalid filters. This exercises the public CLI in the emulator. It does not
establish compatibility with the separate mobile CLI or the Kotlin fallback.

## Required outcomes and verification methods

Owner requirements include the combined CLI and client behavior, safe session isolation and
recovery, independent Android and web integration evidence, zero open high or critical findings
and leaks, comparable release measurements and no confirmed loss above 10%. Retain the A/A control,
three complete interleaved series and all raw data. A noisy control blocks acceptance. A synthetic
pass establishes only the tested contract. It does not show production service compatibility.

The concrete tools below are engineering choices for collecting evidence. They are replaceable
only with reviewed equivalent evidence. Until then the automated checks remain mandatory.

* Sessions use two disposable Linux Secret Service instances and a standalone emulator Activity.
  The latter encrypts synthetic profiles with Android Keystore and calls the same Rust expiry and
  revocation decision as the CLI over a test-only integer JNI interface. A pinned loopback TLS
  service checks per-account tokens through six process starts. Re-run with ci/platform.sh on a
  disposable Android-capable runner. The app, physical devices, Kotlin fallback and UniFFI require
  separate evidence. This Activity is not a production Android vault implementation.
* The isolated mobile CLI comparison requires observable outputs, status and effects on equivalent
  synthetic input. A particular private runner or a physical phone is not a substitute for that
  comparison. No private source, session traces or signing material belongs in this repository.
* Re-run ci/dependencies.sh, ci/secrets.sh, ci/fuzz.sh and tests on the same clean revision. Scanner
  success alone cannot establish that all findings are resolved. Independent review is the proposed
  way to establish severity and disposition, including the absence of unresolved high or critical issues.
* A dedicated machine is a proposed remedy for noise, not evidence by itself. Compare all four
  implementations on equivalent data with matching results. The native budget alone is insufficient.

### Portable offline check

The platform job builds a separate [offline kit](../tests/offline/README.md) with no Android
permissions, account, network access or user media. It contains x86_64 and arm64-v8a code.
The job verifies the signature and manifest and launches this exact APK twice on its isolated
x86_64 emulator. The SHA, certificate fingerprint, APK, instructions and checksums are in
device-kit. The emulator-result artifact contains the APK hash and anonymous records. A phone
result must be collected separately. Neither the assembly of an arm64 library nor an emulator
result demonstrates a physical-device run. The separate Keystore and browser fixtures are
never packaged in this APK. Do not send device logs or photos.

### Standalone bridge and security evidence

The [binding](../ci/binding/build.sh) builds the cdylib for the Android AAR and the JVM comparison. Kotlin bindings
are generated from its UniFFI metadata. The independent public Kotlin projection and direct Rust
calls must match all twelve fixture results on both the JVM and the x86_64 emulator. A separate
JVM starts without the native library. Tests cover disabled selection and injected runtime and
linker failures, and require a successful direct native call in the enabled process. A failure
cannot pass solely by falling back. Both Android libraries are built. No private client is
linked, and app selection remains outside this repository. No arm64 execution is inferred.

The comparison job downloads checksummed binaries from separate build jobs. It interleaves six
processes per implementation, 100 warmups and 1000 timed projections per process on the same
128-item input. The icloudpd adapter uses its PhotoAsset versions with public normalization.
Each full output stream must match a fixed SHA-256. Echo and ping are controls for copying and
binding overhead. Retain every raw sample. These descriptive comparisons do not supply historical
budgets for the four implementations. The three-series A/A and A/B gate still applies independently.

The security job scans the full checked-out Git history, checks the shipped Cargo dependency
graph with cargo-deny, and runs CodeQL without uploading code or findings to Code Scanning.
A separate CodeQL job traces Java and Kotlin compilation. The Rust package has no
Kotlin runtime dependency. CI-only JVM tooling is checksum-pinned. No dashboard state is
treated as a successful scan. Reject missing languages, failed invocations, high or critical
results, errors, incomplete dependency summaries and leaks. Only report digests and non-sensitive
counts are archived. The independent assessment of unresolved findings remains separate.

The WebView test leaves scripting off. A synthetic projection from the Android binary is
validated, persisted privately and read again after force-stop with network availability
disabled. Both launches request two cross-origin stylesheets. The probe checks both
interceptions and the rendered pixel (green for the allowed response, red if the denied
response overrides it, blue if neither applied). The second launch deletes the private
copy. Chromium separately tests JavaScript fetch, Cache Storage, offline denial and clearing.

### Independent security review

Both scanner artifacts include a reduced SARIF 2.1.0 report, `review.sarif`.
It preserves rule IDs, effective SARIF level (result, rule default, then warning), numeric security severity, repository paths, first lines and hashes of tracked
files. The producer compares their bytes with the Git tree. The release job repeats
this check and rebuilds the report. The SHA-256 of each original SARIF input is
included. No source excerpts, messages, credentials, invocation arguments or absolute
paths are uploaded. A supplied SARIF revision must match the checkout. If CodeQL
omits the revision, `revisionSource=checkout` identifies where the SHA came from.

The default gate requires the preview, both complete scanner artifacts and the
Android session test from the same revision, run and attempt. It validates file
hashes, coverage, both SARIF projections and every finding before applying the
[fixture check](../ci/review.py). No GitHub approval or repository variable is
needed by default. This automatic check grants no human approval. Before publishing,
obtain a separate independent assessment of the exact final commit and both
artifacts, including unresolved high or critical issues and leaks. Record that
assessment separately. A new revision needs a fresh assessment.

The only expected warning is java/android/missing-certificate-pinning at
[SessionProbe.java line 34](../tests/webview/SessionProbe.java#L34), score 5.9.
This isolated Android test connects only to a literal HTTPS loopback address,
bypasses proxies, refuses redirects and initializes an empty trust store with
the disposable certificate from the test APK. The [builder](../ci/webview.sh)
generates that certificate for each run. The [server](../tests/android_sessions.py)
requires TLS 1.3. CI checks the exact file and line, SHA-256, rule, level, score,
occurrence count, immutable input tree and successful emulator transcript. To
reproduce the context digest, run `git ls-tree -r HEAD -- src tests clients Cargo.toml Cargo.lock ci/webview.sh ci/platform.sh .github/workflows/verify.yml|sha256sum`.
A changed input tree, missing expected result, additional warning or reduced
rule coverage blocks this disposition pending re-evaluation. Never update hashes
merely to satisfy the gate. The rule remains enabled.

Projects explicitly setting numeric repository variable `SECURITY_REVIEWER_ID`
also require the designated independent member, owner or collaborator to approve
the same PR head using the printed review body. Neither the PR author nor the
release branch author qualifies. Rerun the whole workflow after approval.
This opt-in check uses the public reviews API with no credentials. Unavailable,
ambiguous, dismissed, stale or missing approval blocks the configured check.
The mechanism only applies to same-repository PRs. Main cannot inherit a PR approval.
Both implementations reject error levels, failed invocations and conflicting original revision IDs.
The reconciliation includes revisionSource and hashes the effective level separately from the numeric score.
Automated checks remain mandatory. No review overrides scanner failures.

Before discarding raw SARIF, [a separate Node verifier](../ci/reconcile.cjs)
reads every original result and rule independently of the Python reducer. It checks
multiplicity, severity, paths, lines, repository file hashes and input digests. Both
jobs publish `reconciliation.json` with totals and per-result digests. Reviewers
can rerun `security.reconciliation(code, commit)` from the checked-out ci directory
on each summary's code object. The gate requires an exact match. Removing a finding
and resealing the Python summaries is a negative test. This provides a second check
on the runner. An external reviewer still cannot reconstruct the original reports
from hashes or independently prove that CodeQL itself emitted every possible alert.
The default gate logs the configuration and evidence digests without sensitive excerpts.

`ferrylight-cloud --mobile` selects legacy noninteractive command grammar, stream
routing and exit statuses. Missing mobile snapshots produce a reauthentication JSON
line. This mode does not read arbitrary credential files, launch an interactive
session or dispatch live operations. The public help describes the commands this
build can actually run. Use the documented --test-ca aliases for synthetic reads,
sign-in and mutations. An optional isolated reference executable may be passed to
tests/mobile_contract.py. Exact streams are required for its differential verdict.

The cross-runtime job also runs six interleaved diagnostic pairs with CPython's
normal collector and with cyclic collection deferred until process exit. Both
processes check the projection digest. diagnostics.json stores wall time and four
counters per sample (process CPU ns, GC pause ns, involuntary switches, minor
faults). These probes run after the uninstrumented comparison. The manual mode
is diagnostic only. Both cohorts and all original noisy measurements are retained.

### JVM dependency integrity

The JVM compiler and its dependencies are pinned in `ci/binding/jvm.lock`.
Each cache read and download is checked against that file. Only a completed
HTTP 200 response may be installed. An HTTP redirect, partial response or
transport error is discarded before trying another fixed HTTPS mirror. A
wrong digest on HTTP 200 or in the cache terminates the job immediately.
Logs identify the artifact, source, status, size and both SHA-256 values.
No response body, headers or credentials are logged. Run
`python3 -B ci/binding/test_jars.py` for offline fault injection.

The fixture context fingerprint includes the broader Rust and test trees.
The checkpoint suffix and CLI grid changes affect those trees. The loopback
Activity, manifest, Android session test, native session bridge, certificate
generation, platform script and workflow are unchanged. Recheck the new
revision independently before any release.

### Tail diagnostics and offline comparison

The six original Rust processes remain in the cross-runtime budget. A separate
six-process cohort records wall time, thread CPU time, involuntary switches
and page faults per request on Linux x86_64. Instrumentation has a cost.
Its counters help diagnose slow calls and never replace primary samples.
Missing traces invalidate the comparison.

The universal Offline Check package runs the same golden page against two
locked builds. See tests/offline/README.md for the three-series protocol.
CI replays the emulator report against the exact revision and ABI. The
device_budget case requires all three x86_64 series to pass. Inconclusive
or regressed series preserve evidence of execution but withhold that case. Emulator timings cannot establish arm64 performance or independent
per-library memory use. Physical evidence and stable comparative budgets are
still outstanding.

### Installed invocation coverage

The package job starts an empty temporary ledger. The network, mirror, HTTPS,
retention and automation harnesses add only recognized flag names from actual
subprocesses after checking status and streams. Expiry is an expected failure
for notification delivery. The job must also finish the scenarios' assertions
on requests, mail, state, files and retries. The union must match all 66 rows.
This establishes execution of representative cases. It cannot certify identical
defaults, conflict handling, output, or side effects across upstream combinations.
The parser-only reference and isolated mobile runner remain separate checks.

The additional mobile routes require a disposable vault and a pinned localhost
CA. [Fixture syntax and limits](cloud.md) include explicit write confirmation.
The scanner fixture was reevaluated for the Android timing and CLI changes.
SessionProbe, the temporary trust setup and the loopback session endpoint
remain unchanged. The new APK timing activity uses synthetic input only.
No prior independent review carries over.

The cross job seals descriptive samples even when noisy. Acceptance separately
requires stable_cross. A population CV above 10% across the six processes in any
of p50, p95, p99, throughput or peak RSS for any runtime or either control
withholds this case. It cannot replace native A/A or the repeated A/B budget.

### Differential admission

[Observed differences and missing cases](parity.md) describe the starting revision.
[The validator](../ci/parity.py) enumerates the required pairs independently
of observed cases. The reference stage runs the pinned downloader against isolated
data. For the private mobile CLI, only public synthetic arguments and hashes of
isolated observations are checked in. The manifest digest is pinned independently.
This is replay against a fixed reference, with a fresh candidate execution.
New mobile scenarios require a new isolated reference observation.

Each JSONL record identifies the checkout, reference, group and case. The four
observations are exit code and SHA-256 of stdout, stderr and serialized effects.
The engine substitutes a common temporary directory name in output. Effects
include media opens or file inventories as appropriate. HTTP checks compare
status and JSON or body. Mail checks compare parsed headers and body after
validating the date and normalizing line endings. For these API calls code zero
denotes normal function completion. Transport authorization, failure and retry
assertions also run separately. No message bodies or login data enter the artifact.
A mismatch withholds the group even if every invocation ran. Missing, duplicate,
malformed or stale evidence cannot produce a complete result. Check the preview
and release-contract logs for individual case names and differing fields.
The synthetic reachability test substitutes producer results only inside the
unit test process. It cannot emit workflow evidence.

The workflow and fixture context were reevaluated for comparison capture,
localhost mail and dashboard tests, and post-measurement diagnostics. The
SessionProbe, session endpoint, test trust configuration and binding lock
are unchanged. Independent review remains scoped to its exact revision.
The paired job collects six instrumented baseline traces after all three primary
series on the same core. Control and candidate process counters cover the whole
invocation. The cross job reports thread CPU and wall p99 variation separately.
Neither diagnostic replaces primary samples or changes the 10% limit.

[The explicit transport launcher](../clients/downloader.py) and synthetic
preflight tests extend the seal inputs. They do not change SessionProbe,
the JVM trust path or the Android application. The original CLI safety checks
remain mandatory. The frontend compares missing values to the pinned parser,
redacts unknown operands and preserves backend exit status. Repeated read
filters are idempotent within a profile. Duplicate owners and nested output
roots remain prohibited even if the reference would continue.

### Isolated measurement protocol

Before measurement use a fresh Linux x86_64 checkout on an offline host with
Python 3.12, libseccomp2, Git and JDK 17. Stage the verified timers and bindings
artifacts from the same commit and workflow attempt under target/timers and
target/comparison respectively. Verify their ZIP digests against the workflow
artifact metadata before extraction. Verify both SHA256SUMS manifests, both
revisions, and the matching locked Python environment before disconnecting.
Use a clean checkout of the reference revision in tests/performance.py with
dependencies installed from tests/reference.lock. Keep the CPU and its SMT
siblings free of other workloads. A taskset mask alone does not reserve a core.

From the project root, activate that Python environment and set REF to the
reference checkout. Set CPU to the reserved logical CPU. Use an empty target/cross
and no prior paired.json. Run once, retaining files on failure.

```bash
set -eu
(cd target/timers && sha256sum -c SHA256SUMS)
(cd target/comparison && sha256sum -c SHA256SUMS)
test "$(cat target/comparison/REVISION)" = "$(git rev-parse HEAD)"
test "$(git -C "$REF" rev-parse HEAD)" = 7c6eb78437be996e15adb8716e23d187387dc518
test -z "$(git -C "$REF" status --porcelain)"
test ! -e target/paired.json
mkdir target/cross
install -m 700 target/timers/candidate target/comparison/
paired_status=0
taskset -c "$CPU" bash ci/paired.sh measure || paired_status=$?
PYTHONPATH="$REF/src" taskset -c "$CPU" python -B ci/offline_timing.py ci/compare.py
echo "paired exit $paired_status"
exit "$paired_status"
```

The timing launcher blocks socket creation, connection and io_uring in the
measurement processes and descendants. It assumes trusted inputs and no inherited
network descriptors. CI fetches dependencies before isolation. A local run is
diagnostic only. Save the raw JSON, stdout, stderr, statuses, Java and Python
versions and host configuration. Exit 2 from paired after complete sampling means
inconclusive. Cross collection can exit successfully with unstable results.
Require both stable_cross and paired from the release gate.

Each of the six runtime processes per row now takes every launch slot once across
six rows. Each ordered pair of distinct implementations occurs once in adjacent
slots. Previously the alternating reversed rotations gave each implementation
only three distinct slots. Apply the balanced order independently to the
100+1000 and 500+5000 cohorts. Keep both, including all outliers. The gate uses
the original fixed digests, nearest-rank percentiles and 10% limit. Diagnostic
GC, scheduling and compiler treatments remain separate. Do not combine old
and new schedules into a single series.

[Installed surface](installed.md) distinguishes working transports from injected
models and reference replays. The package gate now requires a fresh provider
test from the installed binaries, Rust host and Kotlin source consumer. The
session probe, trust configuration, test endpoint and JVM locks remain unchanged
after reviewing the new CLI, adapter and integration tests. Independent security
assessment remains revision-specific. [Dedicated measurements](dedicated.md)
are supplemental and do not replace either performance predicate.

The reviewed fixture context includes the mobile catalog changes, CLI usage
checks and synthetic media probes. The Java probe still connects only to
127.0.0.1 with the disposable loopback certificate and redirects disabled.
The endpoint, Android test resources and service are unchanged. This check
provides no disposition for a Rust finding or a subsequent source change.

### Direct retention after an interrupted response (Linux fixture)

For an unresolved age or list change, keep the original private directory, profile
and receipts. In that directory the local simulator supports this inspection command.

```sh
ferrylight-cloud direct --local-ca "$CA" --port "$PORT" "$PROFILE" reconcile-retention PrimarySync "$ASSET" "$MASTER" "$FILE"
```

It sends no modify. Two complete views must agree on a changed asset version
in trash. The original host-bound receipt, local files and remote originals must
still match. A successful result confirms the current state without attributing
the change. Active, absent, ambiguous or incomplete records stay blocked.
Review untouched items separately with a new list, dry run and confirmation.
Never reset the profile to clear uncertainty.

Private PrimarySync intents, including existing five-field receipts, block the
same asset or master across service moves in the authenticated owner's profile.
Other profiles have independent credentials and journals. Do not retry an
unresolved change through another profile. No cross-profile exclusion is promised.

On Linux a live Direct trash operation also holds abstract Unix socket bindings
for its authenticated owner, zone and asset, and for the master when supplied
by a retention operation. Acquisition fails closed before dispatch on contention.
The guard carries no credentials or permissions. It lasts only for the operation
in this network namespace. A later fresh confirmation in a different profile
still has its own independent journal. The guard cannot fence a delayed server
request after a client crash or coordinate other machines.
