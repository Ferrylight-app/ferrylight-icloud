# Product evidence by regression group

Use this list alongside [the regression matrix](contract.md). Each row describes
the installed surface and what a successful regression run still leaves open.
The separate delivery job requires evidence from a clean install. It verifies
the sealed archive, actual subprocess exits, gateway calls, uploaded bytes,
readback, cancellation and logout. It currently refuses full delivery because
there is incomplete evidence for remote service compatibility, writes and
mobile, Android and option coverage. No production service was contacted.

| Group | Reachable from the package | Unproven or unavailable |
|---|---|---|
| page | Inline CLI and Rust projection | Only normalized records |
| stdio | MCP SDK handshake and read-only inline projection | No session or disk access by design |
| login | Gateway login and direct SRP over TLS | Live compatibility, repair and regional endpoints |
| challenge | Direct device and SMS challenges with trust failures | Phone selection discovery and hardware keys |
| sessions | Gateway Secret Service lease, restore, renewal, revoke and local removal | Direct rotation and failed-save cleanup tested, seamless recovery remains open |
| account | Direct storage, family usage and share participant count | Shared-library management |
| zones | Direct private and shared listing with an existing session | Other provider schemas and production mapping |
| albums | Direct inventory and gateway membership readback | Complete mobile album behavior |
| album_writes | Direct create, add and rename with readback, gateway create and append | Deletion, removal and complete post-write delta |
| people | Direct crop associations, merge chains, pets, cover bytes and selected memories | Complete memory formats and edits |
| crawl | Direct paged snapshot and local cache | Complete reference library shapes |
| delta | Direct cache refresh and gateway change verification | Production checkpoint interoperability |
| variants | Selected normalized variants and paired resources | All upstream fallback combinations |
| metadata | Selected sidecars and metadata projection | Complete metadata round trip |
| download | Real pinned transfer, SHA-256, range restart | Production CDN shapes and redirects |
| upload | Gateway chunk transfer and Direct single-file index checks, quota, restart, duplicate, full readback and reconciliation | Live pair creation excluded and unverified |
| dedup | Gateway manifest identity and local ownership checks | Cross-provider identity reconciliation |
| mutations | Gateway delta and direct conditional favorite readback | Direct hide, unhide, soft trash and restore confirmed by lookup and delta. Permanent erasure unsupported |
| retention | Installed per-asset approval, full traversal, conditional trash and readback | Provider behavior outside synthetic tests |
| cleanup | Installed quarantine and restoration with dual-copy verification | Linux only, no permanent removal |
| offline | Cache read and queue, replay export | Complete offline mutation synchronization |
| mobile_cli | Direct login, separate views, snapshot, thumbnail, create, add, upload and local logout subset plus fixture aliases | Installed full command execution independent of private observations |
| options | Installed argument rejection for all 66 families and selected successful operations | Complete behavior including side effects and combinations |
| automation | Paired file sync, account fallback, browser MFA, watch, local TLS mail | Platform keyrings, browser rendering and real services untested |
| isolation | Separate profile leases and local-only namespace | Simultaneous direct accounts across machines |
| redaction | Fixed diagnostics, disabled TTY echo, process and response canaries | Review every new route |
| paths | Private directories and no-follow opens | Unsupported filesystems and platforms |
| redirects | Pinned hosts and denied auth redirects | Direct CDN interoperability |
| resources | Bounded requests, upload parts and cancellation | Large production libraries |
| integrity | Transfer digest, readback and recovery | Direct remote write verification |
| fuzz | Separate parser and process campaigns | No exhaustive coverage claim |
| security | Independent scan producers and revision-specific disposition | Fresh scans and independent review per release |
| platform | Linux JVM subprocess adapter and two-ABI AAR with isolated Android consumer | Physical ARM64 cloud checks and full app integration |
| performance | Release benchmark drivers, paired and cross controls | Three passing series, stable CVs and device budgets |
| package | Six executables plus Rust examples and Kotlin source | No complete cloud SDK or end-user release |

The Kotlin file in clients exports exactly libraries, snapshot and download.
Each starts the Linux executable via ProcessBuilder. The CI UniFFI bridge
benchmarks projection, echo and ping and exercises a local HTTPS session with Keystore. Android emulator or device checks of
projection, Keystore or replay cannot establish Kotlin cloud integration.
No APK or private JAR is required for the gateway test.

The [gateway provider](../tests/delivery.py) generates credentials, IDs and
content at runtime. It implements the network boundary only. The client
under test runs outside the source tree, with a disposable D-Bus service and
no prewritten session. Its login, challenge, reads and writes go through the
same Rust functions as the public gateway API. No source path, password,
OTP, bearer, challenge, media or account ID is exported in delivery.json.
That transcript is bound to the workflow and package. Its binary digest
identifies the executable used in that job. It is not a reproducible-build
attestation. The trusted boundary includes the reviewed test and workflow.

[Direct web session](direct.md) evidence includes a fresh ID for every
subprocess, the peer's ordered host, method, path and status observations,
and hashes of files after each invocation. The preview seals copies of both
installed executables for digest comparison. The delivery consumer never
executes those copies. No request bodies or signed query strings are stored.
The direct validator checks synthetic login, challenge, restore, renewal,
account, delta, mutation, trash, restore_deleted, albums and people. Ferrylight direct logout
requires local removal, including a restart with no credential and zero
outbound requests. Remote rejection of the old cookie is tested separately,
including a successful HTTP response with an unchanged session. The gateway
still requires revocation and byte resume. Direct upload retries from zero before registration. Direct download checks a full
restart on a complete response and exact range continuation on partial
responses. Album and people read evidence binds synthetic expectations and observed
output by invocation, including the hierarchy, eleven smart queries, memory
links, crop bytes, invalidation and reset. The server verifies create, add and
rename separately. Single-file delivery requires a finished index, a quota
check, one reservation per transfer attempt, a streamed body and verified
record links. The validator matches registration IDs to the original data
read back after retries. Missing records, a corrupt original, changed versions
and a lost registration response must never trigger blind re-registration.
The peer separately exercises both components of an existing Live Photo.
A two-receipt creation experiment runs only on loopback. Its model does not
establish service support and earns no upload credit.

The installed downloader and cloud binaries are bound to separate digests.
The 66 malformed invocations check status, both streams and no peer calls.
They cannot demonstrate successful execution of 66 option families.
The Direct profile tests independently check two accounts, duplicate and
missing profiles, the measured interval between TLS validations, cancellation,
restart, zone and album lists, the local HTTP control form and an opt-in
local hook for HTTP 401. An expiry hook can succeed while the profile exits
1. A changed owner must never trigger that hook.

The separate installed gateway comparison executes 31 pairs in fresh output
directories. Each pair changes one option on the same input. It checks both
stream digests, status, the ordered HTTP paths and ranges, and exported files.
The synthetic gateway uses loopback HTTP. Direct uses an independent HTTPS
peer. See `tests/option_effects.py` and `ci/delivery.py` for the precise
cases. No credit for the other 35 families follows from these pairs.
The additional Direct checks include suppression of progress, multiple
profiles, local notification, interval and Web UI behavior. They do not prove
complete upstream semantics for any provider.

Mobile evidence binds redacted command shapes and output envelopes to fresh
case IDs. Contract traces must match the peer, including 206 followed by 200,
and fail before a write on incomplete metadata. The 64-member command limit
has rejection coverage for 65 members, duplicates and self references. A
three-member partial write proves replay of the verified prefix. No atomicity
is promised. Legacy plaintext session paths and destructive fixture cleanup
are excluded from the installed checks.

The synthetic ten-frame MPEG-4 pattern was created with
`ffmpeg -f lavfi -i testsrc2=size=160x96:rate=10 -frames:v 10 -an -c:v mpeg4 -threads 1 -q:v 8 -fflags +bitexact -flags:v +bitexact -map_metadata -1 tests/pattern.mp4`.
Decode with `ffmpeg -v error -i tests/pattern.mp4 -f framemd5 -`.
The peer adds a fresh free-space box for registration loss and the interrupted
17 MiB transfer. The separate 2 GiB + 65537 byte stream exercises size and
integrity only. No external notifications are sent. The installed Direct comparison uses an isolated SMTP listener for 11 cases including rejected authentication and wrong-owner silence.

Retention and cleanup require
the installed approval, write, readback and filesystem observations in addition
to both preflights. The peer uses synthetic data and a temporary directory.
The release Android consumer and separate loopback consumer run on x86_64.
An arm64 ELF in the AAR does not establish physical device behavior.
The 35 regression groups above and the delivery keys have different scopes.

### Additional installed evidence

The base Direct, gateway, Android package and emulator checks remain mandatory.
The consumer rejects commands-extra.json declarations for options and mobile CLI.
The platform job must seal android-cloud.json from the release AAR consumer.
Supplemental declarations cannot confer Android credit. Each additional comparison must bind the run,
attempt, commit and exact binary or AAR to distinct invocations, input digest,
reference and candidate outputs, events, observed file state and an observer
receipt. The workflow report digest covers every supplied file. The base
31 option comparisons are checked independently before deriving the remaining
flags from clients/options.json. A malformed argument never counts as a
positive invocation. See ci/acceptance.py for the scenario list.

The supplemental collectors are incomplete. Missing groups stay blocked.
The in-memory reachability test in ci/test_acceptance.py never emits artifacts.
It tests the verifier only. As with other job outputs the evidence depends on
review of the producing workflow. A digest alone cannot authenticate a run
outside the producing job. The permission-free offline probe alone cannot establish
cloud behavior of the packaged AAR. The three network consumer processes
must use the same APK, release AAR and pinned JNA. The consumer checks
executable mappings and hashes their backing files. Independent host
observations include process IDs, pulled media, TLS request order, ranges,
registration counts, two readbacks and exactly one successful mutation.
The report binds these to a nonce and the workflow run. No private inputs,
responses, user directories or device identifiers are exported.

### Installed mobile and profile observations

The installed test records separate stdout and stderr digests and checks terminal
prompts with echo disabled. A bare piped directory upload must exit 2 without
creating a file or making a request. Explicit profile consent remains a separate
path. Contract checks distinguish a non-array records field, a truncated 200
response and a 503 from the index. The transport trace retains the HTTP status
even when reading the body fails. Live summaries count nonempty pages and
missing fingerprints per asset. The read-only live diagnostic counts repeated identifiers
across the main, hidden and deleted queries. Operational and contract
queries continue to reject ambiguous IDs. Album diagnostics count indexed
and out-of-index members without treating an absent asset as deleted.

The write audit compares capture timestamps and the presence of a location
field across server reads surrounding the duplicate check. It never outputs
coordinates. The explicit file audit checks returned metadata stability.
The two-file directory diagnostic also verifies the source fixture's EXIF,
epoch marker and server time within two seconds. It does not cover arbitrary
EXIF layouts. MP4 location polling observes changes without writing data. Quota reporting excludes provider labels and family names.
The installed CLI reports category sizes in media-key order, without the keys.

Direct profile reauthentication explicitly selects the console provider for a
single existing profile. The native client reads hidden terminal input or a
dedicated pipe. Multi-profile prompts, watch and concurrent SMTP input are
rejected. The console approval page cannot accept credentials. On Direct notification
a temporary DATA rejection permits one retry after one second. A disconnect,
a permanent rejection or an authentication failure does not trigger a retry.
The disposable TLS sink measures both attempts and checks the message and
recipient. The underlying expired profile still exits 1 after successful mail.

These observations alone cannot establish reference parity. The reference
uses another vault and interactive text output, while Direct uses Linux
Secret Service and JSON. Do not copy reference fixtures into the supplemental
reports or count the candidate checks as ten paired passes.

With console reauthentication, --webui-api adds one loopback approval
before the terminal exchange. Origin, Host and CSRF must match. The browser
can cancel the operation. Neither credentials nor codes are accepted by the
approval listener. The separate webui provider has a credential form
documented in [Direct enrollment](direct.md#installed-automation-checks).

Gateway watch retains a catalog per profile in memory. Before sending a delta
token it rechecks the endpoint, account and zone scope. After 64 successful
cycles or a restart the next cycle reads a full snapshot. A failed one-shot read stops the batch. In watch, healthy profiles continue
after another owner is denied. Failed cycles
are not silently retried. These checks do not prove Direct media sync.

### Supplemental option checks

The installed gateway runs 31 one-variable scenarios plus two independent
information checks with COLUMNS=80. Each information check starts with no
option and verifies exact output, status, a quiet filesystem and no HTTP
requests. The observed outputs are never substituted for upstream runs.

The supplemental matrix now runs 33 switches with and without the flag
against the pinned source and the installed launcher. Six more invocations
on each side cover help and version, including conflicts. The installed
report binds the reference artifact by SHA-256. ci/option_audit.py checks
each observation before joining the matrix to the Direct policy and
automation trials. Only a complete set can supply commands.options.
ci/option_contract.py also describes separate in-memory negative controls.
They supply no installed evidence.

The functional comparison preserves separate stream digests and statuses.
Human logs and installed JSON are different interfaces. The producer
report seals variable logs. The verifier checks the installed protocol,
not every word of upstream diagnostics. Names ending in .original and
.JPG are compared by stem only for the two verified JPEGs. Both full
paths are checked first. --threads-num is deprecated and always serial
in 1.36.2. Both peers hold the first transfer to observe concurrency.
For --temp-suffix, upstream inotify observes staging, while the installed
client exposes a checksummed checkpoint only on interruption. A separate
503 trial checks both suffixes, the exact 9000-byte prefix, subsequent
Range and final publication. --no-progress-bar additionally uses real
terminal stdout and separate stderr for two downloads. The gateway reports
only publication counts. The reference reports a progress bar.

A Direct write with approval cannot authorize a gateway deletion. Check
the Direct manifests after both committed writes, rejected undated and
over-limit plans, conflict recovery and quarantine separately. A difference
in the result of a 409, reversible quarantine instead of unlink, or retaining
unmanaged files stays visible. Explicit local SMTP settings, credentials
in private input, ownership checks and the loopback-only browser boundary
are mandatory. An existing upstream session can hide the chosen provider.
A successful combined login does not prove a single-switch contrast.
CI lists each unresolved switch and the reason it did not qualify.

### Paired evidence limits

See [Direct diagnostics](direct.md#deterministic-mobile-diagnostics) for the
installed observer. The ten primary cases and two fault and timing probes require a fresh mobile-installed.json
even when the private comparison job is unavailable. The public workflow
checks raw candidate stream hashes, the file manifest, exact service trace
and simulated server state. Identical inputs alone are insufficient.
The supplemental observer compares normalized commands, outcomes and
observer channels. For mobile, the installed run ID and input digest must
also match the corresponding sealed case. Android controls alone cannot prove execution. The delivery job rejects automation
rows in supplemental reports. Instead it requires the two dedicated collectors.

### Paired automation criteria

Each clean preview builds download, fetch and cloud together. The installation
embeds the SHA-256 of the extracted crate in all three executables. The producer
checks roles and identifiers before and after the trials. The consumer verifies
the anchored binary copies, crate digest and run-specific report bindings.
A normal build without the CI package identifier reports unbound. The identifier
is provenance within the trusted CI job, not a cryptographic signature.

The common contract covers these observed effects on the same disposable inputs.

* A single run writes A, stops at denied B and leaves C untouched. Reopening
  downloads B and C without touching A. In watch, C continues after B fails.
  Restore access to B after the first pass. Both programs must download B
  exactly once in the same process, preserve A and C, finish a third pass
  and reopen B separately without downloading any file again.
* An empty keyring leads to console MFA. A separate process restores the session
  without another challenge. The reference uses an isolated null keyring and
  session files. Direct uses disposable Secret Service storage.
* Loopback password and MFA forms lead to a trusted login and independent restore.
  The candidate must additionally reject stale nonces, support cancellation
  and prove local logout. The test drives HTTP forms without rendering a browser.
* Watch must transfer new JPEG bytes, wait between cycles, handle actual SIGINT,
  skip unchanged data on restart and transfer a third file. The reference exits
  by signal and the candidate returns 130. Both raw statuses are required.
  Extensions differ. Owner, stem and content must agree for every file.
* The local TLS recipient must observe a temporary DATA rejection and exactly
  one delivery. The reference needs a second process. Direct retries in-process
  after a delay and must avoid retries on ambiguous and permanent failures.
  The authorization failure remains visible. No foreign-owner mail is allowed.

These checks concern functional effects. They do not imply literal console parity,
the same retry schedule, or Direct file synchronization. Gateway file cases
use independent gateway credentials. Only the local Direct peer receives the
synthetic sign-in challenge. Raw streams stay private. The reference reports
stream digests and semantic log events, the candidate checks exact JSON output.

### Mobile profile and option controls

The package probe checks an unused protected profile before login and a
missing profile after local logout. Its command digest includes operation
order, flags and synthetic operands. The temporary CA path, port and profile
are replaced with placeholders. Passwords and approval text stay on stdin.
Authentication setup and negative controls run outside the measured route
trace. The JVM side uses a separate host store adapter. A second JVM can
read its synthetic session and validate it, which does not test macOS Keychain.

The empty gateway invocation prints the same help as --help in the pinned
upstream. Both are checked independently, including absence of side effects.
To distinguish a silently ignored help flag, the package also tests the
mutually exclusive --version and --help in both orders. The upstream source
build and the installed product must identify their own versions. A literal
version mismatch is expected. The 35 supplemental option contracts pin the
sanitized argument plan and reference revision. A valid plan digest cannot prove
that a command ran, that credentials were accepted or that media changed.

The tagged Linux launcher checks both helper files for the expected embedded
role and package before starting Python. The directory must be trusted and
immutable during use. This check detects mixed installations. It cannot
authenticate an executable replaced by someone able to forge the marker.

For policy plans, the producer validates canonical JSON before discarding
the private confirmation. A later invocation independently reconstructs
the expected plan digest from the approval it uses. The consumer checks the
masked structure, links the two digests by target set and verifies the
ordered server operations, confirmed writes and resulting local manifests.
Download byte totals include both components when a motion asset was served.


During installed Linux policy tests, the disposable peer also checks the
running launcher's actual argument vector at validation time via procfs.
It compares the supplied approval and ordered filenames with the previously
captured plan pipe. The sealed policy-links.json file contains only run
metadata, observation IDs and plan output hashes. Missing or substituted
links invalidate a comparison even when every use in the main report is
changed to match the forged output. This relies on a trusted CI collector.

### Private mobile executor

The public workflow rejects supplemental mobile declarations. The installed
half is mandatory even when no private runtime is available. In a trusted
offline checkout the operator can invoke `delivery.main(private_mobile=adapter)`
with the same sealed inputs and producer identities. The adapter exposes the
pinned source revision and JAR path. Its launch method receives an empty
per-case work area containing only timestamped media, a fresh execution ID
and the synthetic model. It must start the pinned JVM with external sockets
disabled and collect argv, process streams and status, peer calls, response
observations, final state and separate PTY observations. The PTY run starts
with echo enabled and an empty disposable store. It checks hidden prompts,
mode 0600, echo restoration and reopening by a new process. Use umask 077.
Never run private dependencies or real secrets in a pull request job.

The verifier checks a commitment to both offline reference runs, including
the wire sequence, before comparing the actual package. The elapsed index
timer is parsed separately. It is the only normalized text. The 10-second
video wait and fixed capture time remain mandatory. A receipt binds each
observed candidate ID, build, run, attempt and reference execution. A digest
cannot authenticate an untrusted adapter. No saved execution is imported
into public CI. A separate local comparison cannot turn the hosted job green.

The Android callback now declares its realm before any prompt, file or
storage callback. Production and loopback have distinct namespaces. Test
realms include the certificate digest, port and profile. The public Kotlin
factory checks testOnly and the native entry rejects mismatched callbacks.
A host implementing the generated interface controls its own callbacks and
can lie about its identity. It has no handle to the wrapper's private vault.
The generated function alone cannot attest an Android manifest.

### Fresh option trials

Each side runs two additional trials per login and mail switch. Password
also has three separate credential trials and one new-process restore. Login starts with empty, distinct profiles. Mail uses
an expired session and three disposable TLS listeners, varying only the host
or only the port. The receiver checks the envelope, headers, TLS and AUTH.
A denied username or password must yield no DATA. An accepted notice still
leaves the login exit code at 1. Explicit configuration compatibility is
scored separately from the required safety refusals for omitted settings.
The upstream adapter passes synthetic SMTP input in memory after process
startup. It never uses an external SMTP connection. Local form tests use
HTTP clients to submit the forms and inspect JSON, without a rendering engine.
The WebUI comparison covers active web providers. Console-only upstream
warns that the API flag is ineffective. The installed console mode retains
its separate approval page. Neither broad binding nor remote mail is tested.

The reference collector parses ADP and console WebUI logs before hashing,
retaining a raw digest for literal comparisons and a whole-message digest
with timestamp and temporary root normalized for validation. Watch must
finish at least two page sequences with no duplicate transfer. Test reports
and bindings depend on the trusted workflow and its sealed artifact hashes.

The original log digest is diagnostic. The collector reconstructs the
stream before discarding timestamps and temporary paths. A binding ties
raw and normalized digests to the trial. A reader can verify the exact
normalized content and the sealed reference file hash, but cannot recreate
the original bytes or independently authenticate a rewritten producer.

Thirteen Direct age trials use the same media and fixed snapshot as upstream.
Only the upstream clock dependency is frozen. Direct uses its historical
--as-of option, which cannot advance the system clock. These checks cover
noon, midnight, Tokyo, Los Angeles, 48 hours plus or minus one second,
an exact boundary, a future date, missing date and a zero-day threshold.
Direct rechecks eligibility and rejects a changed snapshot with the old
approval. A mixed batch requires a new explicit selection. Two additional cases span the Los Angeles spring and autumn clock
changes. Both use local wall-time age, including 47.5 and 48.5 elapsed hours.
Direct refuses an ambiguous or nonexistent cutoff in a clock change.
The separate gateway retains its UTC midnight policy.
A confirmed local hold remains recoverable. Unowned
JPEG and XMP files remain untouched even on adoption. A second-item conflict
returns partial failure and requires reconciliation and a new plan.


### Strict differences and safety checks

The 31 installed pairs and 35 supplemental comparisons measure option
effects. Byte equality of diagnostics is a separate statistic. A successful
safety check cannot make a differing comparison pass. The following
contrasts remain explicit in delivery.

* `--username` Empty defaults do nothing, a selected owner authenticates and the two scoped files match by stem and digest. Gateway publishes .original while upstream uses .JPG.
* `--password` The same synthetic credential completes MFA and restores in a new process. A literal dash and wrong password both fail before trust. Raw dash selects stdin only in Direct. Missing parameter exits 2 in Direct and 1 upstream.
* `--auto-delete` Both Live components leave the visible tree after confirmed trash. The other file survives. Direct quarantines and restores both hashes. Upstream unlinks them.
* `--prune-orphans-adopt-existing` Managed orphan held, remaining member and new file preserved. Direct leaves unmatched JPG and XMP visible. Upstream moves them.
* `--delete-after-download` Both copies remain intact. One write succeeds before 409. A new plan finishes only the remaining item. Direct exits 1 with one completed operation, upstream exits 0.

The upstream password adapter reads from the child pipe into the parser's
in-memory argument list after process startup. The raw dash trial does not
use this adapter. Neither the OS command line nor the report contains the
credential. See [migration commands](direct.md#migrating-an-icloudpd-job).

### Process death and independent ADP observation

Linux preview requires policy-stops.json. The temporary test hook stops the
disposable child after each successful no-replace hold or restore rename,
before directory sync. The two- and three-component matrices cover 24 process
deaths and six conflicts. They check exact file identities, link counts,
bytes, retries, rollback and the absence of cloud mutations. This assumes a
running kernel and retained profile. Power loss, disk failure and concurrent
writers remain outside this check. No extra cleanup parity is awarded.

The reference step reads both ADP stdout streams in memory before auth_log.
A byte-oriented observer independently checks timestamps, the single session
path, final LF and requestPCS. adp-witness.json carries only digests, counts,
synthetic identifiers and operation names. The workflow pins its digest before
packaging and checks it alongside the preview digest in both consumers.
Trust still rests on the producing runner and workflow. An old report cannot
prove its original raw stdout retroactively.
