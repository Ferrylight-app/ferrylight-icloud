# Product evidence by regression group

Use this list alongside [the regression matrix](contract.md). Each row describes
the installed surface and what a successful regression run still leaves open.
The separate delivery job requires evidence from a clean install. It verifies
the sealed archive, actual subprocess exits, gateway calls, uploaded bytes,
readback, cancellation and logout. It currently refuses full delivery because
there is incomplete evidence for remote service compatibility, writes and
the entire mobile and automation contract. No production service was contacted.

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
| upload | Gateway chunk transfer, duplicate detection and reconciliation | Direct restart, denied reservation, duplicate, broken link and uncertain commit tested. Large video streaming and candidate reconciliation tested, two-receipt Live registration is loopback-only |
| dedup | Gateway manifest identity and local ownership checks | Cross-provider identity reconciliation |
| mutations | Gateway delta and direct conditional favorite readback | Direct hide, unhide, soft trash and restore confirmed by lookup and delta. Permanent erasure unsupported |
| retention | Installed per-asset approval, full traversal, conditional trash and readback | Provider behavior outside synthetic tests |
| cleanup | Installed quarantine and restoration with dual-copy verification | Linux only, no permanent removal |
| offline | Cache read and queue, replay export | Complete offline mutation synchronization |
| mobile_cli | Direct login, separate views, snapshot, thumbnail, create, add, upload and local logout subset plus fixture aliases | Installed full command execution independent of private observations |
| options | Native subset plus Python launcher | All 66 option families executed through product paths |
| automation | Profile metadata sync and watch | Full provider, UI and notification behavior |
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
rename separately. A verified existing Live pair does not demonstrate paired
registration. Upload therefore stays open, including after a successful
large stream. The installed mobile subset does not certify full CLI parity.
For paired uploads the peer additionally observes both component hashes,
one registration and recovery after a lost reply. The two-receipt request
shape lacks independent upstream confirmation. Retention and cleanup require
the installed approval, write, readback and filesystem observations in addition
to both preflights. The peer uses synthetic data and a temporary directory.
The release Android consumer and separate loopback consumer run on x86_64.
An arm64 ELF in the AAR does not establish physical device behavior.
The 35 regression groups above and the delivery keys have different scopes.
