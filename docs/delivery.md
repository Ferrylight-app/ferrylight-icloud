# Product evidence by regression group

Use this list alongside [the regression matrix](contract.md). Each row describes
the installed surface and what a successful regression run still leaves open.
The separate delivery job requires evidence from a clean install. It verifies
the sealed archive, actual subprocess exits, gateway calls, uploaded bytes,
readback, cancellation and logout. It currently refuses full delivery because
there is no equivalent evidence for direct authentication and writes or for
the entire mobile and automation contract. No production service was contacted.

| Group | Reachable from the package | Unproven or unavailable |
|---|---|---|
| page | Inline CLI and Rust projection | Only normalized records |
| stdio | MCP SDK handshake and read-only inline projection | No session or disk access by design |
| login | Gateway password over pinned HTTPS | Direct Apple sign-in |
| challenge | Gateway challenge, terminal OTP and negative tests | Apple trusted-device and SMS protocol |
| sessions | Gateway Secret Service lease, restore, renewal, revoke and local removal | Direct acquisition, renewal and remote logout |
| account | Gateway quota and participant IDs | Direct account and shared-library management |
| zones | Direct private and shared listing with an existing session | Other provider schemas and production mapping |
| albums | Direct inventory and gateway membership readback | Complete mobile album behavior |
| album_writes | Gateway create and append with token checks | Direct writes and complete edit set |
| people | Gateway person groups and visible covers | Direct people, artwork and edits |
| crawl | Direct paged snapshot and local cache | Complete reference library shapes |
| delta | Direct cache refresh and gateway change verification | Production checkpoint interoperability |
| variants | Selected normalized variants and paired resources | All upstream fallback combinations |
| metadata | Selected sidecars and metadata projection | Complete metadata round trip |
| download | Real pinned transfer, SHA-256, range restart | Production CDN shapes and redirects |
| upload | Gateway chunk transfer, duplicate detection and reconciliation | Direct upload, large files and all companion combinations |
| dedup | Gateway manifest identity and local ownership checks | Cross-provider identity reconciliation |
| mutations | Gateway conditional favorite and delta readback | Direct edits, trash and restore |
| retention | Offline planning and disposable protocol | Product deletion approvals and remote confirmation |
| cleanup | Offline filters and isolated quarantine | End-to-end authorized cleanup against a real provider |
| offline | Cache read and queue, replay export | Complete offline mutation synchronization |
| mobile_cli | Diagnostic subset and fixture aliases | Installed full command execution independent of private observations |
| options | Native subset plus Python launcher | All 66 option families executed through product paths |
| automation | Profile metadata sync and watch | Full provider, UI and notification behavior |
| isolation | Separate profile leases and local-only namespace | Direct session creation and switching |
| redaction | Fixed diagnostics, disabled TTY echo, process and response canaries | Review every new route |
| paths | Private directories and no-follow opens | Unsupported filesystems and platforms |
| redirects | Pinned hosts and denied auth redirects | Direct CDN interoperability |
| resources | Bounded requests, upload parts and cancellation | Large production libraries |
| integrity | Transfer digest, readback and recovery | Direct remote write verification |
| fuzz | Separate parser and process campaigns | No exhaustive coverage claim |
| security | Independent scan producers and revision-specific disposition | Fresh scans and independent review per release |
| platform | Linux JVM subprocess adapter and separate projection experiments | Android cloud API over UniFFI and full app integration |
| performance | Release benchmark drivers, paired and cross controls | Three passing series, stable CVs and device budgets |
| package | Six executables plus Rust examples and Kotlin source | No complete cloud SDK or end-user release |

The Kotlin file in clients exports exactly libraries, snapshot and download.
Each starts the Linux executable via ProcessBuilder. The CI UniFFI bridge
benchmarks projection, echo and ping. Android emulator or device checks of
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
