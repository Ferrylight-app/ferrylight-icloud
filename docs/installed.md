# What a clean Linux install provides

Extract the verified source preview in a new private directory. Use Linux x86_64,
Rust 1.91.1, a linker and the locked dependencies. From the extracted package run

```sh
cargo install --locked --offline --path . --root "$PWD/local"
bin="$PWD/local/bin"
"$bin/ferrylight-download" --version
printf '%s\n' '{"status":200,"zone":"local","records":[]}' | "$bin/ferrylight-page"
```

Offline builds require a prepared Cargo cache. Keep the installation directory trusted.
The library is a separate Cargo dependency. The Kotlin adapter is source in the
package and requires a Kotlin compiler. Cargo installs six executables together.

| Entry | Actual data path | Boundary |
|---|---|---|
| Rust read_page, ferrylight-page | Inline normalized JSON, bounded visible-page projection | No session, server or file lookup |
| ferrylight-mcp | stdio read_page or read_sample_page, same library | No arbitrary paths, secrets, writes, discovery or outbound network |
| ferrylight-replay | Local catalog, changes, variants, metadata, explicit verified export | JSON contains scripted transfer replies. There is no remote session |
| client::Client, ferrylight-fetch | Host Store or Linux vault, pinned gateway, list, watch, ranged transfers and [account commands](gateway-account.md) | Requires an independently supplied normalized gateway |
| client::cloud::Cloud, ferrylight-cloud | Host Store or Linux vault, pinned HTTPS, private/shared zones, snapshots, cache refresh, lookup and credential-free signed media reads | Direct read subset. The host supplies the endpoint, session, resolution policy and any media pin |
| ferrylight-download | Embedded Python dispatch, installed sibling programs and local fixture adapters | Requires /usr/bin/python3 with the Python 3.12 standard library. No source tree needed at runtime |
| Kotlin/JVM Ferrylight | ProcessBuilder to the installed cloud command, library list, recent snapshot and download by ID | Linux subprocess adapter. No Android app or redistributable UniFFI SDK |
| session, upload, mutation, cleanup and album write modules | Host-injected state machines or explicitly isolated HTTPS operations | Separate [direct Linux CLI](direct.md) supports synthetic sign-in, quota, transfer and favorite operations. No general delete or restore |

The direct reader uses /usr/bin/curl, /usr/bin/timeout and a provisioned Secret
Service. Follow [host policy](cloud.md) or [gateway policy](network.md). A cached
offline read still requires the correct vault entry. No plaintext fallback.
There is no verified live compatibility with Apple. Never pass credentials as flags.

## Direct export and metadata sync

For a host-provisioned profile, create separate empty owner-only directories
with trusted parents. The following commands show the API and can access the
configured service. Use disposable profiles in isolated tests.

```sh
mkdir -m 700 photos state
"$bin/ferrylight-download" cloud -u PROFILE --download-visible --recent 20 --skip-videos -d "$PWD/photos" --dry-run
"$bin/ferrylight-download" cloud -u PROFILE --download-visible --recent 20 --skip-videos -d "$PWD/photos"
"$bin/ferrylight-download" sync -u PROFILE -d "$PWD/state" --watch-with-interval 300
"$bin/ferrylight-cloud" -u PROFILE --cache "$PWD/state" --offline
```

Use a lowercase profile alias. The first command lists selected IDs only. It
does not probe media or prove a rendition is available. The next resolves
assets again and exports a single version per item. Selection applies recent
before filters. A batch over 100 IDs fails before transfer. Use --download ID
for explicit selection. Filters are evaluated at scan time. The lookup rejects
hidden or deleted assets. There is no atomic remote snapshot. Successful files
can survive a subsequent failure. Retry with the same directory and profile.
Media URLs must meet the path and SHA-256 requirements in docs/cloud.md.

Sync refreshes metadata in PrimarySync. Pair each of up to eight distinct
aliases with an absolute private cache directory in order. Shared or nested
paths fail. No interval means one pass. Ctrl-C interrupts watch. Sync accepts
no credentials, SMTP, hooks, UI or destructive actions. A stale change token
leaves the last committed state intact. Use a fresh cache for a new snapshot.

The gateway and cloud backends accept different options. The icloudpd help
schema describes a compatibility target. See [option inventory](options.md).
Automation, retention and mirror remain constrained fixtures. A successful
fixture login, local notification or recorded mobile comparison does not imply
production support. The private oracle and credentials are absent from this package.

## Consumers and evidence

Use [examples/host.rs](../examples/host.rs) with a host-provisioned vault.
Compile [Ferrylight.kt](../clients/Ferrylight.kt) into a Linux JVM application
using Kotlin 2.1.21 and JDK 17. Construct
`Ferrylight(Path.of("/absolute/bin"), "profile")` and call libraries(),
snapshot(library, recent) or download(library, id, privateDirectory).
The optional testCa constructor parameter selects the separate localhost-only
test vault. Treat returned metadata as private.

CI compiles the consumer from the extracted archive and executes it against a
new loopback HTTPS provider with a disposable Secret Service. The test generates
new IDs and content, checks bytes after transfer, interrupts a range, retries,
checks cache rollback and rejects corrupt data. It requires no private JAR,
captured response file or personal profile. The separate CI-only UniFFI bridge
exports projection, ping and echo. It cannot provide cloud operations.
