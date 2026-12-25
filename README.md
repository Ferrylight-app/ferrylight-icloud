# Ferrylight iCloud

**Preview only.** The installed product does not implement the full Ferrylight
or icloudpd contract. Recorded mobile outputs, stubbed engines and protocol
fixtures are regression evidence only. See the [35-group delivery audit](docs/delivery.md). The [direct Linux preview](docs/direct.md) exercises sign-in, renewal and limited media writes against a synthetic HTTPS peer.
See the [Android AAR consumer guide](clients/android/README.md) for the standalone UniFFI preview and emulator boundaries.

A Rust library and CLI for normalized photo records.
Use [library replay](docs/replay.md) for change tokens, media variants, metadata, scoped album edits
and verified exports. Use [MCP over stdio](docs/mcp.md) for read-only projection of a single page.
The replay CLI writes only to an explicit private destination on Linux. The replay CLI never reads files from paths embedded in input.
The separate [gateway client](docs/network.md) reads libraries and downloads verified media with a provisioned session.
Its [gateway account commands](docs/gateway-account.md) can authenticate with
two factors, resume uploads, create albums, add members and change favorites.
They require a separately operated compatible gateway and its own credentials.
The [direct read client](docs/cloud.md) exercises CloudKit listing, durable deltas and scoped media reads over HTTPS with Secret Service.
The separate [fixture driver](docs/cloud.md#stateful-loopback-operations) can read, upload or move files within an explicit local directory. Use disposable data only.
Only synthetic sessions have been tested. Production compatibility is unverified.
This unofficial experiment is independent of Apple.

## Try it

Use Rust and Cargo (tested with Rust 1.91.1) and a system linker.
Cargo downloads dependencies on the first build.

~~~sh
git clone https://github.com/Ferrylight-app/ferrylight-icloud.git
cd ferrylight-icloud
cargo test --locked
~~~

~~~rust
use ferrylight_icloud::read_page;

let page = read_page(r#"{"status":200,"zone":"private/PrimarySync","records":[]}"#.to_owned());
assert_eq!(page, r#"{"items":[],"next":null}"#);
~~~

See [the fixtures](fixtures/pages.json) for complete input and output examples.
The caller supplies normalized JSON. Keep credentials and personal information out of test data.

* A successful page has status 200, a nonempty zone, records and optional cursor and continuationMarker strings.
  A CPLAsset refers to a CPLMaster by fields.masterRef.value.recordName. Both must be on the page for a visible photo.
  A non-null resOriginalVidComplFileType value on its master indicates a companion video.
* Output preserves asset order and duplicate rows. A gallery can group items by (zone, id).
  The rank counts all asset rows including deleted ones. Deleted rows produce no visible item.
* A nonblank marker gives c:rank:marker, preserving embedded colons. Otherwise any asset rows give r:rank.
  An empty page without a marker finishes the query. A short page may still have a successor.
* Error labels are experimental. 401 and 421 map to expired, 429 and 5xx to retry, other non-200 codes to denied.
  Malformed JSON, missing masters and overflowing ranks give invalid. The caller owns retry and session policy.

The read_page function covers the initial visible-photo query only.
Use the separate replay format for videos, incremental changes, hidden and deleted collections.

## MCP for agents

[Run the read-only stdio example](docs/mcp.md) with Codex or another MCP client.
It accepts a named fixture or an inline page and calls the same Rust function.

## License

[MIT](LICENSE). See [protocol attribution](NOTICE.md) and [dependency declarations](DEPENDENCIES.md).
To check the inventory with Python 3.11 or later run `python3 licenses.py | diff - DEPENDENCIES.md`.

## Offline CLI preview

~~~sh
cargo install --locked --path .
printf '%s\n' '{"status":200,"zone":"mine","records":[]}' | ferrylight-page
~~~

Supply one UTF-8 JSON object on stdin, at most 65,536 bytes including whitespace.
Exit status is 0 for a page, 1 for an error object, 2 for unexpected arguments.
Use integer HTTP status 100–599. For 200 use only CPLAsset and CPLMaster records.
Give each a recordName. Master names must be unique and masters require a fields object.
Asset deleted is an optional boolean. Deleted rows need no reference. Zone, names and
non-null companion types are nonblank strings without control characters up to 256 UTF-8 bytes.
Cursor defaults to null. Use r:N or c:N:token with unsigned decimal N through 2147483647
and a nonblank token. An identical next cursor fails. Callers must bound retries and detect longer cycles.
Unknown properties are ignored. Duplicate object keys resolve to the last value.
Only send data you intend to return to the caller, including IDs, zone and continuation markers.

This preview implements a subset of the [release contract](docs/contract.md).
Network access is limited to the explicit gateway and direct clients.
No release is approved while any acceptance evidence is missing.

## Incremental consumption of an initial listing

Use `scan::Scan` to validate cursor continuity across normalized pages, detect cycles and
deduplicate visible IDs within one zone. It counts skipped rows for pagination.
Tombstones in this initial listing do not remove previously observed photos.
Conflicting Live flags for one ID reject the entire page. The scan stops at 64 MiB of
committed input or 10,000 pages. A rejected or cancelled page leaves the snapshot unchanged.
The account key is an opaque caller-supplied scope. It provides no authentication.
Bind each scan to one trusted source and drop it on logout. The MCP process retains no scan state.

~~~rust
use ferrylight_icloud::scan::Scan;

let mut scan = Scan::new("local-profile", "mine").unwrap();
let page = r#"{"status":200,"zone":"mine","records":[]}"#;
assert_eq!(scan.apply("local-profile", page, || false), Ok(None));
assert!(scan.snapshot("local-profile").unwrap().is_empty());
~~~

[Replay a library](docs/replay.md) to apply token-bound changes and verify a scripted download.
This separate offline CLI can export one verified file or metadata companion into an explicitly supplied private directory.
The MCP server exposes neither replay nor filesystem operations.

The Rust `upload::send` API accepts a caller-provided transport and one or two in-memory byte slices.
[The mock transport](tests/upload.rs) illustrates the reservation, resume, commit and reconciliation contract.
A production transport must bind the reservation to the account, zone and ordered content evidence,
authenticate the destination and verify all received bytes before committing. The gateway implements this interface over pinned HTTPS.

## Installation scope

[Installed commands, Kotlin/JVM adapter and limitations](docs/installed.md)
describe filtered exports and metadata synchronization with a host-provisioned
profile. [Dedicated Linux diagnostics](docs/dedicated.md) remain separate from
the release gate.
