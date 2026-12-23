# Ferrylight iCloud

A small Rust experiment for reading **one synthetic photo library page** offline.
It joins photo records to their masters, identifies Live Photo pairs and computes the next cursor.
There is no sign-in, session storage, network transport or access to a photo library.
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
Only pass bounded, trusted synthetic input. The envelope is a test contract and does not model an entire service response.

* A successful page has status 200, a nonempty zone, records and optional cursor and continuationMarker strings.
  A CPLAsset refers to a CPLMaster by fields.masterRef.value.recordName. Both must be on the page for a visible photo.
  A non-null resOriginalVidComplFileType value on its master indicates a companion video.
* Output preserves asset order and duplicate rows. A gallery can group items by (zone, id).
  The rank counts all asset rows including deleted ones. Deleted rows produce no visible item.
* A nonblank marker gives c:rank:marker, preserving embedded colons. Otherwise any asset rows give r:rank.
  An empty page without a marker finishes the query. A short page may still have a successor.
* Error labels are experimental. 401 and 421 map to expired, 429 and 5xx to retry, other non-200 codes to denied.
  Malformed JSON, missing masters and overflowing ranks give invalid. The caller owns retry and session policy.

Scope covers the initial visible-photo query only. Videos as primary assets, master lookup, incremental changes,
hidden and deleted collections, thumbnail retrieval and account workflows are outside this experiment.

## MCP for agents

[Run the read-only stdio example](docs/mcp.md) with Codex or another MCP client.
It accepts only a built-in sample name and calls the same Rust function.

## License

[MIT](LICENSE). See [protocol attribution](NOTICE.md) and [dependency declarations](DEPENDENCIES.md).
To check the inventory with Python 3.11 or later run `python3 licenses.py | diff - DEPENDENCIES.md`.
