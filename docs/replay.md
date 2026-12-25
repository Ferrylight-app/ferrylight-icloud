# Replay a library offline

Build with `cargo build --locked`. The replay binary takes one JSON document up to 4 MiB on stdin.
Try the [two-zone example](../fixtures/library.json) from a checkout.

~~~sh
bin=target/debug/ferrylight-replay
"$bin" --list-libraries < fixtures/library.json
"$bin" --library SharedSync-test < fixtures/library.json
"$bin" --library SharedSync-test --id a --size original --dry-run < fixtures/library.json
"$bin" --library SharedSync-test --id a < fixtures/library.json
out=$(mktemp -d)
"$bin" --library SharedSync-test --id a --directory "$out" --name sample.bin < fixtures/library.json
~~~

The example lists both libraries, applies two pages and a deletion, then selects the remaining asset.
The first response supplies one byte. A range reply supplies the other two. The last command creates a file containing `abc`.
Use `--help` or `--version` without stdin for discovery. Replay output is JSON. A failure returns status 1 and a fixed diagnostic on stderr. No credentials, real service, URLs or MCP access are involved.

## Normalized contract

* `libraries` holds objects with a unique nonblank `zone`, boolean `indexed` and array `pages`.
  Listing bypasses indexing. The default zone is PrimarySync. A selected unready zone fails with Indexing.
  The caller chooses one account per document. Use distinct Catalog instances for separate accounts.
* Each page has integer HTTP `status`, matching `zone`, `base`, `cursor`, `next`, `token` and ordered `changes`.
  Null or absent means no token or cursor. Start with null base and cursor. A nonterminal page sets next only.
  Continue with the same base and the exact next cursor. A terminal page sets a fresh token only.
  Use this token as base for the next transaction. Strings are nonblank, control-free and at most 256 UTF-8 bytes.
  Repeated cursors within a transaction, stale tokens and incomplete transactions reject the entire refresh.
  HTTP 410 requires a fresh catalog. 401/421 expire, 429/5xx retry, other unsuccessful statuses deny.
  The library caps each call at 4096 pages and the catalog lifetime at 64 MiB of normalized committed pages.
* A change replaces a whole item by `id`. A boolean `deleted` set to true removes it.
  The last change for each ID wins. Listing returns sorted IDs. Other changes require `kind` (image or video),
  `asset` and `master` field maps. Each selected resource contains `value.size` and `value.sha256` (64 hex digits).
  Asset values win over master values. Missing sizes fail explicitly.
* `--id` selects one item. `--size` defaults to original. Images also support alternative, adjusted, medium, thumb,
  live-original, live-adjusted, live-medium and live-thumb. Videos support original, medium and thumb.
  Live adjusted selects the asset medium video when present and otherwise the original companion.
  `--dry-run` returns the planned size without consuming the transport.
* `responses` supplies scripted replies with `status`, byte `offset`, `total` and `body` (UTF-8 string or byte array).
  Optional top-level `partial` in the same format seeds a resumed download. Use transfer::resume to retain
  an incomplete buffer after transport failure. A failed checksum clears the buffer.
  Rust callers can inject arbitrary bytes and a partial buffer via transfer::download.
  A 206 must match the next byte. A 200 or 206 from zero may restart a partial transfer once per call. No redirects. Maximum 64 replies and 16 MiB per file.
  A matching size and SHA-256 are required before publication. This proves consistency with the manifest.
  Authenticate the manifest separately. The CLI keeps partial bytes only for the current process.
* Output requires both `--directory` and `--name`. Supply a private, existing, stable directory with trusted ancestors.
  Use a single ASCII filename of 1–120 letters, digits, underscores, hyphens or dots, without leading or trailing dots
  or Windows device stems. Linux publication pins directory handles, syncs file contents, links without replacement and syncs the directory.
  Use procfs and a filesystem supporting hard links. A process crash can leave a private hidden staging file.
  See [publication boundaries](network.md#linux-publication-boundary) for crash recovery and supported filesystems.

## Reference check

From a separate [icloudpd 1.36.2 checkout](https://github.com/icloud-photos-downloader/icloud_photos_downloader/tree/7c6eb78437be996e15adb8716e23d187387dc518)
install its pinned dependencies in an isolated Python environment. In this repository run
`PYTHONPATH=/path/to/icloudpd/src python tests/reference.py target/debug/ferrylight-replay`.
The comparison covers 54 image, RAW and video version selections, including asset overrides and missing sizes.
It does not check network traffic, actual media bytes, filename policies or full CLI compatibility.

## Albums and media filters

A page can also carry an `albums` array. Use `{"id":"year","name":"2026","kind":"folder"}`
and `{"id":"trip","name":"Trip","kind":"album","parent":"year","members":["b","a"]}`.
The optional parent points to a folder. A complete replacement changes the name, parent or order.
An album tombstone has an id and deleted set to true. A removed asset leaves its albums.
The final state rejects unknown members, duplicate memberships, missing parents, cycles and depth over 64.

Use `--list-albums` to list both folders and albums. Select one ordered membership with
`--album trip` using its ID. Use either `--skip-videos` or `--skip-photos` to filter by primary kind.
The same selection restricts `--id` downloads. These commands do not change any remote album.

## Visibility and metadata

Use `--collection visible` (default), `favorites`, `hidden` or `recently-deleted`.
Asset fields `isHidden`, `isDeleted` and `isFavorite` are wrappers with integer value 0 or 1.
Deleted overrides hidden. Both are excluded from visible and favorites. A deletion tombstone
removes the record entirely. Listing albums omits member IDs. Raw Catalog callers choose visibility explicitly.

`--id a --metadata` prints a normalized JSON summary without downloading any bytes.
The asset fields assetDate and timeZoneOffset carry integer values in UTC epoch milliseconds and seconds respectively.
localMillis adds the offset for wall-clock display. The optional location value is an object containing lat and lon in degrees.
Location is sensitive. Omit it unless required. The CLI does not decode proprietary location blobs.
Rating is -1 for hidden or deleted, 5 for favorites and null otherwise.
The reference test compares 24 projections against upstream metadata, including negative epochs, non-hour offsets and zero latitude.

## Detached local changes

Use a separate in-memory Catalog for local simulations. `apply_local` requires the account, zone, current token,
new local token and an explicit set of up to 100 unique IDs. Hide, unhide, trash, restore and expunge are atomic.
Only trashed records can be expunged. Tokens from simulations must never be sent to a service.
No remote mutation or filesystem removal is exposed by this API, CLI or MCP.

`retention_candidate` is a read-only age and content filter. Supply a complete trusted manifest and backup bytes,
including every requested rendition. It checks the original and any indicated Live companion, excludes hidden,
undated and recent records, and rejects mismatched contents. It does not check durable ownership, competing copies
or scan completeness. Never use the result alone to authorize deletion.

## Preclassified groups

An item may include up to 128 `groups` entries such as `{"kind":"person","id":"p1"}`.
Kinds are person, pet and memory. `--list-groups` groups visible IDs by kind and group ID.
The first visible item in ID order supplies a fallback cover ID. Hidden or deleted records never appear.
The tool consumes existing classifications. It performs no face detection or network lookups.

## Storage preflight

`--storage one` reads a separate usage snapshot such as
`{"account":{"status":200,"owner":"one","capacity":100,"used":21,"participants":["peer"]}}`.
Use an opaque local scope for owner. The summary contains only counts in bytes.
Excess usage yields zero available bytes. The library can check an original and optional companion
against the snapshot with checked arithmetic. The service remains authoritative for actual reservations.

Use `Catalog::edit_album` on a detached catalog to create a folder or album, rename, add or remove
up to 100 members, or delete an empty folder or any user album. Operations require an exact account
and token. Deleting a collection preserves all media. Tests in tests/mutation.rs show rejected batches.

Each terminal token validates staged album edits and removals. A later reappearance of a deleted ID
does not restore former membership. A refresh allows at most one million album, parent and member
visits across its checkpoints. Split large batches at complete transaction boundaries.

The reference suite also compares final bytes against the upstream response writer in 12 cases
around the 16 KiB chunk boundary. The harness explicitly sets append mode from the supplied offset.
It tests the writer and the replay CLI, without invoking the upstream HTTP client or retry policy.

## Optional companions

Use --id ID --directory DIR --name NAME and --sidecar xmp or --sidecar exif to create NAME.xmp or NAME.exif
alongside a separately managed original. Existing files are never replaced. Each operation writes one file.
This interface does not edit JPEGs or set filesystem dates. The EXIF output is a standalone Exif payload,
with DateTimeOriginal, SubSecTimeOriginal and OffsetTimeOriginal. It requires a date.
XMP carries CreateDate, DateCreated, rating, coordinates and title/description when provided.
Supply assetDate in UTC milliseconds and timeZoneOffset in whole-minute multiples of seconds.
Use normalized location.value with lat and lon and standard Base64 UTF-8 strings in captionEnc.value and
extendedDescEnc.value. XML 1.0 controls are filtered before escaping text. GPS and captions are sensitive.
See [independent round trips](../tests/sidecars.py) for the synthetic examples.
