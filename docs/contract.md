# Release acceptance matrix

The release target combines the mobile photo client and the
[icloudpd 1.36.2 CLI](https://github.com/icloud-photos-downloader/icloud_photos_downloader/tree/7c6eb78437be996e15adb8716e23d187387dc518).
Only rows marked tested have executable coverage. Each pending ID requires a differential test
with that name, synthetic success and fault transcripts, and side-effect assertions before release.
The [option inventory](options.md) expands CLI inputs. Keep private reference builds and traces outside this repository.

ID | Inputs | Required result and effects | Failure behavior | Evidence
---|---|---|---|---
page | normalized visible photo page | ordered zone-scoped items, duplicates, Live pairs, tombstone rank, continuation | invalid, retry, expired, denied | tested tests/pages.rs
stdio | initialized client, named fixture | one text block, no external IO | reject unknown tools and arguments | tested tests/mcp.py
login | region, account, credential provider | authenticated session or challenge, ADP approval | throttling, bad credentials, service unavailable | pending
challenge | trusted device, SMS, resend, web prompt | validate code, trust or cancel | expired, locked, invalid, push unavailable | pending
sessions | persist, validate, refresh, re-login, sign out | scoped secure store, clear on logout | corrupt, expired, offline, storage failure | pending
account | owner, participants, quota | identity, usage and available storage | forbidden, quota exceeded | pending
zones | owned and invited shared, personal | list libraries, counts, indexing status | missing zone, partial index, timeout | pending
albums | folder hierarchy, smart and user albums | memberships, ordering, album cursors | missing parent, stale token | pending
album_writes | create folder or album, rename, delete, add or remove members | refresh changes after acknowledged mutation | conflict, partial batch | pending
people | faces, crops, people, pets, memories | groups, cover art, metadata | absent references, expired URL | pending
crawl | main, hidden, deleted, videos, master batches | complete listing, dedup per zone | inconsistent counts, missing masters, repeated page | pending
delta | token, cursor, changes, tombstones | atomic checkpoint and replay | expired token, interrupt, rollback | pending
variants | original, adjusted, alternative, RAW, JPEG, HEIC, thumbnails, video, Live pairs | select resources and signed URLs singly and in batches | missing variant, refresh expired link | pending
metadata | EXIF, XMP, GPS, time zones, captions, favorites | preserve timestamps, optional sidecars | invalid dates, XML controls, missing fields | pending
download | selected variants, Range, partial file | bounded stream, verify size and digest, atomic rename | 416, short read, changed entity, disk full | pending
upload | image, video, paired assets, original evidence | reserve, stream, commit once, reconcile | duplicate, expired slot, quota, uncertain commit | pending
dedup | IDs, filename, size, hash, collision | deterministic suffixes, distinct copies | ambiguous evidence prevents deletion | pending
mutations | hide, unhide, trash, restore, expunge | explicit scoped confirmation and reconciliation | permission, stale change tag, partial failure | pending
retention | age, delete list, downloaded variants | dry run, unique matches, limits, require complete copies | missing Live companion or date keeps asset | pending
cleanup | complete scans, ownership, recently deleted | baseline, quarantine or remove verified files | filtered or incomplete scans preserve data | pending
offline | cached library, queued work, reconnect | resume per account without double writes | conflict, invalid cache, lost connectivity | pending
mobile_cli | session login, storage, albums, people, upload, write probes | scoped output, explicit mutation opt-in | bad args fail before IO | pending
options | global and per-user options, repeated groups | parity of defaults, conflicts, stdout, stderr, status | reject invalid combinations before IO | pending
automation | watch, threads, progress, SMTP, scripts, web UI | bounded workers, explicit notifications | cancellation, interval, provider errors | pending
isolation | two accounts with overlapping IDs and zones | isolate caches, credentials, temp files and retries | refuse cross-owner access | pending
redaction | sentinel secrets in headers, payloads, paths, errors | no leaks in logs, reports or artifacts | fail closed on unknown error | pending
paths | absolute, traversal, symlinks, device names | writes under chosen root only | reject escaping or racing links | pending
redirects | allowed hosts, redirects, DNS, credentials | HTTPS allowlist, strip credentials | reject private destinations, downgrade and loops | pending
resources | hostile pages, bodies, retries, deadlines | cap bytes, depth, concurrency and backoff | cancel promptly, no partial success | pending
integrity | injected crash at every write boundary | previous data or verified complete commit | rollback and idempotent restart | pending
fuzz | malformed JSON, cursors, CLI, metadata | bounded property and fuzz runs | no crash or secret echo | pending
security | dependency and secret scans, reviewed findings | zero open high or critical issues and leaks | block on missing report | pending
platform | isolated JVM, Android ABIs, emulator, WebView, Chromium | parity, disabled by default, offline restart, clear, CORS | fallback and denied external access | pending
performance | release Rust, UniFFI, Kotlin, upstream on identical large libraries | p50/p95/p99, throughput, peak RSS, FFI overhead | block confirmed regressions over 10% | pending
package | locked source package, clean install, SDK client | verify checksums and smoke test from archive | no publication on mismatch | pending

## Reference changes

1.36.2 adds the sign-in frame header and 16 KiB streaming. Include 1.36.1 regressions for
extensionless Live pairs, out-of-range dates, unavailable originals, redaction and indexing retries.
[Subsequent upstream changes](https://github.com/icloud-photos-downloader/icloud_photos_downloader/compare/v1.36.2...5b97d5cc7b359f4c67dbc53e18125c109692b41b)
cover incomplete scan diagnostics, suffixed delete-list matches and dry-run near matches.
Keep those cases separate from the pinned baseline.

Benchmark with identical fixture hashes, host, toolchains and warmup. Alternate execution order over
five independent processes per implementation. Freeze median metrics from a reviewed baseline.
Repeat any greater than 10% increase in latency or memory or decrease in throughput in a second batch.
A confirmed regression or absent comparable measurements blocks release. Measure native projection,
binding-only echo and end-to-end parsing separately. Never test against live accounts.

## Partial offline evidence

The following checks exercise normalized input only. These groups remain pending for full client parity.

* zones, albums, crawl, delta, isolation and variants use tests/library.rs and tests/replay.rs.
* variants and metadata also use tests/reference.py against the pinned upstream, described in [replay](replay.md).
* download, paths, integrity, resources and redirects use tests/transfer.rs and the installed CLI in ci/package.sh.
* cancellation and redaction use tests/scan.rs and tests/replay.rs.
* upload, dedup and offline retry use tests/upload.rs against an injected transport. The paired upload test cancels after
  one 64 KiB chunk, resumes from the reserved offset and resolves a lost commit reply by checking remote evidence.
* mutations and retention use tests/mutation.rs on detached catalogs. Remote authorization, durable ownership,
  deletion-list disambiguation and service reconciliation remain pending.
* tests/properties.rs runs deterministic mutations of page bytes and transaction fields.
  This bounded corpus complements the examples. Coverage-guided fuzzing remains pending.
* login, challenge and sessions have sanitized response tests in tests/session.rs. The offline transition
  model accepts explicit user-selected routes, expires on 401/421 and requires separate trust and completion.
  It cannot authenticate a user, validate a token, store credentials or authorize any operation.
  For structured SMS responses it requires explicit positive validity, including HTTP 409, and rejects lockouts.
  This intentionally rejects ambiguous success bodies accepted by the upstream fallback.
* people uses tests/collections.rs for visible, preclassified person, pet and memory groups.
  Face crop retrieval and service-provided covers remain pending.
* account uses tests/account.rs for normalized usage, scope checks, participant IDs, quota and overflow.
* album_writes uses tests/mutation.rs for detached edits. No remote write adapter is present.
* cleanup uses tests/cleanup.rs for a read-only candidate filter on two consecutive complete scans.
  It requires matching scope, Recently Deleted evidence and unchanged unique ownership.
  It never authorizes or performs a filesystem change.
