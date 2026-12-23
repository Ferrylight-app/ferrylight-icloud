# Accounts and writes on a Ferrylight gateway

These commands require an independently operated HTTPS service implementing
the normalized gateway protocol below. Use only a gateway you explicitly trust
with both factors and the selected files. Never enter an Apple password or
Apple verification code here. The [direct session command](direct.md) has its own credential namespace. A TLS test provider exercises the real installed client.
It cannot establish interoperability with Apple's servers.

## Linux CLI

Use a lowercase profile alias (1–64 ASCII letters, digits, underscore or
hyphen). Supply the approved HTTPS origin and IPv4 pin on login. The regular
mode verifies a public DNS name on port 443 with system roots. It rejects
local addresses, redirects and URL paths. The local mode inserts
`--local-ca /absolute/test.pem` immediately after PROFILE and only accepts
`https://localhost:PORT` with 127.0.0.1 and port 1024 or higher.
The two modes have separate Secret Service namespaces. Use a disposable
D-Bus session, unique alias, trusted helper PATH and synthetic inputs locally.

```sh
ferrylight-fetch account PROFILE login HTTPS_ORIGIN IPV4
ferrylight-fetch account PROFILE status
ferrylight-fetch account PROFILE renew
ferrylight-fetch account PROFILE quota
ferrylight-fetch account PROFILE people ZONE
ferrylight-fetch account PROFILE upload ZONE PRIVATE_DIR ORIGINAL [COMPANION]
ferrylight-fetch account PROFILE snapshot ZONE
ferrylight-fetch account PROFILE create ZONE BASE TITLE
ferrylight-fetch account PROFILE albums ZONE
ferrylight-fetch account PROFILE add ZONE BASE ALBUM ASSET
ferrylight-fetch account PROFILE favorite ZONE BASE ASSET true
ferrylight-fetch account PROFILE logout
```

Replace placeholders first. BASE is the token from a fresh snapshot. A
successful login replaces the profile in the vault. Sign out before switching.
The terminal disables echo for each prompt. A trusted pipe can supply two
newline-terminated lines. Never put credentials in command arguments.
An interrupted prompt or transfer exits 130. Provider, input and vault
failures exit 1. Treat successful catalog output as private. Restoring a
profile obtains an exclusive lease. Expiry or a 401/421 invalidates it.
Logout attempts remote revocation and local removal even if the request
fails. A failure means revocation is unconfirmed. The older --logout flag
only discards local credentials. A lost session requires another login.

## Library and transport

Use Client::sign_in with a Factor callback, then Client::restore after restart.
The implementation uses Linux Secret Service and the existing bounded curl
transport. Requests carry JSON and owner. Successful responses require HTTP
200 and matching owner. Only authenticated requests carry a bearer header.

* POST /session/start accepts the gateway password and returns a challenge.
  POST /session/verify consumes the challenge and six-digit code. It returns
  a token and Unix expiry within 24 hours. Neither request retries implicitly.
  POST /session/renew rotates an active token. A failed or ambiguous rotation
  can require another login. POST /session/logout returns revoked=true.
* Client::quota reads GET /account with status, capacity, used and participant
  IDs. Client::people reads visible person groups from the zone catalog.
  The provider supplies classifications. No face inference runs locally.
* Client::upload uses [the upload transaction](../src/upload.rs). Supply one
  or two parts, each 1 byte to 16 MiB. The CLI reads simple names from a
  private directory. POST /uploads/reserve returns offsets or complete.
  Each /uploads/append includes part (zero-based), offset and base64 data,
  and returns the new offset. /uploads/commit and /uploads/lookup return
  complete. Every request includes manifest with account, zone and ordered
  [length,SHA-256 byte array] entries. Complete repeats that evidence.
  Providers must hash received bytes before publishing. The same content
  resumes a reservation. Retry after interruption using identical input.
* Client::edit_album posts zone and base with create (title) or album and add
  (asset ID) to /albums/modify. The response includes zone, album and token.
  The client confirms the operation against a fresh listing. Client::favorite
  posts zone, base, asset and a boolean favorite to /assets/modify. It checks
  zone and token and refreshes the catalog using the previous cursor.
  The normalized asset field isFavorite.value is 0 or 1. A stale base or
  concurrent update requires reading current state before any new edit.
  No automatic mutation retries occur.

See [read operations](network.md) and [the integration test](../tests/delivery.py).
No third-party source or additional runtime dependency was bundled.
