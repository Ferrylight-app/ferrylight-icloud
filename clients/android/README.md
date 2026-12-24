# Ferrylight Android library preview

The CI artifact named `android-sdk-<commit>-<attempt>` contains
`ferrylight-icloud.aar` and SHA256SUMS. Check `sha256sum -c SHA256SUMS`
and compare with the platform job digest. The AAR embeds the source SHA
in META-INF/ferrylight.revision. It targets Android 26+, x86_64 and
arm64-v8a. No credentials, test certificate, arbitrary destination, Activity or
permission are supplied. The consumer must declare INTERNET for cloud use.
Do not connect a real account. Live provider interoperability is unverified.

Place the verified file under the application's libs directory. Use Kotlin
2.1.21 and the JNA Android distribution. The pinned artifact digests used by
CI are in ci/binding/jvm.lock. Native and Kotlin bindings are built together
with UniFFI 0.29.4. Keep consumer rules from proguard.txt enabled.

```kotlin
dependencies {
    implementation(files("libs/ferrylight-icloud.aar"))
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.1.21")
}
```

The public wrapper is `app.ferrylight.icloud.CloudClient`. The generated
`uniffi.projection_probe` package is implementation detail. Use one app
process and a worker thread. A profile is a stable nonsecret alias of 1–48
ASCII letters, digits, underscores or hyphens. Concurrent operations on
one alias throw IllegalStateException. Keep application backups disabled
or exclude the app.ferrylight.icloud.sessions preferences. Session data is
encrypted using profile-bound AES-GCM keys in Android Keystore. Loss of
the key or authentication failure blocks reads without plaintext fallback.

```kotlin
import android.content.Context
import app.ferrylight.icloud.CloudClient

// A missing prompt callback cancels before any login request.
fun cancelledLogin(context: Context): Int =
    CloudClient(context, "unused").execute(listOf("login")) { true }
```

Call `execute(command, media, prompt, cancelled, receive)`. Only command and
receive are required. The callbacks run synchronously. Supply interactive
answers only in prompt. A null answer cancels. Return true from cancelled
to stop between requests. A receive callback gets one JSON result and
must return true only after durable acceptance. Rejected deltas replay.
Return status 0 signifies success, 130 cancellation, 1 failure including
a failed cursor save after delivery. An unsupported operation may return
1 before delivery. Check status and the JSON fields ok, authenticated,
codeAccepted and stage. Never log inputs, media or raw session state.

Commands and prompt order follow [the direct client](../../docs/direct.md).
Use a list of individual arguments, without the executable, profile or
transport flags. Supported commands are login, restore, renew, account,
catalog, catalog-changes, smart, create-folder, create-album, add-member,
relogin, face (PERSON CROP SHA256 after ZONE), delta, favorite, plan-restore, restore-asset, plan-hide, hide-asset,
plan-unhide, unhide-asset, plan-trash, trash-asset, rename-album and
local-logout. Local logout clears this profile only. The Android original
command takes ZONE, MASTER and trusted lowercase SHA256. It delivers a
verified original up to 8 MiB to media as a ByteArray. Returning false
rejects delivery. The optional final
`--ranges` switch checks consecutive 64 KiB responses for exact status,
Content-Length and Content-Range before delivery of the whole verified object.
A cancelled delivery can restart from byte zero. No partial data is committed
by the SDK. The host decides when to publish its output.

For `upload`, stage a private regular file in `context.filesDir`. Pass
`listOf("upload", "PrimarySync", importUuid, basename, sha256)` on a worker
thread. Use an ASCII basename with no directories. The library rejects
symlinks, hardlinks, invalid media headers, wrong checksums and quota failures.
Save the import UUID and reuse it for the same immutable input after interruption.
The library verifies both remote records and downloads the committed original
for comparison. An uncertain registration can require separate reconciliation.
Do not start a new import to retry an unresolved registration.

CI compiles two consumers with classes.jar and libraries extracted from one
release AAR. The offline phone kit needs no network permission. A separate
test-only consumer exercises Direct against disposable loopback TLS. Its
private certificate, ticket and test JPEG arrive after APK installation.
Neither package contains this certificate. The ordinary constructor has no
endpoint selector. The explicit isolated factory requires a test-only app
and a distinct Keystore namespace. Rust pins a single ephemeral trust root,
connects only to 127.0.0.1 and refuses login inputs outside the ticket-derived
synthetic identity, password and fixed test code. Never use real credentials.

On x86_64 the network consumer checks code acceptance followed by denied
trust, login, rejected cursor delivery and replay, owner mismatch, HTTP 403,
recovery, delta, cancellation at the media callback, restart, ranged reads,
upload replay, 409 during a conditional favorite update, readback and local logout.
It checks executable mappings of JNA and the native client in all three
processes. ARM64 is checked structurally and still needs device execution.
No inference about the Gallery application is intended.

For a permission-free smoke test of the actual distribution, use the separate
[offline AAR kit](PHONE.md). Its JSON is independent of the timing kit.
