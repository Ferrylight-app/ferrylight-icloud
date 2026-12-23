# Ferrylight Android library preview

The CI artifact named `android-sdk-<commit>-<attempt>` contains
`ferrylight-icloud.aar` and SHA256SUMS. Check `sha256sum -c SHA256SUMS`
and compare with the platform job digest. The AAR embeds the source SHA
in META-INF/ferrylight.revision. It targets Android 26+, x86_64 and
arm64-v8a. No credentials, test certificate, endpoint selector, Activity or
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
rejects delivery. It accepts no local path. File upload is unavailable
through this wrapper.

CI compiles the consumer separately with classes.jar extracted from the AAR.
The shipping AAR is tested without network permission for cancellation,
missing sessions and projection. Only a separate, non-distributed native
build with the peer feature can use the ephemeral certificate and loopback
endpoint. Its consumer uses the same Kotlin bytecode and checks HTTPS
authentication, refusal after code acceptance, account isolation, process
restart, cursor replay, media integrity, a conditional write and local logout.
The emulator executes x86_64. ARM64 is checked structurally and still needs
device execution. No inference about the Gallery application is intended.

For a permission-free smoke test of the actual distribution, use the separate
[offline AAR kit](PHONE.md). Its JSON is independent of the timing kit.
