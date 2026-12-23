# Offline AAR check

Use the aar-kit artifact for the exact reviewed commit. The separate aar-emulator
artifact is from x86_64 CI. This disposable APK has its own ID app.ferrylight.aarcheck,
no permissions and no account or network setup. It contains the release library
and public page examples. The signing key is unique to the build.

1. Extract the kit. Compare REVISION with the PR head. Run `sha256sum -c SHA256SUMS`
   on a trusted computer. Transfer only check.apk to an Android 8+ arm64 phone.
2. With the device owner's permission, remove any earlier AAR Check, install
   check.apk and open Ferrylight AAR Check offline. No credentials are needed.
   Stop if any permissions or credentials are requested.
3. Confirm PASS, arm64-v8a and the correct revision. Tap Save JSON, choose a
   local folder and copy aar-check.json to the extracted kit. Remove the app.
4. From the kit run `python3 check_phone.py verify . aar-check.json REVIEWED_SHA arm64-v8a`
   with the full trusted commit ID in place of REVIEWED_SHA. Share only the JSON.
   It contains the three digests, revision, ABI, version, check list and result.

The APK exercises projection through UniFFI, cancelled login, missing session,
interruption and invalid profile handling. It never authenticates. The result
binds files but cannot attest physical hardware, successful encrypted session
recovery, online interoperability or performance. Record physical execution
separately. Do not reuse results for a different build.
