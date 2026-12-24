# Ferrylight AAR Check

Use the verified aar-kit ZIP for the exact reviewed revision. No account,
network, ADB, scripts or permissions are required on the phone.

1. Unpack the ZIP. On an arm64 Android 8+ device, remove any earlier
   Ferrylight AAR Check and install only check.apk with the owner's consent.
2. Open Ferrylight AAR Check once, offline. Keep the screen on while the
   app restarts its own test process and measures three series.
3. Check for AAR PASS, arm64-v8a, initial + reopened and the expected commit.
   Tap Save JSON, choose a local folder and share only aar-check.json.
   Remove Ferrylight AAR Check. No access to Gallery is needed.

## Scope for reviewers

The APK uses app.ferrylight.aarcheck and embeds the two-ABI AAR consumer.
It checks page projection, missing credentials, cancellation and profile
validation in two successive service processes. A random marker must survive
process death. The activity and phone stay running. The app requests no
permissions. A separate test-only app uses the same AAR for HTTPS and Keystore
integration in CI. The release smoke check cannot prove successful online login.

One report contains the revision, version, APK, AAR and native digests, ABI,
Android API level, page size, two outcomes and raw timing data. No process
IDs, device identifiers, paths or account data are exported. The timing probe
uses the existing JNI page benchmark and separate memory services. Its result
does not measure cloud operations or the whole UniFFI stack.

The reviewer checks the downloaded ZIP digest, compares REVISION with the PR
and runs sha256sum -c SHA256SUMS in the extracted kit. Then run
`python3 check_phone.py verify . aar-check.json REVIEWED_SHA arm64-v8a`.
The validator requires both phases, matching digests and complete series.
Exit 2 marks inconclusive timing. Regression or invalid evidence fails.
Emulator results use a separate x86_64 report and only check measurement
execution and shape. This file is not hardware attestation.
