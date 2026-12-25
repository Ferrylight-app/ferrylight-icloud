# References and dependencies

The [icloudpd v1.32.3 Photos implementation](https://github.com/icloud-photos-downloader/icloud_photos_downloader/tree/v1.32.3/src/pyicloud_ipd)
is a protocol reference for the asset/master relationship and paired media fields.
The [icloudpd 1.36.2 release](https://github.com/icloud-photos-downloader/icloud_photos_downloader/tree/7c6eb78437be996e15adb8716e23d187387dc518)
is the behavioral reference for variant selection, normalized metadata and SMS response tests.
This repository contains an independent Rust implementation and synthetic records.
No Python client or third-party backup program is bundled.

Direct dependencies include [serde](https://crates.io/crates/serde), [sha2](https://crates.io/crates/sha2) and [serde_json](https://github.com/serde-rs/json), dual licensed MIT or Apache-2.0.
See [all locked packages](DEPENDENCIES.md) for versions, license expressions and links to their sources.
The project license applies to original files. Keep upstream terms and notices when redistributing dependencies,
including the Unicode license for unicode-ident where applicable.

## icloudpd attribution

The MIT License (MIT)

Copyright (c) 2016 Nathan Broadbent

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

The direct sign-in API uses RustCrypto SRP, SHA-2, PBKDF2 and zeroize.
Redistributions must retain the [BSD-3-Clause notice for subtle](clients/subtle-LICENSE).
The independent Python SRP test peer uses the packages in tests/direct.lock only.
