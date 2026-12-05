# Security Model & Threat Boundaries

This repository was designed from scratch to eliminate supply-chain, remote-code-execution, and excessive-privilege risks when running Google Antigravity on Android.

## Trust Boundaries

1. **Source Code (100% Auditable):**
   - No compiled binaries, `.apk`, `.jar`, `.so`, `.tar.gz`, or keystores are stored in Git.
   - Every APK is built transparently on GitHub-hosted runners via `.github/workflows/build-apk.yml`.
2. **Upstream Official Binaries (Fetched at CI Build Time Only):**
   - **Google Antigravity `language_server`**: Fetched strictly over HTTPS from `https://storage.googleapis.com/antigravity-public/antigravity-hub/<version>-<build>/linux-arm/Antigravity.tar.gz` (discovered from `https://antigravity.google/download`), verified against Google's sibling `manifest.json` `sha256hash` when present, and validated as `ELF64 AArch64`.
   - **Debian Bookworm ARM64 `glibc` & Root CAs**: Fetched strictly over HTTPS from `https://deb.debian.org/debian`, with every `.deb` SHA-256 verified against Debian's official `Packages.gz` index.
   - All URLs and SHA-256 hashes are written to `runtime-manifest.json` and attached to every CI run.
3. **Android Sandbox & Permissions:**
   - `android:allowBackup="false"` prevents cloud/ADB backup extraction of local OAuth tokens.
   - `android:usesCleartextTraffic="false"` with `network_security_config.xml` forces HTTPS + system CAs for all internet traffic, with loopback-only (`127.0.0.1` / `localhost`) allowance for the local engine.
   - `targetSdk = 28` is used solely (as in official F-Droid Termux) so the app can invoke the official `ld-linux-aarch64.so.1` and `language_server` inside its private `filesDir` sandbox. No storage, camera, microphone, boot, install-packages, or Shizuku permissions are requested.

## Explicitly Prohibited Features

The CI gate `scripts/verify_apk_security.py` enforces that none of the following exist in the repository:
- Silent OTA APK auto-updaters
- Remote plugin ZIP downloaders executing shell scripts (`install-plugin.sh`)
- Third-party opaque binaries
- Dangerous Android permissions (`REQUEST_INSTALL_PACKAGES`, `MANAGE_EXTERNAL_STORAGE`, `RECEIVE_BOOT_COMPLETED`, `CAMERA`, `RECORD_AUDIO`, Shizuku)
- Weakened WebView settings (`MIXED_CONTENT_ALWAYS_ALLOW`, disabled Safe Browsing, universal `file://` access)
