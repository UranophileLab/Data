# Scanner (`apk_scan.sh`)

A lightweight shell script for inspecting Android APK files and reporting metadata, signature integrity, manifest verification, detected libraries, permissions, and security risk flags.

## Features

- **App Information:** App name, package ID, version name/code, target/min SDK, file SHA-256, and scan duration.
- **Signature & Integrity:** `apksigner` verification status, V1/V2/V3/V4 scheme flags, and certificate details (signature algorithm, subject, validity dates, SHA-256 fingerprint, public key algorithm/size).
- **Android Signing Block Verification:** Parses the ZIP EOCD and `APK Sig Block 42` directly to validate header/footer size matching, 4KB alignment, duplicate block IDs, unexpected gaps before the block, and ID-value pairs (V2, V3, V3.1, Verity Padding, Dependency Info, Source Stamp, custom IDs). Cross-checks results against `apksigner`.
- **Manifest Verification:** Checks `AndroidManifest.xml` presence and decoding, package name format, `versionCode`/`versionName`, SDK bounds (`minSdk <= targetSdk`), `<application>` label, Android 12+ explicit `android:exported` requirements, duplicate permissions, deprecated `android:sharedUserId`, and `META-INF/MANIFEST.MF` status.
- **Libraries Detected:** Identifies frameworks (Kotlin, Jetpack Compose, Media3/ExoPlayer, Flutter, React Native, Unity, Xamarin/.NET MAUI, Cordova, Capacitor), native `.so` libraries by ABI, manifest `<uses-library>` entries, and `META-INF/*.version` packaged libraries.
- **Permissions:** Lists all requested permissions (marking dangerous/high-risk ones with `[DANGEROUS]`) plus custom defined permissions.
- **Security & Risk Flags:**
  - Dangerous permissions
  - Dangerous manifest flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`, `requestLegacyExternalStorage`, `extractNativeLibs`)
  - Dangerous exported intent filters (sensitive actions and unscoped `BROWSABLE` `http`/`https` links; correctly merges split `<data>` tags within an `<intent-filter>`)
  - Offending libraries (debug/inspection tools, hooking/injection libs, packers, legacy/deprecated libs, outdated OkHttp `< 4.9.0`, and common ad/tracking SDKs)

## Requirements

- `bash`
- `python3`
- `openssl`
- Android SDK `build-tools` (`aapt2` or `aapt`, and `apksigner`)
- Java runtime (for `apksigner`)
- `sha256sum` or `shasum` (falls back to `openssl dgst -sha256`)

The script automatically locates `aapt2`/`apksigner` from `PATH`, `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, or `~/Android/Sdk/build-tools/*`, and picks up `java` from `PATH`, `$JAVA_HOME`, or Android Studio's JBR.

## Usage

```bash
chmod +x apk_scan.sh
./apk_scan.sh /path/to/app.apk
```

Run from anywhere via symlink:

```bash
ln -sf /path/to/Data/apk_scan.sh ~/.local/bin/apk_scan
apk_scan ~/Downloads/app.apk
```

## Acknowledgments

The report layout and section terminology were inspired by [Katastima/apkscanner](https://codeberg.org/Katastima/apkscanner). All code in this repository is independently implemented using Bash, `aapt2`/`aapt`, `apksigner`, and `openssl`, and no code or datasets from Katastima are included.

## License

This project is licensed under the GNU General Public License v3.0 — see the [LICENSE](LICENSE) file for details.
