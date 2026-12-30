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

## App Store GitHub Actions Automation

This repository includes a complete GitHub Actions pipeline to run an APK app store using Issues as submissions and `apps/` JSON files as the client API:

1. **Submit an app** using the **Submit App** issue template (`.github/ISSUE_TEMPLATE/submit-app.yml`).
2. **Automatic Scan** (`.github/workflows/scan-app.yml`): Triggered when a submission issue is opened, edited, or reopened. Downloads the APK safely, runs `apk_scan.sh`, and posts a formatted security report comment (adding the `needs-review` label).
3. **Approve & Publish** (`.github/workflows/approve-app.yml`): When a maintainer adds the **`approve`** (or **`approved`**) label, the bot verifies the APK SHA-256 matches the scanned report, extracts the app logo (or uses the provided Logo URL), fetches total downloads from GitHub Releases (if applicable), writes:
   - `apps/<package_id>/metadata.json` (full app metadata)
   - `apps/<package_id>/icon.<ext>` (app logo)
   - `apps/index.json` (store catalog for client apps)
   Then it commits & pushes the changes, comments with the raw client URLs, adds the `published` label, and closes the issue.
4. **Twice-Daily Update & Download Sync** (`.github/workflows/check-updates.yml`): Runs twice a day (`00:00` and `12:00 UTC`, plus manual `workflow_dispatch`) to:
   - Refresh `downloads` counts for all approved GitHub Release apps.
   - Check each app's GitHub repository for a newer release with an `.apk` asset.
   - Automatically download and scan new releases, check signing certificate continuity against the currently published key, and open a review issue with the scan report ready for approval.

### Setup Notes

- In **Settings → Actions → General → Workflow permissions**, select **Read and write permissions** so the bot can commit `apps/` metadata and comment/label issues.
- Client apps can fetch the full store catalog from:
  `https://raw.githubusercontent.com/<owner>/<repo>/<branch>/apps/index.json`
- Labels like `needs-review`, `scan-failed`, `published`, and `app-update` are created automatically by the bot. You only need to create/apply the **`approve`** (or **`approved`**) label when approving an app.

### Sample `apps/index.json`

```json
{
  "schema_version": 1,
  "updated_at": "2026-12-30T12:00:00Z",
  "total_apps": 1,
  "total_downloads": 420,
  "apps": [
    {
      "package_id": "com.example.app",
      "name": "My App",
      "summary": "Short description",
      "category": "Utilities",
      "developer": "Acme",
      "version_name": "1.2.0",
      "version_code": 12,
      "size_human": "8.45 MB",
      "apk_url": "https://github.com/owner/repo/releases/download/v1.2.0/app.apk",
      "icon_url": "https://raw.githubusercontent.com/UranophileLab/Data/master/apps/com.example.app/icon.png",
      "downloads": 420,
      "signature_verified": true,
      "metadata_url": "https://raw.githubusercontent.com/UranophileLab/Data/master/apps/com.example.app/metadata.json"
    }
  ]
}
```

## Acknowledgments

The report layout and section terminology were inspired by [Katastima/apkscanner](https://codeberg.org/Katastima/apkscanner). All code in this repository is independently implemented using Bash, `aapt2`/`aapt`, `apksigner`, and `openssl`, and no code or datasets from Katastima are included.

## License

This project is licensed under the GNU General Public License v3.0 — see the [LICENSE](LICENSE) file for details.
