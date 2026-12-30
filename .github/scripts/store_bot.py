#!/usr/bin/env python3
"""GitHub Actions automation script for the APK App Store.

Subcommands:
  scan           Download & scan an APK submitted via a GitHub Issue and write a report comment.
  approve        Verify a previously scanned APK, extract metadata + icon, fetch downloads, and
                 update apps/<package_id>/metadata.json and apps/index.json.
  check-updates  Refresh download counts for all approved apps and check GitHub Releases for
                 newer versions; scan any new APK and open a review issue with the report.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any

MAX_APK_BYTES = 250 * 1024 * 1024  # 250 MiB
MAX_ICON_BYTES = 5 * 1024 * 1024   # 5 MiB
MAX_COMMENT_CHARS = 60000
MAX_SCAN_DISPLAY_CHARS = 52000

PKG_REGEX = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
GH_RELEASE_RE = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/releases/download/(?P<tag>[^/]+)/(?P<asset>[^/?#]+)"
)
GH_REPO_RE = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/?#]+?)(?:\.git)?(?:/|$)"
)
SCAN_SHA_MARKER_RE = re.compile(r"<!--\s*apk-scan-sha256:\s*([0-9a-fA-F]{64})\s*-->")
SCAN_URL_MARKER_RE = re.compile(r"<!--\s*apk-scan-apk-url:\s*(\S+?)\s*-->")
UPDATE_KEY_MARKER_RE = re.compile(r"<!--\s*app-update-key:\s*([^\s>]+)\s*-->")

FIELD_MAP = {
    "APK Download URL": "apk_url",
    "App Name": "app_name",
    "Logo / Icon URL": "logo_url",
    "Developer / Publisher": "developer",
    "Category": "category",
    "Description": "description",
    "Website / Homepage URL": "website",
    "Source Code URL": "source_url",
    "Screenshot URLs": "screenshots",
}

ABI_KEYWORDS = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "universal")


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_github_output(values: dict[str, Any]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as f:
        for key, value in values.items():
            text = str(value).replace("\r", " ").replace("\n", " ")
            f.write(f"{key}={text}\n")


def load_event() -> dict[str, Any]:
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path or not os.path.isfile(event_path):
        raise RuntimeError("GITHUB_EVENT_PATH is missing or unreadable")
    with open(event_path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate_https_url(url: str, label: str = "URL") -> str:
    cleaned = url.strip()
    if not cleaned:
        return ""
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"{label} contains invalid whitespace or control characters.")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"{label} must be a valid https:// URL (got: {cleaned}).")
    return cleaned


def parse_issue_body(body: str) -> dict[str, Any]:
    """Parse GitHub Issue Form markdown ('### Label\\n\\nvalue') into structured fields."""
    text = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    sections: dict[str, str] = {}
    current_heading: str | None = None
    buffer: list[str] = []

    for line in text.split("\n"):
        if line.startswith("### "):
            if current_heading is not None:
                sections[current_heading] = "\n".join(buffer).strip()
            current_heading = line[4:].strip()
            buffer = []
        elif current_heading is not None:
            buffer.append(line)

    if current_heading is not None:
        sections[current_heading] = "\n".join(buffer).strip()

    parsed: dict[str, Any] = {v: "" for v in FIELD_MAP.values()}
    for heading, key in FIELD_MAP.items():
        val = sections.get(heading, "").strip()
        if val == "_No response_":
            val = ""
        parsed[key] = val

    # Clean screenshots into a list of valid HTTPS URLs.
    raw_shots = parsed.get("screenshots", "")
    shots: list[str] = []
    for line in raw_shots.splitlines():
        s = line.strip().lstrip("-* ").strip()
        if not s:
            continue
        if s.startswith("https://") and not any(ch.isspace() for ch in s):
            shots.append(s)
    parsed["screenshots"] = shots

    return parsed


def format_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def download_file(url: str, dest: pathlib.Path, max_bytes: int, timeout_s: int = 180) -> None:
    validate_https_url(url, "Download URL")
    curl_bin = shutil.which("curl")
    if not curl_bin:
        raise RuntimeError("curl is required to download files.")
    cmd = [
        curl_bin,
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--proto", "=https",
        "--proto-redir", "=https",
        "--max-redirs", "5",
        "--max-time", str(timeout_s),
        "--max-filesize", str(max_bytes),
        "--user-agent", "UranophileLab-AppStoreBot/1.0",
        "--output", str(dest),
        url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 15)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip() or f"curl exited with code {res.returncode}"
        raise RuntimeError(f"Failed to download {url}: {detail}")
    if not dest.is_file() or dest.stat().st_size == 0:
        raise RuntimeError(f"Downloaded file is empty: {url}")
    if dest.stat().st_size > max_bytes:
        raise RuntimeError(f"Downloaded file exceeds limit of {format_size(max_bytes)}.")


def validate_apk_archive(apk_path: pathlib.Path) -> None:
    if not zipfile.is_zipfile(apk_path):
        raise ValueError("Downloaded file is not a valid APK/ZIP archive. Ensure the URL is a direct .apk link.")
    with zipfile.ZipFile(apk_path, "r") as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise ValueError("Archive does not contain AndroidManifest.xml. Not a valid Android APK.")


def find_aapt() -> str | None:
    for tool in ("aapt2", "aapt"):
        found = shutil.which(tool)
        if found:
            return found
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        root = os.environ.get(env_var)
        if not root:
            continue
        bt_dir = pathlib.Path(root) / "build-tools"
        if not bt_dir.is_dir():
            continue
        for tool in ("aapt2", "aapt"):
            candidates = sorted(
                (p / tool for p in bt_dir.iterdir() if (p / tool).is_file()),
                key=lambda p: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", p.parent.name)],
            )
            if candidates:
                return str(candidates[-1])
    return None


def run_apk_scan(repo_root: pathlib.Path, apk_path: pathlib.Path) -> tuple[int, str]:
    scanner = repo_root / "apk_scan.sh"
    if not scanner.is_file():
        raise RuntimeError(f"Scanner script not found: {scanner}")
    res = subprocess.run(
        ["bash", str(scanner), str(apk_path)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    output = (res.stdout or "")
    if res.stderr:
        output = f"{output}\n{res.stderr}".strip()
    return res.returncode, output.strip()


def parse_scan_report(report: str) -> dict[str, Any]:
    """Extract structured metadata fields from apk_scan.sh output."""
    def grab(pattern: str, default: str = "Unknown") -> str:
        m = re.search(pattern, report, re.M)
        return m.group(1).strip() if m else default

    version_name = "Unknown"
    version_code = "0"
    m_ver = re.search(r"^Version:\s*(.+?)\s+\(Code:\s*(\d+)\)\s*$", report, re.M)
    if m_ver:
        version_name = m_ver.group(1).strip()
        version_code = m_ver.group(2).strip()

    min_sdk = "Unknown"
    target_sdk = "Unknown"
    m_sdk = re.search(r"^Target SDK:\s*(\S+)\s*\|\s*Min SDK:\s*(\S+)\s*$", report, re.M)
    if m_sdk:
        target_sdk = m_sdk.group(1).strip()
        min_sdk = m_sdk.group(2).strip()

    # Schemes
    schemes: dict[str, bool] = {}
    m_sch = re.search(
        r"V1 Scheme:\s*(✅|❌).*?V2 Scheme:\s*(✅|❌).*?V3 Scheme:\s*(✅|❌).*?V3\.1 Scheme:\s*(✅|❌).*?V4 Scheme:\s*(✅|❌)",
        report,
    )
    if m_sch:
        schemes = {
            "v1": m_sch.group(1) == "✅",
            "v2": m_sch.group(2) == "✅",
            "v3": m_sch.group(3) == "✅",
            "v3_1": m_sch.group(4) == "✅",
            "v4": m_sch.group(5) == "✅",
        }

    # Certificate #1 details
    cert_sha256 = ""
    cert_subject = ""
    cert_issuer = ""
    cert_not_after = ""
    m_cert = re.search(r"^Certificate #1\n(.*?)(?=^Certificate #|^📚 Libraries Detected|\Z)", report, re.M | re.S)
    if m_cert:
        cblock = m_cert.group(1)
        m_csha = re.search(r"^SHA-256:\s*([0-9a-fA-F]+)\s*$", cblock, re.M)
        if m_csha:
            cert_sha256 = m_csha.group(1).lower()
        m_subj = re.search(r"^Subject:\n(.+)$", cblock, re.M)
        if m_subj:
            cert_subject = m_subj.group(1).strip()
        m_iss = re.search(r"^Issuer:\n(.+)$", cblock, re.M)
        if m_iss:
            cert_issuer = m_iss.group(1).strip()
        m_na = re.search(r"^Not After:\s*(.+)$", cblock, re.M)
        if m_na:
            cert_not_after = m_na.group(1).strip()

    # Requested permissions
    permissions: list[str] = []
    m_perms = re.search(r"^Requested Permissions \(\d+\):\n((?:\s+-\s+.+\n?)*)", report, re.M)
    if m_perms:
        for line in m_perms.group(1).splitlines():
            p = re.sub(r"^\s*-\s+", "", line).replace(" [DANGEROUS]", "").strip()
            if p:
                permissions.append(p)

    def grab_count_and_list(label: str) -> tuple[int, str]:
        m = re.search(rf"^{re.escape(label)} \((\d+)\):\s*(.+)$", report, re.M)
        if not m:
            return 0, ""
        cnt = int(m.group(1))
        val = m.group(2).strip()
        return cnt, ("" if val == "None detected" else val)

    danger_perm_cnt, danger_perm_raw = grab_count_and_list("Dangerous Permissions")
    danger_flag_cnt, danger_flag_raw = grab_count_and_list("Dangerous Flags")
    danger_filter_cnt, danger_filter_raw = grab_count_and_list("Dangerous Intent Filters")
    offending_cnt, offending_raw = grab_count_and_list("Offending Libraries")
    fw_cnt, fw_raw = grab_count_and_list("Frameworks")

    # Manifest verification status line
    manifest_status = "Unknown"
    m_man = re.search(r"^Manifest Verification\nStatus:\s*(.+)$", report, re.M)
    if m_man:
        manifest_status = m_man.group(1).strip()

    # ABIs
    abis: list[str] = []
    m_abi = re.search(r"^Native Libraries \(\d+ unique across ([^)]+)\):", report, re.M)
    if m_abi:
        abis = [a.strip() for a in m_abi.group(1).split(",") if a.strip()]

    return {
        "app_name": grab(r"^App Name:\s*(.+)$"),
        "package_id": grab(r"^App ID \(Package\):\s*(.+)$"),
        "version_name": version_name,
        "version_code": int(version_code) if version_code.isdigit() else 0,
        "min_sdk": int(min_sdk) if min_sdk.isdigit() else None,
        "target_sdk": int(target_sdk) if target_sdk.isdigit() else None,
        "sha256": grab(r"^File SHA-256:\s*([0-9a-fA-F]{64})$", "").lower(),
        "scan_duration_ms": grab(r"^Scan Duration:\s*(\d+)\s*ms$", "0"),
        "signature_verified": grab(r"^Verified by apksigner:\s*(.+)$") == "Verified",
        "num_certificates": int(grab(r"^Number of certificates:\s*(\d+)$", "0")),
        "signing_schemes": schemes,
        "cert_sha256": cert_sha256,
        "cert_subject": cert_subject,
        "cert_issuer": cert_issuer,
        "cert_not_after": cert_not_after,
        "manifest_status": manifest_status,
        "permissions": permissions,
        "dangerous_permissions": [p.strip() for p in danger_perm_raw.split(",") if p.strip()] if danger_perm_cnt else [],
        "dangerous_permissions_count": danger_perm_cnt,
        "dangerous_flags": [p.strip() for p in danger_flag_raw.split(",") if p.strip()] if danger_flag_cnt else [],
        "dangerous_flags_count": danger_flag_cnt,
        "dangerous_intent_filters": [p.strip() for p in danger_filter_raw.split(",") if p.strip()] if danger_filter_cnt else [],
        "dangerous_intent_filters_count": danger_filter_cnt,
        "offending_libraries": [p.strip() for p in offending_raw.split(",") if p.strip()] if offending_cnt else [],
        "offending_libraries_count": offending_cnt,
        "frameworks": [p.strip() for p in fw_raw.split(",") if p.strip()] if fw_cnt else [],
        "abis": abis,
    }


def detect_image_ext(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    return None


def extract_icon_from_apk(apk_path: pathlib.Path, dest_dir: pathlib.Path) -> pathlib.Path | None:
    """Extract the highest-density raster launcher icon from an APK."""
    candidates: list[tuple[int, str]] = []
    aapt = find_aapt()
    if aapt:
        res = subprocess.run([aapt, "dump", "badging", str(apk_path)], capture_output=True, text=True, timeout=60)
        badging = res.stdout or ""
        for m in re.finditer(r"^application-icon-(\d+):'([^']+)'", badging, re.M):
            dpi = int(m.group(1))
            path = m.group(2).strip()
            if path.lower().endswith((".png", ".webp", ".jpg", ".jpeg")):
                candidates.append((dpi, path))
        m_app = re.search(r"^application:.*?icon='([^']+)'", badging, re.M)
        if m_app and m_app.group(1).lower().endswith((".png", ".webp", ".jpg", ".jpeg")):
            candidates.append((0, m_app.group(1).strip()))

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = set(zf.namelist())
        if not any(p in names for _, p in candidates):
            # Fallback heuristic for standard launcher icon paths.
            density_rank = {
                "xxxhdpi": 640,
                "xxhdpi": 480,
                "xhdpi": 320,
                "hdpi": 240,
                "mdpi": 160,
                "ldpi": 120,
            }
            for name in names:
                low = name.lower()
                if low.startswith("res/mipmap") and "ic_launcher" in low and low.endswith((".png", ".webp", ".jpg", ".jpeg")):
                    if "round" in low:
                        score = 1
                    else:
                        score = 10
                    for dname, dpi in density_rank.items():
                        if dname in low:
                            score += dpi
                            break
                    candidates.append((score, name))

        candidates.sort(key=lambda item: item[0], reverse=True)
        for _, res_path in candidates:
            if res_path not in names:
                continue
            data = zf.read(res_path)
            if not data or len(data) > MAX_ICON_BYTES:
                continue
            ext = detect_image_ext(data)
            if not ext:
                continue
            out = dest_dir / f"icon{ext}"
            out.write_bytes(data)
            return out
    return None


def github_api_request(url: str, method: str = "GET", payload: dict[str, Any] | None = None, token: str | None = None) -> Any:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "UranophileLab-AppStoreBot/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else None


def parse_github_release_url(url: str) -> tuple[str, str, str, str] | None:
    m = GH_RELEASE_RE.match(url.strip())
    if not m:
        return None
    owner = m.group("owner")
    repo = m.group("repo")
    tag = urllib.parse.unquote(m.group("tag"))
    asset = urllib.parse.unquote(m.group("asset"))
    return owner, repo, tag, asset


def parse_github_repo(metadata: dict[str, Any]) -> tuple[str, str] | None:
    gh = parse_github_release_url(metadata.get("apk_url", ""))
    if gh:
        return gh[0], gh[1]
    src = metadata.get("source_url", "")
    m = GH_REPO_RE.match(src.strip())
    if m:
        return m.group("owner"), m.group("repo")
    return None


def fetch_github_release_downloads(apk_url: str, token: str | None) -> int | None:
    info = parse_github_release_url(apk_url)
    if not info:
        return None
    owner, repo, tag, asset_name = info
    tag_enc = urllib.parse.quote(tag, safe="")
    api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag_enc}"
    try:
        release = github_api_request(api_url, token=token)
    except Exception as exc:
        print(f"Warning: could not fetch downloads from {api_url}: {exc}", file=sys.stderr)
        return None
    if not isinstance(release, dict):
        return None
    for asset in release.get("assets") or []:
        if asset.get("name") == asset_name or asset.get("browser_download_url") == apk_url:
            return int(asset.get("download_count", 0))
    return None


def fetch_latest_github_release(owner: str, repo: str, token: str | None) -> dict[str, Any] | None:
    api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
    try:
        data = github_api_request(api_url, token=token)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        print(f"Warning: HTTP {exc.code} fetching latest release for {owner}/{repo}", file=sys.stderr)
        return None
    except Exception as exc:
        print(f"Warning: could not fetch latest release for {owner}/{repo}: {exc}", file=sys.stderr)
        return None
    return data if isinstance(data, dict) else None


def select_apk_asset(assets: list[dict[str, Any]], previous_apk_url: str) -> dict[str, Any] | None:
    apk_assets = [
        a for a in assets
        if isinstance(a, dict)
        and str(a.get("name", "")).lower().endswith(".apk")
        and str(a.get("browser_download_url", "")).startswith("https://")
    ]
    if not apk_assets:
        return None
    if len(apk_assets) == 1:
        return apk_assets[0]

    prev_name = urllib.parse.unquote(urllib.parse.urlparse(previous_apk_url).path.rsplit("/", 1)[-1]).lower()
    # Exact filename match (e.g. app-release.apk)
    for asset in apk_assets:
        if asset["name"].lower() == prev_name:
            return asset

    # Match ABI keyword from previous APK filename
    for abi in ABI_KEYWORDS:
        if abi in prev_name:
            for asset in apk_assets:
                if abi in asset["name"].lower():
                    return asset

    # Score remaining APK assets (prefer universal/release, avoid debug/test)
    def score(asset: dict[str, Any]) -> tuple[int, int]:
        low = asset["name"].lower()
        s = 0
        if "debug" in low or "androidtest" in low or "unaligned" in low:
            s -= 100
        if "universal" in low:
            s += 20
        elif "release" in low:
            s += 10
        if not any(abi in low for abi in ABI_KEYWORDS[:-1]):
            s += 5
        return (s, int(asset.get("size", 0)))

    apk_assets.sort(key=score, reverse=True)
    return apk_assets[0]


def format_scan_comment(
    parsed_issue: dict[str, Any],
    scan_info: dict[str, Any],
    raw_report: str,
    file_size: int,
    scan_exit: int,
    previous_cert_sha256: str | None = None,
) -> str:
    sig_badge = "✅ Verified" if scan_info["signature_verified"] else "❌ Not Verified"
    display_name = parsed_issue.get("app_name") or scan_info["app_name"]

    if scan_exit != 0:
        header = "⚠️ **APK Scan completed with a non-zero exit code.** Please inspect the output carefully before approving."
    elif not scan_info["signature_verified"]:
        header = "🚨 **APK Scan Complete — Signature NOT Verified!** Do not approve unless you know why."
    elif scan_info["offending_libraries_count"] > 0 or scan_info["dangerous_flags_count"] > 0:
        header = "⚠️ **APK Scan Complete — Review Risk Flags Carefully**"
    else:
        header = "✅ **APK Scan Complete — Ready for Review**"

    cert_line = ""
    if previous_cert_sha256:
        if scan_info["cert_sha256"] and scan_info["cert_sha256"].lower() == previous_cert_sha256.lower():
            cert_line = f"| **Certificate Match** | ✅ Matches previously published key (`{scan_info['cert_sha256'][:16]}…`) |\n"
        else:
            cert_line = (
                f"| **Certificate Match** | 🚨 **MISMATCH!** Old: `{previous_cert_sha256[:16]}…` → "
                f"New: `{scan_info['cert_sha256'][:16] or 'none'}…` |\n"
            )

    schemes = scan_info.get("signing_schemes") or {}
    scheme_str = " ".join(
        f"{k.upper().replace('_', '.')}:{'✅' if v else '❌'}"
        for k, v in schemes.items()
    ) or "Unknown"

    truncated_report = raw_report
    if len(truncated_report) > MAX_SCAN_DISPLAY_CHARS:
        truncated_report = truncated_report[:MAX_SCAN_DISPLAY_CHARS] + "\n\n... [report truncated due to GitHub comment limit] ..."

    comment = (
        f"<!-- apk-scan-sha256: {scan_info['sha256']} -->\n"
        f"<!-- apk-scan-apk-url: {parsed_issue['apk_url']} -->\n"
        f"## 🔍 Automated APK Scan Report\n\n"
        f"{header}\n\n"
        f"| Field | Value |\n"
        f"| :--- | :--- |\n"
        f"| **App Name** | `{display_name}` |\n"
        f"| **Package ID** | `{scan_info['package_id']}` |\n"
        f"| **Version** | `{scan_info['version_name']}` (Code: `{scan_info['version_code']}`) |\n"
        f"| **SDK** | Min `{scan_info['min_sdk']}` / Target `{scan_info['target_sdk']}` |\n"
        f"| **File Size** | `{format_size(file_size)}` |\n"
        f"| **SHA-256** | `{scan_info['sha256']}` |\n"
        f"| **Signature** | {sig_badge} ({scheme_str}) |\n"
        f"{cert_line}"
        f"| **Manifest** | `{scan_info['manifest_status']}` |\n"
        f"| **Dangerous Permissions** | `{scan_info['dangerous_permissions_count']}` |\n"
        f"| **Dangerous Flags** | `{scan_info['dangerous_flags_count']}` |\n"
        f"| **Dangerous Intent Filters** | `{scan_info['dangerous_intent_filters_count']}` |\n"
        f"| **Offending Libraries** | `{scan_info['offending_libraries_count']}` |\n\n"
        f"<details>\n"
        f"<summary>📄 Full Scan Report (<code>apk_scan.sh</code>)</summary>\n\n"
        f"```text\n{truncated_report}\n```\n\n"
        f"</details>\n\n"
        f"> **Next step:** Maintainers can add the **`approve`** (or **`approved`**) label to publish this app's metadata, logo, and catalog entry.\n"
    )
    return comment[:MAX_COMMENT_CHARS]


def find_latest_scan_markers(repo: str, issue_number: int, token: str | None) -> tuple[str | None, str | None]:
    """Return (sha256, apk_url) from the most recent bot scan comment on an issue."""
    if not token:
        return None, None
    page = 1
    latest: tuple[str | None, str | None] = (None, None)
    while page <= 5:
        api_url = f"https://api.github.com/repos/{repo}/issues/{issue_number}/comments?per_page=100&page={page}"
        comments = github_api_request(api_url, token=token)
        if not isinstance(comments, list) or not comments:
            break
        for c in comments:
            body = c.get("body") or ""
            m_sha = SCAN_SHA_MARKER_RE.search(body)
            m_url = SCAN_URL_MARKER_RE.search(body)
            if m_sha and m_url:
                latest = (m_sha.group(1).lower(), m_url.group(1).strip())
        if len(comments) < 100:
            break
        page += 1
    return latest


def rebuild_catalog(repo_root: pathlib.Path, repo_slug: str, branch: str) -> dict[str, Any]:
    apps_dir = repo_root / "apps"
    apps_dir.mkdir(parents=True, exist_ok=True)
    raw_base = f"https://raw.githubusercontent.com/{repo_slug}/{branch}" if repo_slug else ""

    entries: list[dict[str, Any]] = []
    for meta_file in sorted(apps_dir.glob("*/metadata.json")):
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Warning: skipping unreadable metadata {meta_file}: {exc}", file=sys.stderr)
            continue
        pkg = meta.get("package_id")
        if not pkg:
            continue
        desc = (meta.get("description") or "").strip()
        summary = desc.splitlines()[0][:160] if desc else ""
        icon_path = meta.get("icon_path", "")
        icon_url = meta.get("icon_url") or (f"{raw_base}/{icon_path}" if (raw_base and icon_path) else "")
        entries.append(
            {
                "package_id": pkg,
                "name": meta.get("name", pkg),
                "summary": summary,
                "category": meta.get("category", "Other"),
                "developer": meta.get("developer", "Unknown"),
                "version_name": meta.get("version_name", "Unknown"),
                "version_code": meta.get("version_code", 0),
                "min_sdk": meta.get("min_sdk"),
                "target_sdk": meta.get("target_sdk"),
                "size_bytes": meta.get("size_bytes", 0),
                "size_human": meta.get("size_human", "0 B"),
                "sha256": meta.get("sha256", ""),
                "apk_url": meta.get("apk_url", ""),
                "icon": icon_path,
                "icon_url": icon_url,
                "downloads": int(meta.get("downloads", 0)),
                "signature_verified": bool(meta.get("signature_verified", False)),
                "release_tag": meta.get("release_tag", ""),
                "metadata_url": f"{raw_base}/apps/{pkg}/metadata.json" if raw_base else f"apps/{pkg}/metadata.json",
                "created_at": meta.get("created_at", ""),
                "updated_at": meta.get("updated_at", ""),
            }
        )

    entries.sort(key=lambda item: (item["name"] or "").lower())
    catalog = {
        "schema_version": 1,
        "updated_at": utc_now_iso(),
        "total_apps": len(entries),
        "total_downloads": sum(e["downloads"] for e in entries),
        "apps": entries,
    }
    index_path = apps_dir / "index.json"
    index_path.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return catalog


def cmd_scan(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    comment_out = pathlib.Path(args.comment_out)
    event = load_event()
    issue = event.get("issue") or {}
    issue_body = issue.get("body") or ""
    parsed = parse_issue_body(issue_body)

    if not parsed["apk_url"]:
        comment_out.write_text(
            "## ❌ App Scan Failed\n\n"
            "Could not find an **APK Download URL** in this issue. "
            "Please use the **Submit App** issue template and provide a direct HTTPS `.apk` link.\n",
            encoding="utf-8",
        )
        write_github_output({"status": "failed"})
        return 0

    try:
        validate_https_url(parsed["apk_url"], "APK Download URL")
        with tempfile.TemporaryDirectory() as tmp:
            apk_path = pathlib.Path(tmp) / "app.apk"
            download_file(parsed["apk_url"], apk_path, MAX_APK_BYTES)
            validate_apk_archive(apk_path)
            file_size = apk_path.stat().st_size
            actual_sha256 = sha256_file(apk_path)
            scan_exit, raw_report = run_apk_scan(repo_root, apk_path)
            scan_info = parse_scan_report(raw_report)
            if not scan_info["sha256"]:
                scan_info["sha256"] = actual_sha256

            # Check if this package is already published so we can verify certificate continuity.
            prev_cert: str | None = None
            pkg_id = scan_info["package_id"]
            if PKG_REGEX.match(pkg_id):
                existing_meta = repo_root / "apps" / pkg_id / "metadata.json"
                if existing_meta.is_file():
                    try:
                        prev_cert = json.loads(existing_meta.read_text(encoding="utf-8")).get("cert_sha256")
                    except Exception:
                        prev_cert = None

            comment = format_scan_comment(parsed, scan_info, raw_report, file_size, scan_exit, previous_cert_sha256=prev_cert)
            comment_out.write_text(comment, encoding="utf-8")
            write_github_output(
                {
                    "status": "ok",
                    "package_id": scan_info["package_id"],
                    "sha256": scan_info["sha256"],
                    "signature_verified": str(scan_info["signature_verified"]).lower(),
                }
            )
            return 0
    except Exception as exc:
        comment_out.write_text(
            "## ❌ App Scan Failed\n\n"
            f"The bot could not download or scan the submitted APK:\n\n"
            f"```text\n{exc}\n```\n\n"
            "Please fix the issue (e.g., verify the link is a direct HTTPS `.apk` URL) and reopen or edit this issue to trigger a rescan.\n",
            encoding="utf-8",
        )
        write_github_output({"status": "failed"})
        return 0


def cmd_approve(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    comment_out = pathlib.Path(args.comment_out)
    event = load_event()
    issue = event.get("issue") or {}
    issue_number = int(issue.get("number", 0))
    issue_author = (issue.get("user") or {}).get("login", "unknown")
    approver = (event.get("sender") or {}).get("login", "maintainer")
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "")
    branch = os.environ.get("GITHUB_REF_NAME") or "master"
    token = os.environ.get("GITHUB_TOKEN")

    parsed = parse_issue_body(issue.get("body") or "")
    if not parsed["apk_url"]:
        comment_out.write_text(
            "## ❌ Approval Failed\n\nCould not find an **APK Download URL** in this issue.\n",
            encoding="utf-8",
        )
        write_github_output({"status": "failed", "changed": "false"})
        return 1

    try:
        validate_https_url(parsed["apk_url"], "APK Download URL")

        # Require a matching prior scan comment to prevent bait-and-switch APK swaps after review.
        scanned_sha, scanned_url = find_latest_scan_markers(repo_slug, issue_number, token) if repo_slug else (None, None)
        if not scanned_sha or not scanned_url:
            raise RuntimeError(
                "No completed scan report was found on this issue. Please wait for the scan bot to finish "
                "(or edit/reopen the issue to trigger a scan) before approving."
            )
        if scanned_url != parsed["apk_url"]:
            raise RuntimeError(
                "The APK URL in the issue changed since the last scan. Please trigger a fresh scan before approving."
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            apk_path = tmp_dir / "app.apk"
            download_file(parsed["apk_url"], apk_path, MAX_APK_BYTES)
            validate_apk_archive(apk_path)

            file_size = apk_path.stat().st_size
            actual_sha256 = sha256_file(apk_path)
            if actual_sha256 != scanned_sha:
                raise RuntimeError(
                    f"APK SHA-256 mismatch! Scanned: {scanned_sha}, current download: {actual_sha256}. "
                    "The hosted file changed after scanning — approval aborted for safety."
                )

            _, raw_report = run_apk_scan(repo_root, apk_path)
            scan_info = parse_scan_report(raw_report)
            package_id = scan_info["package_id"]
            if not PKG_REGEX.match(package_id):
                raise ValueError(f"Invalid package ID extracted from APK: {package_id!r}")

            apps_root = (repo_root / "apps").resolve()
            app_dir = (apps_root / package_id).resolve()
            if apps_root not in app_dir.parents:
                raise ValueError(f"Refusing to write outside apps/: {app_dir}")
            app_dir.mkdir(parents=True, exist_ok=True)

            # Preserve created_at and fallback downloads if updating an existing app.
            existing: dict[str, Any] = {}
            meta_path = app_dir / "metadata.json"
            if meta_path.is_file():
                try:
                    existing = json.loads(meta_path.read_text(encoding="utf-8"))
                except Exception:
                    existing = {}

            # Handle logo/icon: user-provided URL first, else auto-extract from APK.
            icon_rel_path = ""
            icon_url_override = ""
            # Remove any stale icon.* files before saving new one.
            saved_icon: pathlib.Path | None = None
            if parsed["logo_url"]:
                try:
                    validate_https_url(parsed["logo_url"], "Logo / Icon URL")
                    dl_icon = tmp_dir / "logo_download"
                    download_file(parsed["logo_url"], dl_icon, MAX_ICON_BYTES, timeout_s=60)
                    ext = detect_image_ext(dl_icon.read_bytes())
                    if not ext:
                        raise ValueError("Logo URL did not return a PNG, JPEG, or WebP image.")
                    saved_icon = tmp_dir / f"icon{ext}"
                    shutil.copy2(dl_icon, saved_icon)
                except Exception as exc:
                    print(f"Warning: could not download logo_url ({exc}); falling back to APK icon.", file=sys.stderr)
                    icon_url_override = parsed["logo_url"]

            if saved_icon is None:
                saved_icon = extract_icon_from_apk(apk_path, tmp_dir)

            raw_base = f"https://raw.githubusercontent.com/{repo_slug}/{branch}" if repo_slug else ""
            if saved_icon is not None:
                for old_icon in app_dir.glob("icon.*"):
                    old_icon.unlink(missing_ok=True)
                target_icon = app_dir / saved_icon.name
                shutil.copy2(saved_icon, target_icon)
                icon_rel_path = f"apps/{package_id}/{saved_icon.name}"
                icon_url = f"{raw_base}/{icon_rel_path}" if raw_base else icon_rel_path
            else:
                icon_rel_path = existing.get("icon_path", "")
                icon_url = icon_url_override or existing.get("icon_url", "")

            gh_info = parse_github_release_url(parsed["apk_url"])
            release_tag = gh_info[2] if gh_info else ""
            downloads = fetch_github_release_downloads(parsed["apk_url"], token)
            if downloads is None:
                downloads = int(existing.get("downloads", 0))

            now_iso = utc_now_iso()
            app_name = parsed["app_name"] or scan_info["app_name"] or package_id
            developer = parsed["developer"] or issue_author
            metadata: dict[str, Any] = {
                "schema_version": 1,
                "name": app_name,
                "package_id": package_id,
                "version_name": scan_info["version_name"],
                "version_code": scan_info["version_code"],
                "release_tag": release_tag,
                "min_sdk": scan_info["min_sdk"],
                "target_sdk": scan_info["target_sdk"],
                "category": parsed["category"] or "Other",
                "developer": developer,
                "description": parsed["description"],
                "website": parsed["website"],
                "source_url": parsed["source_url"],
                "screenshots": parsed["screenshots"],
                "apk_url": parsed["apk_url"],
                "size_bytes": file_size,
                "size_human": format_size(file_size),
                "sha256": actual_sha256,
                "icon_path": icon_rel_path,
                "icon_url": icon_url,
                "downloads": downloads,
                "downloads_updated_at": now_iso,
                "signature_verified": scan_info["signature_verified"],
                "signing_schemes": scan_info["signing_schemes"],
                "cert_sha256": scan_info["cert_sha256"],
                "cert_subject": scan_info["cert_subject"],
                "cert_issuer": scan_info["cert_issuer"],
                "cert_not_after": scan_info["cert_not_after"],
                "manifest_status": scan_info["manifest_status"],
                "frameworks": scan_info["frameworks"],
                "abis": scan_info["abis"],
                "permissions": scan_info["permissions"],
                "dangerous_permissions": scan_info["dangerous_permissions"],
                "submitted_by": issue_author,
                "approved_by": approver,
                "issue_number": issue_number,
                "created_at": existing.get("created_at", now_iso),
                "updated_at": now_iso,
            }

            meta_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            rebuild_catalog(repo_root, repo_slug, branch)

            meta_raw_url = f"{raw_base}/apps/{package_id}/metadata.json" if raw_base else f"apps/{package_id}/metadata.json"
            index_raw_url = f"{raw_base}/apps/index.json" if raw_base else "apps/index.json"
            icon_preview = f"\n![{app_name} logo]({icon_url})\n" if icon_url else ""

            comment_out.write_text(
                f"## 🎉 App Approved & Published!\n"
                f"{icon_preview}\n"
                f"| Field | Value |\n"
                f"| :--- | :--- |\n"
                f"| **App Name** | `{app_name}` |\n"
                f"| **Package ID** | `{package_id}` |\n"
                f"| **Version** | `{scan_info['version_name']}` (Code: `{scan_info['version_code']}`) |\n"
                f"| **Developer** | `{developer}` |\n"
                f"| **Category** | `{metadata['category']}` |\n"
                f"| **Total Downloads** | `{downloads}` |\n"
                f"| **File Size** | `{format_size(file_size)}` |\n"
                f"| **SHA-256** | `{actual_sha256}` |\n"
                f"| **Approved By** | @{approver} |\n\n"
                f"### Client API URLs\n"
                f"- **App Metadata:** `{meta_raw_url}`\n"
                f"- **Store Catalog:** `{index_raw_url}`\n",
                encoding="utf-8",
            )
            write_github_output(
                {
                    "status": "ok",
                    "changed": "true",
                    "package_id": package_id,
                    "app_name": app_name,
                    "version_name": scan_info["version_name"],
                }
            )
            return 0
    except Exception as exc:
        comment_out.write_text(
            f"## ❌ Approval Failed\n\n```text\n{exc}\n```\n",
            encoding="utf-8",
        )
        write_github_output({"status": "failed", "changed": "false"})
        return 1


def load_existing_update_keys(repo_slug: str, token: str | None) -> set[str]:
    """Fetch existing app-update issue markers (open and closed) to avoid duplicate issues."""
    keys: set[str] = set()
    if not repo_slug or not token:
        return keys
    page = 1
    while page <= 5:
        api_url = (
            f"https://api.github.com/repos/{repo_slug}/issues"
            f"?state=all&labels=app-update&per_page=100&page={page}"
        )
        try:
            issues = github_api_request(api_url, token=token)
        except Exception as exc:
            print(f"Warning: could not fetch existing app-update issues: {exc}", file=sys.stderr)
            break
        if not isinstance(issues, list) or not issues:
            break
        for iss in issues:
            body = iss.get("body") or ""
            m = UPDATE_KEY_MARKER_RE.search(body)
            if m:
                keys.add(m.group(1).strip())
        if len(issues) < 100:
            break
        page += 1
    return keys


def ensure_label_exists(repo_slug: str, name: str, color: str, description: str, token: str) -> None:
    url = f"https://api.github.com/repos/{repo_slug}/labels/{urllib.parse.quote(name, safe='')}"
    try:
        github_api_request(url, token=token)
        return
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            return
    try:
        github_api_request(
            f"https://api.github.com/repos/{repo_slug}/labels",
            method="POST",
            payload={"name": name, "color": color, "description": description},
            token=token,
        )
    except Exception as exc:
        print(f"Warning: could not create label '{name}': {exc}", file=sys.stderr)


def build_update_issue_body(meta: dict[str, Any], new_apk_url: str, release_tag: str, update_key: str) -> str:
    shots = "\n".join(meta.get("screenshots") or []) or "_No response_"
    return (
        f"<!-- app-update-key: {update_key} -->\n"
        f"### APK Download URL\n\n{new_apk_url}\n\n"
        f"### App Name\n\n{meta.get('name') or '_No response_'}\n\n"
        f"### Logo / Icon URL\n\n_No response_\n\n"
        f"### Developer / Publisher\n\n{meta.get('developer') or '_No response_'}\n\n"
        f"### Category\n\n{meta.get('category') or 'Other'}\n\n"
        f"### Description\n\n{meta.get('description') or '_No response_'}\n\n"
        f"### Website / Homepage URL\n\n{meta.get('website') or '_No response_'}\n\n"
        f"### Source Code URL\n\n{meta.get('source_url') or '_No response_'}\n\n"
        f"### Screenshot URLs\n\n{shots}\n\n"
        f"---\n"
        f"_Automatically opened by the scheduled release checker for **{meta.get('package_id')}** "
        f"(current: `{meta.get('version_name')}` → new release tag: `{release_tag}`)._\n"
    )


def cmd_check_updates(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "")
    branch = os.environ.get("GITHUB_REF_NAME") or "master"
    token = os.environ.get("GITHUB_TOKEN")
    apps_dir = repo_root / "apps"

    if not apps_dir.is_dir():
        print("No apps/ directory yet — nothing to check.")
        write_github_output({"changed": "false", "updates_found": "0"})
        return 0

    existing_keys = load_existing_update_keys(repo_slug, token)
    changed = False
    updates_found = 0
    now_iso = utc_now_iso()

    for meta_path in sorted(apps_dir.glob("*/metadata.json")):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Warning: skipping unreadable {meta_path}: {exc}", file=sys.stderr)
            continue

        pkg = meta.get("package_id", "")
        if not PKG_REGEX.match(pkg):
            continue

        # 1. Refresh total download count for current APK URL.
        current_apk_url = meta.get("apk_url", "")
        new_downloads = fetch_github_release_downloads(current_apk_url, token)
        if new_downloads is not None and new_downloads != int(meta.get("downloads", 0)):
            meta["downloads"] = new_downloads
            meta["downloads_updated_at"] = now_iso
            meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            changed = True
            print(f"Updated downloads for {pkg}: {new_downloads}")

        # 2. Check GitHub Releases for a newer version.
        repo_pair = parse_github_repo(meta)
        if not repo_pair:
            continue
        owner, repo = repo_pair
        latest = fetch_latest_github_release(owner, repo, token)
        if not latest or latest.get("draft") or latest.get("prerelease"):
            continue

        release_tag = str(latest.get("tag_name", "")).strip()
        if not release_tag:
            continue

        # Already published this exact release tag.
        if meta.get("release_tag") and meta["release_tag"] == release_tag:
            continue

        asset = select_apk_asset(latest.get("assets") or [], current_apk_url)
        if not asset:
            continue

        new_apk_url = str(asset["browser_download_url"]).strip()
        if new_apk_url == current_apk_url:
            continue

        update_key = f"{pkg}@{release_tag}"
        if update_key in existing_keys:
            print(f"Update issue already exists for {update_key}; skipping.")
            continue

        print(f"New release found for {pkg}: {release_tag} ({new_apk_url})")
        if not repo_slug or not token:
            print("Warning: GITHUB_REPOSITORY or GITHUB_TOKEN missing; cannot open issue.")
            continue

        try:
            with tempfile.TemporaryDirectory() as tmp:
                apk_path = pathlib.Path(tmp) / "app.apk"
                download_file(new_apk_url, apk_path, MAX_APK_BYTES)
                validate_apk_archive(apk_path)
                file_size = apk_path.stat().st_size
                actual_sha256 = sha256_file(apk_path)
                scan_exit, raw_report = run_apk_scan(repo_root, apk_path)
                scan_info = parse_scan_report(raw_report)
                if not scan_info["sha256"]:
                    scan_info["sha256"] = actual_sha256

                # Skip if version code is not newer (prevents false alerts from renamed tags).
                cur_vc = int(meta.get("version_code", 0) or 0)
                new_vc = int(scan_info.get("version_code", 0) or 0)
                if cur_vc > 0 and new_vc > 0 and new_vc <= cur_vc:
                    print(f"Skipping {update_key}: versionCode {new_vc} <= current {cur_vc}.")
                    continue

                ensure_label_exists(repo_slug, "app-submission", "0e8a16", "App Store submission", token)
                ensure_label_exists(repo_slug, "app-update", "1d76db", "Automated new release update", token)
                ensure_label_exists(repo_slug, "needs-review", "fbca04", "Scan complete, awaiting maintainer approval", token)

                issue_body = build_update_issue_body(meta, new_apk_url, release_tag, update_key)
                issue_payload = {
                    "title": f"[Update]: {meta.get('name', pkg)} {scan_info['version_name']} ({release_tag})",
                    "body": issue_body,
                    "labels": ["app-submission", "app-update", "needs-review"],
                }
                created = github_api_request(
                    f"https://api.github.com/repos/{repo_slug}/issues",
                    method="POST",
                    payload=issue_payload,
                    token=token,
                )
                issue_num = created["number"]

                parsed_fake = {
                    "apk_url": new_apk_url,
                    "app_name": meta.get("name", ""),
                }
                scan_comment = format_scan_comment(
                    parsed_fake,
                    scan_info,
                    raw_report,
                    file_size,
                    scan_exit,
                    previous_cert_sha256=meta.get("cert_sha256"),
                )
                github_api_request(
                    f"https://api.github.com/repos/{repo_slug}/issues/{issue_num}/comments",
                    method="POST",
                    payload={"body": scan_comment},
                    token=token,
                )
                existing_keys.add(update_key)
                updates_found += 1
                print(f"Opened review issue #{issue_num} for {update_key}")
        except Exception as exc:
            print(f"Warning: failed to process update {update_key}: {exc}", file=sys.stderr)

    if changed:
        rebuild_catalog(repo_root, repo_slug, branch)

    write_github_output({"changed": "true" if changed else "false", "updates_found": str(updates_found)})
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="App Store GitHub Actions Bot")
    parser.add_argument("--repo-root", default=".", help="Path to repository root")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("--comment-out", required=True)
    p_scan.set_defaults(func=cmd_scan)

    p_approve = sub.add_parser("approve")
    p_approve.add_argument("--comment-out", required=True)
    p_approve.set_defaults(func=cmd_approve)

    p_updates = sub.add_parser("check-updates")
    p_updates.set_defaults(func=cmd_check_updates)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
