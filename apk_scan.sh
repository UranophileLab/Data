#!/usr/bin/env bash
set -euo pipefail

# apk_scan.sh - Inspect an Android APK and print app metadata, signature/integrity details,
# and security/risk flags.

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <path-to-apk>" >&2
  exit 1
fi

APK_PATH="$1"
if [[ ! -f "$APK_PATH" || ! -r "$APK_PATH" ]]; then
  echo "Error: APK file not found or not readable: $APK_PATH" >&2
  exit 1
fi

# Locate latest Android SDK build-tools directory if tools are not on PATH.
find_build_tools_bin() {
  local tool="$1"
  if command -v "$tool" >/dev/null 2>&1; then
    command -v "$tool"
    return 0
  fi

  local sdk_root
  for sdk_root in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "/opt/android-sdk"; do
    [[ -n "$sdk_root" && -d "$sdk_root/build-tools" ]] || continue
    local candidate
    candidate="$(find "$sdk_root/build-tools" -mindepth 2 -maxdepth 2 -type f -name "$tool" 2>/dev/null | sort -V | tail -n 1 || true)"
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

# Ensure Java is on PATH so apksigner can run.
if ! command -v java >/dev/null 2>&1; then
  for java_dir in "${JAVA_HOME:-}/bin" "/app/extra/jbr/bin" "/opt/android-studio/jbr/bin" "/usr/local/android-studio/jbr/bin"; do
    if [[ -n "$java_dir" && -x "$java_dir/java" ]]; then
      export PATH="$java_dir:$PATH"
      break
    fi
  done
fi

AAPT_BIN="$(find_build_tools_bin aapt2 || find_build_tools_bin aapt || true)"
APKSIGNER_BIN="$(find_build_tools_bin apksigner || true)"
PYTHON_BIN="$(command -v python3 || true)"
OPENSSL_BIN="$(command -v openssl || true)"

if [[ -z "$AAPT_BIN" ]]; then
  echo "Error: aapt2 (or aapt) not found. Install Android SDK build-tools or set ANDROID_HOME." >&2
  exit 1
fi

if [[ -z "$APKSIGNER_BIN" ]]; then
  echo "Error: apksigner not found. Install Android SDK build-tools or set ANDROID_HOME." >&2
  exit 1
fi

if [[ -z "$PYTHON_BIN" ]]; then
  echo "Error: python3 is required." >&2
  exit 1
fi

if [[ -z "$OPENSSL_BIN" ]]; then
  echo "Error: openssl is required." >&2
  exit 1
fi

# Capture start time in milliseconds.
START_MS="$("$PYTHON_BIN" -c 'import time; print(int(time.time() * 1000))')"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

BADGING_OUT="$TMP_DIR/badging.txt"
PERMS_OUT="$TMP_DIR/permissions.txt"
MANIFEST_OUT="$TMP_DIR/manifest.xmltree"
AAPT_ERR="$TMP_DIR/aapt.stderr"
APKSIG_OUT="$TMP_DIR/apksigner.stdout"
APKSIG_ERR="$TMP_DIR/apksigner.stderr"

# Compute file SHA-256.
if command -v sha256sum >/dev/null 2>&1; then
  FILE_SHA256="$(sha256sum "$APK_PATH" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  FILE_SHA256="$(shasum -a 256 "$APK_PATH" | awk '{print tolower($1)}')"
else
  FILE_SHA256="$("$OPENSSL_BIN" dgst -sha256 "$APK_PATH" | awk '{print tolower($NF)}')"
fi

# Dump APK metadata, permissions, and decoded AndroidManifest.xml tree.
: >"$AAPT_ERR"
if [[ "$(basename "$AAPT_BIN")" == "aapt2" ]]; then
  "$AAPT_BIN" dump badging "$APK_PATH" >"$BADGING_OUT" 2>>"$AAPT_ERR" || true
  "$AAPT_BIN" dump permissions "$APK_PATH" >"$PERMS_OUT" 2>>"$AAPT_ERR" || true
  "$AAPT_BIN" dump xmltree --file AndroidManifest.xml "$APK_PATH" >"$MANIFEST_OUT" 2>>"$AAPT_ERR" || true
else
  "$AAPT_BIN" dump badging "$APK_PATH" >"$BADGING_OUT" 2>>"$AAPT_ERR" || true
  "$AAPT_BIN" dump permissions "$APK_PATH" >"$PERMS_OUT" 2>>"$AAPT_ERR" || true
  "$AAPT_BIN" dump xmltree "$APK_PATH" AndroidManifest.xml >"$MANIFEST_OUT" 2>>"$AAPT_ERR" || true
fi

# Verify APK signature and dump PEM certificates (works for V1, V2, V3, V4).
APKSIG_STATUS=0
"$APKSIGNER_BIN" verify --verbose --print-certs-pem "$APK_PATH" >"$APKSIG_OUT" 2>"$APKSIG_ERR" || APKSIG_STATUS=$?

# Parse all collected outputs and print formatted report.
"$PYTHON_BIN" - \
  "$APK_PATH" \
  "$BADGING_OUT" \
  "$PERMS_OUT" \
  "$MANIFEST_OUT" \
  "$AAPT_ERR" \
  "$APKSIG_OUT" \
  "$APKSIG_ERR" \
  "$APKSIG_STATUS" \
  "$FILE_SHA256" \
  "$START_MS" \
  "$OPENSSL_BIN" \
  "$TMP_DIR" <<'PYEOF'
import datetime
import os
import re
import struct
import subprocess
import sys
import time
import zipfile

(
    apk_path,
    badging_path,
    perms_path,
    manifest_path,
    aapt_err_path,
    apksig_out_path,
    apksig_err_path,
    apksig_status_str,
    file_sha256,
    start_ms_str,
    openssl_bin,
    tmp_dir,
) = sys.argv[1:]

apksig_status = int(apksig_status_str)
start_ms = int(start_ms_str)

def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""

badging = read_text(badging_path)
perms_text = read_text(perms_path)
manifest_tree = read_text(manifest_path)
aapt_err = read_text(aapt_err_path)
apksig_out = read_text(apksig_out_path)
apksig_err = read_text(apksig_err_path)

# --- App Information ---
pkg_name = "Unknown"
version_name = "Unknown"
version_code = "Unknown"
target_sdk = "Unknown"
min_sdk = "Unknown"
app_name = "Unknown"

m_pkg = re.search(r"^package:\s+name='([^']*)'.*?versionCode='([^']*)'.*?versionName='([^']*)'", badging, re.M)
if m_pkg:
    pkg_name, version_code, version_name = m_pkg.group(1), m_pkg.group(2), m_pkg.group(3)

m_min = re.search(r"^(?:sdkVersion|minSdkVersion):'([^']*)'", badging, re.M)
if m_min:
    min_sdk = m_min.group(1)

target_sdk_defaulted = False
m_target = re.search(r"^targetSdkVersion:'([^']*)'", badging, re.M)
if m_target:
    target_sdk = m_target.group(1)
elif m_min:
    # Per Android <uses-sdk> docs, omitted targetSdkVersion defaults to minSdkVersion.
    target_sdk = min_sdk
    target_sdk_defaulted = True

m_label = re.search(r"^application-label:'([^']*)'", badging, re.M)
if m_label and m_label.group(1):
    app_name = m_label.group(1)
else:
    m_label_any = re.search(r"^application-label-[^:]+:'([^']*)'", badging, re.M)
    if m_label_any and m_label_any.group(1):
        app_name = m_label_any.group(1)
    else:
        m_app_label = re.search(r"^application:\s+.*?label='([^']*)'", badging, re.M)
        if m_app_label and m_app_label.group(1):
            app_name = m_app_label.group(1)

# --- Signature & Integrity ---
verified = (apksig_status == 0) and bool(re.search(r"^Verifies\s*$", apksig_out, re.M))

def scheme_flag(label_regex):
    m = re.search(label_regex + r":\s*(true|false)", apksig_out, re.I)
    return bool(m and m.group(1).lower() == "true")

v1 = scheme_flag(r"Verified using v1 scheme \([^)]*\)")
v2 = scheme_flag(r"Verified using v2 scheme \([^)]*\)")
v3 = scheme_flag(r"Verified using v3 scheme \([^)]*\)")
v3_1 = scheme_flag(r"Verified using v3\.1 scheme \([^)]*\)")
v4 = scheme_flag(r"Verified using v4 scheme \([^)]*\)")

m_signers = re.search(r"Number of signers:\s*(\d+)", apksig_out)
pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", apksig_out, re.S)
num_certs = len(pems) if pems else (int(m_signers.group(1)) if m_signers else 0)

def map_sig_alg(alg):
    low = alg.strip().lower()
    mapping = {
        "sha256withrsaencryption": "SHA256withRSA",
        "sha1withrsaencryption": "SHA1withRSA",
        "sha384withrsaencryption": "SHA384withRSA",
        "sha512withrsaencryption": "SHA512withRSA",
        "md5withrsaencryption": "MD5withRSA",
        "ecdsa-with-sha256": "SHA256withECDSA",
        "ecdsa-with-sha384": "SHA384withECDSA",
        "ecdsa-with-sha512": "SHA512withECDSA",
        "ecdsa-with-sha1": "SHA1withECDSA",
        "dsa-with-sha256": "SHA256withDSA",
        "dsa-with-sha1": "SHA1withDSA",
    }
    return mapping.get(low, alg.strip())

def format_iso_date(date_str):
    # OpenSSL format e.g. "Jun 25 10:51:56 2026 GMT"
    cleaned = re.sub(r"\s+", " ", date_str.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.datetime.strptime(cleaned, fmt)
            return dt.strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass
    return cleaned

def parse_cert(pem_text, idx):
    cert_path = os.path.join(tmp_dir, f"cert_{idx}.pem")
    with open(cert_path, "w", encoding="utf-8") as f:
        f.write(pem_text + "\n")

    def run_ssl(*args):
        res = subprocess.run(
            [openssl_bin, "x509", "-in", cert_path, "-noout", *args],
            capture_output=True,
            text=True,
        )
        return res.stdout

    def format_dn(raw, prefix):
        if not raw.startswith(prefix):
            return "Unknown"
        body = raw[len(prefix):].strip()
        # Split on unescaped commas
        parts = [p.strip() for p in re.split(r"(?<!\\),", body) if p.strip()]
        return ", ".join(reversed(parts)) if parts else body

    full_text = run_ssl("-text")
    subj_raw = run_ssl("-subject", "-nameopt", "RFC2253").strip()
    issuer_raw = run_ssl("-issuer", "-nameopt", "RFC2253").strip()
    dates_raw = run_ssl("-dates")
    fp_raw = run_ssl("-fingerprint", "-sha256").strip()

    # Signature algorithm
    m_sig = re.search(r"Signature Algorithm:\s*([^\n\r]+)", full_text)
    sig_alg = map_sig_alg(m_sig.group(1)) if m_sig else "Unknown"

    # Subject & Issuer (RFC2253 reversed -> C=..., O=..., CN=...)
    subject = format_dn(subj_raw, "subject=")
    issuer = format_dn(issuer_raw, "issuer=")

    # Validity dates
    m_nb = re.search(r"notBefore=(.+)", dates_raw)
    m_na = re.search(r"notAfter=(.+)", dates_raw)
    not_before = format_iso_date(m_nb.group(1)) if m_nb else "Unknown"
    not_after = format_iso_date(m_na.group(1)) if m_na else "Unknown"

    # SHA-256 fingerprint (lowercase hex without colons)
    m_fp = re.search(r"=\s*([0-9A-Fa-f:]+)", fp_raw)
    sha256_fp = m_fp.group(1).replace(":", "").lower() if m_fp else "Unknown"

    # Public key algorithm & bit size
    pub_alg = "Unknown"
    pub_bits = "Unknown"
    m_pk_alg = re.search(r"Public Key Algorithm:\s*([^\n\r]+)", full_text)
    if m_pk_alg:
        raw_pk = m_pk_alg.group(1).strip().lower()
        if "rsa" in raw_pk:
            pub_alg = "RSA"
        elif "ec" in raw_pk:
            pub_alg = "EC"
        elif "dsa" in raw_pk:
            pub_alg = "DSA"
        elif "ed25519" in raw_pk:
            pub_alg = "Ed25519"
            pub_bits = "256"
        else:
            pub_alg = m_pk_alg.group(1).strip()

    m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", full_text)
    if m_bits:
        pub_bits = m_bits.group(1)

    return {
        "sig_alg": sig_alg,
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
        "sha256": sha256_fp,
        "pub_key": f"{pub_alg}/{pub_bits}",
    }

certs = [parse_cert(pem, i + 1) for i, pem in enumerate(pems)]

# --- Security & Risk Flags ---
DANGEROUS_PERMISSIONS = {
    # Calendar
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    # Call log
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    # Camera
    "android.permission.CAMERA",
    # Contacts
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    # Location
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    # Microphone
    "android.permission.RECORD_AUDIO",
    # Phone
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.ACCEPT_HANDOVER",
    # Sensors
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.ACTIVITY_RECOGNITION",
    # SMS
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    # Storage & Media
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.ACCESS_MEDIA_LOCATION",
    # Bluetooth (Android 12+)
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.UWB_RANGING",
    # High-risk special permissions
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.WRITE_SETTINGS",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    "android.permission.READ_VOICEMAIL",
    "android.permission.WRITE_VOICEMAIL",
}

# Parse manifest xmltree into a simple nested tree for permissions, flags & intent filters.
def parse_xmltree(text):
    root = {"tag": "__root__", "attrs": {}, "children": [], "indent": -1}
    stack = [root]
    for raw_line in text.splitlines():
        stripped = raw_line.lstrip(" ")
        indent = len(raw_line) - len(stripped)
        if stripped.startswith("E: "):
            tag = stripped[3:].split(" ", 1)[0].strip()
            node = {"tag": tag, "attrs": {}, "children": [], "indent": indent}
            while len(stack) > 1 and stack[-1]["indent"] >= indent:
                stack.pop()
            stack[-1]["children"].append(node)
            stack.append(node)
        elif stripped.startswith("A: ") and len(stack) > 1:
            attr_part = stripped[3:]
            # e.g. http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=true
            # or   http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=(type 0x12)0xffffffff (aapt)
            # or   http://schemas.android.com/apk/res/android:name(0x01010003)="foo" (Raw: "foo")
            m_attr = re.match(r"^(?:[^:=\s]+:)?([^(=:\s]+)(?:\([^)]*\))?=(.*)$", attr_part)
            if not m_attr:
                # Handle URL prefix like http://schemas.android.com/apk/res/android:attrName(...)
                m_attr = re.match(r"^https?://[^:]+:([^(=:\s]+)(?:\([^)]*\))?=(.*)$", attr_part)
            if m_attr:
                name = m_attr.group(1)
                val = m_attr.group(2).strip()
                val_low = val.lower()
                m_q = re.match(r'^"([^"]*)"', val)
                if m_q:
                    val = m_q.group(1)
                elif val_low == "true" or re.fullmatch(r"\(type\s+0x12\)\s*0xffffffff", val_low):
                    val = "true"
                elif val_low == "false" or re.fullmatch(r"\(type\s+0x12\)\s*0x0+", val_low):
                    val = "false"
                stack[-1]["attrs"][name] = val
    return root

tree = parse_xmltree(manifest_tree)

def find_children(node, tag):
    return [c for c in node["children"] if c["tag"] == tag]

def find_first(node, tag):
    for c in node["children"]:
        if c["tag"] == tag:
            return c
    return None

manifest_node = find_first(tree, "manifest")
app_node = find_first(manifest_node, "application") if manifest_node else None

declared_perms = set()
for line in perms_text.splitlines():
    m = re.search(r"uses-permission(?:[^:]*):\s*name='([^']+)'", line)
    if m:
        declared_perms.add(m.group(1))

# Also include entries from parsed manifest xmltree in case aapt2 permissions omits anything
if manifest_node:
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for child in find_children(manifest_node, tag):
            p_name = child["attrs"].get("name", "")
            if p_name:
                declared_perms.add(p_name)

all_perms = sorted(declared_perms)
dangerous_found = sorted(p for p in declared_perms if p in DANGEROUS_PERMISSIONS)

defined_perms = set()
for line in perms_text.splitlines():
    m = re.search(r"^permission:\s+([^\s]+)", line)
    if m:
        defined_perms.add(m.group(1))
if manifest_node:
    for child in find_children(manifest_node, "permission"):
        p_name = child["attrs"].get("name", "")
        if p_name:
            defined_perms.add(p_name)
defined_perms_list = sorted(defined_perms)

try:
    target_sdk_int = int(target_sdk)
except ValueError:
    target_sdk_int = 0

# Dangerous manifest application flags
DANGEROUS_FLAGS_CHECK = {
    "debuggable": "android:debuggable=true",
    "allowBackup": "android:allowBackup=true",
    "usesCleartextTraffic": "android:usesCleartextTraffic=true",
    "testOnly": "android:testOnly=true",
    "requestLegacyExternalStorage": "android:requestLegacyExternalStorage=true",
    "extractNativeLibs": "android:extractNativeLibs=true",
}

dangerous_flags = []
if app_node:
    attrs = app_node["attrs"]
    for attr_key, label in DANGEROUS_FLAGS_CHECK.items():
        if attrs.get(attr_key) == "true":
            dangerous_flags.append(label)
    # Implicit Android defaults when omitted from <application>
    if "allowBackup" not in attrs:
        dangerous_flags.append("android:allowBackup=true (default)")
    if "usesCleartextTraffic" not in attrs and 0 < target_sdk_int <= 27:
        if attrs.get("networkSecurityConfig"):
            dangerous_flags.append("android:usesCleartextTraffic=true (default for targetSdk<=27; check networkSecurityConfig)")
        else:
            dangerous_flags.append("android:usesCleartextTraffic=true (default for targetSdk<=27)")

# Dangerous intent filters on exported components
SENSITIVE_ACTIONS = {
    "android.provider.Telephony.SMS_RECEIVED",
    "android.provider.Telephony.WAP_PUSH_RECEIVED",
    "android.intent.action.NEW_OUTGOING_CALL",
    "android.intent.action.PHONE_STATE",
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.QUICKBOOT_POWERON",
    "android.intent.action.USER_PRESENT",
    "android.intent.action.PACKAGE_ADDED",
    "android.intent.action.PACKAGE_REPLACED",
    "android.intent.action.MY_PACKAGE_REPLACED",
    "android.intent.action.PROCESS_TEXT",
}

# Android requires android:permission on valid declarations of these high-risk components,
# so flag them even when a permission attribute is present.
PERMISSION_REQUIRED_SENSITIVE_ACTIONS = {
    "android.provider.Telephony.SMS_DELIVER",
    "android.provider.Telephony.WAP_PUSH_DELIVER",
    "android.app.action.DEVICE_ADMIN_ENABLED",
    "android.accessibilityservice.AccessibilityService",
    "android.service.notification.NotificationListenerService",
}

dangerous_filters = []
if app_node:
    for comp_tag in ("activity", "activity-alias", "service", "receiver"):
        for comp in find_children(app_node, comp_tag):
            comp_name = comp["attrs"].get("name", "<unnamed>")
            intent_filters = find_children(comp, "intent-filter")
            if not intent_filters:
                continue
            exported_attr = comp["attrs"].get("exported")
            if exported_attr == "false":
                continue
            if exported_attr is None and target_sdk_int >= 31:
                continue
            has_permission = bool(comp["attrs"].get("permission"))

            for flt in intent_filters:
                actions = [a["attrs"].get("name", "") for a in find_children(flt, "action")]
                categories = [c["attrs"].get("name", "") for c in find_children(flt, "category")]
                datas = find_children(flt, "data")

                for act in actions:
                    if act in PERMISSION_REQUIRED_SENSITIVE_ACTIONS:
                        dangerous_filters.append(f"{comp_name} ({act})")
                    elif act in SENSITIVE_ACTIONS and not has_permission:
                        dangerous_filters.append(f"{comp_name} ({act})")

                if not has_permission and "android.intent.category.BROWSABLE" in categories:
                    # Android merges all <data> tags in an <intent-filter>.
                    schemes = [d["attrs"].get("scheme", "") for d in datas if d["attrs"].get("scheme")]
                    hosts = [d["attrs"].get("host", "") for d in datas if d["attrs"].get("host")]
                    has_wildcard_host = (not hosts) or any(h == "*" for h in hosts)
                    if has_wildcard_host:
                        for scheme in sorted(set(schemes)):
                            if scheme in ("http", "https", "*"):
                                host_label = "*" if not hosts else ", ".join(h for h in hosts if h == "*")
                                dangerous_filters.append(f"{comp_name} (BROWSABLE {scheme}://{host_label})")

dangerous_filters = sorted(set(dangerous_filters))

# --- Android Signing Block Verification ---
SIGNING_BLOCK_IDS = {
    0x7109871A: "APK Signature Scheme v2",
    0xF05368C0: "APK Signature Scheme v3",
    0x1B93AD61: "APK Signature Scheme v3.1",
    0x42726577: "Verity Padding",
    0x504B4453: "Dependency Info (Play Metadata)",
    0x2146444E: "Google Play Frosting",
    0x2B09189E: "Source Stamp v1",
    0x6DFF800D: "Source Stamp v2",
    0x881155FF: "VasDolly v2 Channel Block",
    0x71777777: "Channel/Custom Block",
}

def verify_signing_block(path):
    result = {
        "present": False,
        "valid": False,
        "size": 0,
        "offset": None,
        "cd_offset": None,
        "blocks": [],
        "error": None,
    }
    try:
        file_size = os.path.getsize(path)
        if file_size < 22:
            result["error"] = "File too small to be a valid APK/ZIP"
            return result

        with open(path, "rb") as f:
            # Locate ZIP End of Central Directory (EOCD) record.
            search_len = min(file_size, 65557)
            f.seek(file_size - search_len)
            tail = f.read(search_len)
            eocd_rel = tail.rfind(b"PK\x05\x06")
            if eocd_rel == -1 or eocd_rel + 22 > len(tail):
                result["error"] = "ZIP End of Central Directory not found"
                return result

            cd_offset = struct.unpack_from("<I", tail, eocd_rel + 16)[0]
            result["cd_offset"] = cd_offset
            if cd_offset == 0xFFFFFFFF:
                result["error"] = "ZIP64 archive not supported for signing block parsing"
                return result
            if cd_offset < 32 or cd_offset > file_size:
                return result

            # Read footer (8-byte size + 16-byte magic) immediately before Central Directory.
            f.seek(cd_offset - 24)
            footer = f.read(24)
            if len(footer) != 24:
                result["error"] = "Could not read signing block footer"
                return result

            footer_size, magic = struct.unpack("<Q16s", footer)
            if magic != b"APK Sig Block 42":
                return result

            result["present"] = True
            block_start = cd_offset - footer_size - 8
            if block_start < 0 or footer_size < 24:
                result["error"] = "Invalid signing block size"
                return result

            result["offset"] = block_start
            result["size"] = footer_size + 8

            f.seek(block_start)
            header_raw = f.read(8)
            if len(header_raw) != 8:
                result["error"] = "Could not read signing block header"
                return result

            header_size = struct.unpack("<Q", header_raw)[0]
            if header_size != footer_size:
                result["error"] = f"Size mismatch (header={header_size}, footer={footer_size})"
                return result

            # Parse ID-value pairs inside the signing block.
            pairs_end = cd_offset - 24
            pos = block_start + 8
            blocks = []
            while pos < pairs_end:
                if pos + 12 > pairs_end:
                    result["error"] = "Truncated ID-value pair in signing block"
                    return result
                f.seek(pos)
                pair_len, pair_id = struct.unpack("<QI", f.read(12))
                if pair_len < 4 or pos + 8 + pair_len > pairs_end:
                    result["error"] = f"Malformed ID-value pair for ID 0x{pair_id:08x}"
                    return result
                val_len = pair_len - 4
                name = SIGNING_BLOCK_IDS.get(pair_id, f"Unknown (0x{pair_id:08x})")
                blocks.append((pair_id, name, val_len))
                pos += 8 + pair_len

            result["blocks"] = blocks
            result["aligned_4k"] = (result["size"] % 4096 == 0)

            # Check for duplicate block IDs.
            id_counts = {}
            for pair_id, _, _ in blocks:
                id_counts[pair_id] = id_counts.get(pair_id, 0) + 1
            result["duplicate_ids"] = [f"0x{pid:08x}" for pid, cnt in id_counts.items() if cnt > 1]

            # Check for unexpected gap between last ZIP entry payload and signing block start.
            result["gap_bytes"] = None
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    max_end = 0
                    for zi in zf.infolist():
                        f.seek(zi.header_offset + 26)
                        lh = f.read(4)
                        if len(lh) == 4:
                            fn_len, ex_len = struct.unpack("<HH", lh)
                            data_start = zi.header_offset + 30 + fn_len + ex_len
                            data_end = data_start + zi.compress_size
                            # Account for data descriptor (flag bit 3) if present.
                            if zi.flag_bits & 0x08:
                                f.seek(data_end)
                                dd_sig = f.read(4)
                                data_end += 16 if dd_sig == b"PK\x07\x08" else 12
                            if data_end > max_end:
                                max_end = data_end
                    if max_end > 0 and max_end < block_start:
                        gap = block_start - max_end
                        # Ignore normal zero-filled 4KB alignment padding inserted before the signing block.
                        f.seek(max_end)
                        gap_data = f.read(min(gap, 4096))
                        is_align_pad = (
                            gap < 4096
                            and (block_start % 4096 == 0)
                            and all(b == 0 for b in gap_data)
                        )
                        if not is_align_pad:
                            result["gap_bytes"] = gap
            except (zipfile.BadZipFile, OSError, struct.error):
                pass

            if pos != pairs_end:
                result["error"] = "Signing block trailing bytes mismatch"
                return result

            result["valid"] = True
    except OSError as exc:
        result["error"] = str(exc)
    return result

sig_block = verify_signing_block(apk_path)

# --- Manifest Verification ---
def verify_manifest(path, raw_tree, manifest_el, app_el, pkg, v_code, v_name, t_sdk, m_sdk):
    errors = []
    warnings = []
    info = []
    passed = 0

    in_zip = False
    jar_manifest_present = False
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            in_zip = "AndroidManifest.xml" in names
            jar_manifest_present = "META-INF/MANIFEST.MF" in names
    except (zipfile.BadZipFile, OSError) as exc:
        errors.append(f"Failed to open APK archive: {exc}")

    if in_zip:
        passed += 1
    else:
        errors.append("AndroidManifest.xml missing from APK")

    if manifest_el is not None and raw_tree.strip():
        passed += 1
    else:
        errors.append("AndroidManifest.xml could not be decoded by aapt2")

    if pkg and pkg != "Unknown" and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", pkg):
        passed += 1
    else:
        errors.append(f"Invalid or missing package name: {pkg}")

    if v_code.isdigit() and int(v_code) > 0:
        passed += 1
    else:
        warnings.append(f"Invalid or non-positive versionCode: {v_code}")

    if v_name and v_name != "Unknown":
        passed += 1
    else:
        warnings.append("Missing android:versionName")

    min_i = int(m_sdk) if m_sdk.isdigit() else None
    tgt_i = int(t_sdk) if t_sdk.isdigit() else None
    if min_i is not None and tgt_i is not None:
        if min_i <= tgt_i:
            passed += 1
        else:
            errors.append(f"minSdkVersion ({min_i}) > targetSdkVersion ({tgt_i})")
    else:
        warnings.append(f"Could not verify SDK range (min={m_sdk}, target={t_sdk})")

    if app_el is not None:
        passed += 1
        if app_el["attrs"].get("label"):
            passed += 1
        else:
            warnings.append("<application> is missing android:label")
        if app_el["attrs"].get("networkSecurityConfig"):
            info.append("Custom networkSecurityConfig declared")
    else:
        errors.append("<application> element missing from AndroidManifest.xml")

    if manifest_el is not None and manifest_el["attrs"].get("sharedUserId"):
        warnings.append(f"Deprecated android:sharedUserId used ({manifest_el['attrs']['sharedUserId']})")

    # Check duplicate <uses-permission> / <uses-permission-sdk-23> declarations
    perm_counts = {}
    if manifest_el is not None:
        for tag in ("uses-permission", "uses-permission-sdk-23"):
            for child in find_children(manifest_el, tag):
                p_name = child["attrs"].get("name", "")
                if p_name:
                    perm_counts[p_name] = perm_counts.get(p_name, 0) + 1
    dup_perms = sorted(p for p, c in perm_counts.items() if c > 1)
    if dup_perms:
        warnings.append(f"Duplicate permission declarations ({len(dup_perms)}): {', '.join(dup_perms)}")
    else:
        passed += 1

    # Check Android 12+ (targetSdk >= 31) explicit android:exported requirement
    missing_exported = []
    if app_el is not None and tgt_i is not None and tgt_i >= 31:
        for comp_tag in ("activity", "activity-alias", "service", "receiver"):
            for comp in find_children(app_el, comp_tag):
                if find_children(comp, "intent-filter") and comp["attrs"].get("exported") is None:
                    missing_exported.append(comp["attrs"].get("name", "<unnamed>"))
        if missing_exported:
            errors.append(f"Components with intent-filter missing android:exported (targetSdk>=31): {', '.join(missing_exported)}")
        else:
            passed += 1

    info.append(f"META-INF/MANIFEST.MF: {'Present' if jar_manifest_present else 'Absent (V2/V3-only APK)'}")
    if target_sdk_defaulted:
        info.append(f"targetSdkVersion omitted in manifest; defaulted to minSdkVersion ({min_sdk})")
    if aapt_err.strip():
        err_preview = "; ".join(line.strip() for line in aapt_err.splitlines() if line.strip())
        if err_preview:
            warnings.append(f"aapt stderr: {err_preview}")

    if errors:
        status = "Failed"
    elif warnings:
        status = "Verified with Warnings"
    else:
        status = "Verified"

    return {
        "status": status,
        "passed": passed,
        "errors": errors,
        "warnings": warnings,
        "info": info,
    }

manifest_check = verify_manifest(
    apk_path, manifest_tree, manifest_node, app_node,
    pkg_name, version_code, version_name, target_sdk, min_sdk
)

# --- Libraries Detected & Offending Libraries ---
def parse_version_tuple(ver_str):
    nums = re.findall(r"\d+", ver_str)
    return tuple(int(n) for n in nums[:3]) if nums else ()

def detect_libraries(path, app_el):
    frameworks = set()
    native_by_abi = {}
    meta_libs = {}
    uses_libs = []
    offending = []
    seen_offending = set()

    def add_offending(name, reason):
        key = (name, reason)
        if key not in seen_offending:
            seen_offending.add(key)
            offending.append(f"{name} ({reason})")

    # Declared <uses-library> in AndroidManifest.xml
    if app_el:
        for ul in find_children(app_el, "uses-library"):
            ul_name = ul["attrs"].get("name", "")
            if ul_name:
                uses_libs.append(ul_name)
                if ul_name == "org.apache.http.legacy":
                    add_offending(ul_name, "Deprecated legacy HTTP library")

    # Rules for offending native libraries (lowercase substring -> reason)
    OFFENDING_NATIVE_RULES = [
        ("frida", "Dynamic instrumentation / hooking library"),
        ("xposed", "Hooking framework library"),
        ("substrate", "Hooking framework library"),
        ("libjiagu", "Packer / obfuscator often flagged by scanners"),
        ("libdexhelper", "Packer / anti-tamper library"),
        ("libsecexe", "Packer / anti-tamper library"),
        ("libsgmain", "Packer / security wrapper library"),
        ("libtersafe", "Anti-cheat / invasive protection library"),
    ]

    # Rules for offending META-INF/*.version artifacts (lowercase name regex -> reason)
    OFFENDING_META_RULES = [
        (r"leakcanary", "Debug memory-leak tool shipped in APK"),
        (r"chucker", "Debug HTTP inspector shipped in APK"),
        (r"(?:^|[._-])stetho(?:[._-]|$)", "Debug inspection bridge shipped in APK"),
        (r"(?:^|[._-])flipper(?:[._-]|$)", "Debug inspection tool shipped in APK"),
        (r"(?:^|[._-])pandora(?:[._-]|$)", "Debug inspection tool shipped in APK"),
        (r"(?:^|[._-])hyperion(?:[._-]|$)", "Debug inspection tool shipped in APK"),
        (r"android\.support\.", "Deprecated legacy Support Library"),
        (r"play-services-ads", "Advertising / tracking SDK"),
        (r"audience-network", "Advertising / tracking SDK"),
        (r"unity-ads", "Advertising / tracking SDK"),
        (r"applovin", "Advertising / tracking SDK"),
        (r"ironsource", "Advertising / tracking SDK"),
        (r"(?:^|[._-])vungle(?:[._-]|$)", "Advertising / tracking SDK"),
        (r"appsflyer", "Attribution / tracking SDK"),
        (r"(?:^|[._-])adjust(?:[._-]|$)", "Attribution / tracking SDK"),
        (r"mixpanel", "Analytics / tracking SDK"),
        (r"amplitude", "Analytics / tracking SDK"),
        (r"onesignal", "Push / tracking SDK"),
        (r"(?:^|[._-])facebook(?:[._-]|$)", "Meta/Facebook SDK"),
    ]

    # DEX byte-signature rules for notable/offending SDKs
    DEX_OFFENDING_RULES = [
        (b"Lleakcanary/", "LeakCanary", "Debug memory-leak tool shipped in APK"),
        (b"Lcom/chuckerteam/chucker/", "Chucker", "Debug HTTP inspector shipped in APK"),
        (b"Lcom/facebook/stetho/", "Stetho", "Debug inspection bridge shipped in APK"),
        (b"Lcom/facebook/flipper/", "Flipper", "Debug inspection tool shipped in APK"),
        (b"Lcom/google/android/gms/ads/", "Google AdMob", "Advertising / tracking SDK"),
        (b"Lcom/facebook/ads/", "Meta Audience Network", "Advertising / tracking SDK"),
        (b"Lcom/unity3d/ads/", "Unity Ads", "Advertising / tracking SDK"),
        (b"Lcom/applovin/", "AppLovin", "Advertising / tracking SDK"),
        (b"Lcom/ironsource/", "ironSource", "Advertising / tracking SDK"),
        (b"Lcom/vungle/", "Vungle", "Advertising / tracking SDK"),
        (b"Lcom/bytedance/sdk/openadsdk/", "Pangle (ByteDance Ads)", "Advertising / tracking SDK"),
        (b"Lcom/appsflyer/", "AppsFlyer", "Attribution / tracking SDK"),
        (b"Lcom/adjust/sdk/", "Adjust", "Attribution / tracking SDK"),
        (b"Lcom/mixpanel/android/", "Mixpanel", "Analytics / tracking SDK"),
        (b"Lcom/amplitude/", "Amplitude", "Analytics / tracking SDK"),
        (b"Lcom/onesignal/", "OneSignal", "Push / tracking SDK"),
        (b"Lcom/tencent/bugly/", "Tencent Bugly", "Telemetry / crash tracking SDK"),
        (b"Lcom/umeng/", "Umeng", "Analytics / tracking SDK"),
        (b"Lcom/flurry/android/", "Flurry", "Analytics / tracking SDK"),
        (b"Lorg/apache/http/impl/client/", "Apache HTTP Client", "Deprecated legacy HTTP library"),
    ]

    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            dex_files = []
            for entry in names:
                # Native libraries
                if entry.startswith("lib/") and entry.endswith(".so"):
                    parts = entry.split("/")
                    if len(parts) >= 3:
                        abi, lib_name = parts[1], parts[-1]
                        native_by_abi.setdefault(abi, set()).add(lib_name)
                        lib_low = lib_name.lower()
                        if lib_low == "libflutter.so":
                            frameworks.add("Flutter")
                        elif lib_low in ("libreactnativejni.so", "libhermes.so"):
                            frameworks.add("React Native")
                        elif lib_low == "libunity.so":
                            frameworks.add("Unity")
                        elif lib_low == "libmonodroid.so":
                            frameworks.add("Xamarin/.NET MAUI")
                        for needle, reason in OFFENDING_NATIVE_RULES:
                            if needle in lib_low:
                                add_offending(f"{lib_name} [{abi}]", reason)

                # Frameworks via assets / metadata
                elif entry.startswith("assets/flutter_assets/"):
                    frameworks.add("Flutter")
                elif entry == "assets/index.android.bundle":
                    frameworks.add("React Native")
                elif entry.startswith("assets/bin/Data/"):
                    frameworks.add("Unity")
                elif entry == "assets/www/cordova.js":
                    frameworks.add("Cordova")
                elif entry == "assets/capacitor.config.json":
                    frameworks.add("Capacitor")
                elif entry.endswith(".kotlin_module") or entry.startswith("kotlin/"):
                    frameworks.add("Kotlin")

                # Packaged library version metadata
                elif entry.startswith("META-INF/") and entry.endswith(".version"):
                    artifact = os.path.basename(entry)[:-len(".version")]
                    try:
                        ver = zf.read(entry).decode("utf-8", errors="replace").strip()
                    except (OSError, zipfile.BadZipFile, RuntimeError):
                        ver = "unknown"
                    meta_libs[artifact] = ver
                    if artifact.startswith("androidx.compose"):
                        frameworks.add("Jetpack Compose")
                    elif artifact.startswith("androidx.media3"):
                        frameworks.add("Media3/ExoPlayer")

                    art_low = artifact.lower()
                    for pattern, reason in OFFENDING_META_RULES:
                        if re.search(pattern, art_low):
                            add_offending(f"{artifact}:{ver}", reason)

                    # Flag outdated OkHttp versions (< 4.9.0)
                    if "okhttp" in art_low:
                        vt = parse_version_tuple(ver)
                        if vt and vt < (4, 9, 0):
                            add_offending(f"{artifact}:{ver}", "Outdated OkHttp (< 4.9.0)")

                elif re.fullmatch(r"classes\d*\.dex", entry):
                    dex_files.append(entry)

            # Fast binary signature scan across classes*.dex
            pending_dex = list(DEX_OFFENDING_RULES)
            for dex_name in dex_files:
                if not pending_dex:
                    break
                try:
                    data = zf.read(dex_name)
                except (OSError, zipfile.BadZipFile, RuntimeError):
                    continue
                still_pending = []
                for sig, label, reason in pending_dex:
                    if sig in data:
                        add_offending(label, reason)
                    else:
                        still_pending.append((sig, label, reason))
                pending_dex = still_pending
    except (zipfile.BadZipFile, OSError):
        pass

    return {
        "frameworks": sorted(frameworks),
        "native_by_abi": {k: sorted(v) for k, v in sorted(native_by_abi.items())},
        "meta_libs": dict(sorted(meta_libs.items())),
        "uses_libs": sorted(set(uses_libs)),
        "offending": sorted(offending),
    }

libs_info = detect_libraries(apk_path, app_node)

# Compute total scan duration right before printing.
end_ms = int(time.time() * 1000)
duration_ms = max(0, end_ms - start_ms)

# --- Output Report ---
print("App Information")
print(f"App Name: {app_name}")
print(f"App ID (Package): {pkg_name}")
print(f"Version: {version_name} (Code: {version_code})")
print(f"Target SDK: {target_sdk} | Min SDK: {min_sdk}")
print(f"File SHA-256: {file_sha256}")
print(f"Scan Duration: {duration_ms} ms")

print("🔒 Signature & Integrity")
print(f"Verified by apksigner: {'Verified' if verified else 'Not Verified'}")
print(f"Number of certificates: {num_certs}")
mark = lambda ok: "✅" if ok else "❌"
print(f"V1 Scheme: {mark(v1)} | V2 Scheme: {mark(v2)} | V3 Scheme: {mark(v3)} | V3.1 Scheme: {mark(v3_1)} | V4 Scheme: {mark(v4)}")

print("Android Signing Block Verification")
if sig_block["present"]:
    status_label = "Valid" if sig_block["valid"] else f"Invalid ({sig_block['error']})"
    align_label = "4KB-aligned" if sig_block.get("aligned_4k") else "Not 4KB-aligned"
    print(f"Status: {status_label} | Offset: 0x{sig_block['offset']:x} | Size: {sig_block['size']} bytes ({align_label}) | CD Offset: 0x{sig_block['cd_offset']:x}")
    if sig_block["blocks"]:
        block_ids = {b[0] for b in sig_block["blocks"]}
        for pair_id, b_name, b_len in sig_block["blocks"]:
            print(f"  - 0x{pair_id:08x}: {b_name} ({b_len} bytes)")
        # Cross-check Signing Block contents against apksigner verification
        mismatches = []
        if (0x7109871A in block_ids) and not v2:
            mismatches.append("V2 block present but not verified by apksigner")
        if (0xF05368C0 in block_ids) and not v3:
            mismatches.append("V3 block present but not verified by apksigner")
        if (0x1B93AD61 in block_ids) and not v3_1:
            mismatches.append("V3.1 block present but not verified by apksigner")
        if v2 and (0x7109871A not in block_ids):
            mismatches.append("V2 verified by apksigner but block missing")
        if v3 and (0xF05368C0 not in block_ids):
            mismatches.append("V3 verified by apksigner but block missing")
        if v3_1 and (0x1B93AD61 not in block_ids):
            mismatches.append("V3.1 verified by apksigner but block missing")
        if sig_block.get("duplicate_ids"):
            mismatches.append(f"Duplicate block IDs: {', '.join(sig_block['duplicate_ids'])}")
        if sig_block.get("gap_bytes"):
            mismatches.append(f"Unexpected {sig_block['gap_bytes']} extra bytes between last ZIP entry and signing block")
        if mismatches:
            print(f"  Warning: {'; '.join(mismatches)}")
elif sig_block["error"]:
    print(f"Status: Error ({sig_block['error']})")
else:
    print("Status: Not present (V1-only or unsigned APK)")

print("Manifest Verification")
print(f"Status: {manifest_check['status']} ({manifest_check['passed']} checks passed, {len(manifest_check['warnings'])} warnings, {len(manifest_check['errors'])} errors)")
for err in manifest_check["errors"]:
    print(f"  - [ERROR] {err}")
for warn in manifest_check["warnings"]:
    print(f"  - [WARN] {warn}")
for note in manifest_check["info"]:
    print(f"  - [INFO] {note}")

for idx, cert in enumerate(certs, start=1):
    print(f"Certificate #{idx}")
    print(f"Key Algorithm Name: {cert['sig_alg']}")
    print("Subject:")
    print(cert["subject"])
    print("Issuer:")
    print(cert["issuer"])
    print(f"Not Before: {cert['not_before']}")
    print(f"Not After: {cert['not_after']}")
    print(f"SHA-256: {cert['sha256']}")
    print("Public Key")
    print(f"Algorithm/Size (bits): {cert['pub_key']}")

if not verified and apksig_err.strip():
    clean_err = [
        line for line in apksig_err.splitlines()
        if not line.startswith("WARNING: ")
    ]
    if clean_err:
        print("Verification Notes:")
        for line in clean_err:
            print(f"  {line}")

print("📚 Libraries Detected")
if libs_info["frameworks"]:
    print(f"Frameworks ({len(libs_info['frameworks'])}): {', '.join(libs_info['frameworks'])}")
else:
    print("Frameworks (0): None detected")

if libs_info["native_by_abi"]:
    total_so = len({lib for libs in libs_info["native_by_abi"].values() for lib in libs})
    abis = ", ".join(libs_info["native_by_abi"].keys())
    print(f"Native Libraries ({total_so} unique across {abis}):")
    for abi, libs in libs_info["native_by_abi"].items():
        print(f"  - {abi}: {', '.join(libs)}")
else:
    print("Native Libraries (0): None detected")

if libs_info["uses_libs"]:
    print(f"Manifest <uses-library> ({len(libs_info['uses_libs'])}): {', '.join(libs_info['uses_libs'])}")

if libs_info["meta_libs"]:
    androidx_count = sum(1 for k in libs_info["meta_libs"] if k.startswith("androidx."))
    other_libs = [f"{k}:{v}" for k, v in libs_info["meta_libs"].items() if not k.startswith("androidx.")]
    print(f"Packaged Libraries (META-INF, {len(libs_info['meta_libs'])} total; {androidx_count} androidx):")
    if other_libs:
        print(f"  - Non-AndroidX ({len(other_libs)}): {', '.join(other_libs[:20])}" + (" ..." if len(other_libs) > 20 else ""))
    if androidx_count:
        ax_preview = [f"{k}:{v}" for k, v in libs_info["meta_libs"].items() if k.startswith("androidx.")][:10]
        print(f"  - AndroidX ({androidx_count}): {', '.join(ax_preview)}" + (" ..." if androidx_count > 10 else ""))
else:
    print("Packaged Libraries (0): None detected")

print("🔐 Permissions")
if all_perms:
    print(f"Requested Permissions ({len(all_perms)}):")
    for perm in all_perms:
        tag = " [DANGEROUS]" if perm in DANGEROUS_PERMISSIONS else ""
        print(f"  - {perm}{tag}")
else:
    print("Requested Permissions (0): None declared")

if defined_perms_list:
    print(f"Defined Permissions ({len(defined_perms_list)}): {', '.join(defined_perms_list)}")

print("⚠️ Security & Risk Flags")
if dangerous_found:
    print(f"Dangerous Permissions ({len(dangerous_found)}): {', '.join(dangerous_found)}")
else:
    print("Dangerous Permissions (0): None detected")

if dangerous_flags:
    print(f"Dangerous Flags ({len(dangerous_flags)}): {', '.join(dangerous_flags)}")
else:
    print("Dangerous Flags (0): None detected")

if dangerous_filters:
    print(f"Dangerous Intent Filters ({len(dangerous_filters)}): {', '.join(dangerous_filters)}")
else:
    print("Dangerous Intent Filters (0): None detected")

if libs_info["offending"]:
    print(f"Offending Libraries ({len(libs_info['offending'])}): {', '.join(libs_info['offending'])}")
else:
    print("Offending Libraries (0): None detected")
PYEOF
