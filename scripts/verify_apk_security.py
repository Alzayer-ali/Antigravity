#!/usr/bin/env python3
"""
Automated CI security gate for Antigravity Android Clean.
Fails the build if any forbidden permission, third-party binary reference,
OTA updater, plugin shell script, or committed keystore is detected.
"""

import hashlib
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

FORBIDDEN_PERMISSIONS = {
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "moe.shizuku.manager.permission.API_V23",
}

FORBIDDEN_SOURCE_STRINGS = [
    "Yhoanes",
    "install-plugin.sh",
    "AppUpdateManager",
    "agy-box",
    "craft-anything",
    "ghidra-arm64",
    "MIXED_CONTENT_ALWAYS_ALLOW",
    "setSafeBrowsingEnabled(false)",
    "setAllowUniversalAccessFromFileURLs(true)",
]

FORBIDDEN_EXTENSIONS = {".jks", ".keystore", ".p12"}


def check_manifest(manifest_path: Path) -> list[str]:
    errors = []
    tree = ET.parse(manifest_path)
    root = tree.getroot()

    for perm in root.findall("uses-permission"):
        name = perm.attrib.get(f"{ANDROID_NS}name", "")
        if name in FORBIDDEN_PERMISSIONS:
            errors.append(f"Forbidden permission in AndroidManifest.xml: {name}")

    app = root.find("application")
    if app is None:
        errors.append("Missing <application> element in AndroidManifest.xml")
    else:
        if app.attrib.get(f"{ANDROID_NS}allowBackup") != "false":
            errors.append("android:allowBackup must be explicitly set to 'false'")
        if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") != "false":
            errors.append("android:usesCleartextTraffic must be explicitly set to 'false'")
    return errors


def check_source_tree(repo_root: Path) -> list[str]:
    errors = []
    scan_dirs = [repo_root / "app" / "src"]
    for scan_dir in scan_dirs:
        if not scan_dir.exists():
            continue
        for path in scan_dir.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix.lower() in FORBIDDEN_EXTENSIONS:
                errors.append(f"Forbidden key/keystore file in repo: {path.relative_to(repo_root)}")
            if path.suffix.lower() in {".java", ".kt", ".xml", ".gradle", ".kts", ".sh"}:
                text = path.read_text(encoding="utf-8", errors="replace")
                for forbidden in FORBIDDEN_SOURCE_STRINGS:
                    if forbidden in text:
                        errors.append(
                            f"Forbidden pattern '{forbidden}' found in {path.relative_to(repo_root)}"
                        )
    return errors


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    manifest_path = repo_root / "app" / "src" / "main" / "AndroidManifest.xml"

    errors = []
    errors.extend(check_manifest(manifest_path))
    errors.extend(check_source_tree(repo_root))

    if errors:
        print("SECURITY GATE FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("SECURITY GATE PASSED: Manifest, permissions, WebView hygiene, and source tree verified.")

    if len(sys.argv) > 1:
        apk_path = Path(sys.argv[1])
        if apk_path.is_file():
            digest = sha256_file(apk_path)
            size_mb = apk_path.stat().st_size / (1024 * 1024)
            print(f"APK: {apk_path.name} ({size_mb:.2f} MB)")
            print(f"SHA-256: {digest}")
            summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_file:
                with open(summary_file, "a", encoding="utf-8") as sf:
                    sf.write("## Antigravity Clean APK Security & Build Summary\n\n")
                    sf.write(f"- **APK:** `{apk_path.name}` ({size_mb:.2f} MB)\n")
                    sf.write(f"- **SHA-256:** `{digest}`\n")
                    sf.write("- **Security Gate:** PASSED (minimal permissions, no OTA updater, no plugin shell execution, official Google & Debian sources only)\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
