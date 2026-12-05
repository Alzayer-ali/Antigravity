#!/usr/bin/env python3
"""
Fetches ONLY official runtime components for Antigravity Android directly from
Google, Termux (Android-patched glibc), and Debian (CA certificates) over HTTPS,
verifying strict URL allowlists, ELF64 AArch64 headers, and SHA-256 checksums.

Outputs into app/src/main/assets/runtime/:
  - language_server.zip     (official Google Antigravity Linux ARM64 binary)
  - glibc-arm64.zip         (official Termux Android-patched ARM64 glibc + gcc-libs + zlib)
  - ca-certificates.crt     (official Debian/Mozilla root CA bundle)
  - runtime-manifest.json   (full provenance: URLs, versions, SHA-256 hashes)
"""

import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

DOWNLOAD_PAGE_URL = "https://antigravity.google/download"
ALLOWED_ANTIGRAVITY_URL_RE = re.compile(
    r"^https://storage\.googleapis\.com/antigravity-public/antigravity-hub/"
    r"([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)/linux-arm/Antigravity\.tar\.gz$"
)

TERMUX_GLIBC_MIRROR = "https://packages-cf.termux.dev/apt/termux-glibc"
TERMUX_GLIBC_PACKAGES_URL = f"{TERMUX_GLIBC_MIRROR}/dists/glibc/stable/binary-aarch64/Packages"
TERMUX_GLIBC_REQUIRED_PACKAGES = [
    "glibc",
    "gcc-libs-glibc",
    "zlib-glibc",
]

DEBIAN_MIRROR = "https://deb.debian.org/debian"
DEBIAN_PACKAGES_URL = f"{DEBIAN_MIRROR}/dists/bookworm/main/binary-arm64/Packages.gz"

CRITICAL_GLIBC_SONAMES = {
    "ld-linux-aarch64.so.1",
    "libc.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "libz.so.1",
}

OPTIONAL_GLIBC_SONAMES = [
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libresolv.so.2",
    "libutil.so.1",
    "libnss_dns.so.2",
    "libnss_files.so.2",
]

ALLOWED_HOSTS = {
    "antigravity.google",
    "storage.googleapis.com",
    "packages-cf.termux.dev",
    "deb.debian.org",
}


class StrictRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
            raise RuntimeError(f"Blocked redirect to disallowed URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(StrictRedirectHandler)
OPENER.addheaders = [("User-Agent", "AntigravityCleanBuilder/1.0")]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_file(url: str, dest: Path) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise RuntimeError(f"Refusing to download from disallowed URL: {url}")
    print(f"[fetch] {url}")
    with OPENER.open(url, timeout=120) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)
    digest = sha256_file(dest)
    print(f"[sha256] {dest.name}: {digest}")
    return digest


def resolve_official_antigravity_url(override_url: str | None) -> tuple[str, str]:
    if override_url:
        m = ALLOWED_ANTIGRAVITY_URL_RE.match(override_url.strip())
        if not m:
            raise RuntimeError(
                f"Override URL does not match official Google ARM64 allowlist: {override_url}"
            )
        return override_url.strip(), m.group(1)

    print(f"[discover] Fetching {DOWNLOAD_PAGE_URL}")
    with OPENER.open(DOWNLOAD_PAGE_URL, timeout=60) as resp:
        html = resp.read().decode("utf-8", errors="replace")

    pattern = re.compile(
        r"https://storage\.googleapis\.com/antigravity-public/antigravity-hub/"
        r"([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)/linux-arm/Antigravity\.tar\.gz"
    )
    match = pattern.search(html)
    if match:
        return match.group(0), match.group(1)

    script_paths = re.findall(r'src="(/[^"]+\.js)"', html)
    for rel in script_paths[:20]:
        js_url = f"https://antigravity.google{rel}"
        try:
            with OPENER.open(js_url, timeout=30) as resp:
                js_body = resp.read().decode("utf-8", errors="replace")
            match = pattern.search(js_body)
            if match:
                return match.group(0), match.group(1)
        except Exception:
            continue

    raise RuntimeError(
        "Could not auto-discover official Linux ARM64 URL from antigravity.google/download. "
        "Pass an official storage.googleapis.com URL via workflow input antigravity_url."
    )


def verify_optional_google_manifest(tarball_url: str, tarball_sha256: str) -> str | None:
    manifest_url = tarball_url.rsplit("/", 1)[0] + "/manifest.json"
    try:
        with OPENER.open(manifest_url, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        expected = data.get("sha256hash")
        if expected:
            if expected.lower() != tarball_sha256.lower():
                raise RuntimeError(
                    f"Google manifest.json SHA-256 mismatch! expected={expected} actual={tarball_sha256}"
                )
            print(f"[verified] Tarball matches Google official manifest.json sha256hash ({expected})")
            return expected
    except urllib.error.HTTPError as e:
        print(f"[info] Optional manifest.json not present (HTTP {e.code}); continuing with HTTPS provenance.")
    return None


def verify_elf_aarch64(binary_path: Path) -> None:
    with binary_path.open("rb") as f:
        header = f.read(20)
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise RuntimeError(f"{binary_path.name} is not a valid ELF binary")
    ei_class = header[4]
    e_machine = struct.unpack("<H", header[18:20])[0]
    if ei_class != 2 or e_machine != 183:  # ELFCLASS64, EM_AARCH64
        raise RuntimeError(
            f"{binary_path.name} is not 64-bit ARM64 ELF (class={ei_class}, machine={e_machine})"
        )
    print(f"[verified] {binary_path.name} is valid ELF64 AArch64")


def extract_language_server(tarball_path: Path, out_zip_path: Path) -> str:
    with tarfile.open(tarball_path, "r:gz") as tf:
        target = None
        for member in tf.getmembers():
            if member.isfile() and os.path.basename(member.name) == "language_server":
                target = member
                break
        if target is None:
            raise RuntimeError("Could not locate 'language_server' inside official Google tarball")

        with tempfile.TemporaryDirectory() as tmpdir:
            extracted = Path(tmpdir) / "language_server"
            src = tf.extractfile(target)
            if src is None:
                raise RuntimeError("Failed to read language_server from tarball")
            with src, extracted.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)

            verify_elf_aarch64(extracted)
            raw_sha256 = sha256_file(extracted)
            print(f"[sha256] language_server (uncompressed): {raw_sha256}")

            with zipfile.ZipFile(out_zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                zf.write(extracted, arcname="language_server")

    return raw_sha256


def parse_apt_packages_text(text: str, wanted: set[str]) -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    for line in text.splitlines():
        if not line:
            pkg = current.get("Package")
            if pkg in wanted and pkg not in found:
                found[pkg] = current
            current = {}
            continue
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            current[k.strip()] = v.strip()
    pkg = current.get("Package")
    if pkg in wanted and pkg not in found:
        found[pkg] = current
    return found


def resolve_symlink_inside(candidate: Path, root: Path) -> Path | None:
    target = candidate
    for _ in range(10):
        if not target.is_symlink():
            break
        link = os.readlink(target)
        if os.path.isabs(link):
            target = root / link.lstrip("/")
        else:
            target = target.parent / link
    return target if target.is_file() else None


def build_termux_android_glibc(work_dir: Path, out_zip: Path) -> dict:
    packages_txt = work_dir / "termux_glibc_Packages"
    download_file(TERMUX_GLIBC_PACKAGES_URL, packages_txt)
    wanted = set(TERMUX_GLIBC_REQUIRED_PACKAGES)
    pkg_index = parse_apt_packages_text(
        packages_txt.read_text(encoding="utf-8", errors="replace"), wanted
    )
    missing = wanted - set(pkg_index.keys())
    if missing:
        raise RuntimeError(f"Missing Termux glibc ARM64 packages in index: {sorted(missing)}")

    extract_root = work_dir / "termux_glibc_root"
    extract_root.mkdir(parents=True, exist_ok=True)
    provenance = {}

    for pkg_name in TERMUX_GLIBC_REQUIRED_PACKAGES:
        meta = pkg_index[pkg_name]
        deb_rel = meta["Filename"]
        expected_sha = meta["SHA256"]
        deb_url = f"{TERMUX_GLIBC_MIRROR}/{deb_rel}"
        deb_path = work_dir / f"{pkg_name}.deb"

        actual_sha = download_file(deb_url, deb_path)
        if actual_sha.lower() != expected_sha.lower():
            raise RuntimeError(
                f"Termux glibc SHA-256 mismatch for {pkg_name}: expected={expected_sha} actual={actual_sha}"
            )
        subprocess.run(["dpkg-deb", "-x", str(deb_path), str(extract_root)], check=True)
        provenance[pkg_name] = {
            "version": meta.get("Version", ""),
            "url": deb_url,
            "sha256": actual_sha,
        }

    all_sonames = sorted(CRITICAL_GLIBC_SONAMES) + OPTIONAL_GLIBC_SONAMES
    bundled_libs = {}
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for soname in all_sonames:
            resolved = None
            for match in extract_root.rglob(soname):
                cand = resolve_symlink_inside(match, extract_root)
                if cand is not None:
                    resolved = cand
                    break
            if resolved is None:
                if soname in CRITICAL_GLIBC_SONAMES:
                    raise RuntimeError(f"Could not locate required {soname} in Termux glibc packages")
                continue
            verify_elf_aarch64(resolved)
            zf.write(resolved, arcname=soname)
            bundled_libs[soname] = sha256_file(resolved)

    return {
        "termux_glibc_packages": provenance,
        "glibc_libraries_sha256": bundled_libs,
    }


def build_official_ca_certs(work_dir: Path, out_certs: Path) -> dict:
    packages_gz = work_dir / "debian_Packages.gz"
    download_file(DEBIAN_PACKAGES_URL, packages_gz)
    with gzip.open(packages_gz, "rt", encoding="utf-8", errors="replace") as f:
        pkg_index = parse_apt_packages_text(f.read(), {"ca-certificates"})
    if "ca-certificates" not in pkg_index:
        raise RuntimeError("Could not find ca-certificates in Debian Bookworm index")

    meta = pkg_index["ca-certificates"]
    deb_url = f"{DEBIAN_MIRROR}/{meta['Filename']}"
    expected_sha = meta["SHA256"]
    deb_path = work_dir / "ca-certificates.deb"
    actual_sha = download_file(deb_url, deb_path)
    if actual_sha.lower() != expected_sha.lower():
        raise RuntimeError(
            f"Debian ca-certificates SHA-256 mismatch: expected={expected_sha} actual={actual_sha}"
        )

    extract_root = work_dir / "debian_certs_root"
    extract_root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["dpkg-deb", "-x", str(deb_path), str(extract_root)], check=True)

    certs_src = extract_root / "usr" / "share" / "ca-certificates" / "mozilla"
    crt_files = sorted(certs_src.glob("*.crt"))
    if len(crt_files) < 50:
        raise RuntimeError(f"Unexpectedly few Mozilla CA certificates found: {len(crt_files)}")
    with out_certs.open("wb") as out_f:
        for crt in crt_files:
            out_f.write(crt.read_bytes())
            out_f.write(b"\n")
    print(f"[certs] Bundled {len(crt_files)} official Mozilla/Debian root CAs")

    return {
        "ca_certificates_package": {
            "version": meta.get("Version", ""),
            "url": deb_url,
            "sha256": actual_sha,
        },
        "ca_certificates_count": len(crt_files),
        "ca_certificates_sha256": sha256_file(out_certs),
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    out_dir = repo_root / "app" / "src" / "main" / "assets" / "runtime"
    out_dir.mkdir(parents=True, exist_ok=True)

    override_url = os.environ.get("ANTIGRAVITY_URL") or (sys.argv[1] if len(sys.argv) > 1 else None)
    tarball_url, build_id = resolve_official_antigravity_url(override_url)
    semver = build_id.split("-", 1)[0]

    with tempfile.TemporaryDirectory(prefix="agy_official_") as tmp:
        work_dir = Path(tmp)
        tarball_path = work_dir / "Antigravity.tar.gz"
        tarball_sha = download_file(tarball_url, tarball_path)
        manifest_sha = verify_optional_google_manifest(tarball_url, tarball_sha)

        ls_zip_path = out_dir / "language_server.zip"
        ls_raw_sha = extract_language_server(tarball_path, ls_zip_path)

        glibc_zip = out_dir / "glibc-arm64.zip"
        glibc_info = build_termux_android_glibc(work_dir, glibc_zip)

        ca_certs = out_dir / "ca-certificates.crt"
        certs_info = build_official_ca_certs(work_dir, ca_certs)

    manifest = {
        "antigravity_version": semver,
        "antigravity_build_id": build_id,
        "antigravity_source_url": tarball_url,
        "antigravity_tarball_sha256": tarball_sha,
        "antigravity_manifest_verified_sha256": manifest_sha,
        "language_server_sha256": ls_raw_sha,
        "language_server_zip_sha256": sha256_file(ls_zip_path),
        "glibc_zip_sha256": sha256_file(glibc_zip),
        **glibc_info,
        **certs_info,
    }
    manifest_path = out_dir / "runtime-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[done] Wrote provenance manifest to {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
