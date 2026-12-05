#!/usr/bin/env python3
"""
Fetches ONLY official runtime components for Antigravity Android directly from
Google and Debian servers over HTTPS, verifying strict URL allowlists, ELF
architecture headers, and SHA-256 checksums.

Outputs into app/src/main/assets/runtime/:
  - language_server.gz      (official Google Antigravity Linux ARM64 binary)
  - glibc-arm64.zip         (official Debian Bookworm ARM64 glibc + libstdc++ + zlib)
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
DEBIAN_MIRROR = "https://deb.debian.org/debian"
DEBIAN_PACKAGES_URL = f"{DEBIAN_MIRROR}/dists/bookworm/main/binary-arm64/Packages.gz"
DEBIAN_REQUIRED_PACKAGES = [
    "libc6",
    "libstdc++6",
    "libgcc-s1",
    "zlib1g",
    "ca-certificates",
]

REQUIRED_GLIBC_SONAMES = [
    "ld-linux-aarch64.so.1",
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libresolv.so.2",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "libz.so.1",
]

ALLOWED_HOSTS = {
    "antigravity.google",
    "storage.googleapis.com",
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

    # Search directly in HTML and any referenced JS chunks on antigravity.google
    pattern = re.compile(
        r"https://storage\.googleapis\.com/antigravity-public/antigravity-hub/"
        r"([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)/linux-arm/Antigravity\.tar\.gz"
    )
    match = pattern.search(html)
    if match:
        return match.group(0), match.group(1)

    # Fallback: check JS bundles hosted on antigravity.google for the download manifest URL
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


def parse_debian_packages(packages_gz: Path) -> dict[str, dict[str, str]]:
    wanted = set(DEBIAN_REQUIRED_PACKAGES)
    found: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}

    with gzip.open(packages_gz, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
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

    missing = wanted - set(found.keys())
    if missing:
        raise RuntimeError(f"Missing Debian ARM64 packages in index: {sorted(missing)}")
    return found


def build_official_glibc_and_certs(work_dir: Path, out_zip: Path, out_certs: Path) -> dict:
    packages_gz = work_dir / "Packages.gz"
    download_file(DEBIAN_PACKAGES_URL, packages_gz)
    pkg_index = parse_debian_packages(packages_gz)

    extract_root = work_dir / "debian_root"
    extract_root.mkdir(parents=True, exist_ok=True)
    provenance = {}

    for pkg_name in DEBIAN_REQUIRED_PACKAGES:
        meta = pkg_index[pkg_name]
        deb_rel = meta["Filename"]
        expected_sha = meta["SHA256"]
        deb_url = f"{DEBIAN_MIRROR}/{deb_rel}"
        deb_path = work_dir / f"{pkg_name}.deb"

        actual_sha = download_file(deb_url, deb_path)
        if actual_sha.lower() != expected_sha.lower():
            raise RuntimeError(
                f"Debian SHA-256 mismatch for {pkg_name}: expected={expected_sha} actual={actual_sha}"
            )
        subprocess.run(["dpkg-deb", "-x", str(deb_path), str(extract_root)], check=True)
        provenance[pkg_name] = {
            "version": meta.get("Version", ""),
            "url": deb_url,
            "sha256": actual_sha,
        }

    # Resolve each required shared library (following symlinks inside extract_root)
    lib_search_dirs = [
        extract_root / "lib" / "aarch64-linux-gnu",
        extract_root / "usr" / "lib" / "aarch64-linux-gnu",
        extract_root / "lib",
    ]
    bundled_libs = {}
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for soname in REQUIRED_GLIBC_SONAMES:
            resolved = None
            for d in lib_search_dirs:
                candidate = d / soname
                if candidate.exists() or candidate.is_symlink():
                    # Follow relative symlinks within extract_root safely
                    target = candidate
                    for _ in range(8):
                        if not target.is_symlink():
                            break
                        link = os.readlink(target)
                        if os.path.isabs(link):
                            target = extract_root / link.lstrip("/")
                        else:
                            target = target.parent / link
                    if target.is_file():
                        resolved = target
                        break
            if resolved is None:
                raise RuntimeError(f"Could not locate {soname} in official Debian ARM64 packages")
            verify_elf_aarch64(resolved)
            zf.write(resolved, arcname=soname)
            bundled_libs[soname] = sha256_file(resolved)

    # Concatenate official Mozilla/Debian root CA certificates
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
        "debian_packages": provenance,
        "glibc_libraries_sha256": bundled_libs,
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
        ca_certs = out_dir / "ca-certificates.crt"
        debian_info = build_official_glibc_and_certs(work_dir, glibc_zip, ca_certs)

    manifest = {
        "antigravity_version": semver,
        "antigravity_build_id": build_id,
        "antigravity_source_url": tarball_url,
        "antigravity_tarball_sha256": tarball_sha,
        "antigravity_manifest_verified_sha256": manifest_sha,
        "language_server_sha256": ls_raw_sha,
        "language_server_zip_sha256": sha256_file(ls_zip_path),
        "glibc_zip_sha256": sha256_file(glibc_zip),
        **debian_info,
    }
    manifest_path = out_dir / "runtime-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[done] Wrote provenance manifest to {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
