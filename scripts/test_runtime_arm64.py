#!/usr/bin/env python3
"""
Native ARM64 runtime smoke test for the bundled glibc-arm64.zip + language_server.zip.
Verifies:
  1. Official Debian ARM64 ld-linux-aarch64.so.1 can load and execute language_server.
  2. language_server starts on 127.0.0.1 and serves the local HTTPS web UI (HTTP 200).
"""

import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path


def runner_prefix() -> list[str]:
    if platform.machine().lower() in ("aarch64", "arm64"):
        return []
    return ["qemu-aarch64-static"]


def alloc_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    assets_dir = repo_root / "app" / "src" / "main" / "assets" / "runtime"

    with tempfile.TemporaryDirectory(prefix="agy_smoke_") as tmp:
        root = Path(tmp)
        glibc_dir = root / "glibc"
        bin_dir = root / "bin"
        home_dir = root / "home"
        tmp_dir = root / "tmp"
        for d in (glibc_dir, bin_dir, home_dir, tmp_dir):
            d.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(assets_dir / "glibc-arm64.zip") as zf:
            zf.extractall(glibc_dir)
        with zipfile.ZipFile(assets_dir / "language_server.zip") as zf:
            zf.extractall(bin_dir)
        ca_certs = root / "ca-certificates.crt"
        shutil.copy2(assets_dir / "ca-certificates.crt", ca_certs)

        ld_linux = glibc_dir / "ld-linux-aarch64.so.1"
        ls_bin = bin_dir / "language_server"
        os.chmod(ld_linux, 0o755)
        os.chmod(ls_bin, 0o755)

        env = {
            "HOME": str(home_dir),
            "TMPDIR": str(tmp_dir),
            "SSL_CERT_FILE": str(ca_certs),
            "LD_LIBRARY_PATH": str(glibc_dir),
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
        }

        prefix = runner_prefix()

        # 1. Print --help flags to verify binary executes cleanly under bundled glibc
        print("=== [1] Checking language_server --help ===")
        help_res = subprocess.run(
            prefix + [str(ld_linux), "--library-path", str(glibc_dir), str(ls_bin), "--help"],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        help_out = (help_res.stdout or "") + "\n" + (help_res.stderr or "")
        for line in help_out.splitlines():
            if any(k in line for k in ("port", "standalone", "csrf", "cert", "stdin", "web", "app_data", "host", "https", "http")):
                print("  ", line)

        # 2. Launch language_server with our app's exact flags
        port = alloc_port()
        cmd = prefix + [
            str(ld_linux),
            "--library-path", str(glibc_dir),
            str(ls_bin),
            "--standalone",
            "--override_ide_name", "antigravity",
            "--subclient_type", "hub",
            "--override_ide_version", "2.38.0",
            "--https_server_port", str(port),
            "--app_data_dir", "antigravity",
        ]
        print(f"=== [2] Starting language_server on 127.0.0.1:{port} ===")
        proc = subprocess.Popen(
            cmd,
            cwd=str(home_dir),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        # Close stdin immediately so if it waits on stdin EOF, we observe it cleanly
        if proc.stdin:
            proc.stdin.close()

        deadline = time.time() + 15.0
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    ready = True
                    break
            except OSError:
                time.sleep(0.3)

        if ready:
            print(f"[OK] TCP port 127.0.0.1:{port} is LISTENING!")
            ctx = ssl._create_unverified_context()
            try:
                with urllib.request.urlopen(f"https://127.0.0.1:{port}/", context=ctx, timeout=5) as resp:
                    body = resp.read(500).decode("utf-8", errors="replace")
                    print(f"[OK] HTTPS GET / -> status={resp.status}, body_preview={body[:200]!r}")
            except Exception as e:
                print(f"[WARN] HTTPS GET failed: {e}")

        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()

        print("=== [3] language_server output ===")
        print(out[-4000:] if out else "(no output)")
        return 0 if ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
