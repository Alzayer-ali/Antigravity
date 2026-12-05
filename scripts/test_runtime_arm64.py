#!/usr/bin/env python3
"""
Native ARM64 runtime smoke test for the bundled glibc-arm64.zip + language_server.zip.
Verifies:
  1. Official Debian ARM64 ld-linux-aarch64.so.1 can load and execute language_server.
  2. language_server starts on 127.0.0.1 and serves the local HTTPS web UI (HTTP 200).
"""

import ctypes
import os
import platform
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path


def install_android_seccomp_filter() -> None:
    """
    Installs an AArch64 kernel seccomp-bpf filter that traps (SIGSYS) syscalls
    blocked by Android's app Zygote policy (rseq, set_robust_list, clone3,
    openat2, faccessat2, futex_waitv). If glibc or language_server invokes any
    of these, the kernel immediately kills it with SIGSYS — reproducing real
    Android behavior on native ARM64 Linux.
    """
    if platform.machine().lower() not in ("aarch64", "arm64"):
        return

    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2

    BPF_LD = 0x00
    BPF_W = 0x00
    BPF_ABS = 0x20
    BPF_JMP = 0x05
    BPF_JEQ = 0x10
    BPF_K = 0x00
    BPF_RET = 0x06

    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_TRAP = 0x00030000  # Sends SIGSYS, matching Android app seccomp

    # AArch64 Linux syscall numbers blocked on Android apps
    BLOCKED_SYSCALLS = [
        293,  # rseq
        99,   # set_robust_list
        435,  # clone3
        437,  # openat2
        439,  # faccessat2
        449,  # futex_waitv
    ]

    insns = [
        # Load syscall number (offset 0 of struct seccomp_data)
        struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
    ]
    n = len(BLOCKED_SYSCALLS)
    for idx, nr in enumerate(BLOCKED_SYSCALLS):
        # If nr matches, jump to TRAP (at end: remaining checks + 1 ALLOW)
        jump_to_trap = (n - idx)
        insns.append(struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, jump_to_trap, 0, nr))

    insns.append(struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW))
    insns.append(struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP))

    buf = b"".join(insns)
    arr = (ctypes.c_ubyte * len(buf)).from_buffer_copy(buf)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    prog = SockFprog(len(insns), ctypes.addressof(arr))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP) failed")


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
        for f in glibc_dir.iterdir():
            if f.is_file():
                os.chmod(f, 0o755)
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
            "GLIBC_TUNABLES": "glibc.pthread.rseq=0",
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
        }

        prefix = runner_prefix()

        # 1. Verify binary starts under Android-matching seccomp-bpf filter
        print("=== [1] Checking language_server --help under Android seccomp-bpf filter ===")
        help_res = subprocess.run(
            prefix + [str(ld_linux), "--library-path", str(glibc_dir), str(ls_bin), "--help"],
            env=env,
            preexec_fn=install_android_seccomp_filter,
            capture_output=True,
            text=True,
            timeout=20,
        )
        print(f"[seccomp --help] returncode={help_res.returncode}")
        if help_res.returncode < 0:
            raise RuntimeError(f"Killed by signal {-help_res.returncode} under Android seccomp filter!")

        # 2. Launch language_server with --http_server_port + --csrf_token under Android seccomp-bpf filter
        port = alloc_port()
        csrf_token = "test-session-csrf-token-123456"
        cmd = prefix + [
            str(ld_linux),
            "--library-path", str(glibc_dir),
            str(ls_bin),
            "--standalone",
            "--override_ide_name", "antigravity",
            "--subclient_type", "hub",
            "--override_ide_version", "2.38.0",
            "--http_server_port", str(port),
            "--csrf_token", csrf_token,
            "--app_data_dir", "antigravity",
        ]
        print(f"=== [2] Starting language_server on http://127.0.0.1:{port} under Android seccomp-bpf ===")
        proc = subprocess.Popen(
            cmd,
            cwd=str(home_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            preexec_fn=install_android_seccomp_filter,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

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

        http_ok = False
        if ready:
            print(f"[OK] TCP port 127.0.0.1:{port} is LISTENING!")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                    body = resp.read().decode("utf-8", errors="replace")
                    print(f"[OK] HTTP GET / -> status={resp.status}, length={len(body)}")
                    print("=== index.html ===")
                    print(body[:2000])
                    http_ok = (resp.status == 200 and "<!doctype html>" in body.lower())
            except Exception as e:
                print(f"[FAIL] HTTP GET failed: {e}")

            # Verify rendered DOM via headless Chromium if available
            chromium = shutil.which("chromium-browser") or shutil.which("chromium") or shutil.which("google-chrome")
            if http_ok and chromium:
                print(f"=== [2b] Rendering UI in headless browser ({chromium}) ===")
                url = f"http://127.0.0.1:{port}/#t={csrf_token}"
                res = subprocess.run(
                    [chromium, "--headless=new", "--no-sandbox", "--disable-gpu",
                     "--virtual-time-budget=8000", "--dump-dom", url],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                dom = res.stdout or ""
                print(f"[browser] exit={res.returncode}, dom_len={len(dom)}")
                print(f"[browser stderr] {(res.stderr or '')[:1000]}")
                # Check that #root actually rendered children (not empty white screen)
                if 'id="root"></div>' in dom or len(dom) < 800:
                    print("[FAIL] Web UI rendered empty #root (white screen)!")
                    print(dom[:2000])
                    http_ok = False
                else:
                    print("[OK] Web UI rendered non-empty DOM inside #root!")

        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()

        print("=== [3] language_server output ===")
        print(out[-4000:] if out else "(no output)")
        return 0 if (ready and http_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
