"""Behavioural test harness for ../opencode-sandbox.

The harness drives the real script two ways:

* in-process, by loading the script as a module and calling its functions
  (allowlist matching, seccomp filter encoding, proxy, fd/process helpers,
  file writers) - fast, no sandbox needed;
* black-box, by executing the script and asserting on exit codes and stderr,
  plus opt-in end-to-end runs through real bwrap/pasta with a stub `opencode`.

It never writes into the script's directory: every run gets a temporary HOME.

Usage:
    python3 -m unittest discover -s tests -v
    python3 -m unittest discover -s tests -v -k Proxy          # subset
    OPENCODE_SANDBOX_E2E=1 python3 -m unittest discover -s tests -v

Every test pins current, intentional behaviour; add ``expectedFailure`` only
for a known defect that is tracked to be fixed (it then reports "unexpected
success" once the fix lands).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import shutil
import socket
import struct
import subprocess
import sys
import types
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "opencode-sandbox"
E2E_ENABLED = os.environ.get("OPENCODE_SANDBOX_E2E") == "1"


def load_sandbox_module() -> types.ModuleType:
    """Import the extension-less script as a module without running main()."""
    loader = importlib.machinery.SourceFileLoader(
        "opencode_sandbox_under_test", str(SCRIPT)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


sandbox = load_sandbox_module()


def seccomp_instructions(data: bytes) -> list[tuple[int, int, int, int]]:
    return [
        struct.unpack_from("<HBBI", data, offset)
        for offset in range(0, len(data), 8)
    ]


def run_seccomp_filter(
    data: bytes,
    *,
    nr: int,
    arch: int,
    args: tuple[int, ...] = (0, 0, 0, 0, 0, 0),
) -> int:
    """Evaluate a cBPF seccomp filter against a synthetic seccomp_data."""
    padded = tuple(args) + (0,) * (6 - len(args))
    seccomp_data = struct.pack("<IIQ6Q", nr, arch, 0, *padded)
    insns = seccomp_instructions(data)
    pc = 0
    acc = 0
    while True:
        code, jt, jf, k = insns[pc]
        if code == sandbox.BPF_LD_ABS:
            acc = struct.unpack_from("<I", seccomp_data, k)[0]
            pc += 1
        elif code == sandbox.BPF_JEQ:
            pc += 1 + (jt if acc == k else jf)
        elif code == sandbox.BPF_JGE:
            pc += 1 + (jt if acc >= k else jf)
        elif code == sandbox.BPF_JA:
            pc += 1 + k
        elif code == sandbox.BPF_AND:
            acc &= k
            pc += 1
        elif code == sandbox.BPF_RET:
            return k
        else:
            raise AssertionError(f"unexpected BPF opcode {code:#x} at {pc}")


def exchange(port: int, payload: bytes, idle_timeout: float = 5.0) -> bytes:
    """Send payload to 127.0.0.1:port and read until the peer closes."""
    chunks: list[bytes] = []
    with socket.create_connection(("127.0.0.1", port), timeout=idle_timeout) as sock:
        sock.settimeout(idle_timeout)
        sock.sendall(payload)
        while True:
            try:
                data = sock.recv(4096)
            except ConnectionResetError:
                break
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def deeply_nested_json() -> str:
    """Valid JSON that exceeds CPython's recursion limit (~600 KB)."""
    depth = 100_000
    return '{"a":' * depth + "1" + "}" * depth


def openssl_path() -> str | None:
    return shutil.which("openssl")


def run_openssl(*args: str) -> subprocess.CompletedProcess[str]:
    binary = openssl_path()
    if binary is None:
        raise unittest.SkipTest("openssl not installed")
    return subprocess.run(
        [binary, *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def make_openssl_cert(
    directory: Path,
    name: str = "server",
    *,
    cn: str = "127.0.0.1",
    san: str = "IP:127.0.0.1",
    days: int = 365,
    curve: str = "secp384r1",
) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    key = directory / f"{name}.key"
    cert = directory / f"{name}.crt"
    result = run_openssl(
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        f"ec_paramgen_curve:{curve}",
        "-nodes",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-days",
        str(days),
        "-subj",
        f"/CN={cn}",
        "-addext",
        f"subjectAltName={san}",
    )
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    key.chmod(0o600)
    cert.chmod(0o600)
    return cert, key


def make_cert_chain(directory: Path) -> tuple[Path, Path, Path]:
    """Return (fullchain_pem, leaf_key, root_ca) for a 3-level chain."""
    directory.mkdir(parents=True, exist_ok=True)
    root_key = directory / "root.key"
    root_cert = directory / "root.crt"
    ext = directory / "ext.cnf"
    inter_key = directory / "inter.key"
    inter_csr = directory / "inter.csr"
    inter_cert = directory / "inter.crt"
    leaf_key = directory / "leaf.key"
    leaf_csr = directory / "leaf.csr"
    leaf_cert = directory / "leaf.crt"
    fullchain = directory / "fullchain.pem"
    ext.write_text(
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n",
        encoding="utf-8",
    )
    commands = [
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp384r1",
            "-nodes",
            "-keyout",
            str(root_key),
            "-out",
            str(root_cert),
            "-days",
            "10",
            "-subj",
            "/CN=Test Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        [
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp384r1",
            "-nodes",
            "-keyout",
            str(inter_key),
            "-out",
            str(inter_csr),
            "-subj",
            "/CN=Test Intermediate CA",
        ],
        [
            "x509",
            "-req",
            "-in",
            str(inter_csr),
            "-CA",
            str(root_cert),
            "-CAkey",
            str(root_key),
            "-CAcreateserial",
            "-out",
            str(inter_cert),
            "-days",
            "10",
            "-extfile",
            str(ext),
        ],
        [
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp384r1",
            "-nodes",
            "-keyout",
            str(leaf_key),
            "-out",
            str(leaf_csr),
            "-subj",
            "/CN=127.0.0.1",
        ],
        [
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(inter_cert),
            "-CAkey",
            str(inter_key),
            "-CAcreateserial",
            "-out",
            str(leaf_cert),
            "-days",
            "10",
            "-extfile",
            str(ext),
            "-extensions",
            "v3_req",
        ],
    ]
    # Leaf extensions: SAN + CA:FALSE (use a separate ext file for the leaf).
    leaf_ext = directory / "leaf.cnf"
    leaf_ext.write_text(
        "[v3_req]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    commands[4][commands[4].index(str(ext))] = str(leaf_ext)
    for command in commands:
        result = run_openssl(*command)
        if result.returncode != 0:
            raise AssertionError(result.stderr)
    leaf_key.chmod(0o600)
    fullchain.write_bytes(leaf_cert.read_bytes() + inter_cert.read_bytes())
    return fullchain, leaf_key, root_cert


def env_pairs(args: list[str]) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for index, token in enumerate(args):
        if token == "--setenv":
            pairs[args[index + 1]] = args[index + 2]
    return pairs


BWRAP_STUB = """#!/bin/sh
printf '%s\\n' "$@" > "${BWRAP_ARGV_OUT:-/dev/null}"
exit 0
"""

PASTA_STUB = f"""#!{sys.executable}
import os
import sys
import time

args = sys.argv[1:]
argv_out = os.environ.get("PASTA_ARGV_OUT")
if argv_out:
    with open(argv_out, "w", encoding="utf-8") as out:
        out.write("\\n".join(args) + "\\n")
pidfile = args[args.index("--pid") + 1]
with open(pidfile, "w", encoding="utf-8") as out:
    out.write(str(os.getpid()))
time.sleep(30)
"""
