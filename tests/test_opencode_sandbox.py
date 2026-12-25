#!/usr/bin/env python3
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

import asyncio
import datetime
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from collections.abc import Callable
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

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


class ModuleImportTest(unittest.TestCase):
    def test_script_is_executable_python(self) -> None:
        self.assertTrue(SCRIPT.is_file(), f"missing {SCRIPT}")
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(source.startswith("#!/usr/bin/env python3\n"))
        compile(source, str(SCRIPT), "exec")
        self.assertTrue(os.access(SCRIPT, os.X_OK))

    def test_import_has_no_side_effects(self) -> None:
        self.assertEqual(sandbox.__name__, "opencode_sandbox_under_test")
        self.assertTrue(hasattr(sandbox, "main"))
        self.assertEqual(str(sandbox.HOME), os.environ.get("HOME") or str(Path.home()))

    def test_default_allowlist_contains_expected_providers(self) -> None:
        patterns = sandbox.split_patterns(sandbox.DEFAULT_ALLOW_HOSTS)
        self.assertIn("openrouter.ai", patterns)
        self.assertIn("models.dev", patterns)
        self.assertIn("*.opencode.ai", patterns)
        self.assertIn("mcp.exa.ai", patterns)
        self.assertIn("opencode-notify-relay.anomalyco.workers.dev", patterns)
        # The notify relay is allowlisted as an exact host; the workers.dev
        # wildcard stays remote-pair-only.
        self.assertNotIn("*.anomalyco.workers.dev", patterns)


class MatchesHostTest(unittest.TestCase):
    patterns = ("openrouter.ai", "*.example.com", "*.ollama.com")

    def test_matching(self) -> None:
        cases = {
            "openrouter.ai": True,
            "OPENROUTER.AI": True,
            "openrouter.ai.": True,
            "openrouter.ai.evil.com": False,
            "api.openrouter.ai": False,
            "a.example.com": True,
            "a.b.example.com": True,
            "example.com": False,
            "evilexample.com": False,
            "example.com.evil.net": False,
            "x.ollama.com": True,
            "": False,
        }
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(sandbox.matches_host(host, self.patterns), expected)

    def test_empty_patterns_match_nothing(self) -> None:
        self.assertFalse(sandbox.matches_host("openrouter.ai", ()))

    def test_wildcard_pattern_needs_a_label(self) -> None:
        # "*.example.com" must not match the bare apex domain.
        self.assertFalse(sandbox.matches_host("example.com", ("*.example.com",)))


class SplitPatternsTest(unittest.TestCase):
    def test_separators(self) -> None:
        cases = {
            "a b": ["a", "b"],
            "a,b": ["a", "b"],
            "a, b": ["a", "b"],
            "  a   b  ": ["a", "b"],
            "a,,b": ["a", "b"],
            "": [],
            "   ": [],
            ",": [],
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(sandbox.split_patterns(value), expected)


class IsPublicIpTest(unittest.TestCase):
    def test_classification(self) -> None:
        cases = {
            "1.1.1.1": True,
            "8.8.8.8": True,
            "2606:4700:4700::1111": True,
            "127.0.0.1": False,
            "10.1.2.3": False,
            "172.16.0.1": False,
            "192.168.1.1": False,
            "169.254.169.254": False,
            "224.0.0.1": False,
            "255.255.255.255": False,
            "0.0.0.0": False,
            "::1": False,
            "fe80::1": False,
            "fd00::1": False,
            "::ffff:8.8.8.8": True,
            "::ffff:127.0.0.1": False,
            "8.8.8.8%eth0": True,
            "not-an-ip": False,
            "": False,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(sandbox.is_public_ip(value), expected)

    def test_cgnat_range_is_rejected(self) -> None:
        """M2: 100.64.0.0/10 (CGNAT/Tailscale) is rejected explicitly."""
        self.assertFalse(sandbox.is_public_ip("100.64.0.1"))

    def test_special_purpose_ranges_are_rejected(self) -> None:
        for value in (
            "192.0.0.9",  # IETF protocol assignments
            "192.0.2.1",  # TEST-NET-1
            "198.18.0.1",  # benchmarking
            "198.51.100.1",  # TEST-NET-2
            "203.0.113.1",  # TEST-NET-3
            "240.0.0.1",  # reserved
            "64:ff9b::808:808",  # NAT64
            "64:ff9b:1::1",  # NAT64 local-use
            "2001::1",  # Teredo
            "2002::1",  # 6to4
        ):
            with self.subTest(value=value):
                self.assertFalse(sandbox.is_public_ip(value))


class ProjectKeyTest(unittest.TestCase):
    def test_default_key_is_derived_from_project_dir(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENCODE_SANDBOX_PROJECT_KEY", None)
            key = sandbox.project_key_from_env(Path("/tmp/project"))
        expected = "project-" + hashlib.sha256(b"/tmp/project").hexdigest()[:16]
        self.assertEqual(key, expected)

    def test_default_key_normalizes_basename(self) -> None:
        cases = {
            Path("/tmp/My Project"): "My_Project",
            Path("/tmp/a(b)c+d"): "a_b_c_d",
            Path("/tmp/.hidden"): "hidden",
            Path("/tmp/-leading"): "leading",
            Path("/tmp/" + "x" * 80): "x" * 47,
        }
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENCODE_SANDBOX_PROJECT_KEY", None)
            for path, stem in cases.items():
                with self.subTest(path=path):
                    key = sandbox.project_key_from_env(path)
                    digest = hashlib.sha256(str(path).encode()).hexdigest()[:16]
                    self.assertEqual(key, f"{stem}-{digest}")
                    self.assertLessEqual(len(key), 64)
                    self.assertRegex(key, r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

    def test_default_key_root_falls_back_to_hash(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENCODE_SANDBOX_PROJECT_KEY", None)
            key = sandbox.project_key_from_env(Path("/"))
        self.assertEqual(key, hashlib.sha256(b"/").hexdigest()[:16])

    def test_valid_keys_are_accepted(self) -> None:
        for key in ("good-key_1.2", "a" * 64, "0abc"):
            with self.subTest(key=key):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_PROJECT_KEY": key}, clear=False
                ):
                    self.assertEqual(
                        sandbox.project_key_from_env(Path("/tmp/project")), key
                    )

    def test_invalid_keys_are_rejected(self) -> None:
        for key in (
            "../x",
            "a/b",
            ".",
            "..",
            "-leading",
            "a" * 65,
            "",
            "project",
            "shared",
        ):
            with self.subTest(key=key):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_PROJECT_KEY": key}, clear=False
                ):
                    with redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            sandbox.project_key_from_env(Path("/tmp/project"))


class SplitAuthorityTest(unittest.TestCase):
    def test_valid(self) -> None:
        cases = {
            "example.com:443": ("example.com", 443),
            "example.com:1": ("example.com", 1),
            "[::1]:443": ("::1", 443),
            "[2606:4700::1111]:443": ("2606:4700::1111", 443),
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(sandbox.split_authority(value), expected)

    def test_invalid(self) -> None:
        for value in (
            "example.com",
            "example.com:",
            ":443",
            "[::1]",
            "example.com:https",
            "",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    sandbox.split_authority(value)

    def test_empty_bracketed_host_is_yielded_but_never_matches(self) -> None:
        # Current behaviour: "[]:443" is accepted with an empty host, which the
        # allowlist check then refuses. Pinned for the refactor.
        self.assertEqual(sandbox.split_authority("[]:443"), ("", 443))
        self.assertFalse(sandbox.matches_host("", ("openrouter.ai",)))

    def test_extra_colons_are_not_silently_dropped(self) -> None:
        # Current behaviour: rpartition keeps the leading part as "host", which
        # the allowlist then rejects. Pinned so a refactor cannot turn
        # "a:b:443" into host "b".
        host, port = sandbox.split_authority("a:b:443")
        self.assertEqual((host, port), ("a:b", 443))
        self.assertFalse(sandbox.matches_host(host, ("b",)))


class BpfAssemblerTest(unittest.TestCase):
    def test_forward_jump_is_resolved(self) -> None:
        asm = sandbox.BpfAssembler()
        asm.jeq(1, "target")
        asm.ret(sandbox.SECCOMP_RET_KILL_PROCESS)
        asm.label("target")
        asm.ret(sandbox.SECCOMP_RET_ALLOW)
        insns = seccomp_instructions(asm.emit())
        self.assertEqual(len(insns), 3)
        self.assertEqual(insns[0][1], 1)  # jt jumps over the KILL
        self.assertEqual(insns[1][3], sandbox.SECCOMP_RET_KILL_PROCESS)
        self.assertEqual(insns[2][3], sandbox.SECCOMP_RET_ALLOW)

    def test_jump_beyond_255_raises(self) -> None:
        asm = sandbox.BpfAssembler()
        asm.jeq(1, "far")
        for _ in range(300):
            asm.ret(sandbox.SECCOMP_RET_ALLOW)
        asm.label("far")
        asm.ret(sandbox.SECCOMP_RET_ALLOW)
        with self.assertRaises(ValueError):
            asm.emit()

    def test_emit_is_stable(self) -> None:
        asm = sandbox.BpfAssembler()
        asm.jeq(7, "hit")
        asm.ret(sandbox.SECCOMP_RET_ALLOW)
        asm.label("hit")
        asm.ret(sandbox.SECCOMP_RET_ERRNO_EPERM)
        first = asm.emit()
        self.assertEqual(first, asm.emit())

    def test_instruction_encoding_is_8_bytes(self) -> None:
        asm = sandbox.BpfAssembler()
        asm.ld(4)
        asm.ret(sandbox.SECCOMP_RET_ALLOW)
        data = asm.emit()
        self.assertEqual(len(data), 16)
        self.assertEqual(seccomp_instructions(data)[0], (sandbox.BPF_LD_ABS, 0, 0, 4))

    def test_backward_jump_raises(self) -> None:
        asm = sandbox.BpfAssembler()
        asm.label("start")
        asm.ret(sandbox.SECCOMP_RET_ALLOW)
        asm.ja("start")
        with self.assertRaises(ValueError):
            asm.emit()


@unittest.skipUnless(sys.platform.startswith("linux"), "seccomp filter is Linux-only")
class SeccompFilterTest(unittest.TestCase):
    def setUp(self) -> None:
        machine = os.uname().machine.lower()
        if machine not in ("x86_64", "amd64", "aarch64", "arm64", "riscv64"):
            self.skipTest(f"unsupported architecture {machine}")
        self.data = sandbox.build_seccomp_filter()
        self.assertIsNotNone(self.data)

    def test_returns_bytes(self) -> None:
        assert self.data is not None
        self.assertEqual(len(self.data) % 8, 0)
        self.assertGreater(len(self.data), 32)

    def test_first_instruction_checks_arch(self) -> None:
        assert self.data is not None
        first = seccomp_instructions(self.data)[0]
        self.assertEqual(first, (sandbox.BPF_LD_ABS, 0, 0, 4))

    def test_arch_mismatch_kills(self) -> None:
        assert self.data is not None
        insns = seccomp_instructions(self.data)
        self.assertEqual(
            insns[2], (sandbox.BPF_RET, 0, 0, sandbox.SECCOMP_RET_KILL_PROCESS)
        )

    def test_actions_are_limited_to_known_set(self) -> None:
        assert self.data is not None
        allowed_actions = {
            sandbox.SECCOMP_RET_ALLOW,
            sandbox.SECCOMP_RET_KILL_PROCESS,
            sandbox.SECCOMP_RET_ERRNO_EPERM,
            sandbox.SECCOMP_RET_ERRNO_ENOSYS,
        }
        for code, _jt, _jf, k in seccomp_instructions(self.data):
            if code == sandbox.BPF_RET:
                self.assertIn(k, allowed_actions)

    def test_clone_namespace_mask_and_socket_allowlist_present(self) -> None:
        assert self.data is not None
        k_values = {k for _code, _jt, _jf, k in seccomp_instructions(self.data)}
        self.assertIn(sandbox.CLONE_NAMESPACE_FLAGS, k_values)
        for domain in sandbox.SOCK_DOMAIN_ALLOWLIST:
            self.assertIn(domain, k_values)

    def arch(self) -> int:
        machine = os.uname().machine.lower()
        if machine in ("x86_64", "amd64"):
            return sandbox.AUDIT_ARCH_X86_64
        if machine in ("aarch64", "arm64"):
            return sandbox.AUDIT_ARCH_AARCH64
        return sandbox.AUDIT_ARCH_RISCV64

    def syscall(self, name: str) -> int:
        machine = os.uname().machine.lower()
        table = (
            sandbox.SYSCALLS_X86_64
            if machine in ("x86_64", "amd64")
            else sandbox.SYSCALLS_GENERIC
        )
        return table[name]

    def evaluate(self, nr: int, args: tuple[int, ...] = (0,) * 6) -> int:
        assert self.data is not None
        return run_seccomp_filter(self.data, nr=nr, arch=self.arch(), args=args)

    def test_semantic_default_allow_and_blocked_syscalls(self) -> None:
        assert self.data is not None
        self.assertEqual(
            run_seccomp_filter(self.data, nr=9999, arch=self.arch()),
            sandbox.SECCOMP_RET_ALLOW,
        )
        for name in ("mount", "ptrace", "bpf", "unshare", "setns"):
            with self.subTest(syscall=name):
                self.assertEqual(
                    self.evaluate(self.syscall(name)),
                    sandbox.SECCOMP_RET_ERRNO_EPERM,
                )
        for name in ("io_uring_setup", "io_uring_enter", "clone3"):
            with self.subTest(syscall=name):
                self.assertEqual(
                    self.evaluate(self.syscall(name)),
                    sandbox.SECCOMP_RET_ERRNO_ENOSYS,
                )

    def test_semantic_arch_mismatch_and_x32_are_killed(self) -> None:
        assert self.data is not None
        self.assertEqual(
            run_seccomp_filter(self.data, nr=self.syscall("mount"), arch=0xDEADBEEF),
            sandbox.SECCOMP_RET_KILL_PROCESS,
        )
        if os.uname().machine.lower() in ("x86_64", "amd64"):
            self.assertEqual(
                self.evaluate(0x40000000 | self.syscall("mount")),
                sandbox.SECCOMP_RET_KILL_PROCESS,
            )

    def test_semantic_socket_domain_and_type_allowlist(self) -> None:
        socket_nr = self.syscall("socket")
        allow = sandbox.SECCOMP_RET_ALLOW
        eperm = sandbox.SECCOMP_RET_ERRNO_EPERM
        cases = {
            (1, 1): allow,  # AF_UNIX, SOCK_STREAM
            (2, 1): allow,  # AF_INET, SOCK_STREAM
            (10, 2): allow,  # AF_INET6, SOCK_DGRAM
            (16, 2): allow,  # AF_NETLINK, SOCK_DGRAM
            (2, 0x801): allow,  # SOCK_STREAM | SOCK_NONBLOCK
            (2, 0x5412): allow,  # not RAW/PACKET; must not fall into the ioctl arm
            (17, 1): eperm,  # AF_PACKET
            (2, 3): eperm,  # SOCK_RAW
            (2, 10): eperm,  # SOCK_PACKET
            (10, 3): eperm,  # AF_INET6, SOCK_RAW
        }
        for (domain, sock_type), expected in cases.items():
            with self.subTest(domain=domain, type=sock_type):
                self.assertEqual(
                    self.evaluate(socket_nr, args=(domain, sock_type)),
                    expected,
                )

    def test_semantic_clone_namespace_flags_are_denied(self) -> None:
        clone_nr = self.syscall("clone")
        allow = sandbox.SECCOMP_RET_ALLOW
        eperm = sandbox.SECCOMP_RET_ERRNO_EPERM
        self.assertEqual(self.evaluate(clone_nr), allow)
        self.assertEqual(self.evaluate(clone_nr, args=(17,)), allow)  # SIGCHLD
        for flag in (
            0x10000000,  # CLONE_NEWUSER
            0x40000000,  # CLONE_NEWNET
            0x00020000,  # CLONE_NEWNS
            0x02000000,  # CLONE_NEWPID
            0x04000000,  # CLONE_NEWUTS
            0x08000000,  # CLONE_NEWIPC
            0x00000080,  # CLONE_NEWTIME
        ):
            with self.subTest(flag=hex(flag)):
                self.assertEqual(self.evaluate(clone_nr, args=(flag,)), eperm)
        self.assertEqual(
            self.evaluate(clone_nr, args=(0x10000000 | 17,)), eperm
        )

    def test_semantic_ioctl_blocks_only_tiocsti(self) -> None:
        ioctl_nr = self.syscall("ioctl")
        allow = sandbox.SECCOMP_RET_ALLOW
        eperm = sandbox.SECCOMP_RET_ERRNO_EPERM
        # unknown/benign requests stay allowed so the TUI keeps working.
        self.assertEqual(self.evaluate(ioctl_nr), allow)
        self.assertEqual(self.evaluate(ioctl_nr, args=(0, 0)), allow)
        self.assertEqual(self.evaluate(ioctl_nr, args=(0, 0x5413)), allow)  # TIOCGWINSZ
        # TIOCSTI (terminal injection) is denied.
        self.assertEqual(
            self.evaluate(ioctl_nr, args=(0, sandbox.TIOCSTI)), eperm
        )
        self.assertEqual(sandbox.TIOCSTI, 0x5412)

    def test_ioctl_is_in_both_syscall_tables(self) -> None:
        self.assertIn("ioctl", sandbox.SYSCALLS_X86_64)
        self.assertIn("ioctl", sandbox.SYSCALLS_GENERIC)

    def test_filter_is_deterministic(self) -> None:
        self.assertEqual(self.data, sandbox.build_seccomp_filter())

    def action_for(self, number: int) -> int | None:
        assert self.data is not None
        insns = seccomp_instructions(self.data)
        for idx, (code, jt, _jf, k) in enumerate(insns):
            if code == sandbox.BPF_JEQ and k == number:
                target = idx + 1 + jt
                if 0 <= target < len(insns) and insns[target][0] == sandbox.BPF_RET:
                    return insns[target][3]
        return None

    def test_blocked_syscalls_report_eperm(self) -> None:
        for name in ("mount", "ptrace", "bpf", "fanotify_init"):
            with self.subTest(syscall=name):
                self.assertEqual(
                    self.action_for(self.syscall(name)),
                    sandbox.SECCOMP_RET_ERRNO_EPERM,
                )

    def test_io_uring_reports_enosys(self) -> None:
        for name in (
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
            "clone3",
        ):
            with self.subTest(syscall=name):
                self.assertEqual(
                    self.action_for(self.syscall(name)),
                    sandbox.SECCOMP_RET_ERRNO_ENOSYS,
                )

    def test_unsupported_arch_returns_none(self) -> None:
        fake = os.uname_result(["Linux", "host", "6.0", "#1", "s390x"])
        with mock.patch.object(sandbox.os, "uname", return_value=fake):
            self.assertIsNone(sandbox.build_seccomp_filter())

    def test_disabled_by_env(self) -> None:
        with mock.patch.dict(os.environ, {"OPENCODE_SANDBOX_RUNTIME_SECCOMP": "0"}):
            self.assertIsNone(sandbox.open_seccomp_filter())

    def test_open_filter_returns_seekable_fd(self) -> None:
        handle = sandbox.open_seccomp_filter()
        if handle is None:
            self.skipTest("unsupported architecture")
        try:
            self.assertTrue(os.get_inheritable(handle.fileno()))
            self.assertTrue(handle.read())
        finally:
            handle.close()


class PickPortTest(unittest.TestCase):
    def test_port_in_range_and_free(self) -> None:
        port = sandbox.pick_port()
        self.assertIsNotNone(port)
        assert port is not None
        self.assertGreaterEqual(port, 42000)
        self.assertLessEqual(port, 50000)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", port))


class LogTailTest(unittest.TestCase):
    def test_none_and_missing(self) -> None:
        self.assertEqual(sandbox.log_tail(None), "")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(sandbox.log_tail(Path(tmp) / "absent.log"), "")

    def test_returns_last_lines_prefixed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            path.write_text("".join(f"line{i}\n" for i in range(10)), encoding="utf-8")
            self.assertEqual(
                sandbox.log_tail(path),
                "\nline5\nline6\nline7\nline8\nline9",
            )

    def test_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            path.write_text("", encoding="utf-8")
            self.assertEqual(sandbox.log_tail(path), "")


class TunnelIdleTimeoutTest(unittest.TestCase):
    def test_default_and_explicit_values(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENCODE_SANDBOX_NETWORK_TUNNEL_IDLE", None)
            self.assertEqual(sandbox.tunnel_idle_timeout(), sandbox.TUNNEL_IDLE_TIMEOUT)
        for raw, expected in (("60", 60.0), ("0", 0.0), ("0.5", 0.5)):
            with self.subTest(raw=raw):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_NETWORK_TUNNEL_IDLE": raw}, clear=False
                ):
                    self.assertEqual(sandbox.tunnel_idle_timeout(), expected)

    def test_invalid_values_are_rejected(self) -> None:
        for raw in ("abc", "-1", "", "nan", "inf", "-inf", "infinity"):
            with self.subTest(raw=raw):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_NETWORK_TUNNEL_IDLE": raw}, clear=False
                ):
                    with redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            sandbox.tunnel_idle_timeout()

    def test_proxy_uses_configured_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ, {"OPENCODE_SANDBOX_NETWORK_TUNNEL_IDLE": "42"}, clear=False
            ):
                proxy = sandbox.SandboxProxy(
                    "127.0.0.1", 0, ("openrouter.ai",), Path(tmp) / "log"
                )
        self.assertEqual(proxy.idle_timeout, 42.0)


class MaxTunnelsTest(unittest.TestCase):
    def test_default_and_explicit_values(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENCODE_SANDBOX_NETWORK_MAX_TUNNELS", None)
            self.assertEqual(sandbox.max_tunnels(), sandbox.MAX_TUNNELS)
        for raw, expected in (("1", 1), ("0", 0), ("64", 64)):
            with self.subTest(raw=raw):
                with mock.patch.dict(
                    os.environ,
                    {"OPENCODE_SANDBOX_NETWORK_MAX_TUNNELS": raw},
                    clear=False,
                ):
                    self.assertEqual(sandbox.max_tunnels(), expected)

    def test_invalid_values_are_rejected(self) -> None:
        for raw in ("abc", "-1", "", "1.5", "nan"):
            with self.subTest(raw=raw):
                with mock.patch.dict(
                    os.environ,
                    {"OPENCODE_SANDBOX_NETWORK_MAX_TUNNELS": raw},
                    clear=False,
                ):
                    with redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            sandbox.max_tunnels()

    def test_proxy_uses_configured_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(
                os.environ,
                {"OPENCODE_SANDBOX_NETWORK_MAX_TUNNELS": "3"},
                clear=False,
            ):
                proxy = sandbox.SandboxProxy(
                    "127.0.0.1", 0, ("openrouter.ai",), Path(tmp) / "log"
                )
        self.assertEqual(proxy.max_tunnels, 3)
        self.assertEqual(sandbox.MAX_TUNNELS, 64)


class WriteSdkShimTest(unittest.TestCase):
    def test_writes_executable_shim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "sdk"
            sandbox.write_sdk_shim(path)
            self.assertEqual(path.read_text(encoding="utf-8"), sandbox.SDK_SHIM)
            self.assertEqual(path.stat().st_mode & 0o777, 0o755)
            self.assertIn("sdkman-init.sh", sandbox.SDK_SHIM)

    def test_symlink_target_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.write_text("keep", encoding="utf-8")
            link = Path(tmp) / "sdk"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                sandbox.write_sdk_shim(link)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")


class WriteSandboxServiceConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config_dir = self.root / "config"
        self.config_dir.mkdir()
        self.target = self.root / "service-config.json"
        patcher = mock.patch.object(sandbox, "CONFIG_DIR", self.config_dir)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_writes_private_random_password(self) -> None:
        password = sandbox.write_sandbox_service_config(self.target, 4567)
        data = json.loads(self.target.read_text(encoding="utf-8"))
        self.assertEqual(data, {"password": password, "port": 4567})
        self.assertRegex(password, r"^[0-9a-f]{64}$")
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.target.read_text(encoding="utf-8").endswith("}\n"))

    def test_password_is_unique_per_run(self) -> None:
        first = sandbox.write_sandbox_service_config(self.target, 4567)
        second = sandbox.write_sandbox_service_config(self.target, 4567)
        self.assertNotEqual(first, second)

    def test_host_password_is_never_reused(self) -> None:
        (self.config_dir / "service.json").write_text(
            json.dumps({"password": "host-secret", "port": 1234}), encoding="utf-8"
        )
        password = sandbox.write_sandbox_service_config(self.target, 4567)
        self.assertNotEqual(password, "host-secret")
        self.assertNotIn("host-secret", self.target.read_text(encoding="utf-8"))


class ProcessHelpersTest(unittest.TestCase):
    def test_wait_maps_signal_to_128_plus_n(self) -> None:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import os,signal; os.kill(os.getpid(), signal.SIGTERM)",
            ]
        )
        self.assertEqual(sandbox.wait_bwrap_process(proc), 143)

    def test_wait_passes_through_exit_code(self) -> None:
        proc = subprocess.Popen([sys.executable, "-c", "raise SystemExit(7)"])
        self.assertEqual(sandbox.wait_bwrap_process(proc), 7)

    def test_terminate_stops_running_process(self) -> None:
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            sandbox.terminate_process(proc)
            self.assertIsNotNone(proc.poll())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_terminate_is_noop_for_finished_process(self) -> None:
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait()
        sandbox.terminate_process(proc)  # must not raise
        self.assertIsNotNone(proc.poll())

    def test_run_bwrap_propagates_exit_codes(self) -> None:
        self.assertEqual(sandbox.run_bwrap(["true"]), 0)
        self.assertEqual(sandbox.run_bwrap(["false"]), 1)
        self.assertEqual(
            sandbox.run_bwrap([sys.executable, "-c", "raise SystemExit(9)"]), 9
        )


class WritePrivateTextTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "file"

    def test_writes_content_with_0600(self) -> None:
        sandbox.write_private_text(self.path, "hello\n")
        self.assertEqual(self.path.read_text(encoding="utf-8"), "hello\n")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_tightens_existing_permissive_file(self) -> None:
        self.path.write_text("old", encoding="utf-8")
        self.path.chmod(0o644)
        sandbox.write_private_text(self.path, "new")
        self.assertEqual(self.path.read_text(encoding="utf-8"), "new")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_umask_does_not_leak_permissions(self) -> None:
        previous = os.umask(0o777)
        try:
            sandbox.write_private_text(self.path, "x")
        finally:
            os.umask(previous)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_symlink_is_not_followed(self) -> None:
        target = Path(self.tmp.name) / "target"
        target.write_text("safe", encoding="utf-8")
        link = Path(self.tmp.name) / "link"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            sandbox.write_private_text(link, "clobbered")
        self.assertEqual(target.read_text(encoding="utf-8"), "safe")

    def test_symlinked_parent_directory_is_not_followed(self) -> None:
        victim = Path(self.tmp.name) / "victim"
        victim.mkdir()
        link = Path(self.tmp.name) / "link"
        link.symlink_to(victim)
        with self.assertRaises(OSError):
            sandbox.write_private_text(link / "file", "clobbered")
        self.assertFalse((victim / "file").exists())


class EnsurePrivateDirTest(unittest.TestCase):
    def test_creates_0700_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a" / "b"
            sandbox.ensure_private_dir(path)
            self.assertTrue(path.is_dir())
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

    def test_tightens_existing_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state"
            path.mkdir(mode=0o755)
            path.chmod(0o755)
            sandbox.ensure_private_dir(path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

    def test_refuses_symlink_and_does_not_chmod_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.mkdir()
            target.chmod(0o755)
            link = Path(tmp) / "link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                sandbox.ensure_private_dir(link)
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)

    def test_refuses_existing_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file"
            path.write_text("not a dir", encoding="utf-8")
            with self.assertRaises(OSError):
                sandbox.ensure_private_dir(path)
            self.assertEqual(path.read_text(encoding="utf-8"), "not a dir")


class RotateProxyLogTest(unittest.TestCase):
    def test_removes_only_oversized_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.log"
            path.write_bytes(b"x" * 10)
            sandbox.rotate_proxy_log(path)
            self.assertTrue(path.exists())
            with mock.patch.object(sandbox, "LOG_MAX_BYTES", 4):
                sandbox.rotate_proxy_log(path)
            self.assertFalse(path.exists())

    def test_missing_log_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sandbox.rotate_proxy_log(Path(tmp) / "absent.log")


class SweepStaleFilesTest(unittest.TestCase):
    def test_removes_old_matching_files_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = root / "service-config-123.json"
            fresh = root / "service-config-456.json"
            other = root / "keep.txt"
            for path in (old, fresh, other):
                path.write_text("x", encoding="utf-8")
            stale_time = time.time() - 2 * sandbox.STALE_MAX_AGE
            os.utime(old, (stale_time, stale_time))
            sandbox.sweep_stale_files(root, ("service-config-*.json",))
            self.assertFalse(old.exists())
            self.assertTrue(fresh.exists())
            self.assertTrue(other.exists())

    def test_zero_age_removes_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "service-config.json"
            legacy.write_text("{}", encoding="utf-8")
            fresh_time = time.time() - 1
            os.utime(legacy, (fresh_time, fresh_time))
            sandbox.sweep_stale_files(Path(tmp), ("service-config.json",), max_age=0.0)
            self.assertFalse(legacy.exists())

    def test_missing_directory_is_ignored(self) -> None:
        sandbox.sweep_stale_files(Path("/nonexistent-opencode-sandbox"), ("*",))


class ReadStatusLineTest(unittest.TestCase):
    def pipe(self) -> tuple[int, int]:
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        return read_fd, write_fd

    def test_reads_newline_terminated_line(self) -> None:
        read_fd, write_fd = self.pipe()
        os.write(write_fd, b'{"child-pid": 42}\n')
        self.assertEqual(sandbox.read_status_line(read_fd, 2.0), '{"child-pid": 42}\n')

    def test_timeout_returns_none(self) -> None:
        read_fd, _write_fd = self.pipe()
        started = time.monotonic()
        self.assertIsNone(sandbox.read_status_line(read_fd, 0.2))
        self.assertLess(time.monotonic() - started, 2.0)

    def test_eof_returns_empty_string(self) -> None:
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        os.close(write_fd)
        self.assertEqual(sandbox.read_status_line(read_fd, 2.0), "")

    def test_partial_line_times_out_instead_of_blocking(self) -> None:
        read_fd, write_fd = self.pipe()
        os.write(write_fd, b"partial")
        started = time.monotonic()
        self.assertIsNone(sandbox.read_status_line(read_fd, 0.2))
        self.assertLess(time.monotonic() - started, 2.0)

    def test_long_line_is_truncated_at_first_newline(self) -> None:
        read_fd, write_fd = self.pipe()
        os.write(write_fd, b"first\nsecond\n")
        self.assertEqual(sandbox.read_status_line(read_fd, 2.0), "first\n")

    def test_long_line_split_across_reads(self) -> None:
        read_fd, write_fd = self.pipe()
        payload = b"x" * 5000 + b"\n"
        os.write(write_fd, payload)
        self.assertEqual(sandbox.read_status_line(read_fd, 2.0), payload.decode())

    def test_eof_without_newline_returns_partial_line(self) -> None:
        # slirp4netns --ready-fd writes "1" and closes the fd without a newline;
        # EOF must complete the read instead of timing out.
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        os.write(write_fd, b"1")
        os.close(write_fd)
        self.assertEqual(sandbox.read_status_line(read_fd, 2.0), "1")


class WaitBwrapSupervisedTest(unittest.TestCase):
    @staticmethod
    def fake(
        returncode: int | None = None,
        poll: int | None = None,
        wait_error: BaseException | None = None,
    ) -> mock.Mock:
        proc = mock.Mock()
        proc.wait.return_value = returncode
        proc.poll.return_value = poll
        proc.wait.side_effect = wait_error
        return proc

    def test_returns_exit_code_while_helper_is_alive(self) -> None:
        helper = self.fake(poll=None)
        self.assertEqual(
            sandbox.wait_bwrap_supervised(self.fake(returncode=0), helper), 0
        )
        self.assertEqual(
            sandbox.wait_bwrap_supervised(self.fake(returncode=5), helper), 5
        )
        self.assertEqual(
            sandbox.wait_bwrap_supervised(self.fake(returncode=-15), helper), 143
        )

    def test_dies_and_terminates_when_helper_exits(self) -> None:
        proc = self.fake(wait_error=subprocess.TimeoutExpired("bwrap", 0.5))
        helper = self.fake(poll=1)
        helper.returncode = 1
        with mock.patch.object(sandbox, "terminate_process") as terminate:
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    sandbox.wait_bwrap_supervised(proc, helper)
        terminate.assert_called_once_with(proc)

    def test_interrupt_terminates_bwrap_and_propagates(self) -> None:
        proc = self.fake(wait_error=KeyboardInterrupt())
        helper = self.fake(poll=None)
        with mock.patch.object(sandbox, "terminate_process") as terminate:
            with self.assertRaises(KeyboardInterrupt):
                sandbox.wait_bwrap_supervised(proc, helper)
        terminate.assert_called_once_with(proc)


class SelectNetBackendTest(unittest.TestCase):
    @staticmethod
    def _which(available: set[str]) -> Callable[[str], str | None]:
        def fake(name: str) -> str | None:
            return f"/usr/bin/{name}" if name in available else None

        return fake

    def test_default_backend_is_pasta(self) -> None:
        env = dict(os.environ)
        env.pop("OPENCODE_SANDBOX_NETWORK_BACKEND", None)
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch.object(
                sandbox.shutil, "which", side_effect=self._which({"pasta"})
            ):
                self.assertEqual(
                    sandbox.select_net_backend(), ("pasta", "/usr/bin/pasta")
                )

    def test_default_backend_fails_closed_and_suggests_slirp4netns(self) -> None:
        env = dict(os.environ)
        env.pop("OPENCODE_SANDBOX_NETWORK_BACKEND", None)
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch.object(
                sandbox.shutil, "which", side_effect=self._which({"slirp4netns"})
            ):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.select_net_backend()
        self.assertIn("pasta not found in PATH", stderr.getvalue())
        self.assertIn("OPENCODE_SANDBOX_NETWORK_BACKEND=slirp4netns", stderr.getvalue())

    def test_auto_is_rejected(self) -> None:
        with mock.patch.dict(
            os.environ, {"OPENCODE_SANDBOX_NETWORK_BACKEND": "auto"}, clear=False
        ):
            with mock.patch.object(
                sandbox.shutil,
                "which",
                side_effect=self._which({"pasta", "slirp4netns"}),
            ):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.select_net_backend()
        self.assertIn("invalid OPENCODE_SANDBOX_NETWORK_BACKEND: auto", stderr.getvalue())

    def test_forced_pasta_does_not_fall_back(self) -> None:
        with mock.patch.dict(
            os.environ, {"OPENCODE_SANDBOX_NETWORK_BACKEND": "pasta"}, clear=False
        ):
            with mock.patch.object(
                sandbox.shutil, "which", side_effect=self._which({"slirp4netns"})
            ):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.select_net_backend()
        self.assertIn("pasta not found in PATH", stderr.getvalue())

    def test_forced_slirp4netns_is_used_even_with_pasta(self) -> None:
        with mock.patch.dict(
            os.environ, {"OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns"}, clear=False
        ):
            with mock.patch.object(
                sandbox.shutil,
                "which",
                side_effect=self._which({"pasta", "slirp4netns"}),
            ):
                self.assertEqual(
                    sandbox.select_net_backend(),
                    ("slirp4netns", "/usr/bin/slirp4netns"),
                )

    def test_forced_slirp4netns_missing_names_package(self) -> None:
        with mock.patch.dict(
            os.environ, {"OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns"}, clear=False
        ):
            with mock.patch.object(sandbox.shutil, "which", return_value=None):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.select_net_backend()
        self.assertIn("slirp4netns not found in PATH", stderr.getvalue())

    def test_invalid_backend_is_rejected(self) -> None:
        with mock.patch.dict(
            os.environ, {"OPENCODE_SANDBOX_NETWORK_BACKEND": "bogus"}, clear=False
        ):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.select_net_backend()
        self.assertIn("invalid OPENCODE_SANDBOX_NETWORK_BACKEND", stderr.getvalue())


class NetHelperCommandTest(unittest.TestCase):
    def test_pasta_command_forwards_only_the_proxy_port(self) -> None:
        cmd = sandbox.build_pasta_command(
            "/usr/bin/pasta", 4321, 4444, Path("/tmp/p.pid")
        )
        self.assertIn("--splice-only", cmd)
        self.assertIn("4444:127.0.0.1/4444", cmd)
        self.assertEqual(cmd[cmd.index("--pid") + 1], "/tmp/p.pid")
        self.assertNotIn("--log-file", cmd)
        self.assertEqual(cmd[-1], "4321")

    def test_slirp_command_configures_and_reports_readiness(self) -> None:
        cmd = sandbox.build_slirp_command("/usr/bin/slirp4netns", 4321, 9, 8)
        self.assertIn("--configure", cmd)
        self.assertIn(f"--mtu={sandbox.SLIRP_MTU}", cmd)
        self.assertIn("--netns-type=pid", cmd)
        self.assertEqual(cmd[cmd.index("--ready-fd") + 1], "9")
        self.assertEqual(cmd[cmd.index("--exit-fd") + 1], "8")
        # PID then TAPNAME are the two required positional arguments.
        self.assertEqual(cmd[-2], "4321")
        self.assertEqual(cmd[-1], sandbox.SLIRP_TAPNAME)

    def test_slirp_command_keeps_host_loopback_reachable(self) -> None:
        cmd = sandbox.build_slirp_command("/usr/bin/slirp4netns", 1, 2, 3)
        self.assertNotIn("--disable-host-loopback", cmd)
        self.assertEqual(sandbox.SLIRP_PROXY_HOST, "10.0.2.2")


class EgressFilterTest(unittest.TestCase):
    TOOLS = {"nft", "nsenter"}
    RESOLVED = ("/usr/bin/nsenter", "/usr/bin/nft")

    def _which(self, available: set[str]) -> Callable[[str], str | None]:
        return lambda name: f"/usr/bin/{name}" if name in available else None

    def test_rules_cover_ipv4_and_ipv6_and_allow_only_the_proxy_port(self) -> None:
        rules = sandbox.build_slirp_egress_rules(4444)
        # inet so IPv6 also falls through to the drop policy.
        self.assertIn(f"table inet {sandbox.SLIRP_NFT_TABLE}", rules)
        self.assertIn("policy drop", rules)
        self.assertIn('oifname "lo" accept', rules)
        self.assertIn("ip daddr 10.0.2.2 tcp dport 4444 accept", rules)
        self.assertNotIn("ip6 daddr", rules)

    def test_tool_detection(self) -> None:
        with mock.patch.object(
            sandbox.shutil, "which", side_effect=self._which(self.TOOLS)
        ):
            self.assertEqual(
                sandbox.slirp_filter_tools(), ("/usr/bin/nsenter", "/usr/bin/nft")
            )
        with mock.patch.object(sandbox.shutil, "which", return_value=None):
            self.assertIsNone(sandbox.slirp_filter_tools())
        with mock.patch.object(
            sandbox.shutil, "which", side_effect=self._which({"nft"})
        ):
            self.assertIsNone(sandbox.slirp_filter_tools())

    def test_noop_when_tools_are_none(self) -> None:
        with mock.patch.object(sandbox.subprocess, "run") as run:
            sandbox.install_slirp_egress_filter(1234, 4444, None)
        run.assert_not_called()

    def test_invokes_nft_in_the_sandbox_netns(self) -> None:
        completed = mock.Mock(returncode=0, stderr="", stdout="")
        with mock.patch.object(
            sandbox.subprocess, "run", return_value=completed
        ) as run:
            sandbox.install_slirp_egress_filter(1234, 4444, self.RESOLVED)
        argv = run.call_args.args[0]
        self.assertEqual(argv[:5], ["/usr/bin/nsenter", "-t", "1234", "-U", "-n"])
        self.assertIn("--preserve-credentials", argv)
        self.assertEqual(argv[-3:], ["/usr/bin/nft", "-f", "-"])
        self.assertEqual(
            run.call_args.kwargs["input"], sandbox.build_slirp_egress_rules(4444)
        )
        self.assertEqual(run.call_args.kwargs["timeout"], sandbox.NET_READY_TIMEOUT)

    def test_failure_is_reported(self) -> None:
        completed = mock.Mock(returncode=1, stderr="boom", stdout="")
        with mock.patch.object(sandbox.subprocess, "run", return_value=completed):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.install_slirp_egress_filter(1234, 4444, self.RESOLVED)
        self.assertIn(
            "failed to install the slirp4netns egress filter", stderr.getvalue()
        )
        self.assertIn("boom", stderr.getvalue())

    def test_timeout_is_reported(self) -> None:
        with mock.patch.object(
            sandbox.subprocess, "run", side_effect=subprocess.TimeoutExpired("nft", 5)
        ):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.install_slirp_egress_filter(1234, 4444, self.RESOLVED)
        self.assertIn(
            "timed out installing the slirp4netns egress filter",
            stderr.getvalue(),
        )


class PairingModeTest(unittest.TestCase):
    def test_default_mode_is_off(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(sandbox.selected_pairing_mode(), "off")

    def test_valid_modes(self) -> None:
        for value in ("off", "remote", "lan", "both"):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_PAIRING_MODE": value}, clear=True
                ):
                    self.assertEqual(sandbox.selected_pairing_mode(), value)

    def test_invalid_modes_are_rejected(self) -> None:
        for value in ("", "true", "1", "auto", "Remote"):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_PAIRING_MODE": value}, clear=True
                ):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.selected_pairing_mode()
                    self.assertIn(
                        "invalid OPENCODE_SANDBOX_PAIRING_MODE", stderr.getvalue()
                    )
                    self.assertIn(
                        "expected off|remote|lan|both", stderr.getvalue()
                    )

    def test_extend_allow_hosts_appends_and_deduplicates(self) -> None:
        hosts = ["example.com"]
        sandbox.extend_allow_hosts(hosts)
        self.assertIn("opentunnel.xyz", hosts)
        self.assertIn("*.opentunnel.xyz", hosts)
        self.assertIn("*.anomalyco.workers.dev", hosts)
        before = list(hosts)
        sandbox.extend_allow_hosts(hosts)
        self.assertEqual(hosts, before)

    def test_prepare_writable_config_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            dest = root / "dest"
            (src / "opencode.json").write_text("{}", encoding="utf-8")
            (src / "sub").mkdir()
            (src / "sub" / "f").write_text("x", encoding="utf-8")
            (src / "link").symlink_to(src / "opencode.json")
            (src / "service.json").write_text(
                '{"password": "host-secret"}', encoding="utf-8"
            )

            sandbox.prepare_writable_config_dir(src, dest, 4545)

            self.assertEqual(dest.stat().st_mode & 0o777, 0o700)
            self.assertEqual((dest / "opencode.json").read_text(encoding="utf-8"), "{}")
            self.assertEqual((dest / "sub" / "f").read_text(encoding="utf-8"), "x")
            self.assertTrue((dest / "link").is_symlink())
            self.assertEqual(
                (dest / "link").resolve(), (dest / "opencode.json").resolve()
            )
            data = json.loads((dest / "service.json").read_text(encoding="utf-8"))
            self.assertEqual(data["port"], 4545)
            self.assertRegex(data["password"], r"^[0-9a-f]{64}$")
            self.assertNotEqual(data["password"], "host-secret")
            self.assertEqual((dest / "service.json").stat().st_mode & 0o777, 0o600)
            # The directory must be writable so opencode can persist temp files.
            (dest / "service.json.2.tmp").write_text("x", encoding="utf-8")

    def test_prepare_skips_symlinks_escaping_config_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            secret = root / "outside"
            secret.write_text("host-secret", encoding="utf-8")
            (src / "opencode.json").write_text("{}", encoding="utf-8")
            (src / "outside-link").symlink_to(secret)
            (src / "sub").mkdir()
            (src / "sub" / "escape").symlink_to(secret)
            dest = root / "dest"

            sandbox.prepare_writable_config_dir(src, dest, 4545)

            self.assertFalse((dest / "outside-link").exists())
            self.assertFalse((dest / "sub" / "escape").exists())

    def test_prepare_remaps_symlink_to_nested_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "sub").mkdir(parents=True)
            (src / "sub" / "f").write_text("x", encoding="utf-8")
            (src / "link").symlink_to(src / "sub" / "f")
            dest = root / "dest"

            sandbox.prepare_writable_config_dir(src, dest, 4545)

            self.assertTrue((dest / "link").is_symlink())
            self.assertEqual(
                (dest / "link").resolve(), (dest / "sub" / "f").resolve()
            )
            self.assertEqual((dest / "link").read_text(encoding="utf-8"), "x")

    def test_prepare_refuses_a_symlinked_dest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "opencode.json").write_text("{}", encoding="utf-8")
            victim = root / "victim"
            victim.mkdir()
            (victim / "keep").write_text("keep", encoding="utf-8")
            dest = root / "dest"
            dest.symlink_to(victim)

            sandbox.prepare_writable_config_dir(src, dest, 4545)

            # The planted symlink must be replaced, not followed.
            self.assertFalse(dest.is_symlink())
            self.assertTrue(dest.is_dir())
            self.assertEqual((victim / "keep").read_text(encoding="utf-8"), "keep")
            self.assertFalse((victim / "opencode.json").exists())

    def test_prepare_tolerates_special_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "opencode.json").write_text("{}", encoding="utf-8")
            os.mkfifo(src / "fifo")
            dest = root / "dest"

            sandbox.prepare_writable_config_dir(src, dest, 4545)

            self.assertTrue((dest / "opencode.json").is_file())
            self.assertFalse((dest / "fifo").exists())

    def test_copy_file_nofollow_refuses_planted_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "f").write_text("data", encoding="utf-8")
            dest = root / "dest"
            dest.mkdir()
            victim = root / "victim"
            victim.write_text("keep", encoding="utf-8")
            (dest / "f").symlink_to(victim)

            with self.assertRaises(OSError):
                sandbox.copy_file_nofollow(src / "f", dest / "f")

            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_copy_file_nofollow_unlinks_partial_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "f"
            src.write_text("data", encoding="utf-8")
            dest = root / "g"

            with mock.patch.object(
                sandbox.shutil, "copyfileobj", side_effect=OSError("boom")
            ):
                with self.assertRaises(OSError):
                    sandbox.copy_file_nofollow(src, dest)

            self.assertFalse(dest.exists())

    def test_copy_file_nofollow_preserves_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "f"
            src.write_text("data", encoding="utf-8")
            src.chmod(0o755)
            dest = root / "g"

            sandbox.copy_file_nofollow(src, dest)

            self.assertEqual(dest.read_text(encoding="utf-8"), "data")
            self.assertEqual(dest.stat().st_mode & 0o777, 0o755)

    def test_prepare_skips_nested_special_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "sub").mkdir(parents=True)
            (src / "sub" / "opencode.json").write_text("{}", encoding="utf-8")
            os.mkfifo(src / "sub" / "fifo")
            dest = root / "dest"

            sandbox.prepare_writable_config_dir(src, dest, 4545)

            self.assertTrue((dest / "sub" / "opencode.json").is_file())
            self.assertFalse((dest / "sub" / "fifo").exists())

    def test_setup_remote_pair_config_cleans_up_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            dest = root / "dest"

            def boom(*_args, **_kwargs):
                dest.mkdir(parents=True, exist_ok=True)
                (dest / "partial").write_text("x", encoding="utf-8")
                raise OSError("nope")

            with mock.patch.object(sandbox, "prepare_writable_config_dir", boom):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.setup_remote_pair_config(src, dest, 4545)
            self.assertIn("cannot prepare the writable config dir", stderr.getvalue())
            self.assertFalse(dest.exists())

    def test_setup_remote_pair_config_returns_bind_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "config"
            src.mkdir()
            (src / "opencode.json").write_text("{}", encoding="utf-8")
            dest = root / "copy"

            bind = sandbox.setup_remote_pair_config(src, dest, 4545)

            self.assertEqual(bind, ["--bind", str(dest), str(src)])
            self.assertTrue((dest / "service.json").is_file())

    def test_setup_remote_pair_config_forwards_cors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "config"
            src.mkdir()
            (src / "opencode.json").write_text("{}", encoding="utf-8")
            dest = root / "copy"
            cors = ["http://192.168.1.50:3000"]

            sandbox.setup_remote_pair_config(
                src,
                dest,
                4545,
                password="a" * 64,
                remote_route="abc123",
                remote_accepted=True,
                cors=cors,
            )

            data = json.loads((dest / "service.json").read_text(encoding="utf-8"))
            self.assertEqual(
                data,
                {
                    "password": "a" * 64,
                    "port": 4545,
                    "remote": {"route": "abc123"},
                    "remoteAccepted": True,
                    "cors": cors,
                },
            )

            remote_dest = root / "remote-copy"
            sandbox.setup_remote_pair_config(
                src,
                remote_dest,
                4545,
                password="b" * 64,
                remote_route="def456",
                remote_accepted=True,
            )
            remote_data = json.loads(
                (remote_dest / "service.json").read_text(encoding="utf-8")
            )
            self.assertNotIn("cors", remote_data)

    def test_sweep_stale_dirs_removes_only_old_matching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = root / "config-111"
            fresh = root / "config-222"
            other = root / "keep"
            for path in (old, fresh, other):
                path.mkdir()
            stale = time.time() - 2 * sandbox.STALE_MAX_AGE
            os.utime(old, (stale, stale))

            with mock.patch.object(sandbox, "pid_is_alive", return_value=False):
                sandbox.sweep_stale_dirs(root, "config-*")

            self.assertFalse(old.exists())
            self.assertTrue(fresh.exists())
            self.assertTrue(other.exists())

    def test_sweep_stale_dirs_keeps_a_live_pid(self) -> None:
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"]
        )
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                live = root / f"config-{child.pid}"
                live.mkdir()
                stale = time.time() - 2 * sandbox.STALE_MAX_AGE
                os.utime(live, (stale, stale))

                sandbox.sweep_stale_dirs(root, "config-*")

                self.assertTrue(live.exists())
        finally:
            sandbox.terminate_process(child)

    def test_sweep_stale_dirs_skips_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            link = root / "config-4321"
            link.symlink_to(target)
            stale = time.time() - 2 * sandbox.STALE_MAX_AGE
            os.utime(link, (stale, stale), follow_symlinks=False)

            sandbox.sweep_stale_dirs(root, "config-*")

            self.assertTrue(link.is_symlink())
            self.assertTrue(target.exists())

    def test_trailing_pid(self) -> None:
        self.assertEqual(sandbox.trailing_pid("config-1234"), 1234)
        self.assertIsNone(sandbox.trailing_pid("config"))
        self.assertIsNone(sandbox.trailing_pid("config-abc"))
        self.assertTrue(sandbox.pid_is_alive(os.getpid()))


class RunBwrapProxySlirpTest(unittest.TestCase):
    def test_filter_is_installed_before_the_go_file(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        go_host = root / "go"
        net_log = root / "slirp.log"
        status_r, status_w = os.pipe()

        events: list[str] = []
        filter_mock = mock.Mock(
            side_effect=lambda *_a, **_k: events.append("filter")
        )
        go_mock = mock.Mock(side_effect=lambda *_a, **_k: events.append("go"))
        fake_bwrap = mock.Mock()
        fake_bwrap.poll.return_value = None
        with mock.patch.object(sandbox.subprocess, "Popen", return_value=fake_bwrap):
            with mock.patch.object(
                sandbox, "read_status_line", return_value='{"child-pid": 4321}\n'
            ):
                with mock.patch.object(
                    sandbox, "_start_slirp", return_value=mock.Mock()
                ):
                    with mock.patch.object(
                        sandbox, "install_slirp_egress_filter", filter_mock
                    ):
                        with mock.patch.object(
                            sandbox, "write_file_nofollow", go_mock
                        ):
                            with mock.patch.object(
                                sandbox, "wait_bwrap_supervised", return_value=0
                            ):
                                rc = sandbox.run_bwrap_proxy(
                                    ["bwrap"],
                                    [],
                                    status_r,
                                    status_w,
                                    backend="slirp4netns",
                                    net_bin="/usr/bin/slirp4netns",
                                    net_pidfile=None,
                                    net_log=net_log,
                                    go_host=go_host,
                                    local_port=4444,
                                    filter_tools=("/usr/bin/nsenter", "/usr/bin/nft"),
                                )
        self.assertEqual(rc, 0)
        self.assertEqual(events, ["filter", "go"])
        filter_mock.assert_called_once_with(
            4321, 4444, ("/usr/bin/nsenter", "/usr/bin/nft")
        )

    def test_stale_directory_at_log_path_is_ignored(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        go_host = root / "go"
        net_log = root / "slirp.log"
        net_log.mkdir()
        status_r, status_w = os.pipe()
        fake_bwrap = mock.Mock()
        fake_bwrap.poll.return_value = None
        with mock.patch.object(sandbox.subprocess, "Popen", return_value=fake_bwrap):
            with mock.patch.object(
                sandbox, "read_status_line", return_value='{"child-pid": 4321}\n'
            ):
                with mock.patch.object(
                    sandbox, "_start_slirp", return_value=mock.Mock()
                ):
                    with mock.patch.object(
                        sandbox, "wait_bwrap_supervised", return_value=0
                    ):
                        rc = sandbox.run_bwrap_proxy(
                            ["bwrap"],
                            [],
                            status_r,
                            status_w,
                            backend="slirp4netns",
                            net_bin="/usr/bin/slirp4netns",
                            net_pidfile=None,
                            net_log=net_log,
                            go_host=go_host,
                            local_port=4444,
                        )
        self.assertEqual(rc, 0)
        self.assertTrue(net_log.is_dir())


class WaitPastaReadyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pidfile = Path(self.tmp.name) / "pasta.pid"

    @staticmethod
    def fake(poll: int | None) -> mock.Mock:
        proc = mock.Mock()
        proc.pid = 1234
        proc.poll.return_value = poll
        return proc

    def test_true_once_pidfile_contains_the_spawned_pid(self) -> None:
        self.pidfile.write_text("1234\n", encoding="utf-8")
        self.assertTrue(sandbox.wait_pasta_ready(self.fake(None), self.pidfile, 1.0))

    def test_foreign_pid_in_pidfile_is_not_ready(self) -> None:
        # A concurrent run's pasta overwriting the shared pidfile must not be
        # mistaken for our pasta being ready.
        self.pidfile.write_text("9999\n", encoding="utf-8")
        self.assertFalse(sandbox.wait_pasta_ready(self.fake(None), self.pidfile, 0.1))

    def test_false_when_helper_exits(self) -> None:
        self.assertFalse(sandbox.wait_pasta_ready(self.fake(1), self.pidfile, 1.0))

    def test_false_on_timeout(self) -> None:
        self.assertFalse(sandbox.wait_pasta_ready(self.fake(None), self.pidfile, 0.1))

    def test_empty_pidfile_is_not_ready(self) -> None:
        self.pidfile.write_text("", encoding="utf-8")
        self.assertFalse(sandbox.wait_pasta_ready(self.fake(None), self.pidfile, 0.1))


class PastaStartTest(unittest.TestCase):
    def test_log_is_appended_across_runs(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        log = root / "pasta.log"
        stub = root / "pasta-stub.sh"
        stub.write_text("#!/bin/sh\necho started >&2\n", encoding="utf-8")
        stub.chmod(0o755)
        for _ in range(2):
            proc = sandbox._start_pasta(str(stub), 4321, 4444, root / "pasta.pid", log)
            proc.wait(timeout=5)
        lines = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, ["started", "started"])
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)


# Stub helpers for the slirp4netns readiness handshake: it writes "1" to the
# integer fd named by --ready-fd. A real helper then stays alive, so the
# accepted-ready stub sleeps; the other two die/exits to cover the error paths.
SLIRP_READY_STUB = """#!%s
import os
import sys
import time

fd = int(sys.argv[sys.argv.index("--ready-fd") + 1])
os.write(fd, b"1")
os.close(fd)  # slirp4netns closes the ready fd once configured
time.sleep(3600)
""" % sys.executable

SLIRP_READY_THEN_EXIT_STUB = """#!%s
import os
import sys

fd = int(sys.argv[sys.argv.index("--ready-fd") + 1])
os.write(fd, b"1")
# Exit without closing the fd explicitly: the fd closes at process exit, so
# EOF and the child's death are the same event (no poll() race in the test).
raise SystemExit(3)
""" % sys.executable


class StartSlirpTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.log = self.root / "slirp.log"

    def write_stub(self, name: str, body: str) -> Path:
        path = self.root / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_ready_signal_is_accepted(self) -> None:
        stub = self.write_stub("slirp_ready", SLIRP_READY_STUB)
        proc = sandbox._start_slirp(str(stub), 1234, self.log)
        try:
            # The helper signalled readiness and is still running.
            self.assertIsNone(proc.poll())
        finally:
            sandbox.terminate_process(proc)
        self.assertIsNotNone(proc.poll())

    def test_silent_helper_is_reported(self) -> None:
        stub = self.write_stub("slirp_silent", "#!/bin/sh\nexit 0\n")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                sandbox._start_slirp(str(stub), 1234, self.log)
        self.assertIn("slirp4netns", stderr.getvalue())

    def test_exit_after_readiness_is_reported(self) -> None:
        stub = self.write_stub("slirp_die", SLIRP_READY_THEN_EXIT_STUB)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                sandbox._start_slirp(str(stub), 1234, self.log)
        self.assertIn("exited after readiness", stderr.getvalue())

    def test_unopenable_log_is_reported(self) -> None:
        stub = self.write_stub("slirp_ready", SLIRP_READY_STUB)
        # O_NOFOLLOW refuses a symlinked log path instead of following it.
        link = self.root / "link.log"
        link.symlink_to(self.root / "dangling-target")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                sandbox._start_slirp(str(stub), 1234, link)
        self.assertIn("slirp4netns log", stderr.getvalue())


def env_pairs(args: list[str]) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for index, token in enumerate(args):
        if token == "--setenv":
            pairs[args[index + 1]] = args[index + 2]
    return pairs


class PassthroughEnvArgsTest(unittest.TestCase):
    def test_only_set_variables_are_forwarded(self) -> None:
        with mock.patch.dict(os.environ, {"TERM": "xterm-256color"}, clear=False):
            os.environ.pop("USER", None)
            os.environ.pop("LOGNAME", None)
            os.environ.pop("NO_COLOR", None)
            pairs = env_pairs(sandbox.passthrough_env_args())
        self.assertEqual(pairs["TERM"], "xterm-256color")
        self.assertNotIn("USER", pairs)
        self.assertNotIn("LOGNAME", pairs)
        self.assertNotIn("OPENCODE_SANDBOX_NETWORK_MODE", pairs)

    def test_extra_names_and_duplicates(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "MY_EXTRA": "value",
                "TERM": "xterm",
                "OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV": "MY_EXTRA, TERM, TERM",
            },
            clear=False,
        ):
            names = sandbox.extra_passthrough_names()
            raw = sandbox.passthrough_env_args(names)
        self.assertEqual(names, ["MY_EXTRA", "TERM"])
        self.assertEqual(env_pairs(raw)["MY_EXTRA"], "value")
        # TERM is both in ENV_PASSTHROUGH and in the extra list: exactly one
        # --setenv pair may reach bwrap.
        self.assertEqual(raw.count("TERM"), 1)

    def test_invalid_or_reserved_extra_names_are_rejected(self) -> None:
        for value in ("HOME", "PATH", "http_proxy", "9BAD", "A-B", "../x"):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV": value}, clear=False
                ):
                    with redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            sandbox.extra_passthrough_names()

    def test_secret_like_names_are_rejected(self) -> None:
        for value in (
            "OPENROUTER_API_KEY",
            "ANTHROPIC_API_KEY",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "MY_PASSWORD",
            "SERVICE_CREDENTIAL",
            "DEPLOY_PRIVATE_KEY",
            "STRIPE_KEY",
            "GPG_KEY",
            "SSH_AUTH_SOCK",
            "SSH_AGENT_PID",
            "KUBECONFIG",
            "NETRC",
            "DB_PASSPHRASE",
            "GITHUB_AUTH",
            "TLS_CERT",
            "MY_COOKIE",
            "APP_SESSION",
        ):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV": value}, clear=False
                ):
                    with redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            sandbox.extra_passthrough_names()


class SandboxConfigTest(unittest.TestCase):
    def write_file(self, path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_parse_yaml_subset(self) -> None:
        text = (
            "# top comment\n"
            "network:\n"
            "  mode: offline\n"
            "  allow_hosts:  # trailing comment\n"
            "    - openrouter.ai\n"
            '    - "*.opencode.ai"\n'
            "  port: 42000\n"
            "  tunnel_idle: 0.5\n"
            "  max_tunnels: 16\n"
            "runtime:\n"
            '  extra_env: [EDITOR, "PAGER"]\n'
            "  seccomp: false\n"
            "project:\n"
            "  key: 'my-key'\n"
        )
        parsed = sandbox.parse_sandbox_yaml(text)
        self.assertEqual(parsed["network"]["mode"], "offline")
        self.assertEqual(
            parsed["network"]["allow_hosts"], ["openrouter.ai", "*.opencode.ai"]
        )
        self.assertEqual(parsed["runtime"]["extra_env"], ["EDITOR", "PAGER"])
        self.assertIs(parsed["runtime"]["seccomp"], False)
        self.assertEqual(parsed["network"]["port"], 42000)
        self.assertEqual(parsed["network"]["tunnel_idle"], 0.5)
        self.assertEqual(parsed["project"]["key"], "my-key")
        self.assertEqual(
            sandbox.parse_sandbox_yaml("network:\n  tunnel_idle: 1e3\n"),
            {"network": {"tunnel_idle": 1000.0}},
        )
        self.assertEqual(
            sandbox.parse_sandbox_yaml(
                "network:\n  allow_hosts: [*.opencode.ai]\n"
            ),
            {"network": {"allow_hosts": ["*.opencode.ai"]}},
        )

    def test_empty_and_comment_only_file(self) -> None:
        self.assertEqual(sandbox.parse_sandbox_yaml("# only a comment\n\n"), {})
        self.assertEqual(
            sandbox.parse_sandbox_yaml("network:\n  allow_hosts: []\n"),
            {"network": {"allow_hosts": []}},
        )

    def test_project_overrides_user_and_env_takes_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            self.write_file(
                home / ".config/opencode-sandbox/opencode-sandbox.yaml",
                "network:\n"
                "  mode: offline\n"
                "  port: 42000\n"
                "  tunnel_idle: 60\n",
            )
            self.write_file(
                project / "opencode-sandbox.yaml",
                "network:\n"
                "  port: 43000\n"
                "  tunnel_idle: 120\n"
                "  max_tunnels: 8\n",
            )
            self.assertEqual(
                sandbox.load_sandbox_config(project, home),
                {
                    "network.mode": "offline",
                    "network.port": "43000",
                    "network.tunnel_idle": "120",
                    "network.max_tunnels": "8",
                },
            )
            with mock.patch.dict(
                sandbox.os.environ, {"OPENCODE_SANDBOX_NETWORK_MODE": "proxy"}, clear=True
            ):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(sandbox.os.environ["OPENCODE_SANDBOX_NETWORK_MODE"], "proxy")
                self.assertEqual(sandbox.os.environ["OPENCODE_SANDBOX_NETWORK_PORT"], "43000")
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_NETWORK_TUNNEL_IDLE"], "120"
                )
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_NETWORK_MAX_TUNNELS"], "8"
                )

    def test_project_config_allows_isolation_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            self.write_file(
                home / ".config/opencode-sandbox/opencode-sandbox.yaml",
                "network:\n  mode: offline\n",
            )
            self.write_file(
                project / "opencode-sandbox.yaml",
                "network:\n"
                "  mode: host\n"
                "  backend: slirp4netns\n"
                "  allow_hosts: evil.example\n"
                "pairing:\n"
                "  mode: lan\n"
                "  lan_addresses: private\n"
                "  lan_cors: http://evil.example\n"
                "project:\n"
                "  key: other\n"
                "  identity: shared\n"
                "runtime:\n"
                "  seccomp: false\n"
                "  tty: shared\n"
                "  extra_env: EDITOR\n",
            )
            self.assertEqual(
                sandbox.load_sandbox_config(project, home),
                {
                    "network.mode": "host",
                    "network.backend": "slirp4netns",
                    "network.allow_hosts": "evil.example",
                    "pairing.mode": "lan",
                    "pairing.lan_addresses": "private",
                    "pairing.lan_cors": "http://evil.example",
                    "project.key": "other",
                    "project.identity": "shared",
                    "runtime.seccomp": "0",
                    "runtime.tty": "shared",
                    "runtime.extra_env": "EDITOR",
                },
            )

    def test_empty_env_var_still_takes_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            self.write_file(
                home / ".config/opencode-sandbox/opencode-sandbox.yaml",
                "project:\n  key: proj\n",
            )
            with mock.patch.dict(
                sandbox.os.environ, {"OPENCODE_SANDBOX_PROJECT_KEY": ""}, clear=True
            ):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(sandbox.os.environ["OPENCODE_SANDBOX_PROJECT_KEY"], "")

    def test_boolean_and_list_conversions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "opencode-sandbox.yaml"
            self.write_file(
                path,
                "pairing:\n"
                "  mode: remote\n"
                "runtime:\n"
                "  seccomp: false\n"
                "  extra_env: [EDITOR, PAGER]\n"
                "network:\n"
                "  allow_hosts:\n"
                "    - a.example\n"
                "    - b.example\n",
            )
            self.assertEqual(
                sandbox.read_sandbox_config_file(path),
                {
                    "pairing.mode": "remote",
                    "runtime.seccomp": "0",
                    "runtime.extra_env": "EDITOR PAGER",
                    "network.allow_hosts": "a.example b.example",
                },
            )

    def test_lan_addresses_yaml_forms(self) -> None:
        cases = {
            "pairing:\n  lan_addresses:\n    - 127.0.0.1\n    - 192.168.1.50\n":
                "127.0.0.1 192.168.1.50",
            "pairing:\n  lan_addresses: [127.0.0.1, 192.168.1.50]\n":
                "127.0.0.1 192.168.1.50",
            "pairing:\n  lan_addresses: '127.0.0.1, 192.168.1.50'\n":
                "127.0.0.1, 192.168.1.50",
            "pairing:\n  lan_addresses: 127.0.0.1\n": "127.0.0.1",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "opencode-sandbox.yaml"
                    self.write_file(path, text)
                    self.assertEqual(
                        sandbox.read_sandbox_config_file(path),
                        {"pairing.lan_addresses": expected},
                    )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            self.write_file(
                project / "opencode-sandbox.yaml",
                "pairing:\n  lan_addresses: [192.168.1.50, private]\n",
            )
            with mock.patch.dict(sandbox.os.environ, {}, clear=True):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES"],
                    "192.168.1.50 private",
                )

    def test_missing_files_are_a_noop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            self.assertEqual(sandbox.load_sandbox_config(project, root / "home"), {})

    def test_sample_config_is_valid_and_covers_all_keys(self) -> None:
        sample = SCRIPT.parent / "opencode-sandbox-sample.yaml"
        values = sandbox.read_sandbox_config_file(sample)
        self.assertEqual(set(values), set(sandbox.CONFIG_KEY_ENV))
        self.assertEqual(values["network.backend"], "pasta")
        self.assertEqual(values["pairing.mode"], "off")
        self.assertEqual(values["pairing.lan_addresses"], "127.0.0.1")
        self.assertEqual(values["pairing.tls.mode"], "off")
        self.assertEqual(values["pairing.tls.host"], "")
        self.assertEqual(values["pairing.tls.cert"], "")
        self.assertEqual(values["pairing.tls.key"], "")
        self.assertEqual(values["runtime.readonly_paths"], "")
        self.assertEqual(values["runtime.readonly_paths_ignore_missing"], "0")
        self.assertEqual(
            sandbox.split_patterns(values["network.allow_hosts"]),
            sandbox.split_patterns(sandbox.DEFAULT_ALLOW_HOSTS),
        )
        self.assertIn("mode: off", sample.read_text(encoding="utf-8"))
        self.assertIn("both", sample.read_text(encoding="utf-8"))

    def test_pairing_mode_both_from_yaml_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            self.write_file(
                project / "opencode-sandbox.yaml",
                "pairing:\n  mode: both\n",
            )
            self.assertEqual(
                sandbox.load_sandbox_config(project, home),
                {"pairing.mode": "both"},
            )
            with mock.patch.dict(sandbox.os.environ, {}, clear=True):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_PAIRING_MODE"], "both"
                )
            with mock.patch.dict(
                sandbox.os.environ,
                {"OPENCODE_SANDBOX_PAIRING_MODE": "lan"},
                clear=True,
            ):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_PAIRING_MODE"], "lan"
                )

    def test_nested_tls_config_parses_and_flattens(self) -> None:
        text = (
            "pairing:\n"
            "  mode: lan\n"
            "  tls:\n"
            "    mode: generate\n"
            "    host: phone.example\n"
            "    cert: certs/lan.crt\n"
            "    key: certs/lan.key\n"
            "  lan_addresses: 192.168.1.50\n"
        )
        parsed = sandbox.parse_sandbox_yaml(text)
        self.assertEqual(
            parsed,
            {
                "pairing": {
                    "mode": "lan",
                    "tls": {
                        "mode": "generate",
                        "host": "phone.example",
                        "cert": "certs/lan.crt",
                        "key": "certs/lan.key",
                    },
                    "lan_addresses": "192.168.1.50",
                }
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "opencode-sandbox.yaml"
            self.write_file(path, text)
            self.assertEqual(
                sandbox.read_sandbox_config_file(path),
                {
                    "pairing.mode": "lan",
                    "pairing.lan_addresses": "192.168.1.50",
                    "pairing.tls.mode": "generate",
                    "pairing.tls.host": "phone.example",
                    "pairing.tls.cert": "certs/lan.crt",
                    "pairing.tls.key": "certs/lan.key",
                },
            )

    def test_tls_config_precedence_and_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            self.write_file(
                home / ".config/opencode-sandbox/opencode-sandbox.yaml",
                "pairing:\n"
                "  tls:\n"
                "    mode: on\n"
                "    host: user.example\n"
                "    cert: user.crt\n"
                "    key: user.key\n",
            )
            self.write_file(
                project / "opencode-sandbox.yaml",
                "pairing:\n"
                "  tls:\n"
                "    host: project.example\n",
            )
            self.assertEqual(
                sandbox.load_sandbox_config(project, home),
                {
                    "pairing.tls.mode": "on",
                    "pairing.tls.host": "project.example",
                    "pairing.tls.cert": "user.crt",
                    "pairing.tls.key": "user.key",
                },
            )
            with mock.patch.dict(
                sandbox.os.environ,
                {"OPENCODE_SANDBOX_PAIRING_TLS_MODE": "off"},
                clear=True,
            ):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_PAIRING_TLS_MODE"], "off"
                )
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_PAIRING_TLS_HOST"],
                    "project.example",
                )

    def test_tls_config_invalid_values_are_fatal(self) -> None:
        cases = {
            "pairing:\n  tls:\n    mode: [1]\n": "invalid value for 'pairing.tls.mode'",
            "pairing:\n  tls:\n    host: [x]\n": "invalid value for 'pairing.tls.host'",
            "pairing:\n  tls:\n    bogus: x\n": "unknown config key 'pairing.tls.bogus'",
            "pairing:\n  tls: off\n": "invalid config group 'pairing.tls'",
            "pairing:\n  tls:\n    mode:\n      deeper: x\n": "invalid config file",
        }
        for text, needle in cases.items():
            with self.subTest(text=text):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "opencode-sandbox.yaml"
                    self.write_file(path, text)
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.read_sandbox_config_file(path)
                    self.assertIn(needle, stderr.getvalue())

    def test_malformed_yaml_is_fatal(self) -> None:
        cases = {
            "unterminated quote": "network:\n  mode: 'offline\n",
            "unterminated flow": "network:\n  allow_hosts: [a, b\n",
            "tab indent": "network:\n  allow_hosts:\n\t- a\n",
            "duplicate key": "network:\n  mode: offline\n  mode: host\n",
            "duplicate group": "network:\n  mode: offline\nnetwork:\n  mode: host\n",
            "stray list item": "- a\n",
            "nested too deep": "network:\n  mode:\n    deeper: x\n",
            "missing colon": "network offline\n",
            "anchor": "network:\n  allow_hosts: &hosts [a]\n",
            "alias": "network:\n  allow_hosts: *hosts\n",
            "tag": "network:\n  mode: !!str offline\n",
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "opencode-sandbox.yaml"
                    self.write_file(path, text)
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.read_sandbox_config_file(path)
                    self.assertIn("invalid config file", stderr.getvalue())

    def test_non_utf8_config_is_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "opencode-sandbox.yaml"
            path.write_bytes(b"network:\n  mode: \xff\n")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.read_sandbox_config_file(path)
            self.assertIn("cannot read config file", stderr.getvalue())

    def test_unknown_key_and_wrong_types_are_fatal(self) -> None:
        cases = {
            "bogus: 1\n": "unknown config group 'bogus'",
            "network: 5\n": "invalid config group 'network'",
            "project:\n  identity_reset: 1\n": "unknown config key 'project.identity_reset'",
            'network:\n  port: "42000"\n': "invalid value for 'network.port'",
            "network:\n  max_tunnels: [8]\n": "invalid value for 'network.max_tunnels'",
            "pairing:\n  remote: true\n": "unknown config key 'pairing.remote'",
            "pairing:\n  lan: auto\n": "unknown config key 'pairing.lan'",
            "pairing:\n  mode: 1\n": "invalid value for 'pairing.mode'",
            "pairing:\n  lan_addresses: [1]\n": "invalid value for 'pairing.lan_addresses'",
            "pairing:\n  lan_addresses: []\n": "invalid value for 'pairing.lan_addresses'",
            "pairing:\n  lan_addresses: ''\n": "invalid value for 'pairing.lan_addresses'",
            "pairing:\n  lan_addresses:\n    - ' '\n": "invalid value for 'pairing.lan_addresses'",
            "pairing:\n  lan_addr: 127.0.0.1\n": "unknown config key 'pairing.lan_addr'",
            "network:\n  allow_hosts: [1]\n": "invalid value for 'network.allow_hosts'",
            "network:\n  mode: true\n": "invalid value for 'network.mode'",
            "runtime:\n  seccomp: 0\n": "invalid value for 'runtime.seccomp'",
        }
        for text, needle in cases.items():
            with self.subTest(text=text):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "opencode-sandbox.yaml"
                    self.write_file(path, text)
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.read_sandbox_config_file(path)
                    self.assertIn(needle, stderr.getvalue())

    def test_same_indent_block_list_items(self) -> None:
        # `- item` at the key's own indent is valid YAML for a block sequence.
        self.assertEqual(
            sandbox.parse_sandbox_yaml(
                "network:\n  allow_hosts:\n  - a.example\n  - b.example\n"
            ),
            {"network": {"allow_hosts": ["a.example", "b.example"]}},
        )

    def test_empty_group_section_is_a_noop(self) -> None:
        # A childless group header is an empty mapping (real YAML: null), not an
        # empty list that would brick the launch with a confusing message.
        self.assertEqual(sandbox.parse_sandbox_yaml("network:\n"), {"network": {}})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "opencode-sandbox.yaml"
            self.write_file(path, "network:\nproject:\n  key: proj\n")
            self.assertEqual(
                sandbox.read_sandbox_config_file(path), {"project.key": "proj"}
            )

    def test_mis_indented_group_leaf_is_fatal(self) -> None:
        # A leaf that does not sit at the group's pinned indent must fail closed
        # rather than be silently applied as a sibling setting.
        for text in (
            "network:\n  mode: proxy\n    allow_hosts:\n      - evil.example\n",
            "network:\n  mode: proxy\n x: y\n",
            "network:\n  mode:\n    deeper: x\n",
        ):
            with self.subTest(text=text):
                with self.assertRaises(sandbox.YamlSubsetError):
                    sandbox.parse_sandbox_yaml(text)

    def test_list_item_with_mapping_is_fatal(self) -> None:
        # "- key: value" is a nested mapping in real YAML; the subset supports
        # scalar list items only, so it must fail instead of storing the literal.
        with self.assertRaises(sandbox.YamlSubsetError):
            sandbox.parse_sandbox_yaml("network:\n  allow_hosts:\n    - key: value\n")
        self.assertEqual(
            sandbox.parse_sandbox_yaml("network:\n  allow_hosts:\n    - 'a: b'\n"),
            {"network": {"allow_hosts": ["a: b"]}},
        )

    def test_every_group_leaf_has_an_env_var(self) -> None:
        leaves = {
            f"{group}.{leaf}"
            for group, members in sandbox.CONFIG_GROUPS.items()
            for leaf in members
        }
        self.assertEqual(leaves, set(sandbox.CONFIG_KEY_ENV))

    def test_readonly_paths_config_forms(self) -> None:
        cases = {
            "runtime:\n  readonly_paths: []\n": "",
            'runtime:\n  readonly_paths: ""\n': "",
            "runtime:\n  readonly_paths:\n": "",
            "runtime:\n  readonly_paths: /opt/toolchain\n": "/opt/toolchain",
            "runtime:\n  readonly_paths: /opt/a:/opt/b\n": "/opt/a:/opt/b",
            "runtime:\n  readonly_paths:\n    - /opt/my tools\n"
            "    - /opt/other\n": "/opt/my tools:/opt/other",
            "runtime:\n  readonly_paths: [/opt/a, '/opt/my tools']\n":
                "/opt/a:/opt/my tools",
            "runtime:\n  readonly_paths_ignore_missing: true\n": "1",
            "runtime:\n  readonly_paths_ignore_missing: false\n": "0",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "opencode-sandbox.yaml"
                    self.write_file(path, text)
                    values = sandbox.read_sandbox_config_file(path)
                    key = (
                        "runtime.readonly_paths_ignore_missing"
                        if "readonly_paths_ignore_missing" in text
                        else "runtime.readonly_paths"
                    )
                    self.assertEqual(values, {key: expected})

    def test_readonly_paths_invalid_config_values_are_fatal(self) -> None:
        cases = {
            "runtime:\n  readonly_paths: /a:\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths: ':a'\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths:\n    - ''\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths:\n    - /a:b\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths: /a\x00b\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths:\n    - /a\x00b\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths: [1]\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths: 5\n":
                "invalid value for 'runtime.readonly_paths'",
            "runtime:\n  readonly_paths_ignore_missing: 1\n":
                "invalid value for 'runtime.readonly_paths_ignore_missing'",
            "runtime:\n  readonly_paths_ignore_missing: yes\n":
                "invalid value for 'runtime.readonly_paths_ignore_missing'",
        }
        for text, needle in cases.items():
            with self.subTest(text=text):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "opencode-sandbox.yaml"
                    self.write_file(path, text)
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.read_sandbox_config_file(path)
                    self.assertIn(needle, stderr.getvalue())

    def test_readonly_paths_are_user_config_env_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            user_file = (
                home / ".config/opencode-sandbox/opencode-sandbox.yaml"
            )
            self.write_file(
                user_file,
                "runtime:\n"
                "  readonly_paths: [/opt/toolchain]\n"
                "  readonly_paths_ignore_missing: true\n",
            )
            self.assertEqual(
                sandbox.load_sandbox_config(project, home),
                {
                    "runtime.readonly_paths": "/opt/toolchain",
                    "runtime.readonly_paths_ignore_missing": "1",
                },
            )
            for text, key in (
                ("runtime:\n  readonly_paths: [/opt/toolchain]\n",
                 "runtime.readonly_paths"),
                ("runtime:\n  readonly_paths: []\n",
                 "runtime.readonly_paths"),
                ("runtime:\n  readonly_paths: ''\n",
                 "runtime.readonly_paths"),
                ("runtime:\n  readonly_paths:\n",
                 "runtime.readonly_paths"),
                ("runtime:\n  readonly_paths_ignore_missing: true\n",
                 "runtime.readonly_paths_ignore_missing"),
                ("runtime:\n  readonly_paths_ignore_missing: false\n",
                 "runtime.readonly_paths_ignore_missing"),
                ("runtime:\n  readonly_paths_ignore_missing:\n",
                 "runtime.readonly_paths_ignore_missing"),
            ):
                with self.subTest(text=text):
                    self.write_file(project / "opencode-sandbox.yaml", text)
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.load_sandbox_config(project, home)
                    self.assertIn(key, stderr.getvalue())
                    self.assertIn("user-config/env only", stderr.getvalue())
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.load_sandbox_config_parts(project, home)
                    self.assertIn(key, stderr.getvalue())
                    self.assertIn("user-config/env only", stderr.getvalue())

    def test_legacy_env_names_are_rejected(self) -> None:
        for legacy, replacement in sandbox.LEGACY_ENV_RENAMES:
            with self.subTest(legacy=legacy):
                with mock.patch.dict(sandbox.os.environ, {legacy: "1"}, clear=True):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.reject_legacy_env()
                    self.assertIn(legacy, stderr.getvalue())
                    self.assertIn(replacement, stderr.getvalue())
        with mock.patch.dict(sandbox.os.environ, {}, clear=True):
            sandbox.reject_legacy_env()  # no legacy name set: no-op


class _BlockingReader:
    async def read(self, _size: int) -> bytes:
        await asyncio.sleep(3600)
        return b""


class _OneShotReader:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)

    async def read(self, _size: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""


class _RecordingWriter:
    def __init__(self) -> None:
        self.written: list[bytes] = []
        self.closed = False

    def write(self, data: bytes) -> None:
        self.written.append(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class _StalledWriter(_RecordingWriter):
    async def drain(self) -> None:
        await asyncio.sleep(3600)


class ReadonlyPathsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.project = self.root / "project"
        self.data = self.root / "data"
        for directory in (self.home, self.project, self.data):
            directory.mkdir(parents=True)
        self.sandbox_root = (
            self.home / ".local/state/opencode-sandbox"
        )
        self.sandbox_root.mkdir(parents=True)
        patcher = mock.patch.multiple(
            sandbox,
            HOME=self.home,
            CONFIG_DIR=self.home / ".config/opencode",
            SHARE_DIR=self.home / ".local/share/opencode",
            STATE_DIR=self.home / ".local/state/opencode",
            CACHE_DIR=self.home / ".cache/opencode",
            SANDBOX_ROOT=self.sandbox_root,
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def resolve(
        self, raw: str, *, ignore_missing: bool = False
    ) -> list[Path]:
        return sandbox.resolve_readonly_paths(
            raw,
            project_dir=self.project,
            ignore_missing=ignore_missing,
        )

    def assert_fatal(self, raw: str, needle: str, *, ignore_missing: bool) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                self.resolve(raw, ignore_missing=ignore_missing)
        self.assertIn(needle, stderr.getvalue())

    def test_split_and_boolean_env_values(self) -> None:
        self.assertEqual(sandbox.split_readonly_paths(""), [])
        self.assertEqual(sandbox.split_readonly_paths("/a:/b"), ["/a", "/b"])
        self.assertEqual(
            sandbox.split_readonly_paths("/my tools:/other"),
            ["/my tools", "/other"],
        )
        for raw in (":", ":/a", "/a:", "/a::/b"):
            with self.subTest(raw=raw):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.split_readonly_paths(raw)
                self.assertIn("empty entry", stderr.getvalue())
                self.assertIn(raw, stderr.getvalue())
        with mock.patch.dict(sandbox.os.environ, {}, clear=True):
            self.assertFalse(sandbox.selected_readonly_paths_ignore_missing())
        for raw, expected in (("1", True), ("0", False)):
            with self.subTest(raw=raw):
                with mock.patch.dict(
                    sandbox.os.environ,
                    {"OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS_IGNORE_MISSING": raw},
                    clear=True,
                ):
                    self.assertIs(
                        sandbox.selected_readonly_paths_ignore_missing(), expected
                    )
        for raw in ("", "true", "yes", "2"):
            with self.subTest(raw=raw):
                with mock.patch.dict(
                    sandbox.os.environ,
                    {"OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS_IGNORE_MISSING": raw},
                    clear=True,
                ):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.selected_readonly_paths_ignore_missing()
                    self.assertIn("expected 1 or 0", stderr.getvalue())

    def test_paths_resolution_and_ordering(self) -> None:
        spaced = self.home / "reference data"
        spaced.mkdir()
        relative = self.project / "relative dir"
        relative.mkdir()
        nested = self.data / "sub"
        nested.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(nested)
        another = self.root / "another"
        another.mkdir()
        paths = self.resolve(
            f"~/reference data:relative dir:{alias}:{another}",
        )
        self.assertEqual(
            paths,
            sorted(
                [
                    spaced.resolve(),
                    relative.resolve(),
                    nested.resolve(),
                    another.resolve(),
                ],
                key=lambda path: (len(path.parts), str(path)),
            ),
        )
        self.assertIn(nested.resolve(), paths)
        self.assertNotIn(alias, paths)

    def test_tilde_variants_and_nul_are_handled(self) -> None:
        target = self.home / "x"
        target.mkdir()
        self.assertEqual(self.resolve("~//x"), [target.resolve()])
        self.assert_fatal("~/", "managed sandbox destination", ignore_missing=True)
        for raw in ("~other/x", "~other"):
            with self.subTest(raw=raw):
                self.assert_fatal(raw, "must use '~'", ignore_missing=True)
        self.assert_fatal(f"{self.data}\x00bad", "NUL byte", ignore_missing=True)

    def test_missing_path_fatal_or_skipped_with_warning(self) -> None:
        missing = self.root / "missing"
        self.assert_fatal(str(missing), "does not exist", ignore_missing=False)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            paths = self.resolve(str(missing), ignore_missing=True)
        self.assertEqual(paths, [])
        self.assertIn("warning:", stderr.getvalue())
        self.assertIn(str(missing), stderr.getvalue())

    def test_dangling_symlink_counts_as_missing(self) -> None:
        dangling = self.root / "dangling"
        dangling.symlink_to(self.root / "no-target")
        self.assert_fatal(str(dangling), "does not exist", ignore_missing=False)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            paths = self.resolve(str(dangling), ignore_missing=True)
        self.assertEqual(paths, [])
        self.assertIn("warning:", stderr.getvalue())

    def test_structural_violations_are_fatal_even_when_ignoring_missing(self) -> None:
        file_in_root = self.data / "file"
        file_in_root.write_text("x", encoding="utf-8")
        link_to_data = self.root / "link-to-data"
        link_to_data.symlink_to(self.data)
        sandbox_secret = self.sandbox_root / "secret"
        sandbox_secret.write_text("secret", encoding="utf-8")
        link_to_sandbox = self.root / "link-to-sandbox"
        link_to_sandbox.symlink_to(sandbox_secret)
        double_link_to_sandbox = self.root / "double-link-to-sandbox"
        double_link_to_sandbox.symlink_to(
            "//" + str(sandbox_secret).lstrip("/")
        )
        root_link = self.root / "root-link"
        root_link.symlink_to("//")
        home_double = "//" + str(self.home).lstrip("/")
        sandbox_double = "//" + str(self.sandbox_root).lstrip("/")
        cases = [
            ("/", "/"),
            ("//", "/"),
            ("///", "/"),
            ("//usr", "managed sandbox destination"),
            (home_double, "managed sandbox destination"),
            (sandbox_double, "sandbox state root"),
            (f"{self.data}:{self.data}", "duplicate"),
            (f"{self.data}:{link_to_data}", "duplicate"),
            (str(self.home), "managed sandbox destination"),
            (str(self.root), "managed sandbox destination"),
            ("/usr", "managed sandbox destination"),
            ("/run/systemd/resolve", "managed sandbox destination"),
            (str(self.home / ".local/share/opentunnel"),
             "managed sandbox destination"),
            (str(self.home / ".config/opencode/auth.json"),
             "managed sandbox destination"),
            ("/proc", "virtual filesystem"),
            ("/dev/null", "virtual filesystem"),
            ("/sys", "virtual filesystem"),
            (str(self.sandbox_root), "sandbox state root"),
            (str(sandbox_secret), "sandbox state root"),
            (str(link_to_sandbox), "sandbox state root"),
            (str(double_link_to_sandbox), "sandbox state root"),
            (str(root_link), "must not resolve to /"),
        ]
        for raw, needle in cases:
            for ignore_missing in (False, True):
                with self.subTest(raw=raw, ignore_missing=ignore_missing):
                    self.assert_fatal(raw, needle, ignore_missing=ignore_missing)

    def test_non_missing_resolution_error_is_fatal_even_when_ignoring(self) -> None:
        loop_a = self.root / "loop-a"
        loop_b = self.root / "loop-b"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        self.assert_fatal(str(loop_a), "cannot resolve", ignore_missing=True)

    def test_runtime_managed_destinations_are_rejected(self) -> None:
        sdkman = self.root / "sdkman"
        (sdkman / "var").mkdir(parents=True)
        with mock.patch.dict(
            sandbox.os.environ, {"SDKMAN_DIR": str(sdkman)}, clear=False
        ):
            self.assert_fatal(
                str(sdkman), "managed sandbox destination", ignore_missing=True
            )
            self.assert_fatal(
                str(sdkman / "var"),
                "managed sandbox destination",
                ignore_missing=True,
            )
        bin_dir = self.root / "tools"
        bin_dir.mkdir()
        opencode = bin_dir / "opencode"
        opencode.write_text("#!/bin/sh\n", encoding="utf-8")
        opencode.chmod(0o755)
        with mock.patch.dict(
            sandbox.os.environ, {"PATH": str(bin_dir)}, clear=False
        ):
            self.assert_fatal(
                str(bin_dir), "managed sandbox destination", ignore_missing=True
            )


class PipeIdleTest(unittest.IsolatedAsyncioTestCase):
    def proxy(self, idle_timeout: float) -> sandbox.SandboxProxy:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        instance = sandbox.SandboxProxy("127.0.0.1", 0, ("x",), Path(tmp.name) / "log")
        instance.idle_timeout = idle_timeout
        return instance

    async def test_idle_tunnel_is_closed(self) -> None:
        proxy = self.proxy(0.05)
        writer = _RecordingWriter()
        started = time.monotonic()
        await proxy._pipe(_BlockingReader(), writer, [time.monotonic()])
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertTrue(writer.closed)

    async def test_zero_disables_the_limit(self) -> None:
        proxy = self.proxy(0)
        writer = _RecordingWriter()
        await proxy._pipe(_OneShotReader([b"data", b""]), writer, [time.monotonic()])
        self.assertEqual(writer.written, [b"data"])
        self.assertTrue(writer.closed)

    async def test_shared_activity_budget_is_used(self) -> None:
        proxy = self.proxy(0.05)
        writer = _RecordingWriter()
        activity = [time.monotonic() + 1.0]  # deadline in the future
        await proxy._pipe(_OneShotReader([b"x", b""]), writer, activity)
        self.assertEqual(writer.written, [b"x"])

    async def test_data_refreshes_activity(self) -> None:
        proxy = self.proxy(0.05)
        activity = [time.monotonic() - 10.0]  # overdue to begin with
        writer = _RecordingWriter()
        await proxy._pipe(_OneShotReader([b"late"]), writer, activity)
        # Overdue deadline closes before any read happens, so nothing is piped.
        self.assertEqual(writer.written, [])
        self.assertTrue(writer.closed)

    async def test_blocked_drain_is_bounded(self) -> None:
        proxy = self.proxy(0)  # idle limit disabled: the stall cap still applies
        writer = _StalledWriter()
        with mock.patch.object(sandbox, "WRITE_STALL_TIMEOUT", 0.05):
            started = time.monotonic()
            await proxy._pipe(
                _OneShotReader([b"data", b""]), writer, [time.monotonic()]
            )
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertTrue(writer.closed)

    async def test_relay_blocked_drain_is_bounded(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        relay = sandbox.LanRelay(
            "127.0.0.1", 0, 1, Path(tmp.name) / "lan.log"
        )
        relay.idle_timeout = 0
        writer = _StalledWriter()
        with mock.patch.object(sandbox, "WRITE_STALL_TIMEOUT", 0.05):
            started = time.monotonic()
            await relay._pipe(
                _OneShotReader([b"data", b""]), writer, [time.monotonic()]
            )
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertTrue(writer.closed)


class ProxyLogFallbackTest(unittest.TestCase):
    def test_fallback_open_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "proxy.log"
            proxy = sandbox.SandboxProxy("127.0.0.1", 0, ("x",), log_path)
            proxy._log_handle = None
            proxy._log("hello")
            self.assertIn("hello", log_path.read_text(encoding="utf-8"))
            self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)

    def test_symlinked_log_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.write_text("keep", encoding="utf-8")
            log_path = Path(tmp) / "proxy.log"
            log_path.symlink_to(target)
            proxy = sandbox.SandboxProxy("127.0.0.1", 0, ("x",), log_path)
            proxy._log_handle = None
            proxy._log("hello")  # must be swallowed, not written through
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")


BWRAP_STUB = """#!/bin/sh
printf '%s\\n' "$@" > "${BWRAP_ARGV_OUT:-/dev/null}"
exit 0
"""

SECCOMP_FD_STUB = f"""#!{sys.executable}
import os
import sys

args = sys.argv[1:]
with open(os.environ["BWRAP_ARGV_OUT"], "w", encoding="utf-8") as out:
    out.write("\\n".join(args) + "\\n")
if "--seccomp" in args:
    fd = int(args[args.index("--seccomp") + 1])
    chunks = []
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    with open(os.environ["SECCOMP_PROBE_OUT"], "w", encoding="utf-8") as probe:
        probe.write(b"".join(chunks).hex())
sys.exit(0)
"""

BWRAP_STATUS_STUB = f"""#!{sys.executable}
import os
import sys

args = sys.argv[1:]
with open(os.environ["BWRAP_ARGV_OUT"], "w", encoding="utf-8") as out:
    out.write("\\n".join(args) + "\\n")
if "--json-status-fd" in args:
    fd = int(args[args.index("--json-status-fd") + 1])
    os.write(fd, b'{{"child-pid": 12345}}\\n')
sys.exit(0)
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

LAN_BWRAP_STUB = f"""#!{sys.executable}
import os
import shutil
import sys

args = sys.argv[1:]
with open(os.environ["BWRAP_ARGV_OUT"], "w", encoding="utf-8") as out:
    out.write("\\n".join(args) + "\\n")
for index, arg in enumerate(args):
    if arg == "--bind" and index + 2 < len(args):
        source, destination = args[index + 1], args[index + 2]
        if destination.endswith("/service.json"):
            shutil.copyfile(source, os.environ["SERVICE_OUT"])
        elif "/config-" in source:
            service = os.path.join(source, "service.json")
            if os.path.isfile(service):
                shutil.copyfile(service, os.environ["SERVICE_OUT"])
if "--json-status-fd" in args:
    fd = int(args[args.index("--json-status-fd") + 1])
    os.write(fd, b'{{"child-pid": 4242}}\\n')
sys.exit(0)
"""


class BwrapArgvTest(unittest.TestCase):
    """Black-box inspection of the bwrap argv via a stub bwrap on PATH."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        config_dir = self.home / ".config/opencode"
        config_dir.mkdir(parents=True)
        (config_dir / "service.json").write_text(
            json.dumps({"password": "host"}), encoding="utf-8"
        )
        self.project = self.root / "project"
        self.project.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, body in (("opencode", "#!/bin/sh\nexit 0\n"), ("bwrap", BWRAP_STUB)):
            path = self.bin / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
        self.argv_file = self.root / "bwrap-argv.txt"

    def run_script(
        self, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "HOME": str(self.home),
            "PATH": str(self.bin),
            "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
            "BWRAP_ARGV_OUT": str(self.argv_file),
        }
        env.update(extra_env or {})
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=str(self.project),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return result

    def argv(self) -> list[str]:
        return self.argv_file.read_text(encoding="utf-8").splitlines()

    def test_clearenv_comes_first_and_sets_home(self) -> None:
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.argv()
        self.assertIn("--clearenv", args)
        self.assertLess(args.index("--clearenv"), args.index("--setenv"))
        pairs = env_pairs(args)
        self.assertEqual(pairs["HOME"], str(self.home))
        self.assertNotIn("OPENCODE_SANDBOX_NETWORK_MODE", pairs)
        self.assertNotIn("BWRAP_ARGV_OUT", pairs)

    def test_isolation_flags_and_binds(self) -> None:
        self.assertEqual(self.run_script().returncode, 0)
        args = self.argv()
        for flag in (
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-pid",
            "--unshare-net",
            "--die-with-parent",
            "--new-session",
        ):
            with self.subTest(flag=flag):
                self.assertIn(flag, args)
        self.assertIn(str(self.project), args)
        self.assertIn(str(self.home / ".config/opencode"), args)

    def test_isolated_tty_is_the_default(self) -> None:
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--new-session", self.argv())

    def test_shared_tty_omits_new_session(self) -> None:
        result = self.run_script({"OPENCODE_SANDBOX_RUNTIME_TTY": "shared"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--new-session", self.argv())
        # shared relies on the seccomp filter for the TIOCSTI guard; a
        # regression that dropped --seccomp must fail here.
        self.assertIn("--seccomp", self.argv())

    def config_binds(self, args: list[str]) -> list[list[str]]:
        config = str(self.home / ".config/opencode")
        return [
            bind
            for bind in (
                self.bind_pairs(args, "--bind")
                + self.bind_pairs(args, "--ro-bind")
            )
            if bind[2] == config
        ]

    def test_config_dir_is_read_only_by_default(self) -> None:
        self.assertEqual(self.run_script().returncode, 0)
        config = str(self.home / ".config/opencode")
        binds = self.config_binds(self.argv())
        self.assertEqual(binds, [["--ro-bind", config, config]])

    def test_project_config_is_bound_read_only(self) -> None:
        config = self.project / "opencode-sandbox.yaml"
        config.write_text("network:\n  tunnel_idle: 60\n", encoding="utf-8")
        self.assertEqual(self.run_script().returncode, 0)
        self.assertIn(
            ["--ro-bind-try", str(config), str(config)],
            self.bind_pairs(self.argv(), "--ro-bind-try"),
        )
        self.assertTrue(config.exists())

    def test_absent_project_config_gets_readonly_placeholder(self) -> None:
        config = self.project / "opencode-sandbox.yaml"
        self.assertFalse(config.exists())
        self.assertEqual(self.run_script().returncode, 0)
        self.assertIn(
            ["--ro-bind-try", str(config), str(config)],
            self.bind_pairs(self.argv(), "--ro-bind-try"),
        )
        # The empty mountpoint placeholder is removed host-side after the run.
        self.assertFalse(config.exists())

    def test_project_config_cannot_set_readonly_paths(self) -> None:
        data = self.root / "data"
        data.mkdir()
        config = self.project / "opencode-sandbox.yaml"
        config.write_text(
            f"runtime:\n  readonly_paths:\n    - {data}\n",
            encoding="utf-8",
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("runtime.readonly_paths", result.stderr)
        self.assertIn("user-config/env only", result.stderr)
        self.assertFalse(self.argv_file.exists())

    def test_readonly_paths_emit_ro_bind_shallowest_first_after_managed(self) -> None:
        data = self.root / "data"
        nested = data / "sub"
        another = self.root / "another"
        nested.mkdir(parents=True)
        another.mkdir()
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS": (
                    f"{nested}:{data}:{another}"
                )
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.argv()
        expected = [
            ["--ro-bind", str(path), str(path)]
            for path in sorted(
                [data.resolve(), nested.resolve(), another.resolve()],
                key=lambda path: (len(path.parts), str(path)),
            )
        ]
        targets = {str(path) for path in (data, nested, another)}
        emitted = [
            bind
            for bind in self.bind_pairs(args, "--ro-bind")
            if bind[1] in targets
        ]
        self.assertEqual(emitted, expected)
        self.assertEqual(
            [
                bind
                for bind in self.bind_pairs(args, "--ro-bind-try")
                if bind[1] in targets
            ],
            [],
        )
        # Appended after the managed binds, before --chdir.
        first_index = args.index(str(data))
        self.assertGreater(first_index, args.index("/etc/ca-certificates"))
        self.assertGreater(args.index("--chdir"), first_index)

    def test_readonly_paths_ordering_across_network_modes(self) -> None:
        data = self.root / "data"
        nested = data / "sub"
        nested.mkdir(parents=True)
        expected = [
            ["--ro-bind", str(data.resolve()), str(data.resolve())],
            ["--ro-bind", str(nested.resolve()), str(nested.resolve())],
        ]
        for mode in ("offline", "host", "proxy"):
            with self.subTest(mode=mode):
                env = {
                    "OPENCODE_SANDBOX_NETWORK_MODE": mode,
                    "OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS": (
                        f"{nested}:{data}"
                    ),
                }
                if mode == "proxy":
                    pasta_stub = self.bin / "pasta"
                    pasta_stub.write_text(PASTA_STUB, encoding="utf-8")
                    pasta_stub.chmod(0o755)
                    bwrap_stub = self.bin / "bwrap"
                    bwrap_stub.write_text(
                        BWRAP_STATUS_STUB, encoding="utf-8"
                    )
                    bwrap_stub.chmod(0o755)
                    env["OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS"] = "openrouter.ai"
                result = self.run_script(env)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.argv()
                emitted = [
                    bind
                    for bind in self.bind_pairs(args, "--ro-bind")
                    if bind[1] in {str(data), str(nested)}
                ]
                self.assertEqual(emitted, expected)
                self.assertLess(args.index(str(data)), args.index("--chdir"))

    def test_readonly_missing_path_skipped_with_warning(self) -> None:
        missing = self.root / "missing"
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS": str(missing),
                "OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS_IGNORE_MISSING": "1",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning:", result.stderr)
        self.assertIn(str(missing), result.stderr)
        bind_targets = [
            bind[2] for bind in self.bind_pairs(self.argv(), "--ro-bind")
        ]
        self.assertNotIn(str(missing), bind_targets)

    def test_readonly_paths_empty_and_unset_emit_no_extra_binds(self) -> None:
        for env in (
            {},
            {"OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS": ""},
        ):
            with self.subTest(env=env):
                result = self.run_script(env)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = self.argv()
                self.assertFalse(
                    any(
                        bind[1].startswith(str(self.root / "data"))
                        for bind in self.bind_pairs(args, "--ro-bind")
                    )
                )

    def test_remote_pair_binds_a_writable_config_copy(self) -> None:
        result = self.run_script({"OPENCODE_SANDBOX_PAIRING_MODE": "remote"})
        self.assertEqual(result.returncode, 0, result.stderr)
        config = str(self.home / ".config/opencode")
        binds = self.config_binds(self.argv())
        self.assertNotIn(["--ro-bind", config, config], binds)
        self.assertTrue(
            any(
                t[0] == "--bind" and Path(t[1]).name.startswith("config-")
                for t in binds
            ),
            binds,
        )

    def bind_pairs(self, args: list[str], flag: str) -> list[list[str]]:
        width = 2 if flag == "--tmpfs" else 3
        return [
            args[i : i + width]
            for i in range(len(args) - width + 1)
            if args[i] == flag
        ]

    def test_standard_read_only_binds_and_tmpfs(self) -> None:
        self.assertEqual(self.run_script().returncode, 0)
        args = self.argv()
        for bind in (
            ["--ro-bind", "/usr", "/usr"],
            ["--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf"],
            ["--ro-bind-try", "/etc/hosts", "/etc/hosts"],
            ["--ro-bind-try", "/etc/ssl", "/etc/ssl"],
            ["--ro-bind-try", "/etc/ca-certificates", "/etc/ca-certificates"],
        ):
            with self.subTest(bind=bind):
                self.assertIn(bind, self.bind_pairs(args, bind[0]))
        for tmpfs in ("/tmp", str(self.home)):
            with self.subTest(tmpfs=tmpfs):
                self.assertIn(["--tmpfs", tmpfs], self.bind_pairs(args, "--tmpfs"))
        self.assertNotIn(["--bind", "/usr", "/usr"], self.bind_pairs(args, "--bind"))

    def test_seccomp_filter_is_passed_to_bwrap(self) -> None:
        expected = sandbox.build_seccomp_filter()
        if expected is None:
            self.skipTest("unsupported architecture")
        probe = self.root / "seccomp-fd.txt"
        stub = self.bin / "bwrap"
        stub.write_text(SECCOMP_FD_STUB, encoding="utf-8")
        stub.chmod(0o755)
        result = self.run_script({"SECCOMP_PROBE_OUT": str(probe)})
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.argv()
        self.assertIn("--seccomp", args)
        fd_arg = args[args.index("--seccomp") + 1]
        self.assertTrue(fd_arg.isdigit(), fd_arg)
        # The stub read every filter byte straight from the inherited fd.
        self.assertTrue(probe.is_file(), "bwrap stub did not run")
        self.assertEqual(
            probe.read_text(encoding="utf-8"), expected.hex()
        )

    def test_seccomp_can_be_disabled(self) -> None:
        result = self.run_script({"OPENCODE_SANDBOX_RUNTIME_SECCOMP": "0"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--seccomp", self.argv())

    def test_proxy_mode_argv_isolates_user_and_sets_proxy_env(self) -> None:
        pasta_stub = self.bin / "pasta"
        pasta_stub.write_text(PASTA_STUB, encoding="utf-8")
        pasta_stub.chmod(0o755)
        bwrap_stub = self.bin / "bwrap"
        bwrap_stub.write_text(BWRAP_STATUS_STUB, encoding="utf-8")
        bwrap_stub.chmod(0o755)
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS": "openrouter.ai",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.argv()
        for flag in (
            "--unshare-net",
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-pid",
            "--seccomp",
            "--json-status-fd",
        ):
            with self.subTest(flag=flag):
                self.assertIn(flag, args)
        self.assertEqual(args[args.index("--dir") + 1], "/run")
        pairs = env_pairs(args)
        for name in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ):
            with self.subTest(name=name):
                self.assertRegex(pairs[name], r"^http://127\.0\.0\.1:\d+$")
        self.assertEqual(pairs["HTTP_PROXY"], pairs["HTTPS_PROXY"])
        self.assertEqual(pairs["HTTP_PROXY"], pairs["ALL_PROXY"])
        self.assertEqual(pairs["NO_PROXY"], "127.0.0.1,localhost,::1")
        self.assertEqual(pairs["no_proxy"], "127.0.0.1,localhost,::1")
        self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
        self.assertNotIn("--cap-add", args)
        self.assertNotIn("--privileged", args)

    def test_host_mode_argv_keeps_others_isolated_and_binds_resolv(self) -> None:
        result = self.run_script({"OPENCODE_SANDBOX_NETWORK_MODE": "host"})
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.argv()
        self.assertNotIn("--unshare-net", args)
        for flag in (
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-pid",
            "--die-with-parent",
            "--new-session",
        ):
            with self.subTest(flag=flag):
                self.assertIn(flag, args)
        self.assertIn(
            ["--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf"],
            self.bind_pairs(args, "--ro-bind-try"),
        )
        self.assertIn(
            ["--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve"],
            self.bind_pairs(args, "--ro-bind-try"),
        )
        self.assertNotIn("--unshare-user", args)

    def test_remote_proxy_does_not_publish_loopback_or_pair_files(self) -> None:
        pasta_stub = self.bin / "pasta"
        pasta_stub.write_text(PASTA_STUB, encoding="utf-8")
        pasta_stub.chmod(0o755)
        bwrap_stub = self.bin / "bwrap"
        bwrap_stub.write_text(BWRAP_STATUS_STUB, encoding="utf-8")
        bwrap_stub.chmod(0o755)
        pasta_argv = self.root / "pasta-argv.txt"
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "pasta",
                "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
                "OPENCODE_SANDBOX_PROJECT_KEY": "remote-pub",
                "OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS": "openrouter.ai",
                "PASTA_ARGV_OUT": str(pasta_argv),
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = pasta_argv.read_text(encoding="utf-8").splitlines()
        self.assertNotIn("--host-lo-to-ns-lo", args)
        self.assertEqual(args[args.index("-t") + 1], "none")
        self.assertNotIn("Pairing link", result.stderr)
        self.assertNotIn("Pairing QR", result.stderr)
        self.assertFalse(
            (self.home / ".local/state/opencode-sandbox/pair").exists()
        )

    def test_extra_env_is_forwarded_only_when_requested(self) -> None:
        self.assertEqual(
            self.run_script(
                {"OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV": "MY_EXTRA", "MY_EXTRA": "v"}
            ).returncode,
            0,
        )
        pairs = env_pairs(self.argv())
        self.assertEqual(pairs["MY_EXTRA"], "v")
        self.argv_file.unlink()
        self.assertEqual(self.run_script({"MY_EXTRA": "v"}).returncode, 0)
        self.assertNotIn("MY_EXTRA", env_pairs(self.argv()))

    def test_reserved_pass_env_is_rejected_before_bwrap(self) -> None:
        result = self.run_script({"OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV": "HOME"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("must not override HOME", result.stderr)
        self.assertFalse(self.argv_file.exists())

    def test_secret_pass_env_is_rejected_before_bwrap(self) -> None:
        result = self.run_script({"OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV": "OPENROUTER_API_KEY"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("secret-like", result.stderr)
        self.assertFalse(self.argv_file.exists())

    def test_capabilities_are_dropped(self) -> None:
        self.assertEqual(self.run_script().returncode, 0)
        args = self.argv()
        self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
        self.assertNotIn("--cap-add", args)
        self.assertNotIn("--privileged", args)


class SandboxProxyTest(unittest.TestCase):
    """Exercises the CONNECT proxy with denial paths that need no external network."""

    def start_proxy(
        self, patterns: tuple[str, ...] = ("openrouter.ai",)
    ) -> tuple[sandbox.SandboxProxy, Path]:
        log_path = Path(self.tmp.name) / f"proxy-{time.time_ns()}.log"
        proxy = sandbox.SandboxProxy("127.0.0.1", 0, patterns, log_path)
        proxy.start()
        self.addCleanup(proxy.stop)
        return proxy, log_path

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_listens_on_assigned_port(self) -> None:
        proxy, _log = self.start_proxy()
        self.assertGreater(proxy.port, 0)
        self.assertNotEqual(proxy.port, sandbox.PROXY_PORT)

    def test_rejects_non_connect(self) -> None:
        proxy, log_path = self.start_proxy()
        response = exchange(
            proxy.port,
            b"GET http://openrouter.ai/ HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        self.assertIn(b"405 Method Not Allowed", response)
        self.assertIn("DENY method='GET'", log_path.read_text(encoding="utf-8"))

    def test_rejects_malformed_request_line(self) -> None:
        proxy, log_path = self.start_proxy()
        response = exchange(proxy.port, b"CONNECT\r\n\r\n")
        self.assertIn(b"400 Bad Request", response)
        self.assertIn("DENY malformed request", log_path.read_text(encoding="utf-8"))

    def test_rejects_bad_authority(self) -> None:
        proxy, log_path = self.start_proxy()
        response = exchange(proxy.port, b"CONNECT openrouter.ai HTTP/1.1\r\n\r\n")
        self.assertIn(b"400 Bad Request", response)
        self.assertIn(
            "DENY authority='openrouter.ai'",
            log_path.read_text(encoding="utf-8"),
        )

    def test_rejects_non_443_port(self) -> None:
        proxy, log_path = self.start_proxy()
        response = exchange(proxy.port, b"CONNECT openrouter.ai:8443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403 Forbidden", response)
        self.assertIn(
            "DENY port 'openrouter.ai':8443",
            log_path.read_text(encoding="utf-8"),
        )

    def test_rejects_host_outside_allowlist(self) -> None:
        proxy, log_path = self.start_proxy()
        response = exchange(proxy.port, b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403 Forbidden", response)
        self.assertIn(
            "DENY host 'example.com':443",
            log_path.read_text(encoding="utf-8"),
        )

    def test_rejects_allowlisted_host_resolving_to_loopback(self) -> None:
        proxy, log_path = self.start_proxy(patterns=("localhost",))
        response = exchange(proxy.port, b"CONNECT localhost:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403 Forbidden", response)
        self.assertIn(
            "DENY no public address 'localhost'",
            log_path.read_text(encoding="utf-8"),
        )

    def test_rejects_bare_ip_outside_allowlist(self) -> None:
        proxy, log_path = self.start_proxy()
        response = exchange(proxy.port, b"CONNECT 1.1.1.1:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403 Forbidden", response)
        self.assertIn(
            "DENY host '1.1.1.1':443",
            log_path.read_text(encoding="utf-8"),
        )

    def test_oversized_header_is_dropped(self) -> None:
        proxy, _log = self.start_proxy()
        response = exchange(proxy.port, b"A" * (sandbox.MAX_HEADER + 1024))
        self.assertEqual(response, b"")

    def test_silent_client_is_disconnected(self) -> None:
        proxy, _log = self.start_proxy()
        with mock.patch.object(sandbox, "HANDSHAKE_TIMEOUT", 0.25):
            started = time.monotonic()
            response = exchange(proxy.port, b"", idle_timeout=5.0)
            elapsed = time.monotonic() - started
        self.assertEqual(response, b"")
        self.assertLess(elapsed, 4.0)

    def test_stop_terminates_thread(self) -> None:
        proxy, _log = self.start_proxy()
        self.assertTrue(proxy._thread.is_alive())
        proxy.stop()
        self.assertFalse(proxy._thread.is_alive())
        self.assertIsNone(proxy._log_handle)

    def test_log_file_is_private(self) -> None:
        proxy, log_path = self.start_proxy()
        exchange(proxy.port, b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)

    def test_tunnel_slots_are_limited(self) -> None:
        proxy, _log = self.start_proxy()
        proxy.max_tunnels = 2
        self.assertTrue(proxy._reserve_tunnel())
        self.assertTrue(proxy._reserve_tunnel())
        self.assertFalse(proxy._reserve_tunnel())
        self.assertEqual(proxy._active_tunnels, 2)
        proxy._release_tunnel()
        self.assertEqual(proxy._active_tunnels, 1)
        self.assertTrue(proxy._reserve_tunnel())
        proxy._release_tunnel()
        proxy._release_tunnel()
        proxy._release_tunnel()  # extra release must not go negative
        self.assertEqual(proxy._active_tunnels, 0)

    def test_zero_cap_means_unlimited(self) -> None:
        proxy, _log = self.start_proxy()
        proxy.max_tunnels = 0
        for _ in range(5):
            self.assertTrue(proxy._reserve_tunnel())
        self.assertEqual(proxy._active_tunnels, 5)

    def test_over_limit_clients_get_503(self) -> None:
        proxy, log_path = self.start_proxy()
        # Simulate a full proxy without holding a real connection open.
        proxy.max_tunnels = 1
        proxy._active_tunnels = 1
        response = exchange(
            proxy.port, b"CONNECT openrouter.ai:443 HTTP/1.1\r\n\r\n"
        )
        self.assertIn(b"503 Service Unavailable", response)
        self.assertIn(
            "DENY too many tunnels (limit 1)", log_path.read_text(encoding="utf-8")
        )


class _HandshakeReader:
    """Minimal StreamReader for a single CONNECT handshake plus payload."""

    def __init__(self, request: bytes, payload: bytes = b"") -> None:
        self._request = request
        self._payload = payload

    async def readuntil(self, separator: bytes) -> bytes:
        if not self._request.endswith(separator):
            raise AssertionError("test request must end with the separator")
        data, self._request = self._request, b""
        return data

    async def read(self, _size: int) -> bytes:
        data, self._payload = self._payload, b""
        return data


class _FakeLoop:
    def __init__(
        self, infos: list[tuple[object, ...]] | BaseException
    ) -> None:
        self.infos = infos
        self.queries: list[tuple[str, int]] = []

    async def getaddrinfo(
        self, host: str, port: int, type: int = 0
    ) -> list[tuple[object, ...]]:
        self.queries.append((host, port))
        if isinstance(self.infos, BaseException):
            raise self.infos
        return self.infos


class ProxyConnectSuccessTest(unittest.IsolatedAsyncioTestCase):
    """Exercises the allow/pipe path of _handle without touching the network."""

    def proxy(self) -> sandbox.SandboxProxy:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return sandbox.SandboxProxy(
            "127.0.0.1",
            0,
            ("openrouter.ai",),
            Path(tmp.name) / "proxy.log",
        )

    @staticmethod
    def infos(*addresses: str) -> list[tuple[object, ...]]:
        result: list[tuple[object, ...]] = []
        for address in addresses:
            if ":" in address:
                family = socket.AF_INET6
                sockaddr: tuple[object, ...] = (
                    address,
                    sandbox.PROXY_PORT,
                    0,
                    0,
                )
            else:
                family = socket.AF_INET
                sockaddr = (address, sandbox.PROXY_PORT)
            result.append(
                (
                    family,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    sockaddr,
                )
            )
        return result

    async def run_handle(
        self,
        proxy: sandbox.SandboxProxy,
        loop: _FakeLoop,
        open_connection: Callable[[str, int], object],
        request: bytes = b"CONNECT openrouter.ai:443 HTTP/1.1\r\n\r\n",
        payload: bytes = b"",
    ) -> _RecordingWriter:
        client_writer = _RecordingWriter()

        async def fake_open(host: str, port: int) -> tuple[object, object]:
            result = open_connection(host, port)
            if isinstance(result, BaseException):
                raise result
            return result  # type: ignore[return-value]

        # Patch only the module attributes _handle looks up directly. The patch
        # relies on asyncio.wait_for resolving its loop through the untouched
        # asyncio.events.get_running_loop, so the real test loop keeps running.
        with mock.patch.object(
            sandbox.asyncio, "get_running_loop", return_value=loop
        ), mock.patch.object(
            sandbox.asyncio, "open_connection", side_effect=fake_open
        ):
            reader = _HandshakeReader(request, payload)
            await proxy._handle(reader, client_writer)  # type: ignore[arg-type]
        return client_writer

    async def test_successful_connect_pipes_both_ways_and_releases_tunnel(self) -> None:
        proxy = self.proxy()
        loop = _FakeLoop(self.infos("93.184.216.34"))
        calls: list[tuple[str, int]] = []
        server_reader = _OneShotReader([b"from-server", b""])
        server_writer = _RecordingWriter()

        def open_connection(host: str, port: int) -> object:
            calls.append((host, port))
            return server_reader, server_writer

        client_writer = await self.run_handle(
            proxy, loop, open_connection, payload=b"from-client"
        )
        # It must connect to the pre-resolved, policy-checked IP, never the name.
        self.assertEqual(calls, [("93.184.216.34", 443)])
        self.assertEqual(loop.queries, [("openrouter.ai", 443)])
        self.assertEqual(
            client_writer.written,
            [b"HTTP/1.1 200 Connection Established\r\n\r\n", b"from-server"],
        )
        self.assertEqual(server_writer.written, [b"from-client"])
        self.assertTrue(client_writer.closed)
        self.assertTrue(server_writer.closed)
        self.assertEqual(proxy._active_tunnels, 0)

    async def test_mixed_answers_connect_only_to_public_address(self) -> None:
        proxy = self.proxy()
        loop = _FakeLoop(
            self.infos(
                "10.0.0.1",
                "127.0.0.1",
                "93.184.216.34",
                "93.184.216.34",
            )
        )
        calls: list[tuple[str, int]] = []

        def open_connection(host: str, port: int) -> object:
            calls.append((host, port))
            return _OneShotReader([b""]), _RecordingWriter()

        client_writer = await self.run_handle(proxy, loop, open_connection)
        self.assertEqual(calls, [("93.184.216.34", 443)])
        self.assertIn(b"200 Connection Established", client_writer.written[0])
        log = proxy.log_path.read_text(encoding="utf-8")
        self.assertIn("SKIP non-public address", log)
        self.assertNotIn("10.0.0.1", [call[0] for call in calls])
        self.assertEqual(proxy._active_tunnels, 0)

    async def test_private_only_answers_are_denied(self) -> None:
        proxy = self.proxy()
        loop = _FakeLoop(self.infos("127.0.0.1"))
        calls: list[tuple[str, int]] = []

        def open_connection(host: str, port: int) -> object:
            calls.append((host, port))
            raise AssertionError("must not connect to a non-public address")

        client_writer = await self.run_handle(proxy, loop, open_connection)
        self.assertEqual(calls, [])
        self.assertIn(b"403 Forbidden", client_writer.written[0])
        self.assertIn(
            "DENY no public address 'openrouter.ai'",
            proxy.log_path.read_text(encoding="utf-8"),
        )
        self.assertEqual(proxy._active_tunnels, 0)

    async def test_resolve_failure_returns_502(self) -> None:
        proxy = self.proxy()
        loop = _FakeLoop(OSError("dns failure"))
        calls: list[tuple[str, int]] = []

        def open_connection(host: str, port: int) -> object:
            calls.append((host, port))
            raise AssertionError("must not connect after a resolve failure")

        client_writer = await self.run_handle(proxy, loop, open_connection)
        self.assertEqual(calls, [])
        self.assertIn(b"502 Bad Gateway", client_writer.written[0])
        self.assertIn(
            "DENY resolve 'openrouter.ai'",
            proxy.log_path.read_text(encoding="utf-8"),
        )
        self.assertEqual(proxy._active_tunnels, 0)

    async def test_connect_failure_returns_502(self) -> None:
        proxy = self.proxy()
        loop = _FakeLoop(self.infos("93.184.216.34"))
        calls: list[tuple[str, int]] = []

        def open_connection(host: str, port: int) -> object:
            calls.append((host, port))
            return OSError("connection refused")

        client_writer = await self.run_handle(proxy, loop, open_connection)
        self.assertEqual(calls, [("93.184.216.34", 443)])
        self.assertIn(b"502 Bad Gateway", client_writer.written[0])
        self.assertIn(
            "FAIL connect 'openrouter.ai'",
            proxy.log_path.read_text(encoding="utf-8"),
        )
        self.assertEqual(proxy._active_tunnels, 0)

    async def test_connect_retries_next_public_address(self) -> None:
        proxy = self.proxy()
        loop = _FakeLoop(self.infos("93.184.216.34", "1.1.1.1"))
        calls: list[tuple[str, int]] = []
        server_writer = _RecordingWriter()

        def open_connection(host: str, port: int) -> object:
            calls.append((host, port))
            if len(calls) == 1:
                return OSError("first address unreachable")
            return _OneShotReader([b""]), server_writer

        client_writer = await self.run_handle(proxy, loop, open_connection)
        self.assertEqual(calls, [("93.184.216.34", 443), ("1.1.1.1", 443)])
        self.assertIn(b"200 Connection Established", client_writer.written[0])
        self.assertEqual(proxy._active_tunnels, 0)


class CliBehaviourTest(unittest.TestCase):
    """Black-box checks: exit codes and diagnostics before any sandbox is spawned."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.empty_bin = self.root / "empty-bin"
        self.empty_bin.mkdir()
        self.stub_bin = self.root / "stub-bin"
        self.stub_bin.mkdir()
        stub = self.stub_bin / "opencode"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
        self.install_bwrap_stub()

    def install_bwrap_stub(self) -> None:
        stub = self.stub_bin / "bwrap"
        stub.write_text(BWRAP_STUB, encoding="utf-8")
        stub.chmod(0o755)

    def install_slirp_stub(self) -> None:
        stub = self.stub_bin / "slirp4netns"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)

    def run_script(
        self, *args: str, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        base_env = {"HOME": str(self.home), "PATH": str(self.empty_bin)}
        base_env.update(env or {})
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=str(self.root),
            env=base_env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def assert_dies(
        self, result: subprocess.CompletedProcess[str], needle: str
    ) -> None:
        self.assertEqual(result.returncode, 1, msg=result.stdout + result.stderr)
        self.assertIn(needle, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def run_offline_with_stub(
        self, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
            "PATH": str(self.stub_bin),
            "BWRAP_ARGV_OUT": str(self.root / "argv.txt"),
        }
        env.update(extra_env or {})
        return self.run_script(env=env)

    def test_state_dir_keeps_no_service_config_after_exit(self) -> None:
        result = self.run_offline_with_stub()
        self.assertEqual(result.returncode, 0, result.stderr)
        leftovers = list(
            (self.home / ".local/state/opencode-sandbox").rglob(
                "service-config*"
            )
        )
        self.assertEqual(leftovers, [])

    def test_existing_host_service_json_is_untouched(self) -> None:
        config_dir = self.home / ".config/opencode"
        config_dir.mkdir(parents=True)
        service = config_dir / "service.json"
        service.write_text('{"password": "host"}', encoding="utf-8")
        service.chmod(0o600)
        result = self.run_offline_with_stub()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(service.read_text(encoding="utf-8"), '{"password": "host"}')
        self.assertEqual(service.stat().st_mode & 0o777, 0o600)

    def test_symlinked_service_json_mountpoint_is_refused(self) -> None:
        config_dir = self.home / ".config/opencode"
        config_dir.mkdir(parents=True)
        (config_dir / "service.json").symlink_to(self.root / "missing-target")
        result = self.run_offline_with_stub()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("cannot create", result.stderr)
        self.assertFalse((self.root / "missing-target").exists())

    def test_stale_shared_service_config_is_removed(self) -> None:
        state = (
            self.home
            / ".local/state/opencode-sandbox/project/deadbeefdeadbeef/state"
        )
        state.mkdir(parents=True)
        legacy = state / "service-config.json"
        legacy.write_text("{}", encoding="utf-8")
        old = time.time() - 1
        os.utime(legacy, (old, old))
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "OPENCODE_SANDBOX_PROJECT_KEY": "deadbeefdeadbeef",
            }
        )
        self.assertFalse(legacy.exists(), result.stderr)

    def test_stale_net_sync_file_is_removed(self) -> None:
        state = (
            self.home
            / ".local/state/opencode-sandbox/project/cafebabecafebabe/state"
        )
        state.mkdir(parents=True)
        stale = state / ".net-sync-123-456"
        stale.write_text("go\n", encoding="utf-8")
        old = time.time() - 2 * sandbox.STALE_MAX_AGE
        os.utime(stale, (old, old))
        result = self.run_offline_with_stub(
            {"OPENCODE_SANDBOX_PROJECT_KEY": "cafebabecafebabe"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((state / ".net-sync-123-456").exists())

    def test_invalid_net_mode(self) -> None:
        result = self.run_script(env={"OPENCODE_SANDBOX_NETWORK_MODE": "bogus"})
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_NETWORK_MODE: bogus")

    def test_invalid_tty_mode(self) -> None:
        result = self.run_script(env={"OPENCODE_SANDBOX_RUNTIME_TTY": "bogus"})
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_RUNTIME_TTY: 'bogus'")

    def test_legacy_env_names_fail_closed(self) -> None:
        # A stale pre-grouping name is inert; starting would silently weaken the
        # intended policy, so the launcher must die naming the replacement.
        result = self.run_script(env={"OPENCODE_SANDBOX_NET": "offline"})
        self.assert_dies(
            result,
            "OPENCODE_SANDBOX_NET was renamed to OPENCODE_SANDBOX_NETWORK_MODE",
        )

    def test_legacy_allow_hosts_env_fails_closed(self) -> None:
        result = self.run_script(env={"OPENCODE_SANDBOX_ALLOW_HOSTS": "evil.example"})
        self.assert_dies(
            result,
            "OPENCODE_SANDBOX_ALLOW_HOSTS was renamed to "
            "OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS",
        )

    def test_shared_tty_without_seccomp_fails_closed(self) -> None:
        result = self.run_offline_with_stub(
            {"OPENCODE_SANDBOX_RUNTIME_TTY": "shared", "OPENCODE_SANDBOX_RUNTIME_SECCOMP": "0"}
        )
        self.assert_dies(
            result, "OPENCODE_SANDBOX_RUNTIME_TTY=shared needs the seccomp filter"
        )

    def test_remote_pair_warning_is_printed(self) -> None:
        result = self.run_offline_with_stub({"OPENCODE_SANDBOX_PAIRING_MODE": "remote"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OPENCODE_SANDBOX_PAIRING_MODE=remote is enabled", result.stderr)

    def test_invalid_pairing_mode(self) -> None:
        result = self.run_script(env={"OPENCODE_SANDBOX_PAIRING_MODE": "bogus"})
        self.assert_dies(
            result, "invalid OPENCODE_SANDBOX_PAIRING_MODE: 'bogus'"
        )
        self.assertIn("expected off|remote|lan|both", result.stderr)

    def test_both_requires_proxy_mode(self) -> None:
        for mode in ("offline", "host"):
            with self.subTest(mode=mode):
                result = self.run_script(
                    env={
                        "OPENCODE_SANDBOX_NETWORK_MODE": mode,
                        "OPENCODE_SANDBOX_PAIRING_MODE": "both",
                    }
                )
                self.assert_dies(
                    result,
                    "pairing.mode=both requires "
                    "OPENCODE_SANDBOX_NETWORK_MODE=proxy",
                )

    def test_both_requires_the_pasta_backend(self) -> None:
        self.install_slirp_stub()
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns",
                "OPENCODE_SANDBOX_PAIRING_MODE": "both",
                "PATH": str(self.stub_bin),
            }
        )
        self.assert_dies(
            result,
            "pairing.mode=both requires "
            "OPENCODE_SANDBOX_NETWORK_MODE=proxy",
        )

    def test_lan_settings_are_ignored_when_pairing_off(self) -> None:
        result = self.run_offline_with_stub(
            {
                "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "missing.invalid",
                "OPENCODE_SANDBOX_PAIRING_LAN_CORS": "not-an-origin",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES", result.stderr)

    def test_empty_allowlist_in_proxy_mode(self) -> None:
        result = self.run_script(
            env={"OPENCODE_SANDBOX_NETWORK_MODE": "proxy", "OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS": ""}
        )
        self.assert_dies(result, "OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS must not be empty")

    def test_missing_pasta_in_proxy_mode(self) -> None:
        # pasta is the default and fails closed, pointing at the slirp4netns
        # opt-in.
        result = self.run_script(env={"OPENCODE_SANDBOX_NETWORK_MODE": "proxy"})
        self.assert_dies(result, "pasta not found in PATH")
        self.assertIn("OPENCODE_SANDBOX_NETWORK_BACKEND=slirp4netns", result.stderr)

    def test_missing_forced_slirp4netns_backend(self) -> None:
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns",
            }
        )
        self.assert_dies(result, "slirp4netns not found in PATH")

    def test_invalid_net_backend_is_rejected(self) -> None:
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "tun",
            }
        )
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_NETWORK_BACKEND: tun")

    def test_forced_slirp4netns_warns_about_egress_filter_when_available(self) -> None:
        self.install_slirp_stub()
        for name in ("nft", "nsenter"):
            stub = self.stub_bin / name
            stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns",
                "PATH": str(self.stub_bin),
            }
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("nftables egress filter", result.stderr)
        self.assertIn("bwrap exited before starting", result.stderr)

    def test_forced_slirp4netns_backend_warns_and_proceeds(self) -> None:
        # With slirp4netns on PATH, proxy mode gets past backend selection to
        # bwrap; the stub exits without reporting a child pid.
        self.install_slirp_stub()
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns",
                "PATH": str(self.stub_bin),
            }
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("bwrap exited before starting", result.stderr)
        self.assertIn("slirp4netns network backend", result.stderr)
        self.assertNotIn("not found in PATH", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_auto_backend_value_is_rejected(self) -> None:
        # `auto` was removed; it is not an implicit slirp4netns selector.
        self.install_slirp_stub()
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "auto",
                "PATH": str(self.stub_bin),
            }
        )
        self.assert_dies(
            result, "invalid OPENCODE_SANDBOX_NETWORK_BACKEND: auto"
        )
        self.assertFalse((self.root / "argv.txt").exists())

    def test_missing_opencode(self) -> None:
        result = self.run_script(env={"OPENCODE_SANDBOX_NETWORK_MODE": "offline"})
        self.assert_dies(result, "opencode not found in PATH")

    def test_missing_bwrap(self) -> None:
        opencode_only = self.root / "no-bwrap-bin"
        opencode_only.mkdir()
        stub = opencode_only / "opencode"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "PATH": str(opencode_only),
                "OPENCODE_SANDBOX_NETWORK_PORT": "5000",
            }
        )
        self.assert_dies(result, "bwrap not found in PATH")

    def test_invalid_port_value(self) -> None:
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "PATH": str(self.stub_bin),
                "OPENCODE_SANDBOX_NETWORK_PORT": "abc",
            }
        )
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_NETWORK_PORT: abc")

    def test_out_of_range_port_is_rejected(self) -> None:
        for value in ("70000", "0", "-1"):
            with self.subTest(port=value):
                result = self.run_script(
                    env={
                        "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                        "PATH": str(self.stub_bin),
                        "OPENCODE_SANDBOX_NETWORK_PORT": value,
                    }
                )
                self.assert_dies(result, f"invalid OPENCODE_SANDBOX_NETWORK_PORT: {value}")

    def test_key_cannot_escape_sandbox_root(self) -> None:
        """C1: OPENCODE_SANDBOX_PROJECT_KEY must never be usable as a path traversal."""
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "OPENCODE_SANDBOX_PROJECT_KEY": "../../escaped",
            }
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("invalid OPENCODE_SANDBOX_PROJECT_KEY", result.stderr)
        self.assertFalse((self.home / ".local/escaped").exists())

    def test_key_cannot_collide_with_launcher_directories(self) -> None:
        for key in ("project", "shared"):
            with self.subTest(key=key):
                result = self.run_script(
                    env={
                        "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                        "OPENCODE_SANDBOX_PROJECT_KEY": key,
                    }
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("is reserved", result.stderr)

    def test_sandbox_state_dir_is_private(self) -> None:
        self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "OPENCODE_SANDBOX_PROJECT_KEY": "private-key",
            }
        )
        state = (
            self.home
            / ".local/state/opencode-sandbox/project/private-key/state"
        )
        self.assertTrue(state.is_dir())
        self.assertEqual(state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(
            (self.home / ".local/state/opencode-sandbox").stat().st_mode & 0o777, 0o700
        )
        for private_dir in (
            self.home / ".local/state/opencode-sandbox/project",
            self.home / ".local/state/opencode-sandbox/project/private-key",
        ):
            self.assertEqual(private_dir.stat().st_mode & 0o777, 0o700)

    def test_creates_expected_state_directories(self) -> None:
        self.run_script(env={"OPENCODE_SANDBOX_NETWORK_MODE": "offline"})
        for relative in (
            ".config/opencode",
            ".local/share/opencode",
            ".local/state/opencode",
            ".cache/opencode",
        ):
            with self.subTest(relative=relative):
                self.assertTrue((self.home / relative).is_dir())

    def test_explicit_key_selects_sandbox_state_dir(self) -> None:
        self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "OPENCODE_SANDBOX_PROJECT_KEY": "my-project-key",
            }
        )
        self.assertTrue(
            (
                self.home
                / ".local/state/opencode-sandbox/project/my-project-key/state"
            ).is_dir()
        )

    def test_default_key_is_derived_from_project_path(self) -> None:
        self.run_script(env={"OPENCODE_SANDBOX_NETWORK_MODE": "offline"})
        root = self.home / ".local/state/opencode-sandbox/project"
        entries = [entry for entry in root.iterdir() if entry.is_dir()]
        self.assertEqual(len(entries), 1, entries)
        self.assertRegex(
            entries[0].name, r"^[A-Za-z0-9][A-Za-z0-9._-]*-[0-9a-f]{16}$"
        )

    def test_project_yaml_config_is_applied(self) -> None:
        (self.root / "opencode-sandbox.yaml").write_text(
            "network:\n  port: 0\n", encoding="utf-8"
        )
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "PATH": str(self.stub_bin),
                "BWRAP_ARGV_OUT": str(self.root / "argv.txt"),
            }
        )
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_NETWORK_PORT: 0")
        self.assertFalse((self.root / "argv.txt").exists())

    def test_project_yaml_config_applies_isolation_keys(self) -> None:
        (self.root / "opencode-sandbox.yaml").write_text(
            "network:\n  mode: host\n", encoding="utf-8"
        )
        result = self.run_script(
            env={
                "PATH": str(self.stub_bin),
                "BWRAP_ARGV_OUT": str(self.root / "argv.txt"),
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.root / "argv.txt").read_text(encoding="utf-8").splitlines()
        # `network.mode: host` from the project file is honoured (no netns), and
        # the project config itself is bound read-only.
        self.assertNotIn("--unshare-net", args)
        self.assertIn("--ro-bind-try", args)

    def test_user_yaml_config_is_applied(self) -> None:
        user_config = self.home / ".config/opencode-sandbox/opencode-sandbox.yaml"
        user_config.parent.mkdir(parents=True)
        user_config.write_text("network:\n  mode: offline\n", encoding="utf-8")
        result = self.run_script(
            env={
                "PATH": str(self.stub_bin),
                "BWRAP_ARGV_OUT": str(self.root / "argv.txt"),
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "--unshare-net",
            (self.root / "argv.txt").read_text(encoding="utf-8").splitlines(),
        )

    def test_env_overrides_yaml_config(self) -> None:
        user_config = self.home / ".config/opencode-sandbox/opencode-sandbox.yaml"
        user_config.parent.mkdir(parents=True)
        user_config.write_text("network:\n  mode: offline\n", encoding="utf-8")
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "bogus",
                "PATH": str(self.stub_bin),
            }
        )
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_NETWORK_MODE: bogus")

    def test_invalid_project_yaml_config_fails_before_bwrap(self) -> None:
        (self.root / "opencode-sandbox.yaml").write_text(
            "network:\n  unknown_setting: 1\n", encoding="utf-8"
        )
        result = self.run_script(
            env={
                "PATH": str(self.stub_bin),
                "BWRAP_ARGV_OUT": str(self.root / "argv.txt"),
            }
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("unknown config key 'network.unknown_setting'", result.stderr)
        self.assertFalse((self.root / "argv.txt").exists())

    def test_symlinked_state_root_is_refused(self) -> None:
        target = self.home / "symlink-target"
        target.mkdir()
        root = self.home / ".local/state"
        root.mkdir(parents=True)
        (root / "opencode-sandbox").symlink_to(target)
        result = self.run_offline_with_stub()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("cannot prepare private directory", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse((self.root / "argv.txt").exists())

    def test_old_project_state_dirs_are_left_untouched(self) -> None:
        root = self.home / ".local/state/opencode-sandbox"
        # v1 flat layout: SANDBOX_ROOT/<key>.
        flat = root / "legacy-key"
        flat.mkdir(parents=True)
        flat_marker = flat / "service-config.json"
        flat_marker.write_text("{}", encoding="utf-8")
        # Interim layout: SANDBOX_ROOT/projects/<key>.
        interim = root / "projects/legacy-key"
        interim.mkdir(parents=True)
        interim_marker = interim / "service-config.json"
        interim_marker.write_text("{}", encoding="utf-8")
        result = self.run_offline_with_stub(
            {"OPENCODE_SANDBOX_PROJECT_KEY": "legacy-key"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(flat_marker.exists())
        self.assertTrue(interim_marker.exists())
        self.assertTrue((root / "project/legacy-key/state").is_dir())

    def test_project_layout_matches_spec(self) -> None:
        root = self.home / ".local/state/opencode-sandbox"
        result = self.run_offline_with_stub(
            {"OPENCODE_SANDBOX_PROJECT_KEY": "layout"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        instance = root / "project/layout"
        self.assertTrue((instance / "state").is_dir())
        for name in ("identity", "tls", "proxy"):
            with self.subTest(name=name):
                self.assertFalse((instance / name).exists())
        # Nothing is created at the SANDBOX_ROOT level for a default run.
        for name in ("identity", "pair", "proxy", "tls", "projects", "shared"):
            with self.subTest(name=name):
                self.assertFalse((root / name).exists())
        # Without pairing no identity directory exists for the instance.
        self.assertFalse((instance / "identity").exists())

    def test_tls_settings_ignored_outside_lan_mode(self) -> None:
        result = self.run_offline_with_stub(
            {
                "OPENCODE_SANDBOX_PAIRING_TLS_MODE": "on",
                "OPENCODE_SANDBOX_PAIRING_TLS_HOST": "not a host!",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_tls_mode_is_rejected(self) -> None:
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "OPENCODE_SANDBOX_PAIRING_TLS_MODE": "bogus",
            }
        )
        self.assert_dies(
            result, "invalid OPENCODE_SANDBOX_PAIRING_TLS_MODE: 'bogus'"
        )

    def test_lan_requires_proxy_mode(self) -> None:
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "OPENCODE_SANDBOX_PAIRING_MODE": "lan",
            }
        )
        self.assert_dies(
            result,
            "pairing.mode=lan requires OPENCODE_SANDBOX_NETWORK_MODE=proxy",
        )

    def test_lan_requires_the_pasta_backend(self) -> None:
        self.install_slirp_stub()
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns",
                "OPENCODE_SANDBOX_PAIRING_MODE": "lan",
                "PATH": str(self.stub_bin),
            }
        )
        self.assert_dies(
            result,
            "pairing.mode=lan requires OPENCODE_SANDBOX_NETWORK_MODE=proxy",
        )

    def test_lan_addr_bind_failure_exits_before_bwrap(self) -> None:
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_PAIRING_MODE": "lan",
                "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "192.0.2.1",
                "PATH": str(self.stub_bin),
            }
        )
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES")
        self.assertIn("not bindable", result.stderr)
        self.assertFalse(
            (self.home / ".local/state/opencode-sandbox/project").exists()
        )

    def test_unknown_identity_scope_is_rejected(self) -> None:
        result = self.run_script(
            env={
                "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
                "OPENCODE_SANDBOX_PROJECT_IDENTITY": "global",
            }
        )
        self.assert_dies(result, "invalid OPENCODE_SANDBOX_PROJECT_IDENTITY")


class LanRunWiringTest(unittest.TestCase):
    """Black-box LAN run through stub bwrap/pasta (no real sandbox)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.project = self.root / "project"
        self.project.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, body in (
            ("opencode", "#!/bin/sh\nexit 0\n"),
            ("bwrap", LAN_BWRAP_STUB),
            ("pasta", PASTA_STUB),
        ):
            path = self.bin / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
        self.argv_file = self.root / "argv.txt"
        self.service_out = self.root / "service.json"

    def free_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def test_lan_run_binds_relay_and_writes_cors(self) -> None:
        port = self.free_port()
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=str(self.project),
            env={
                "HOME": str(self.home),
                "PATH": str(self.bin),
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "pasta",
                "OPENCODE_SANDBOX_PROJECT_KEY": "lan-key",
                "OPENCODE_SANDBOX_PAIRING_MODE": "lan",
                "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "127.0.0.1",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
                "OPENCODE_SANDBOX_PAIRING_LAN_CORS": "http://192.168.1.50:3000",
                "BWRAP_ARGV_OUT": str(self.argv_file),
                "SERVICE_OUT": str(self.service_out),
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"LAN: http://127.0.0.1:{port}", result.stderr)
        self.assertNotIn("Pairing link", result.stderr)
        self.assertNotIn("Pairing QR", result.stderr)
        self.assertNotIn("opencode pair --url", result.stderr)
        pair_dir = self.home / ".local/state/opencode-sandbox/pair"
        self.assertFalse(pair_dir.exists())
        data = json.loads(self.service_out.read_text(encoding="utf-8"))
        self.assertEqual(data["port"], port)
        self.assertEqual(data["cors"], ["http://192.168.1.50:3000"])
        self.assertNotIn("remote", data)
        self.assertNotIn("hostname", data)
        args = self.argv_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("--unshare-net", args)
        identity = self.home / ".local/state/opencode-sandbox/project/lan-key/identity"
        self.assertEqual(identity.stat().st_mode & 0o777, 0o700)
        state = json.loads((identity / "service.json").read_text(encoding="utf-8"))
        self.assertEqual(state["password"], data["password"])
        self.assertNotIn("remote", state)
        self.assertFalse((identity / "opentunnel").exists())
        self.assertFalse(any(str(identity / "opentunnel") in arg for arg in args))
        self.assertRegex(data["password"], r"^[0-9a-f]{64}$")
        # The explicit env port must not be claimed into the project file.
        self.assertFalse((self.project / "opencode-sandbox.yaml").exists())

    def test_lan_run_binds_all_configured_addresses(self) -> None:
        port = self.free_port()
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "lan-multi",
                "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "127.0.0.1, 127.0.0.2",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        first = result.stderr.index(f"LAN: http://127.0.0.1:{port}")
        second = result.stderr.index(f"LAN: http://127.0.0.2:{port}")
        self.assertLess(first, second)
        self.assertNotIn("opencode pair --url", result.stderr)

    def test_lan_second_address_bind_failure_exits_before_bwrap(self) -> None:
        occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(occupied.close)
        occupied.bind(("127.0.0.2", 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "lan-multi-fail",
                "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "127.0.0.1, 127.0.0.2",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
            }
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("127.0.0.2", result.stderr)
        self.assertIn(str(port), result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.argv_file.exists())

    def test_proxy_and_relay_logs_live_under_project_dir(self) -> None:
        port = self.free_port()
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "lan-logs",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        proxy_dir = (
            self.home / ".local/state/opencode-sandbox/project/lan-logs/proxy"
        )
        self.assertTrue((proxy_dir / "sandbox-proxy.log").is_file())
        self.assertTrue((proxy_dir / "lan-relay.log").is_file())
        self.assertFalse(
            (self.home / ".local/state/opencode-sandbox/proxy").exists()
        )

    def test_invalid_env_port_is_rejected(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=str(self.project),
            env={
                "HOME": str(self.home),
                "PATH": str(self.bin),
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "pasta",
                "OPENCODE_SANDBOX_PAIRING_MODE": "lan",
                "OPENCODE_SANDBOX_NETWORK_PORT": "abc",
                "BWRAP_ARGV_OUT": str(self.argv_file),
                "SERVICE_OUT": str(self.service_out),
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("invalid OPENCODE_SANDBOX_NETWORK_PORT: abc", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_network_port_config_is_used_for_lan(self) -> None:
        port = self.free_port()
        config = self.project / "opencode-sandbox.yaml"
        text = f"network:\n  port: {port}\n"
        config.write_text(text, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=str(self.project),
            env={
                "HOME": str(self.home),
                "PATH": str(self.bin),
                "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
                "OPENCODE_SANDBOX_NETWORK_BACKEND": "pasta",
                "OPENCODE_SANDBOX_PAIRING_MODE": "lan",
                "BWRAP_ARGV_OUT": str(self.argv_file),
                "SERVICE_OUT": str(self.service_out),
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"LAN: http://127.0.0.1:{port}", result.stderr)
        self.assertEqual(config.read_text(encoding="utf-8"), text)
        data = json.loads(self.service_out.read_text(encoding="utf-8"))
        self.assertEqual(data["port"], port)

    def run_lan(
        self, extra_env: dict[str, str], *, mode: str = "lan"
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "HOME": str(self.home),
            "PATH": str(self.bin),
            "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
            "OPENCODE_SANDBOX_NETWORK_BACKEND": "pasta",
            "OPENCODE_SANDBOX_PAIRING_MODE": mode,
            "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "127.0.0.1",
            "BWRAP_ARGV_OUT": str(self.argv_file),
            "SERVICE_OUT": str(self.service_out),
        }
        env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=str(self.project),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_both_run_exposes_remote_and_lan_with_one_identity(self) -> None:
        port = self.free_port()
        pasta_argv = self.root / "pasta-argv.txt"
        env = {
            "OPENCODE_SANDBOX_PROJECT_KEY": "both-key",
            "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
            "OPENCODE_SANDBOX_PAIRING_LAN_CORS": "http://192.168.1.50:3000",
            "PASTA_ARGV_OUT": str(pasta_argv),
        }
        result = self.run_lan(env, mode="both")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "warning: OPENCODE_SANDBOX_PAIRING_MODE=both is enabled",
            result.stderr,
        )
        self.assertIn("OpenTunnel", result.stderr)
        self.assertIn("host LAN relay", result.stderr)
        self.assertIn(f"LAN: http://127.0.0.1:{port}", result.stderr)
        self.assertNotIn("Pairing link", result.stderr)
        self.assertNotIn("Pairing QR", result.stderr)

        data = json.loads(self.service_out.read_text(encoding="utf-8"))
        self.assertEqual(data["port"], port)
        self.assertEqual(data["cors"], ["http://192.168.1.50:3000"])
        self.assertRegex(data["password"], r"^[0-9a-f]{64}$")
        self.assertRegex(data["remote"]["route"], r"^[0-9a-f]{16}$")
        self.assertIs(data["remoteAccepted"], True)
        self.assertNotIn("hostname", data)

        instance = self.home / ".local/state/opencode-sandbox/project/both-key"
        identity = instance / "identity"
        self.assertEqual(identity.stat().st_mode & 0o777, 0o700)
        state = json.loads((identity / "service.json").read_text(encoding="utf-8"))
        self.assertEqual(state["password"], data["password"])
        self.assertEqual(state["remote"], {"route": data["remote"]["route"]})
        self.assertIs(state["remoteAccepted"], True)
        self.assertTrue((identity / "opentunnel").is_dir())

        args = self.argv_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("--unshare-net", args)
        config = str(self.home / ".config/opencode")
        self.assertNotIn(
            ["--ro-bind", config, config],
            [args[i : i + 3] for i in range(len(args) - 2)],
        )
        self.assertTrue(
            any(
                args[i] == "--bind"
                and args[i + 2] == config
                and Path(args[i + 1]).name.startswith("config-")
                for i in range(len(args) - 2)
            ),
            args,
        )
        self.assertTrue(
            any(
                args[i] == "--bind"
                and args[i + 1] == str(identity / "opentunnel")
                and args[i + 2] == str(self.home / ".local/share/opentunnel")
                for i in range(len(args) - 2)
            ),
            args,
        )
        pasta_args = pasta_argv.read_text(encoding="utf-8").splitlines()
        self.assertIn("--host-lo-to-ns-lo", pasta_args)
        self.assertNotEqual(pasta_args[pasta_args.index("-t") + 1], "none")

        # The per-run config copy is removed in cleanup; identity survives.
        self.assertEqual(list((instance / "state").glob("config-*")), [])
        self.assertTrue((instance / "proxy/sandbox-proxy.log").is_file())
        self.assertTrue((instance / "proxy/lan-relay.log").is_file())

        second = self.run_lan(env, mode="both")
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        data2 = json.loads(self.service_out.read_text(encoding="utf-8"))
        self.assertEqual(data2["password"], data["password"])
        self.assertEqual(data2["remote"]["route"], data["remote"]["route"])
        self.assertEqual(data2["port"], port)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_both_tls_generate_serves_https_with_host_only_pair(self) -> None:
        os.symlink(openssl_path(), self.bin / "openssl")
        port = self.free_port()
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "both-tls",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
                "OPENCODE_SANDBOX_PAIRING_TLS_MODE": "generate",
            },
            mode="both",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"LAN: https://127.0.0.1:{port}", result.stderr)
        data = json.loads(self.service_out.read_text(encoding="utf-8"))
        self.assertIn("remote", data)
        tls_dir = (
            self.home / ".local/state/opencode-sandbox/project/both-tls/tls"
        )
        self.assertEqual(tls_dir.stat().st_mode & 0o777, 0o700)
        certs = sorted(tls_dir.glob("127.0.0.1_*.crt"))
        self.assertEqual(len(certs), 1, list(tls_dir.iterdir()))
        args = self.argv_file.read_text(encoding="utf-8").splitlines()
        self.assertNotIn(str(tls_dir), args)

    def test_both_tls_on_requires_cert_and_key_before_bwrap(self) -> None:
        result = self.run_lan(
            {"OPENCODE_SANDBOX_PAIRING_TLS_MODE": "on"}, mode="both"
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("pairing.tls.mode=on requires", result.stderr)
        self.assertFalse(self.argv_file.exists())

    def test_both_identity_off_warns_and_skips_persistence(self) -> None:
        port = self.free_port()
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "both-nopersist",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
                "OPENCODE_SANDBOX_PROJECT_IDENTITY": "off",
            },
            mode="both",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("clients cannot reconnect", result.stderr)
        self.assertIn("identity persistence is disabled", result.stderr)
        self.assertIn(
            "warning: OPENCODE_SANDBOX_PAIRING_MODE=both is enabled",
            result.stderr,
        )
        self.assertIn(f"LAN: http://127.0.0.1:{port}", result.stderr)
        data = json.loads(self.service_out.read_text(encoding="utf-8"))
        self.assertRegex(data["password"], r"^[0-9a-f]{64}$")
        self.assertRegex(data["remote"]["route"], r"^[0-9a-f]{16}$")
        identity = (
            self.home
            / ".local/state/opencode-sandbox/project/both-nopersist/identity"
        )
        self.assertFalse(identity.exists())

    def test_both_rejects_invalid_lan_cors_before_bwrap(self) -> None:
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PAIRING_LAN_CORS": "not-an-origin",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(self.free_port()),
            },
            mode="both",
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("invalid OPENCODE_SANDBOX_PAIRING_LAN_CORS", result.stderr)
        self.assertFalse(self.argv_file.exists())

    def test_both_rejects_unbindable_lan_address_before_bwrap(self) -> None:
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "192.0.2.1",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(self.free_port()),
            },
            mode="both",
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(
            "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES", result.stderr
        )
        self.assertFalse(self.argv_file.exists())

    def test_lan_tls_off_ignores_invalid_tls_params(self) -> None:
        port = self.free_port()
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
                "OPENCODE_SANDBOX_PAIRING_TLS_MODE": "off",
                "OPENCODE_SANDBOX_PAIRING_TLS_HOST": "not a host!",
                "OPENCODE_SANDBOX_PAIRING_TLS_CERT": "/missing/cert.pem",
                "OPENCODE_SANDBOX_PAIRING_TLS_KEY": "/missing/key.pem",
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"LAN: http://127.0.0.1:{port}", result.stderr)

    def test_lan_tls_on_requires_cert_and_key_before_bwrap(self) -> None:
        result = self.run_lan({"OPENCODE_SANDBOX_PAIRING_TLS_MODE": "on"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("pairing.tls.mode=on requires", result.stderr)
        self.assertFalse(self.argv_file.exists())

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_lan_tls_on_reports_https_and_keeps_cert_host_side(self) -> None:
        cert, key = make_openssl_cert(self.root / "certs")
        port = self.free_port()
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "lan-tls-on",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
                "OPENCODE_SANDBOX_PAIRING_TLS_MODE": "on",
                "OPENCODE_SANDBOX_PAIRING_TLS_CERT": str(cert),
                "OPENCODE_SANDBOX_PAIRING_TLS_KEY": str(key),
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"LAN: https://127.0.0.1:{port}", result.stderr)
        args = self.argv_file.read_text(encoding="utf-8").splitlines()
        self.assertNotIn(str(cert), args)
        self.assertNotIn(str(key), args)
        # The TLS directory is a sibling of the state bind, never inside it.
        tls_dir = self.home / ".local/state/opencode-sandbox/project/lan-tls-on/tls"
        self.assertNotIn(str(tls_dir), args)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_lan_tls_generate_creates_host_only_pair(self) -> None:
        os.symlink(openssl_path(), self.bin / "openssl")
        port = self.free_port()
        result = self.run_lan(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "lan-tls-key",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
                "OPENCODE_SANDBOX_PAIRING_TLS_MODE": "generate",
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"LAN: https://127.0.0.1:{port}", result.stderr)
        tls_dir = (
            self.home
            / ".local/state/opencode-sandbox/project/lan-tls-key/tls"
        )
        self.assertEqual(tls_dir.stat().st_mode & 0o777, 0o700)
        certs = sorted(tls_dir.glob("127.0.0.1_*.crt"))
        self.assertEqual(len(certs), 1, list(tls_dir.iterdir()))
        key = certs[0].with_suffix(".key")
        self.assertEqual(certs[0].stat().st_mode & 0o777, 0o600)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        args = self.argv_file.read_text(encoding="utf-8").splitlines()
        # Generated TLS is host-only: it never appears in the sandbox argv.
        self.assertNotIn(str(tls_dir), args)


class MainModeWiringTest(unittest.TestCase):
    """In-process main() wiring checks for pairing modes (mocked services)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.project = self.root / "project"
        self.project.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("opencode", "bwrap", "pasta"):
            path = self.bin / name
            path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            path.chmod(0o755)
        old_cwd = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, old_cwd)

    def run_main(
        self,
        extra_env: dict[str, str],
        *,
        tls_context: object | None = None,
    ) -> tuple[int, str, list[object], list[object]]:
        proxy_instances: list[object] = []
        relay_instances: list[object] = []

        class FakeProxy:
            def __init__(self, host, port, patterns, log_path):
                self.patterns = list(patterns)
                self.log_path = log_path
                self.port = 43125
                proxy_instances.append(self)

            def start(self) -> None:
                pass

            def stop(self) -> None:
                pass

        class FakeRelay:
            def __init__(
                self,
                addresses,
                sandbox_port,
                publish_port,
                log_path,
                ssl_context=None,
            ):
                self.addresses = list(addresses)
                self.sandbox_port = sandbox_port
                self.publish_port = publish_port
                self.ssl_context = ssl_context
                self.started = False
                self.stopped = False
                relay_instances.append(self)

            def start(self) -> None:
                self.started = True

            def stop(self) -> None:
                self.stopped = True

        def fake_run_bwrap_proxy(
            _bwrap_args, pass_fds, status_r, status_w, **_kwargs
        ):
            for fd in (status_r, status_w):
                if isinstance(fd, int) and fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            return 0

        env = {
            "HOME": str(self.home),
            "PATH": str(self.bin),
            "OPENCODE_SANDBOX_NETWORK_MODE": "proxy",
            "OPENCODE_SANDBOX_NETWORK_BACKEND": "pasta",
            "OPENCODE_SANDBOX_NETWORK_PORT": "43123",
            "OPENCODE_SANDBOX_PROJECT_KEY": "main-wire",
            "OPENCODE_SANDBOX_RUNTIME_SECCOMP": "0",
        }
        env.update(extra_env)
        home = self.home
        patches = [
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(sandbox, "HOME", home),
            mock.patch.object(sandbox, "CONFIG_DIR", home / ".config/opencode"),
            mock.patch.object(sandbox, "SHARE_DIR", home / ".local/share/opencode"),
            mock.patch.object(sandbox, "STATE_DIR", home / ".local/state/opencode"),
            mock.patch.object(sandbox, "CACHE_DIR", home / ".cache/opencode"),
            mock.patch.object(
                sandbox,
                "SANDBOX_ROOT",
                home / ".local/state/opencode-sandbox",
            ),
            mock.patch.object(sandbox, "SandboxProxy", FakeProxy),
            mock.patch.object(sandbox, "LanRelay", FakeRelay),
            mock.patch.object(
                sandbox, "run_bwrap_proxy", side_effect=fake_run_bwrap_proxy
            ),
            mock.patch.object(sandbox, "pick_port", return_value=43124),
        ]
        if tls_context is not None:
            patches.append(
                mock.patch.object(
                    sandbox,
                    "prepare_lan_tls",
                    return_value=(tls_context, ["127.0.0.1"], None),
                )
            )
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = sandbox.main()
        return rc, stderr.getvalue(), proxy_instances, relay_instances

    def test_both_extends_allowlist_and_starts_relay_with_tls_context(self) -> None:
        sentinel = object()
        rc, stderr, proxies, relays = self.run_main(
            {"OPENCODE_SANDBOX_PAIRING_MODE": "both"},
            tls_context=sentinel,
        )
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(len(proxies), 1)
        for host in sandbox.split_patterns(sandbox.REMOTE_PAIR_ALLOW_HOSTS):
            self.assertIn(host, proxies[0].patterns)  # type: ignore[attr-defined]
        self.assertEqual(len(relays), 1)
        self.assertIs(relays[0].ssl_context, sentinel)  # type: ignore[attr-defined]
        self.assertTrue(relays[0].started)  # type: ignore[attr-defined]
        self.assertTrue(relays[0].stopped)  # type: ignore[attr-defined]
        self.assertIn("LAN: https://127.0.0.1:43123", stderr)

    def test_lan_does_not_extend_remote_allowlist(self) -> None:
        rc, stderr, proxies, relays = self.run_main(
            {
                "OPENCODE_SANDBOX_PAIRING_MODE": "lan",
                "OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES": "127.0.0.1",
            }
        )
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(len(proxies), 1)
        patterns = proxies[0].patterns  # type: ignore[attr-defined]
        self.assertNotIn("opentunnel.xyz", patterns)
        self.assertNotIn("*.opentunnel.xyz", patterns)
        self.assertEqual(len(relays), 1)
        self.assertIsNone(relays[0].ssl_context)  # type: ignore[attr-defined]

    def test_remote_extends_allowlist_without_lan_relay(self) -> None:
        rc, stderr, proxies, relays = self.run_main(
            {"OPENCODE_SANDBOX_PAIRING_MODE": "remote"}
        )
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(len(proxies), 1)
        for host in sandbox.split_patterns(sandbox.REMOTE_PAIR_ALLOW_HOSTS):
            self.assertIn(host, proxies[0].patterns)  # type: ignore[attr-defined]
        self.assertEqual(relays, [])


class LanTlsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / "project"
        self.project.mkdir()

    def prepare(self, **overrides: object) -> tuple[object, list[str], Path | None]:
        kwargs: dict[str, object] = {
            "mode": "off",
            "lan_addresses": ["127.0.0.1"],
            "tls_host_raw": "",
            "cert_raw": "",
            "key_raw": "",
            "project_dir": self.project,
            "identity_scope": "project",
            "project_key": "key",
        }
        kwargs.update(overrides)
        with mock.patch.object(sandbox, "SANDBOX_ROOT", self.root):
            return sandbox.prepare_lan_tls(**kwargs)  # type: ignore[arg-type]

    def test_selected_tls_mode(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(sandbox.selected_tls_mode(), "off")
        for value in sandbox.TLS_MODES:
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ,
                    {"OPENCODE_SANDBOX_PAIRING_TLS_MODE": value},
                    clear=True,
                ):
                    self.assertEqual(sandbox.selected_tls_mode(), value)
        with mock.patch.dict(
            os.environ,
            {"OPENCODE_SANDBOX_PAIRING_TLS_MODE": "bogus"},
            clear=True,
        ):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.selected_tls_mode()
            self.assertIn(
                "invalid OPENCODE_SANDBOX_PAIRING_TLS_MODE: 'bogus'",
                stderr.getvalue(),
            )

    def test_tls_dir_paths(self) -> None:
        with mock.patch.object(sandbox, "SANDBOX_ROOT", self.root):
            self.assertEqual(
                sandbox.tls_dir_path("project", "abc"),
                self.root / "project/abc/tls",
            )
            self.assertEqual(
                sandbox.tls_dir_path("off", "abc"),
                self.root / "project/abc/tls",
            )
            self.assertEqual(
                sandbox.tls_dir_path("shared", "abc"),
                self.root / "shared/tls",
            )

    def test_valid_tls_host(self) -> None:
        for host in ("127.0.0.1", "192.168.1.5", "::1", "phone.example", "a.b"):
            with self.subTest(host=host):
                self.assertTrue(sandbox.valid_tls_host(host))
        for host in ("", "not a host", "-bad.example", "http://x"):
            with self.subTest(host=host):
                self.assertFalse(sandbox.valid_tls_host(host))

    def test_resolve_tls_path_expands_tilde_and_relative(self) -> None:
        relative = sandbox.resolve_tls_path("certs/lan.crt", self.project)
        self.assertEqual(relative, self.project / "certs/lan.crt")
        home = self.root / "home"
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            expanded = sandbox.resolve_tls_path("~/lan.key", self.project)
        self.assertEqual(expanded, home / "lan.key")

    def test_advertised_hosts(self) -> None:
        with mock.patch.object(
            sandbox, "lan_pairing_addresses", return_value=["192.168.1.50"]
        ):
            self.assertEqual(
                sandbox.lan_advertised_hosts(["0.0.0.0"], False, ""),
                ["192.168.1.50"],
            )
            self.assertEqual(
                sandbox.lan_advertised_hosts(
                    ["0.0.0.0"], True, "phone.example"
                ),
                ["phone.example", "192.168.1.50"],
            )
            self.assertEqual(
                sandbox.lan_advertised_hosts(["0.0.0.0"], True, ""),
                ["192.168.1.50"],
            )
        self.assertEqual(
            sandbox.lan_advertised_hosts(["192.168.1.50"], False, ""),
            ["192.168.1.50"],
        )
        with mock.patch.object(
            sandbox.socket,
            "getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.30", 0))],
        ):
            self.assertEqual(
                sandbox.lan_advertised_hosts(["phone.example"], True, ""),
                ["phone.example"],
            )
            self.assertEqual(
                sandbox.lan_advertised_hosts(
                    ["phone.example", "192.168.1.50", "phone.example"], False, ""
                ),
                ["phone.example", "192.168.1.50"],
            )
        with mock.patch.object(
            sandbox, "discover_lan_ip", return_value="192.168.1.20"
        ):
            self.assertEqual(
                sandbox.lan_advertised_hosts(["private"], False, ""),
                ["192.168.1.20"],
            )
        self.assertEqual(
            sandbox.lan_advertised_hosts(
                ["192.168.1.50"], True, "phone.example"
            ),
            ["phone.example", "192.168.1.50"],
        )

    def test_primary_and_sans(self) -> None:
        with mock.patch.object(
            sandbox.socket,
            "getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.30", 0))],
        ):
            self.assertEqual(
                sandbox.lan_tls_primary_host(["phone.example"], ""),
                "phone.example",
            )
        self.assertEqual(
            sandbox.lan_tls_primary_host(["192.168.1.50"], ""),
            "192.168.1.50",
        )
        with mock.patch.object(
            sandbox, "discover_lan_ip", return_value="192.168.1.20"
        ):
            self.assertEqual(
                sandbox.lan_tls_primary_host(["private"], ""),
                "192.168.1.20",
            )
        self.assertEqual(
            sandbox.lan_tls_primary_host(["192.168.1.50"], "x.example"),
            "x.example",
        )
        with mock.patch.object(
            sandbox, "lan_pairing_addresses", return_value=["192.168.1.50", "10.0.0.5"]
        ):
            self.assertEqual(
                sandbox.lan_tls_san_hosts(["0.0.0.0"], "phone.example"),
                ["phone.example", "192.168.1.50", "10.0.0.5"],
            )
        with mock.patch.object(
            sandbox.socket,
            "getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.30", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 0)),
            ],
        ):
            self.assertEqual(
                sandbox.lan_tls_san_hosts(
                    ["phone.example", "192.168.1.50"], "phone.example"
                ),
                ["phone.example", "192.168.1.50"],
            )
            self.assertEqual(
                sandbox.lan_tls_san_hosts(
                    ["phone.example", "192.168.1.50"], "x.example"
                ),
                ["x.example", "phone.example", "192.168.1.50"],
            )
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                sandbox.lan_tls_primary_host(["0.0.0.0"], "")
        self.assertIn("requires OPENCODE_SANDBOX_PAIRING_TLS_HOST", stderr.getvalue())

    def test_print_lan_pairing_scheme(self) -> None:
        for tls, scheme in ((False, "http"), (True, "https")):
            with self.subTest(tls=tls):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    sandbox.print_lan_pairing(
                        ["phone.example"], 42000, [], tls=tls
                    )
                self.assertIn(
                    f"LAN: {scheme}://phone.example:42000", stderr.getvalue()
                )
                if tls:
                    self.assertIn(
                        "opencode pair --url https://phone.example:42000",
                        stderr.getvalue(),
                    )
                else:
                    self.assertNotIn("opencode pair --url", stderr.getvalue())

    def test_mode_off_ignores_host_cert_and_key(self) -> None:
        context, hosts, tls_dir = self.prepare(
            mode="off",
            lan_addresses=["192.168.1.50", "192.168.1.51", "192.168.1.50"],
            tls_host_raw="not a host!",
            cert_raw="/missing/cert.pem",
            key_raw="~/missing/key.pem",
        )
        self.assertIsNone(context)
        self.assertEqual(hosts, ["192.168.1.50", "192.168.1.51"])
        self.assertIsNone(tls_dir)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_mode_on_advertises_all_entries_and_tls_host(self) -> None:
        cert, key = make_openssl_cert(self.root / "certs")
        context, hosts, tls_dir = self.prepare(
            mode="on",
            lan_addresses=["192.168.1.50", "192.168.1.51"],
            tls_host_raw="phone.example",
            cert_raw=str(cert),
            key_raw=str(key),
        )
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(hosts, ["phone.example", "192.168.1.50", "192.168.1.51"])
        self.assertIsNone(tls_dir)

    def test_mode_on_requires_cert_and_key(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                self.prepare(mode="on")
        self.assertIn("pairing.tls.mode=on requires", stderr.getvalue())

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_mode_on_rejects_missing_or_mismatched_files(self) -> None:
        cert, key = make_openssl_cert(self.root / "certs")
        other_cert, _other_key = make_openssl_cert(
            self.root / "other", name="other"
        )
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                self.prepare(
                    mode="on",
                    cert_raw=str(self.root / "missing.crt"),
                    key_raw=str(key),
                )
        self.assertIn("cannot load TLS certificate/key", stderr.getvalue())
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                self.prepare(
                    mode="on", cert_raw=str(cert), key_raw=str(self.root / "missing.key")
                )
        self.assertIn("cannot load TLS certificate/key", stderr.getvalue())
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                self.prepare(
                    mode="on", cert_raw=str(other_cert), key_raw=str(key)
                )
        self.assertIn("cannot load TLS certificate/key", stderr.getvalue())

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_mode_on_wildcard_without_host_advertises_ips(self) -> None:
        cert, key = make_openssl_cert(self.root / "certs")
        with mock.patch.object(
            sandbox, "lan_pairing_addresses", return_value=["192.168.1.50"]
        ):
            context, hosts, tls_dir = self.prepare(
                mode="on",
                lan_addresses="0.0.0.0",
                cert_raw=str(cert),
                key_raw=str(key),
            )
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(hosts, ["192.168.1.50"])
        self.assertIsNone(tls_dir)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_mode_on_loads_fullchain_and_resolves_paths(self) -> None:
        fullchain, key, _root = make_cert_chain(self.root / "chain")
        certs = self.project / "certs"
        certs.mkdir()
        (certs / "lan.pem").write_bytes(fullchain.read_bytes())
        (certs / "lan.key").write_bytes(key.read_bytes())
        context, hosts, tls_dir = self.prepare(
            mode="on", cert_raw="certs/lan.pem", key_raw="certs/lan.key"
        )
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(hosts, ["127.0.0.1"])
        self.assertIsNone(tls_dir)
        home = self.root / "home"
        home.mkdir()
        (home / "lan.pem").write_bytes(fullchain.read_bytes())
        (home / "lan.key").write_bytes(key.read_bytes())
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            context, _hosts, _tls_dir = self.prepare(
                mode="on", cert_raw="~/lan.pem", key_raw="~/lan.key"
            )
        self.assertIsInstance(context, ssl.SSLContext)

    def test_generate_missing_openssl_fails_closed(self) -> None:
        with mock.patch.object(sandbox.shutil, "which", return_value=None):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    self.prepare(mode="generate")
        self.assertIn("requires openssl on PATH", stderr.getvalue())

    def test_generate_wildcard_requires_host(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                self.prepare(
                    mode="generate",
                    lan_addresses="0.0.0.0",
                )
        self.assertIn("requires OPENCODE_SANDBOX_PAIRING_TLS_HOST", stderr.getvalue())

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_certificate_properties(self) -> None:
        context, hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            cert_raw="/ignored/cert.pem",
            key_raw="/ignored/key.pem",
        )
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(hosts, ["192.168.1.50"])
        assert tls_dir is not None
        self.assertEqual(tls_dir, self.root / "project/key/tls")
        self.assertEqual(tls_dir.stat().st_mode & 0o777, 0o700)
        certs = sorted(tls_dir.glob("192.168.1.50_*.crt"))
        self.assertEqual(len(certs), 1, list(tls_dir.iterdir()))
        cert = certs[0]
        key = cert.with_suffix(".key")
        self.assertTrue(key.is_file())
        self.assertEqual(cert.stat().st_mode & 0o777, 0o600)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        enddate = run_openssl(
            "x509", "-in", str(cert), "-noout", "-enddate"
        ).stdout.strip()
        value = " ".join(enddate.split("=", 1)[1].split())
        parsed = datetime.datetime.strptime(
            " ".join(value.split()[:4]), "%b %d %H:%M:%S %Y"
        )
        self.assertEqual(cert.name, f"192.168.1.50_{parsed:%Y%m%d}.crt")
        delta = parsed - datetime.datetime.now(datetime.timezone.utc).replace(
            tzinfo=None
        )
        self.assertGreaterEqual(delta.days, 360)
        self.assertLessEqual(delta.days, 366)
        subject = run_openssl(
            "x509", "-in", str(cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=192.168.1.50", subject)
        san = run_openssl(
            "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("IP Address:192.168.1.50", san)
        key_text = run_openssl(
            "pkey", "-in", str(key), "-text", "-noout"
        ).stdout
        self.assertTrue(
            "secp384r1" in key_text or "P-384" in key_text, key_text
        )

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_host_override_dns_san(self) -> None:
        _context, hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="phone.example",
        )
        self.assertEqual(hosts, ["phone.example", "192.168.1.50"])
        assert tls_dir is not None
        cert = next(tls_dir.glob("phone.example_*.crt"))
        subject = run_openssl(
            "x509", "-in", str(cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=phone.example", subject)
        san = run_openssl(
            "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("DNS:phone.example", san)
        self.assertIn("IP Address:192.168.1.50", san)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_reuses_valid_pair(self) -> None:
        _ctx, _hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="phone.example",
        )
        assert tls_dir is not None
        first = sorted(path.name for path in tls_dir.iterdir())
        cert = next(tls_dir.glob("*.crt"))
        inode = cert.stat().st_ino
        _ctx, _hosts, _tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="phone.example",
        )
        self.assertEqual(sorted(path.name for path in tls_dir.iterdir()), first)
        self.assertEqual(cert.stat().st_ino, inode)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_regenerates_on_identity_mismatch_and_keeps_others(self) -> None:
        _ctx, _hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="phone.example",
        )
        assert tls_dir is not None
        generated_cert = next(tls_dir.glob("phone.example_*.crt"))
        generated_key = generated_cert.with_suffix(".key")
        old_cert = tls_dir / "phone.example_20200101.crt"
        old_key = tls_dir / "phone.example_20200101.key"
        generated_cert.rename(old_cert)
        generated_key.rename(old_key)
        keep = tls_dir / "keep.txt"
        keep.write_text("user file", encoding="utf-8")
        user_cert = tls_dir / "user.pem"
        user_cert.write_text("user cert", encoding="utf-8")
        _ctx, _hosts, _tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="other.example",
        )
        self.assertFalse(old_cert.exists())
        self.assertFalse(old_key.exists())
        self.assertTrue(keep.exists())
        self.assertTrue(user_cert.exists())
        new_cert = next(tls_dir.glob("other.example_*.crt"))
        self.assertNotEqual(new_cert, old_cert)
        self.assertEqual(sorted(tls_dir.glob("*.crt")), [new_cert])
        subject = run_openssl(
            "x509", "-in", str(new_cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=other.example", subject)
        san = run_openssl(
            "x509", "-in", str(new_cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("DNS:other.example", san)
        self.assertIn("IP Address:192.168.1.50", san)
        self.assertNotIn("DNS:phone.example", san)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_regenerates_expired_pair(self) -> None:
        _ctx, _hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="phone.example",
        )
        assert tls_dir is not None
        cert = next(tls_dir.glob("phone.example_*.crt"))
        key = cert.with_suffix(".key")
        old_cert = tls_dir / "phone.example_20200101.crt"
        old_key_path = tls_dir / "phone.example_20200101.key"
        cert.rename(old_cert)
        key.rename(old_key_path)
        old_key = old_key_path.read_bytes()
        real_run = sandbox._run_openssl

        def fake_run(
            openssl: str, args: list[str] | tuple[str, ...]
        ) -> subprocess.CompletedProcess[str]:
            if "-checkend" in args and str(old_cert) in args:
                return subprocess.CompletedProcess(
                    [openssl, *args], 1, "", "certificate has expired"
                )
            return real_run(openssl, args)

        with mock.patch.object(sandbox, "_run_openssl", side_effect=fake_run):
            _ctx, _hosts, _tls_dir = self.prepare(
                mode="generate",
                lan_addresses="192.168.1.50",
                tls_host_raw="phone.example",
            )
        self.assertFalse(old_cert.exists())
        self.assertFalse(old_key_path.exists())
        new_cert = next(tls_dir.glob("phone.example_*.crt"))
        self.assertNotEqual(new_cert, old_cert)
        new_key = new_cert.with_suffix(".key")
        self.assertTrue(new_cert.exists())
        self.assertTrue(new_key.exists())
        self.assertNotEqual(new_key.read_bytes(), old_key)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_hostname_lan_addr_uses_name_in_san_and_url(self) -> None:
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.30", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 0)),
        ]
        with mock.patch.object(sandbox.socket, "getaddrinfo", return_value=infos):
            _ctx, hosts, tls_dir = self.prepare(
                mode="generate",
                lan_addresses=["phone.example", "192.168.1.50"],
            )
        self.assertEqual(hosts, ["phone.example", "192.168.1.50"])
        assert tls_dir is not None
        cert = next(tls_dir.glob("phone.example_*.crt"))
        subject = run_openssl(
            "x509", "-in", str(cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=phone.example", subject)
        san = run_openssl(
            "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("DNS:phone.example", san)
        self.assertIn("IP Address:192.168.1.50", san)
        self.assertNotIn("192.168.1.30", san)
        self.assertNotIn("10.0.0.8", san)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_regenerates_on_missing_key(self) -> None:
        _ctx, _hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="phone.example",
        )
        assert tls_dir is not None
        cert = next(tls_dir.glob("phone.example_*.crt"))
        key = cert.with_suffix(".key")
        key.unlink()
        _ctx, _hosts, _tls_dir = self.prepare(
            mode="generate",
            lan_addresses="192.168.1.50",
            tls_host_raw="phone.example",
        )
        new_cert = next(tls_dir.glob("phone.example_*.crt"))
        self.assertTrue(new_cert.with_suffix(".key").is_file())

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_project_shared_and_off_directories(self) -> None:
        _ctx, _hosts, project_dir = self.prepare(
            mode="generate",
            identity_scope="project",
            project_key="proj",
        )
        assert project_dir is not None
        self.assertEqual(project_dir, self.root / "project/proj/tls")
        _ctx, _hosts, shared_dir = self.prepare(
            mode="generate",
            identity_scope="shared",
            project_key="proj",
        )
        assert shared_dir is not None
        self.assertEqual(shared_dir, self.root / "shared/tls")
        _ctx, _hosts, off_dir = self.prepare(
            mode="generate",
            identity_scope="off",
            project_key="other",
        )
        assert off_dir is not None
        self.assertEqual(off_dir, self.root / "project/other/tls")

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_wildcard_sans_and_advertised_hosts(self) -> None:
        with mock.patch.object(
            sandbox, "lan_pairing_addresses", return_value=["192.168.1.50", "10.0.0.5"]
        ):
            _ctx, hosts, tls_dir = self.prepare(
                mode="generate",
                lan_addresses="0.0.0.0",
                tls_host_raw="phone.example",
            )
        self.assertEqual(hosts, ["phone.example", "192.168.1.50", "10.0.0.5"])
        assert tls_dir is not None
        cert = next(tls_dir.glob("phone.example_*.crt"))
        subject = run_openssl(
            "x509", "-in", str(cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=phone.example", subject)
        san = run_openssl(
            "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("DNS:phone.example", san)
        self.assertIn("IP Address:192.168.1.50", san)
        self.assertIn("IP Address:10.0.0.5", san)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_multiple_entries_primary_private_and_all_sans(self) -> None:
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 0)),
        ]
        with mock.patch.object(
            sandbox, "discover_lan_ip", return_value="192.168.1.20"
        ), mock.patch.object(sandbox.socket, "getaddrinfo", return_value=infos):
            _ctx, hosts, tls_dir = self.prepare(
                mode="generate",
                lan_addresses=["private", "phone.example", "192.168.1.51"],
            )
        self.assertEqual(hosts, ["192.168.1.20", "phone.example", "192.168.1.51"])
        assert tls_dir is not None
        cert = next(tls_dir.glob("192.168.1.20_*.crt"))
        subject = run_openssl(
            "x509", "-in", str(cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=192.168.1.20", subject)
        san = run_openssl(
            "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("IP Address:192.168.1.20", san)
        self.assertIn("DNS:phone.example", san)
        self.assertIn("IP Address:192.168.1.51", san)
        self.assertNotIn("10.0.0.8", san)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_hostname_primary_is_lowercased(self) -> None:
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.30", 0)),
        ]
        with mock.patch.object(sandbox.socket, "getaddrinfo", return_value=infos):
            _ctx, hosts, tls_dir = self.prepare(
                mode="generate",
                lan_addresses=["Phone.Example"],
            )
        self.assertEqual(hosts, ["Phone.Example"])
        assert tls_dir is not None
        cert = next(tls_dir.glob("phone.example_*.crt"))
        subject = run_openssl(
            "x509", "-in", str(cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=phone.example", subject)
        san = run_openssl(
            "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"
        ).stdout.lower()
        self.assertIn("dns:phone.example", san)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_host_override_filename_prefix_and_all_sans(self) -> None:
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 0)),
        ]
        with mock.patch.object(sandbox.socket, "getaddrinfo", return_value=infos):
            _ctx, hosts, tls_dir = self.prepare(
                mode="generate",
                lan_addresses=["phone.example", "192.168.1.50", "phone.example"],
                tls_host_raw="TLS.Example",
            )
        self.assertEqual(hosts, ["TLS.Example", "phone.example", "192.168.1.50"])
        assert tls_dir is not None
        cert = next(tls_dir.glob("TLS.Example_*.crt"))
        subject = run_openssl(
            "x509", "-in", str(cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=TLS.Example", subject)
        san = run_openssl(
            "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("DNS:TLS.Example", san)
        self.assertIn("DNS:phone.example", san)
        self.assertIn("IP Address:192.168.1.50", san)
        self.assertEqual(san.count("DNS:phone.example"), 1)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_regenerates_on_order_change_and_cleans_stale_prefix(self) -> None:
        _ctx, _hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses=["192.168.1.50", "192.168.1.51"],
        )
        assert tls_dir is not None
        first_cert = next(tls_dir.glob("192.168.1.50_*.crt"))
        _ctx, _hosts, _tls_dir = self.prepare(
            mode="generate",
            lan_addresses=["192.168.1.51", "192.168.1.50"],
        )
        self.assertFalse(first_cert.exists())
        self.assertFalse(first_cert.with_suffix(".key").exists())
        new_cert = next(tls_dir.glob("192.168.1.51_*.crt"))
        subject = run_openssl(
            "x509", "-in", str(new_cert), "-noout", "-subject", "-nameopt", "RFC2253"
        ).stdout
        self.assertIn("CN=192.168.1.51", subject)
        san = run_openssl(
            "x509", "-in", str(new_cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("IP Address:192.168.1.50", san)
        self.assertIn("IP Address:192.168.1.51", san)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_regenerates_on_san_order_change(self) -> None:
        _ctx, _hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses=["192.168.1.50", "192.168.1.51", "192.168.1.52"],
        )
        assert tls_dir is not None
        first_cert = next(tls_dir.glob("192.168.1.50_*.crt"))
        inode = first_cert.stat().st_ino
        _ctx, _hosts, _tls_dir = self.prepare(
            mode="generate",
            lan_addresses=["192.168.1.50", "192.168.1.52", "192.168.1.51"],
        )
        new_cert = next(tls_dir.glob("192.168.1.50_*.crt"))
        self.assertNotEqual(new_cert.stat().st_ino, inode)

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_generate_regenerates_when_san_set_changes(self) -> None:
        _ctx, _hosts, tls_dir = self.prepare(
            mode="generate",
            lan_addresses=["192.168.1.50"],
            tls_host_raw="phone.example",
        )
        assert tls_dir is not None
        first_cert = next(tls_dir.glob("phone.example_*.crt"))
        inode = first_cert.stat().st_ino
        _ctx, _hosts, _tls_dir = self.prepare(
            mode="generate",
            lan_addresses=["192.168.1.50", "192.168.1.51"],
            tls_host_raw="phone.example",
        )
        new_cert = next(tls_dir.glob("phone.example_*.crt"))
        self.assertNotEqual(new_cert.stat().st_ino, inode)
        san = run_openssl(
            "x509", "-in", str(new_cert), "-noout", "-ext", "subjectAltName"
        ).stdout
        self.assertIn("IP Address:192.168.1.51", san)


class IdentityConfigTest(unittest.TestCase):
    def test_identity_scope_default_and_values(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(sandbox.selected_identity_scope(), "project")
        for value in sandbox.IDENTITY_SCOPES:
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_PROJECT_IDENTITY": value}, clear=True
                ):
                    self.assertEqual(sandbox.selected_identity_scope(), value)

    def test_unknown_identity_scope_is_rejected(self) -> None:
        for value in ("", "SHARED", "global", "offf", " project"):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_PROJECT_IDENTITY": value}, clear=True
                ):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.selected_identity_scope()
                    self.assertIn(
                        "invalid OPENCODE_SANDBOX_PROJECT_IDENTITY", stderr.getvalue()
                    )

    def test_identity_reset_is_env_only(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(sandbox.identity_reset_requested())
        for value, expected in (("1", True), ("0", False), ("true", False)):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET": value}, clear=True
                ):
                    self.assertIs(sandbox.identity_reset_requested(), expected)


class TtyConfigTest(unittest.TestCase):
    def test_tty_mode_default_and_values(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(sandbox.selected_tty_mode(), "isolated")
        for value in sandbox.TTY_MODES:
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_RUNTIME_TTY": value}, clear=True
                ):
                    self.assertEqual(sandbox.selected_tty_mode(), value)

    def test_unknown_tty_mode_is_rejected(self) -> None:
        for value in ("", "SHARED", "new-session", " shared", "isolated "):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"OPENCODE_SANDBOX_RUNTIME_TTY": value}, clear=True
                ):
                    stderr = io.StringIO()
                    with redirect_stderr(stderr):
                        with self.assertRaises(SystemExit):
                            sandbox.selected_tty_mode()
                    self.assertIn(
                        "invalid OPENCODE_SANDBOX_RUNTIME_TTY", stderr.getvalue()
                    )

    def test_tty_mode_from_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            project = root / "project"
            project.mkdir()
            project_config = project / "opencode-sandbox.yaml"
            project_config.write_text("runtime:\n  tty: shared\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=True):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_RUNTIME_TTY"], "shared"
                )
            # An explicit env var wins over the file value.
            with mock.patch.dict(
                os.environ, {"OPENCODE_SANDBOX_RUNTIME_TTY": "isolated"}, clear=True
            ):
                sandbox.apply_sandbox_config(project, home)
                self.assertEqual(
                    sandbox.os.environ["OPENCODE_SANDBOX_RUNTIME_TTY"], "isolated"
                )


class LanAddrTest(unittest.TestCase):
    def fake_bind(self) -> tuple[mock.MagicMock, list[tuple[str, int]]]:
        bound: list[tuple[str, int]] = []
        sock = mock.MagicMock()
        sock.bind.side_effect = lambda addr: bound.append(addr)
        owner = mock.MagicMock()
        owner.return_value.__enter__.return_value = sock
        return owner, bound

    def test_default_is_loopback(self) -> None:
        self.assertEqual(sandbox.DEFAULT_LAN_ADDRESSES, ("127.0.0.1",))
        with mock.patch.object(sandbox.socket, "socket") as sock_cls:
            sock_cls.return_value.__enter__.return_value = mock.MagicMock()
            resolution = sandbox.resolve_lan_addresses(
                sandbox.DEFAULT_LAN_ADDRESSES
            )
            self.assertEqual(resolution.bind_addresses, ("127.0.0.1",))
            self.assertEqual(resolution.advertised_hosts, ("127.0.0.1",))
            sock_cls.return_value.__enter__.return_value.bind.assert_called_once_with(
                ("127.0.0.1", 0)
            )

    def test_ip_literal_is_used_directly(self) -> None:
        owner, bound = self.fake_bind()
        with mock.patch.object(sandbox.socket, "socket", owner), mock.patch.object(
            sandbox.socket, "getaddrinfo"
        ) as getaddrinfo:
            resolution = sandbox.resolve_lan_addresses(" 127.0.0.1 ")
        getaddrinfo.assert_not_called()
        self.assertEqual(resolution.bind_addresses, ("127.0.0.1",))
        self.assertEqual(resolution.advertised_hosts, ("127.0.0.1",))
        self.assertEqual(bound, [("127.0.0.1", 0)])

    def test_multiple_ip_literals_are_deduped_in_order(self) -> None:
        owner, bound = self.fake_bind()
        with mock.patch.object(sandbox.socket, "socket", owner), mock.patch.object(
            sandbox.socket, "getaddrinfo"
        ) as getaddrinfo:
            resolution = sandbox.resolve_lan_addresses(
                ["192.168.1.50", "192.168.1.51", "192.168.1.50"]
            )
        getaddrinfo.assert_not_called()
        self.assertEqual(
            resolution.bind_addresses, ("192.168.1.50", "192.168.1.51")
        )
        self.assertEqual(
            resolution.advertised_hosts, ("192.168.1.50", "192.168.1.51")
        )
        self.assertEqual(
            bound, [("192.168.1.50", 0), ("192.168.1.51", 0)]
        )

    def test_private_uses_discovered_lan_ip(self) -> None:
        owner, bound = self.fake_bind()
        with mock.patch.object(
            sandbox, "discover_lan_ip", return_value="192.168.1.20"
        ), mock.patch.object(sandbox.socket, "socket", owner):
            resolution = sandbox.resolve_lan_addresses(["private"])
        self.assertEqual(resolution.bind_addresses, ("192.168.1.20",))
        self.assertEqual(resolution.advertised_hosts, ("192.168.1.20",))
        self.assertEqual(bound, [("192.168.1.20", 0)])

    def test_private_plus_explicit_ip_dedupes(self) -> None:
        owner, bound = self.fake_bind()
        with mock.patch.object(
            sandbox, "discover_lan_ip", return_value="192.168.1.20"
        ), mock.patch.object(sandbox.socket, "socket", owner):
            resolution = sandbox.resolve_lan_addresses(
                "private, 192.168.1.21, 192.168.1.20"
            )
        self.assertEqual(
            resolution.bind_addresses, ("192.168.1.20", "192.168.1.21")
        )
        self.assertEqual(
            resolution.advertised_hosts, ("192.168.1.20", "192.168.1.21")
        )
        self.assertEqual(
            bound, [("192.168.1.20", 0), ("192.168.1.21", 0)]
        )

    def test_private_missing_warns_and_fails(self) -> None:
        with mock.patch.object(sandbox, "discover_lan_ip", return_value=None):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.resolve_lan_addresses("private")
        output = stderr.getvalue()
        self.assertIn(
            "warning: OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES=private found no private IPv4 LAN address",
            output,
        )
        self.assertIn("set it explicitly", output)

    def test_hostname_resolves_all_ipv4_in_order(self) -> None:
        owner, bound = self.fake_bind()
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.30", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.30", 0)),
        ]
        with mock.patch.object(
            sandbox.socket, "getaddrinfo", return_value=infos
        ) as getaddrinfo, mock.patch.object(sandbox.socket, "socket", owner):
            resolution = sandbox.resolve_lan_addresses(["phone.example"])
        getaddrinfo.assert_called_once_with(
            "phone.example", 0, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
        self.assertEqual(
            resolution.bind_addresses, ("192.168.1.30", "10.0.0.8")
        )
        self.assertEqual(resolution.advertised_hosts, ("phone.example",))
        self.assertEqual(bound, [("192.168.1.30", 0), ("10.0.0.8", 0)])

    def test_hostname_resolution_failure_warns_and_fails(self) -> None:
        error = socket.gaierror(-2, "Name or service not known")
        with mock.patch.object(
            sandbox.socket, "getaddrinfo", side_effect=error
        ), mock.patch.object(sandbox.socket, "socket") as sock_cls:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.resolve_lan_addresses("missing.example")
        output = stderr.getvalue()
        self.assertIn(
            "warning: cannot resolve OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES="
            "'missing.example' to an IPv4 address",
            output,
        )
        self.assertIn(
            "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES: 'missing.example'", output
        )
        sock_cls.assert_not_called()

    def test_hostname_with_no_ipv4_warns_and_fails(self) -> None:
        with mock.patch.object(sandbox.socket, "getaddrinfo", return_value=[]):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.resolve_lan_addresses("no-ipv4.example")
        output = stderr.getvalue()
        self.assertIn("resolved to no IPv4 address", output)
        self.assertIn(
            "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES: 'no-ipv4.example'", output
        )

    def test_malformed_hostname_is_rejected_before_resolution(self) -> None:
        with mock.patch.object(sandbox.socket, "getaddrinfo") as getaddrinfo:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.resolve_lan_addresses("-bad.example")
        self.assertIn(
            "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES: '-bad.example'",
            stderr.getvalue(),
        )
        getaddrinfo.assert_not_called()

    def test_ipv6_literal_is_rejected(self) -> None:
        with mock.patch.object(sandbox.socket, "getaddrinfo") as getaddrinfo:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.resolve_lan_addresses("::1")
        self.assertIn(
            "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES: '::1'", stderr.getvalue()
        )
        getaddrinfo.assert_not_called()

    def test_empty_value_is_rejected(self) -> None:
        for value in ("  ", [], [" "], [1], ["127.0.0.1", " "]):
            with self.subTest(value=value):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.resolve_lan_addresses(value)  # type: ignore[arg-type]
                self.assertIn(
                    "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES",
                    stderr.getvalue(),
                )

    def test_wildcard_must_be_sole_entry(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                sandbox.resolve_lan_addresses(["0.0.0.0", "127.0.0.1"])
        self.assertIn("0.0.0.0 must be the only entry", stderr.getvalue())

    def test_wildcard_advertises_private_ips(self) -> None:
        owner, bound = self.fake_bind()
        with mock.patch.object(
            sandbox, "lan_pairing_addresses", return_value=["192.168.1.50", "10.0.0.5"]
        ), mock.patch.object(sandbox.socket, "socket", owner):
            resolution = sandbox.resolve_lan_addresses(["0.0.0.0"])
        self.assertEqual(resolution.bind_addresses, ("0.0.0.0",))
        self.assertEqual(
            resolution.advertised_hosts, ("192.168.1.50", "10.0.0.5")
        )
        self.assertEqual(bound, [("0.0.0.0", 0)])

    def test_unbindable_address_fails(self) -> None:
        bound: list[tuple[str, int]] = []

        def fake_bind(addr: tuple[str, int]) -> None:
            if addr[0] == "192.0.2.1":
                raise OSError("Cannot assign requested address")
            bound.append(addr)

        sock = mock.MagicMock()
        sock.bind.side_effect = fake_bind
        owner = mock.MagicMock()
        owner.return_value.__enter__.return_value = sock
        with mock.patch.object(sandbox.socket, "socket", owner):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.resolve_lan_addresses(["127.0.0.1", "192.0.2.1"])
        output = stderr.getvalue()
        self.assertIn(
            "invalid OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES: '192.0.2.1'", output
        )
        self.assertIn("not bindable", output)


class LanCorsTest(unittest.TestCase):
    def test_valid_origins_are_normalized_and_deduplicated(self) -> None:
        value = (
            "http://192.168.1.50:3000, https://phone.example "
            "http://192.168.1.50:3000/ HTTP://EXAMPLE.COM "
            "http://example.com"
        )
        self.assertEqual(
            sandbox.parse_lan_cors(value),
            [
                "http://192.168.1.50:3000",
                "https://phone.example",
                "http://example.com",
            ],
        )
        self.assertEqual(sandbox.parse_lan_cors(""), [])

    def test_invalid_origins_are_rejected(self) -> None:
        for origin in (
            "*",
            "ftp://example.com",
            "http://example.com/path",
            "http://example.com?x=1",
            "http://example.com#frag",
            "http://user:pw@example.com",
            "example.com",
            "http://example.com:99999",
            "http://example.com:0",
            "http://:3000",
            "http://evil.com.",
            "http://-bad",
            "http://[::1",
        ):
            with self.subTest(origin=origin):
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.parse_lan_cors(origin)
                self.assertIn("invalid OPENCODE_SANDBOX_PAIRING_LAN_CORS", stderr.getvalue())


class LanAddressTest(unittest.TestCase):
    def test_default_route_is_preferred(self) -> None:
        with mock.patch.object(
            sandbox, "_default_route_ipv4", return_value="192.168.1.20"
        ), mock.patch.object(
            sandbox,
            "interface_addresses",
            return_value=[("lo", "192.168.168.168"), ("wlan0", "192.168.1.20")],
        ):
            self.assertEqual(sandbox.discover_lan_ip(), "192.168.1.20")

    def test_loopback_interface_is_excluded(self) -> None:
        with mock.patch.object(
            sandbox, "_default_route_ipv4", return_value=None
        ), mock.patch.object(
            sandbox,
            "interface_addresses",
            return_value=[("lo", "192.168.168.168"), ("eth0", "10.0.0.5")],
        ):
            self.assertEqual(sandbox.discover_lan_ip(), "10.0.0.5")

    def test_default_route_on_lo_falls_back(self) -> None:
        with mock.patch.object(
            sandbox, "_default_route_ipv4", return_value="192.168.168.168"
        ), mock.patch.object(
            sandbox,
            "interface_addresses",
            return_value=[("lo", "192.168.168.168"), ("eth0", "10.0.0.5")],
        ):
            self.assertEqual(sandbox.discover_lan_ip(), "10.0.0.5")

    def test_zero_bind_prefers_the_default_route(self) -> None:
        with mock.patch.object(
            sandbox, "_default_route_ipv4", return_value="10.0.0.5"
        ), mock.patch.object(
            sandbox,
            "interface_addresses",
            return_value=[
                ("lo", "192.168.168.168"),
                ("docker0", "172.17.0.1"),
                ("eth0", "10.0.0.5"),
            ],
        ):
            self.assertEqual(
                sandbox.lan_pairing_addresses("0.0.0.0")[0], "10.0.0.5"
            )

    def test_no_private_address_fails_closed(self) -> None:
        with mock.patch.object(
            sandbox, "_default_route_ipv4", return_value=None
        ), mock.patch.object(
            sandbox, "interface_addresses", return_value=[("eth0", "8.8.8.8")]
        ):
            self.assertIsNone(sandbox.discover_lan_ip())
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.resolve_lan_addresses("private")
        self.assertIn("found no private IPv4 LAN address", stderr.getvalue())


class IdentityStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_scope_paths(self) -> None:
        with mock.patch.object(sandbox, "SANDBOX_ROOT", self.root):
            self.assertEqual(
                sandbox.identity_dir_path("project", "abc"),
                self.root / "project/abc/identity",
            )
            self.assertEqual(
                sandbox.identity_dir_path("shared", "abc"),
                self.root / "shared/identity",
            )

    def test_round_trip_and_mode(self) -> None:
        path = self.root / "service.json"
        state = {
            "password": "a" * 64,
            "remote": {"route": "abc123"},
            "remoteAccepted": True,
        }
        sandbox.write_identity_state(path, state)
        self.assertEqual(sandbox.load_identity_state(path), state)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(
            path.read_text(encoding="utf-8").endswith("}\n")
        )

    def test_missing_state_is_empty(self) -> None:
        self.assertEqual(sandbox.load_identity_state(self.root / "absent"), {})

    def _run_quickly(
        self, fn: Callable[[], object]
    ) -> BaseException | None:
        outcome: dict[str, BaseException | None] = {}

        def target() -> None:
            try:
                fn()
            except BaseException as exc:  # noqa: BLE001 - asserted by the caller
                outcome["exc"] = exc
            else:
                outcome["exc"] = None

        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        thread.join(2)
        if thread.is_alive():
            self.fail("call blocked on a planted FIFO")
        return outcome.get("exc")

    def test_planted_fifo_does_not_block_state_read(self) -> None:
        fifo = self.root / "service.json"
        os.mkfifo(fifo)
        self.assertIsInstance(
            self._run_quickly(lambda: sandbox.read_nofollow_text(fifo)), OSError
        )

    def test_planted_fifo_does_not_block_state_write(self) -> None:
        fifo = self.root / "service.json"
        os.mkfifo(fifo)
        self.assertIsInstance(
            self._run_quickly(lambda: sandbox.write_private_text(fifo, "x")),
            OSError,
        )

    def test_corrupt_state_is_fatal(self) -> None:
        cases = {
            "not json": "not json\n",
            "array": "[]\n",
            "short password": '{"password": "abc"}\n',
            "numeric password": '{"password": 12}\n',
            "route object": '{"remote": {"route": "Bad_Host"}}\n',
            "route extra": '{"remote": {"route": "a.b", "x": 1}}\n',
            "accepted type": '{"remoteAccepted": "yes"}\n',
            "unknown field": '{"port": 1}\n',
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                path = self.root / f"{label.replace(' ', '-')}.json"
                path.write_text(text, encoding="utf-8")
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        sandbox.load_identity_state(path)
                self.assertIn("invalid identity state", stderr.getvalue())
                self.assertIn("OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET=1", stderr.getvalue())

    def test_deeply_nested_state_is_fatal(self) -> None:
        path = self.root / "service.json"
        path.write_text(deeply_nested_json(), encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                sandbox.load_identity_state(path)
        self.assertIn("JSON nesting is too deep", stderr.getvalue())

    def test_symlinked_state_is_refused(self) -> None:
        target = self.root / "target.json"
        target.write_text('{"password": "%s"}\n' % ("b" * 64), encoding="utf-8")
        link = self.root / "service.json"
        link.symlink_to(target)
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                sandbox.load_identity_state(link)

    def test_reset_removes_state_and_keeps_lock(self) -> None:
        identity = self.root / "identity"
        identity.mkdir()
        (identity / ".lock").write_text("", encoding="utf-8")
        sandbox.write_identity_state(
            identity / "service.json", {"password": "c" * 64}
        )
        tunnel = identity / "opentunnel/default"
        tunnel.mkdir(parents=True)
        (tunnel / "tunnel.json").write_text("{}", encoding="utf-8")
        sandbox.reset_identity(identity, recreate_tunnel=True)
        self.assertFalse((identity / "service.json").exists())
        self.assertTrue((identity / "opentunnel").is_dir())
        self.assertEqual((identity / "opentunnel").stat().st_mode & 0o777, 0o700)
        self.assertEqual(list((identity / "opentunnel").iterdir()), [])
        self.assertTrue((identity / ".lock").exists())

    def test_reset_without_a_tunnel_does_not_recreate_it(self) -> None:
        identity = self.root / "identity"
        identity.mkdir()
        (identity / "opentunnel/default").mkdir(parents=True)
        sandbox.reset_identity(identity, recreate_tunnel=False)
        self.assertFalse((identity / "opentunnel").exists())

    def test_second_lock_is_refused(self) -> None:
        path = self.root / ".lock"
        fd = sandbox.acquire_identity_lock(path, "project")
        try:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    sandbox.acquire_identity_lock(path, "project")
            self.assertIn("holds the project identity lock", stderr.getvalue())
            self.assertIn("OPENCODE_SANDBOX_PROJECT_IDENTITY=off", stderr.getvalue())
        finally:
            os.close(fd)

    def test_lock_path_must_be_regular(self) -> None:
        os.mkfifo(self.root / ".lock")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                sandbox.acquire_identity_lock(self.root / ".lock", "project")
        self.assertIn("cannot open the project identity lock", stderr.getvalue())

    def test_lock_fd_is_not_inheritable(self) -> None:
        fd = sandbox.acquire_identity_lock(self.root / ".lock", "project")
        try:
            self.assertFalse(os.get_inheritable(fd))
        finally:
            os.close(fd)

    def test_lock_fd_is_not_inherited_by_children(self) -> None:
        fd = sandbox.acquire_identity_lock(self.root / ".lock", "project")
        try:
            code = (
                "import os,sys;"
                f"sys.exit(0 if not os.path.exists('/proc/self/fd/{fd}') else 1)"
            )
            child = subprocess.run([sys.executable, "-c", code], timeout=30)
            self.assertEqual(child.returncode, 0)
        finally:
            os.close(fd)

    def test_distinct_projects_can_hold_locks(self) -> None:
        fds: list[int] = []
        try:
            for name in ("a", "b"):
                directory = self.root / name
                directory.mkdir()
                fds.append(
                    sandbox.acquire_identity_lock(directory / ".lock", "project")
                )
            self.assertEqual(len(fds), 2)
        finally:
            for fd in fds:
                os.close(fd)

    def test_shared_scope_has_one_global_path(self) -> None:
        with mock.patch.object(sandbox, "SANDBOX_ROOT", self.root):
            self.assertEqual(
                sandbox.identity_dir_path("shared", "a"),
                sandbox.identity_dir_path("shared", "b"),
            )
            self.assertEqual(
                sandbox.identity_dir_path("shared", "a"),
                self.root / "shared/identity",
            )


class RemoteRouteTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def profile(self, name: str, hostname: str, filename: str = "tunnel.json") -> Path:
        directory = self.root / name
        directory.mkdir(parents=True)
        (directory / filename).write_text(
            json.dumps({"hostname": hostname}), encoding="utf-8"
        )
        return directory

    def test_tunnel_json_and_pending_fallback(self) -> None:
        self.profile("default", "abc.opentunnel.xyz")
        self.assertEqual(
            sandbox.derive_tunnel_hostname(self.root), "abc.opentunnel.xyz"
        )
        pending_root = self.root / "pending-root"
        pending = pending_root / "profile"
        pending.mkdir(parents=True)
        (pending / "pending.json").write_text(
            json.dumps({"hostname": "def.opentunnel.xyz"}), encoding="utf-8"
        )
        self.assertEqual(
            sandbox.derive_tunnel_hostname(pending_root), "def.opentunnel.xyz"
        )

    def test_default_profile_is_preferred(self) -> None:
        self.profile("aaa", "aaa.opentunnel.xyz")
        self.profile("default", "bbb.opentunnel.xyz")
        self.assertEqual(
            sandbox.derive_tunnel_hostname(self.root), "bbb.opentunnel.xyz"
        )

    def test_missing_identity_returns_none(self) -> None:
        self.assertIsNone(sandbox.derive_tunnel_hostname(self.root))

    def test_symlinked_profile_is_ignored(self) -> None:
        (self.root / "default").symlink_to(self.root / "outside")
        self.assertIsNone(sandbox.derive_tunnel_hostname(self.root))

    def test_non_utf8_tunnel_json_is_ignored(self) -> None:
        profile = self.root / "default"
        profile.mkdir()
        (profile / "tunnel.json").write_bytes(b"\xff\xfe")
        self.assertIsNone(sandbox.derive_tunnel_hostname(self.root))

    def test_oversized_tunnel_json_is_refused(self) -> None:
        profile = self.root / "default"
        profile.mkdir()
        big = profile / "tunnel.json"
        with open(big, "wb") as handle:
            handle.truncate(sandbox.MAX_STATE_BYTES + 1)
        self.assertIsNone(sandbox.derive_tunnel_hostname(self.root))

    def test_deeply_nested_tunnel_json_is_ignored(self) -> None:
        profile = self.root / "default"
        profile.mkdir()
        (profile / "tunnel.json").write_text(
            deeply_nested_json(), encoding="utf-8"
        )
        self.assertIsNone(sandbox.derive_tunnel_hostname(self.root))

    def test_deeply_nested_service_json_is_ignored(self) -> None:
        path = self.root / "service.json"
        path.write_text(deeply_nested_json(), encoding="utf-8")
        self.assertIsNone(
            sandbox.extract_remote_identity(path, "abc123")
        )

    def test_extract_only_remote_fields_and_matching_route(self) -> None:
        path = self.root / "service.json"
        path.write_text(
            json.dumps(
                {
                    "password": "d" * 64,
                    "port": 42000,
                    "hostname": "evil.example",
                    "cors": ["http://x:1"],
                    "remote": {"route": "abc123"},
                    "remoteAccepted": True,
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            sandbox.extract_remote_identity(path, "abc123"),
            {"remote": {"route": "abc123"}, "remoteAccepted": True},
        )
        self.assertIsNone(sandbox.extract_remote_identity(path, "def456"))
        # Without a launcher-owned route label, any valid label is accepted.
        self.assertEqual(
            sandbox.extract_remote_identity(path, None),
            {"remote": {"route": "abc123"}, "remoteAccepted": True},
        )

    def test_extract_rejects_symlink_and_bad_route(self) -> None:
        target = self.root / "target.json"
        target.write_text(
            '{"remote": {"route": "abc123"}}', encoding="utf-8"
        )
        link = self.root / "link.json"
        link.symlink_to(target)
        self.assertIsNone(sandbox.extract_remote_identity(link, "abc123"))
        bad = self.root / "bad.json"
        bad.write_text('{"remote": {"route": "Bad_Host"}}', encoding="utf-8")
        self.assertIsNone(sandbox.extract_remote_identity(bad, "abc123"))
        hostname = self.root / "hostname.json"
        hostname.write_text(
            '{"remote": {"route": "abc.opentunnel.xyz"}}', encoding="utf-8"
        )
        self.assertIsNone(sandbox.extract_remote_identity(hostname, None))


class PortClaimTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_append_preserves_comments_and_keys(self) -> None:
        path = self.root / "opencode-sandbox.yaml"
        path.write_text("# keep me\nnetwork:\n  mode: offline\n", encoding="utf-8")
        self.assertTrue(sandbox.claim_config_port(path, 42000, 0o644))
        text = path.read_text(encoding="utf-8")
        self.assertIn("# keep me", text)
        self.assertIn("mode: offline", text)
        self.assertIn("port: 42000", text)
        self.assertEqual(sandbox.parse_sandbox_yaml(text)["network"]["port"], 42000)
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_existing_port_is_not_duplicated(self) -> None:
        path = self.root / "opencode-sandbox.yaml"
        path.write_text("network:\n  port: 43000\n", encoding="utf-8")
        self.assertFalse(sandbox.claim_config_port(path, 42000, 0o600))
        self.assertEqual(path.read_text(encoding="utf-8"), "network:\n  port: 43000\n")

    def test_new_file_uses_requested_mode(self) -> None:
        path = self.root / "nested/opencode-sandbox.yaml"
        self.assertTrue(sandbox.claim_config_port(path, 42000, 0o600))
        self.assertIn("port: 42000", path.read_text(encoding="utf-8"))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_symlink_is_refused(self) -> None:
        target = self.root / "target.yaml"
        target.write_text("", encoding="utf-8")
        link = self.root / "opencode-sandbox.yaml"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            sandbox.claim_config_port(link, 42000, 0o600)
        self.assertEqual(target.read_text(encoding="utf-8"), "")

    def test_read_only_file_is_refused(self) -> None:
        path = self.root / "opencode-sandbox.yaml"
        path.write_text("network:\n  mode: offline\n", encoding="utf-8")
        path.chmod(0o444)
        with self.assertRaises(OSError):
            sandbox.claim_config_port(path, 42000, 0o600)

    def test_symlinked_parent_directory_is_refused(self) -> None:
        actual = self.root / "actual"
        actual.mkdir()
        link = self.root / "linked"
        link.symlink_to(actual)
        with self.assertRaises(OSError):
            sandbox.claim_config_port(link / "opencode-sandbox.yaml", 42000, 0o600)
        self.assertFalse((actual / "opencode-sandbox.yaml").exists())

    def test_hard_linked_config_is_refused(self) -> None:
        real = self.root / "real.yaml"
        real.write_text("network:\n  tunnel_idle: 600\n", encoding="utf-8")
        path = self.root / "opencode-sandbox.yaml"
        os.link(real, path)
        with self.assertRaises(OSError):
            sandbox.claim_config_port(path, 42000, 0o600)
        self.assertEqual(
            real.read_text(encoding="utf-8"), "network:\n  tunnel_idle: 600\n"
        )


class PersistentServiceConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "service.json"

    def test_password_route_and_cors_are_written(self) -> None:
        password = "e" * 64
        sandbox.write_sandbox_service_config(
            self.path,
            42000,
            password=password,
            remote_route="abc123",
            remote_accepted=True,
            cors=["http://192.168.1.50:3000"],
        )
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(data["password"], password)
        self.assertEqual(data["port"], 42000)
        self.assertEqual(data["remote"], {"route": "abc123"})
        self.assertIs(data["remoteAccepted"], True)
        self.assertEqual(data["cors"], ["http://192.168.1.50:3000"])

    def test_lan_mode_has_no_remote_fields(self) -> None:
        sandbox.write_sandbox_service_config(
            self.path, 42000, password="f" * 64, cors=["http://x:1"]
        )
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertNotIn("remote", data)
        self.assertNotIn("remoteAccepted", data)
        self.assertNotIn("hostname", data)

    def test_password_is_generated_when_not_given(self) -> None:
        password = sandbox.write_sandbox_service_config(self.path, 42000)
        self.assertRegex(password, r"^[0-9a-f]{64}$")


class PastaLanArgsTest(unittest.TestCase):
    def test_no_lan_keeps_publish_disabled(self) -> None:
        cmd = sandbox.build_pasta_command(
            "/usr/bin/pasta", 4321, 4444, Path("/tmp/p.pid")
        )
        self.assertIn("--splice-only", cmd)
        self.assertEqual(cmd[cmd.index("-t") + 1], "none")
        self.assertNotIn("--host-lo-to-ns-lo", cmd)

    def test_lan_publishes_only_the_loopback_port(self) -> None:
        cmd = sandbox.build_pasta_command(
            "/usr/bin/pasta",
            4321,
            4444,
            Path("/tmp/p.pid"),
            publish_port=5555,
            publish_target_port=42000,
        )
        self.assertIn("--splice-only", cmd)
        self.assertIn("4444:127.0.0.1/4444", cmd)
        self.assertEqual(cmd[cmd.index("-t") + 1], "127.0.0.1/5555:42000")
        self.assertIn("--host-lo-to-ns-lo", cmd)


class LanRelayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def echo_upstream(self) -> int:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.2)
        port = listener.getsockname()[1]
        stop = threading.Event()

        def serve() -> None:
            while not stop.is_set():
                try:
                    conn, _peer = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                threading.Thread(
                    target=self.echo_connection, args=(conn,), daemon=True
                ).start()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def cleanup() -> None:
            stop.set()
            listener.close()
            thread.join(timeout=2)

        self.addCleanup(cleanup)
        return port

    @staticmethod
    def echo_connection(conn: socket.socket) -> None:
        with conn:
            while True:
                try:
                    data = conn.recv(4096)
                except OSError:
                    return
                if not data:
                    return
                try:
                    conn.sendall(data)
                except OSError:
                    return

    def start_relay(
        self, upstream_port: int, *, ssl_context: ssl.SSLContext | None = None
    ) -> sandbox.LanRelay:
        relay = sandbox.LanRelay(
            "127.0.0.1",
            0,
            upstream_port,
            self.root / "lan.log",
            ssl_context=ssl_context,
        )
        relay.start()
        self.addCleanup(relay.stop)
        return relay

    def test_round_trip(self) -> None:
        relay = self.start_relay(self.echo_upstream())
        self.assertGreater(relay.port, 0)
        with socket.create_connection(("127.0.0.1", relay.port), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(b"hello relay")
            self.assertEqual(sock.recv(4096), b"hello relay")
        self.assertEqual((self.root / "lan.log").stat().st_mode & 0o777, 0o600)

    def test_bind_failure_raises(self) -> None:
        upstream = self.echo_upstream()
        occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(occupied.close)
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        relay = sandbox.LanRelay(
            "127.0.0.1", port, upstream, self.root / "lan.log"
        )
        self.addCleanup(relay.stop)
        with self.assertRaises(RuntimeError):
            relay.start()

    def test_multiple_hosts_share_port_and_forward(self) -> None:
        relay = sandbox.LanRelay(
            ["127.0.0.1", "127.0.0.2"],
            0,
            self.echo_upstream(),
            self.root / "lan.log",
        )
        relay.start()
        self.addCleanup(relay.stop)
        self.assertGreater(relay.port, 0)
        for host in ("127.0.0.1", "127.0.0.2"):
            with self.subTest(host=host):
                with socket.create_connection((host, relay.port), timeout=3) as sock:
                    sock.settimeout(3)
                    sock.sendall(b"hello multi")
                    self.assertEqual(sock.recv(4096), b"hello multi")

    def test_second_bind_failure_releases_first_listener(self) -> None:
        relay = sandbox.LanRelay(
            ["127.0.0.1", "192.0.2.1"],
            0,
            self.echo_upstream(),
            self.root / "lan.log",
        )
        with self.assertRaises(RuntimeError) as caught:
            relay.start()
        self.assertIn("192.0.2.1", str(caught.exception))
        self.assertGreater(relay.port, 0)
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(probe.close)
        probe.bind(("127.0.0.1", relay.port))

    def test_connection_cap(self) -> None:
        upstream = self.echo_upstream()
        relay = self.start_relay(upstream)
        with mock.patch.object(sandbox, "LAN_MAX_CONNECTIONS", 1):
            first = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
            self.addCleanup(first.close)
            first.sendall(b"x")
            deadline = time.monotonic() + 2
            while relay._active < 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(relay._active, 1)
            second = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
            self.addCleanup(second.close)
            second.settimeout(2)
            self.assertEqual(second.recv(1), b"")

    def test_idle_connection_is_closed(self) -> None:
        # Upstream that accepts but never replies.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        held: list[socket.socket] = []

        def accept_once() -> None:
            try:
                conn, _peer = listener.accept()
            except OSError:
                return
            held.append(conn)

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        with mock.patch.object(sandbox, "tunnel_idle_timeout", return_value=0.2):
            relay = sandbox.LanRelay(
                "127.0.0.1", 0, port, self.root / "lan.log"
            )
        relay.start()
        self.addCleanup(relay.stop)
        self.addCleanup(lambda: [conn.close() for conn in held])
        client = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
        self.addCleanup(client.close)
        client.settimeout(3)
        self.assertEqual(client.recv(1), b"")

    def test_upstream_retry_covers_a_late_start(self) -> None:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        relay = self.start_relay(port)
        stop = threading.Event()

        def late_upstream() -> None:
            time.sleep(0.3)
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind(("127.0.0.1", port))
                listener.listen()
                listener.settimeout(0.2)
            except OSError:
                listener.close()
                return
            try:
                while not stop.is_set():
                    try:
                        conn, _peer = listener.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        return
                    threading.Thread(
                        target=self.echo_connection, args=(conn,), daemon=True
                    ).start()
            finally:
                listener.close()

        thread = threading.Thread(target=late_upstream, daemon=True)
        thread.start()

        def cleanup() -> None:
            stop.set()
            thread.join(timeout=2)

        self.addCleanup(cleanup)
        with socket.create_connection(("127.0.0.1", relay.port), timeout=2) as client:
            client.settimeout(5)
            client.sendall(b"late upstream")
            self.assertEqual(client.recv(4096), b"late upstream")

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_tls_handshake_round_trip(self) -> None:
        cert, key = make_openssl_cert(self.root / "certs")
        context = sandbox.build_tls_context(cert, key)
        relay = self.start_relay(self.echo_upstream(), ssl_context=context)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", relay.port), timeout=3) as raw:
            raw.settimeout(3)
            with client_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.sendall(b"hello tls")
                self.assertEqual(tls.recv(4096), b"hello tls")

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_tls_fullchain_is_presented(self) -> None:
        fullchain, key, root = make_cert_chain(self.root / "chain")
        context = sandbox.build_tls_context(fullchain, key)
        relay = self.start_relay(self.echo_upstream(), ssl_context=context)
        client_ctx = ssl.create_default_context(cafile=str(root))
        with socket.create_connection(("127.0.0.1", relay.port), timeout=3) as raw:
            raw.settimeout(3)
            with client_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.sendall(b"fullchain")
                self.assertEqual(tls.recv(4096), b"fullchain")

    @unittest.skipUnless(openssl_path(), "openssl not installed")
    def test_tls_handshake_failure_is_logged_and_relay_survives(self) -> None:
        cert, key = make_openssl_cert(self.root / "certs")
        context = sandbox.build_tls_context(cert, key)
        relay = self.start_relay(self.echo_upstream(), ssl_context=context)
        with socket.create_connection(("127.0.0.1", relay.port), timeout=2) as raw:
            raw.sendall(b"not a tls client\r\n")
        log_path = self.root / "lan.log"
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if log_path.exists() and "ERROR" in log_path.read_text(encoding="utf-8"):
                break
            time.sleep(0.05)
        self.assertIn("ERROR", log_path.read_text(encoding="utf-8"))
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", relay.port), timeout=3) as raw:
            raw.settimeout(3)
            with client_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.sendall(b"still alive")
                self.assertEqual(tls.recv(4096), b"still alive")


REMOTE_INSPECT_STUB = f"""#!{sys.executable}
import json
import os
import sys

args = sys.argv[1:]
for index, arg in enumerate(args):
    if arg == "--bind" and index + 2 < len(args):
        source = args[index + 1]
        if "/config-" in source:
            with open(os.path.join(source, "service.json"), encoding="utf-8") as handle:
                data = json.load(handle)
            with open(os.environ["SERVICE_OUT"], "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            break
sys.exit(0)
"""


class PersistentRunTest(unittest.TestCase):
    """Black-box persistence through the real launcher with stub bwrap."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.project = self.root / "project"
        self.project.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.service_out = self.root / "service.json"
        self.install_stub("opencode", "#!/bin/sh\nexit 0\n")
        self.install_stub("bwrap", REMOTE_INSPECT_STUB)

    def install_stub(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)

    def run_script(
        self, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        base = {
            "HOME": str(self.home),
            "PATH": str(self.bin),
            "OPENCODE_SANDBOX_NETWORK_MODE": "offline",
            "SERVICE_OUT": str(self.service_out),
        }
        base.update(env or {})
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=str(self.project),
            env=base,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def read_service(self) -> dict:
        return json.loads(self.service_out.read_text(encoding="utf-8"))

    def identity_state(self, key: str) -> dict:
        return json.loads(
            (
                self.home
                / ".local/state/opencode-sandbox/project"
                / key
                / "identity"
                / "service.json"
            ).read_text(encoding="utf-8")
        )

    def test_default_run_creates_no_identity_or_config(self) -> None:
        result = self.run_script({"OPENCODE_SANDBOX_PROJECT_KEY": "plainkey"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(
            (self.home / ".local/state/opencode-sandbox/project/plainkey/identity").exists()
        )
        self.assertFalse(
            (self.home / ".local/state/opencode-sandbox/pair").exists()
        )
        self.assertFalse((self.project / "opencode-sandbox.yaml").exists())

    def test_identity_alone_is_inert(self) -> None:
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "inert",
                "OPENCODE_SANDBOX_PROJECT_IDENTITY": "shared",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(
            (self.home / ".local/state/opencode-sandbox/shared").exists()
        )
        self.assertFalse((self.project / "opencode-sandbox.yaml").exists())

    def test_password_and_port_persist(self) -> None:
        env = {"OPENCODE_SANDBOX_PROJECT_KEY": "persist", "OPENCODE_SANDBOX_PAIRING_MODE": "remote"}
        first = self.run_script(env)
        self.assertEqual(first.returncode, 0, first.stderr)
        data1 = self.read_service()
        self.assertRegex(data1["password"], r"^[0-9a-f]{64}$")
        self.assertRegex(data1["remote"]["route"], r"^[0-9a-f]{16}$")
        config = self.project / "opencode-sandbox.yaml"
        self.assertIn(f"port: {data1['port']}", config.read_text(encoding="utf-8"))
        state = self.identity_state("persist")
        self.assertEqual(state["password"], data1["password"])
        lock = (
            self.home
            / ".local/state/opencode-sandbox/project/persist/identity/.lock"
        )
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)

        second = self.run_script(env)
        self.assertEqual(second.returncode, 0, second.stderr)
        data2 = self.read_service()
        self.assertEqual(data2["password"], data1["password"])
        self.assertEqual(data2["port"], data1["port"])
        self.assertEqual(
            config.read_text(encoding="utf-8").count("port: "), 1
        )

    def test_tunnel_route_is_injected_and_persisted(self) -> None:
        identity = (
            self.home / ".local/state/opencode-sandbox/project/route/identity"
        )
        tunnel = identity / "opentunnel/default"
        tunnel.mkdir(parents=True)
        (tunnel / "tunnel.json").write_text(
            json.dumps({"hostname": "abc.opentunnel.xyz"}), encoding="utf-8"
        )
        env = {
            "OPENCODE_SANDBOX_PROJECT_KEY": "route",
            "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
        }
        result = self.run_script(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = self.read_service()
        route = data["remote"]["route"]
        self.assertRegex(route, r"^[0-9a-f]{16}$")
        self.assertNotEqual(route, "abc.opentunnel.xyz")
        self.assertIs(data["remoteAccepted"], True)
        self.assertEqual(self.identity_state("route")["remote"], {"route": route})
        # The same route label is reused on the next run.
        self.assertEqual(self.run_script(env).returncode, 0)
        self.assertEqual(self.read_service()["remote"], {"route": route})

    def test_remote_run_ignores_lan_cors(self) -> None:
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "remote-cors",
                "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
                "OPENCODE_SANDBOX_PAIRING_LAN_CORS": "http://192.168.1.50:3000",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        data = self.read_service()
        self.assertIn("remote", data)
        self.assertNotIn("cors", data)

    def test_legacy_hostname_route_is_replaced(self) -> None:
        identity = (
            self.home / ".local/state/opencode-sandbox/project/legacy/identity"
        )
        tunnel = identity / "opentunnel/default"
        tunnel.mkdir(parents=True)
        (tunnel / "tunnel.json").write_text(
            json.dumps({"hostname": "abc.opentunnel.xyz"}), encoding="utf-8"
        )
        sandbox.write_identity_state(
            identity / "service.json",
            {
                "password": "a" * 64,
                "remote": {"route": "abc.opentunnel.xyz"},
                "remoteAccepted": True,
            },
        )
        result = self.run_script(
            {"OPENCODE_SANDBOX_PROJECT_KEY": "legacy", "OPENCODE_SANDBOX_PAIRING_MODE": "remote"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("replacing legacy remote route", result.stderr)
        route = self.read_service()["remote"]["route"]
        self.assertRegex(route, r"^[0-9a-f]{16}$")
        self.assertEqual(self.identity_state("legacy")["remote"], {"route": route})

    def test_identity_reset_rotates_password(self) -> None:
        env = {"OPENCODE_SANDBOX_PROJECT_KEY": "resetkey", "OPENCODE_SANDBOX_PAIRING_MODE": "remote"}
        self.assertEqual(self.run_script(env).returncode, 0)
        first = self.read_service()
        reset = dict(env, OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET="1")
        self.assertEqual(self.run_script(reset).returncode, 0)
        second = self.read_service()
        self.assertNotEqual(second["password"], first["password"])
        self.assertEqual(second["port"], first["port"])

    def test_lock_contention_fails_fast(self) -> None:
        identity = (
            self.home / ".local/state/opencode-sandbox/project/locked/identity"
        )
        identity.mkdir(parents=True)
        os.chmod(identity, 0o700)
        fd = sandbox.acquire_identity_lock(identity / ".lock", "project")
        try:
            result = self.run_script(
                {
                    "OPENCODE_SANDBOX_PROJECT_KEY": "locked",
                    "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
                }
            )
        finally:
            os.close(fd)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("holds the project identity lock", result.stderr)

    def test_shared_lock_contention_fails_across_projects(self) -> None:
        shared = self.home / ".local/state/opencode-sandbox/shared/identity"
        shared.mkdir(parents=True)
        os.chmod(shared, 0o700)
        fd = sandbox.acquire_identity_lock(shared / ".lock", "shared")
        try:
            result = self.run_script(
                {
                    "OPENCODE_SANDBOX_PROJECT_KEY": "other-project",
                    "OPENCODE_SANDBOX_PROJECT_IDENTITY": "shared",
                    "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
                }
            )
        finally:
            os.close(fd)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("holds the shared identity lock", result.stderr)

    def test_shared_scope_ignores_project_port(self) -> None:
        user_config = self.home / ".config/opencode-sandbox/opencode-sandbox.yaml"
        user_config.parent.mkdir(parents=True)
        user_config.write_text(
            "project:\n  identity: shared\nnetwork:\n  port: 43000\n",
            encoding="utf-8",
        )
        (self.project / "opencode-sandbox.yaml").write_text(
            "network:\n  port: 43001\n", encoding="utf-8"
        )
        result = self.run_script(
            {"OPENCODE_SANDBOX_PROJECT_KEY": "anything", "OPENCODE_SANDBOX_PAIRING_MODE": "remote"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ignoring port", result.stderr)
        self.assertEqual(self.read_service()["port"], 43000)

    def test_shared_identity_scope_layout(self) -> None:
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "sharedkey",
                "OPENCODE_SANDBOX_PROJECT_IDENTITY": "shared",
                "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        root = self.home / ".local/state/opencode-sandbox"
        shared_identity = root / "shared/identity"
        self.assertTrue((shared_identity / ".lock").is_file())
        self.assertEqual(shared_identity.stat().st_mode & 0o777, 0o700)
        # The per-project instance keeps only state; identity lives in shared/.
        instance = root / "project/sharedkey"
        self.assertTrue((instance / "state").is_dir())
        self.assertFalse((instance / "identity").exists())

    def test_explicit_port_is_not_claimed_into_yaml(self) -> None:
        port = sandbox.pick_port()
        assert port is not None
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "explicit",
                "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
                "OPENCODE_SANDBOX_NETWORK_PORT": str(port),
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.project / "opencode-sandbox.yaml").exists())
        self.assertEqual(self.read_service()["port"], port)

    def test_remote_run_without_tunnel_identity_warns(self) -> None:
        result = self.run_script(
            {"OPENCODE_SANDBOX_PROJECT_KEY": "notunnel", "OPENCODE_SANDBOX_PAIRING_MODE": "remote"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("left no OpenTunnel identity", result.stderr)

    def test_host_busy_port_repicks_without_rewriting_yaml(self) -> None:
        env = {
            "OPENCODE_SANDBOX_PROJECT_KEY": "busy",
            "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
            "OPENCODE_SANDBOX_NETWORK_MODE": "host",
        }
        self.assertEqual(self.run_script(env).returncode, 0)
        config = self.project / "opencode-sandbox.yaml"
        before = config.read_text(encoding="utf-8")
        port = self.read_service()["port"]
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(blocker.close)
        try:
            blocker.bind(("127.0.0.1", port))
            blocker.listen()
            result = self.run_script(env)
        finally:
            blocker.close()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("is in use on the host", result.stderr)
        self.assertEqual(config.read_text(encoding="utf-8"), before)
        # The next run reclaims the desired port once it is free again.
        self.assertEqual(self.run_script(env).returncode, 0)
        self.assertEqual(self.read_service()["port"], port)

    def test_identity_off_warns_and_persists_nothing(self) -> None:
        result = self.run_script(
            {
                "OPENCODE_SANDBOX_PROJECT_KEY": "nonpersist",
                "OPENCODE_SANDBOX_PAIRING_MODE": "remote",
                "OPENCODE_SANDBOX_PROJECT_IDENTITY": "off",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("clients cannot reconnect", result.stderr)
        self.assertFalse(
            (
                self.home
                / ".local/state/opencode-sandbox/project/nonpersist/identity"
            ).exists()
        )

    def test_remote_claim_failure_warns_and_continues(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root ignores file mode bits")
        config = self.project / "opencode-sandbox.yaml"
        config.write_text("network:\n  tunnel_idle: 600\n", encoding="utf-8")
        config.chmod(0o444)
        result = self.run_script(
            {"OPENCODE_SANDBOX_PROJECT_KEY": "readonly", "OPENCODE_SANDBOX_PAIRING_MODE": "remote"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cannot record the persistent port", result.stderr)
        self.assertNotIn("port:", config.read_text(encoding="utf-8"))


E2E_STUB = '''#!/usr/bin/env python3
import os
import signal
import socket
import sys
import urllib.error
import urllib.request


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "env"
    if command == "env":
        print("ARGV=" + " ".join(sys.argv[1:]))
        print("SECRET=" + os.environ.get("SANDBOX_E2E_SECRET", "<unset>"))
        print("HOME=" + os.environ.get("HOME", "<unset>"))
        print("PATH=" + os.environ.get("PATH", "<unset>"))
        print("HTTPS_PROXY=" + os.environ.get("HTTPS_PROXY", "<unset>"))
        print("NO_PROXY=" + os.environ.get("NO_PROXY", "<unset>"))
        return 0
    if command == "connect":
        try:
            with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=5):
                print("CONNECTED")
        except OSError as exc:
            print("BLOCKED " + type(exc).__name__)
        return 0
    if command == "read-file":
        try:
            with open(sys.argv[2], "rb") as handle:
                handle.read(1)
        except OSError as exc:
            print("UNREADABLE " + type(exc).__name__)
        else:
            print("READABLE")
        return 0
    if command == "probe-writes":
        for path in (
            os.path.join(os.environ.get("HOME", "/nonexistent"), "home-marker"),
            os.path.join(os.getcwd(), "project-marker"),
        ):
            try:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("x")
                print("WROTE " + path)
            except OSError as exc:
                print("FAILED %s %s" % (path, type(exc).__name__))
        return 0
    if command == "write-file":
        try:
            with open(sys.argv[2], "w", encoding="utf-8") as handle:
                handle.write("x")
        except OSError as exc:
            print("FAILED " + type(exc).__name__)
        else:
            print("WROTE")
        return 0
    if command == "proxy-fetch":
        try:
            with urllib.request.urlopen(sys.argv[2], timeout=10) as response:
                print("FETCHED %s" % response.status)
        except urllib.error.HTTPError as exc:
            print("HTTP_ERROR %s" % exc.code)
        except Exception as exc:
            print("FETCH_ERROR %s: %s" % (type(exc).__name__, exc))
        return 0
    if command == "ns-inode":
        print("IPC_NS=" + os.readlink("/proc/self/ns/" + sys.argv[2]))
        return 0
    if command == "caps":
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("CapEff:"):
                    print("CAPEFF=" + line.split(":", 1)[1].strip())
        return 0
    if command == "seccomp":
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        # io_uring_setup: denied with ENOSYS (same number on all arches).
        ctypes.set_errno(0)
        result = libc.syscall(425, 0, 0)
        print("IO_URING=%d:%d" % (result, ctypes.get_errno()))
        # personality: denied with EPERM (x86_64 135, generic 92).
        machine = os.uname().machine.lower()
        number = 135 if machine in ("x86_64", "amd64") else 92
        ctypes.set_errno(0)
        result = libc.syscall(number, 0xFFFFFFFF)
        print("PERSONALITY=%d:%d" % (result, ctypes.get_errno()))
        return 0
    if command == "kill-self":
        os.kill(os.getpid(), int(sys.argv[2]))
        return 0
    if command == "exit":
        return int(sys.argv[2])
    return 64


sys.exit(main())
'''


@unittest.skipUnless(
    E2E_ENABLED, "set OPENCODE_SANDBOX_E2E=1 to run real bwrap/pasta tests"
)
@unittest.skipUnless(shutil.which("bwrap"), "bwrap not installed")
class SandboxE2ETest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="sandbox-e2e-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.home = root / "home"
        self.home.mkdir()
        # A real installation already has ~/.config/opencode/service.json; bwrap
        # needs it as a mountpoint because CONFIG_DIR is bound read-only.
        config_dir = self.home / ".config/opencode"
        config_dir.mkdir(parents=True)
        (config_dir / "service.json").write_text(
            json.dumps({"password": "e2e"}), encoding="utf-8"
        )
        self.project = root / "project"
        self.project.mkdir()
        self.bin = root / "stub-bin"
        self.bin.mkdir()
        stub = self.bin / "opencode"
        stub.write_text(E2E_STUB, encoding="utf-8")
        stub.chmod(0o755)

    def run_sandbox(
        self, *args: str, mode: str = "offline", extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "HOME": str(self.home),
            "PATH": f"{self.bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "OPENCODE_SANDBOX_NETWORK_MODE": mode,
        }
        env.update(extra_env or {})
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=str(self.project),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )

    @staticmethod
    def output(result: subprocess.CompletedProcess[str]) -> str:
        return f"rc={result.returncode}\nstdout={result.stdout}\nstderr={result.stderr}"

    def test_e2e_offline_has_no_network(self) -> None:
        result = self.run_sandbox("connect", "1.1.1.1", "443")
        self.assertIn("BLOCKED", result.stdout, self.output(result))

    def test_e2e_project_writable_home_ephemeral(self) -> None:
        result = self.run_sandbox("probe-writes")
        self.assertEqual(result.stdout.count("WROTE"), 2, self.output(result))
        self.assertTrue(
            (self.project / "project-marker").is_file(), self.output(result)
        )
        self.assertFalse((self.home / "home-marker").exists(), self.output(result))

    def test_e2e_readonly_path_is_readable_and_not_writable(self) -> None:
        data = Path(self.tmp.name) / "readonly-data"
        data.mkdir()
        mounted = data / "mounted.txt"
        mounted.write_text("readonly-content", encoding="utf-8")
        extra_env = {"OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS": str(data)}
        result = self.run_sandbox(
            "read-file", str(mounted), extra_env=extra_env
        )
        self.assertIn("READABLE", result.stdout, self.output(result))
        result = self.run_sandbox("write-file", str(mounted), extra_env=extra_env)
        self.assertIn("FAILED", result.stdout, self.output(result))
        self.assertEqual(mounted.read_text(encoding="utf-8"), "readonly-content")
        # A new file in the read-only directory is refused too.
        result = self.run_sandbox(
            "write-file", str(data / "new.txt"), extra_env=extra_env
        )
        self.assertIn("FAILED", result.stdout, self.output(result))
        self.assertFalse((data / "new.txt").exists())

    def test_e2e_missing_readonly_path_ignored_starts_sandbox(self) -> None:
        missing = Path(self.tmp.name) / "missing-readonly"
        result = self.run_sandbox(
            "env",
            extra_env={
                "OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS": str(missing),
                "OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS_IGNORE_MISSING": "1",
            },
        )
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("warning:", result.stderr)
        self.assertIn(str(missing), result.stderr)

    def test_e2e_project_config_is_read_only(self) -> None:
        config = self.project / "opencode-sandbox.yaml"
        config.write_text("network:\n  tunnel_idle: 60\n", encoding="utf-8")
        result = self.run_sandbox("write-file", str(config))
        self.assertIn("FAILED", result.stdout, self.output(result))
        self.assertEqual(
            config.read_text(encoding="utf-8"), "network:\n  tunnel_idle: 60\n"
        )

    def test_e2e_absent_project_config_cannot_be_created(self) -> None:
        config = self.project / "opencode-sandbox.yaml"
        self.assertFalse(config.exists())
        result = self.run_sandbox("write-file", str(config))
        self.assertIn("FAILED", result.stdout, self.output(result))
        self.assertFalse(config.exists(), self.output(result))

    def test_e2e_host_etc_is_not_visible(self) -> None:
        result = self.run_sandbox("read-file", "/etc/passwd")
        self.assertIn("UNREADABLE", result.stdout, self.output(result))

    def test_e2e_exit_code_is_propagated(self) -> None:
        result = self.run_sandbox("exit", "42")
        self.assertEqual(result.returncode, 42, self.output(result))

    def test_e2e_signal_death_maps_to_128_plus_n(self) -> None:
        result = self.run_sandbox("kill-self", str(int(signal.SIGTERM)))
        self.assertEqual(
            result.returncode, 128 + int(signal.SIGTERM), self.output(result)
        )

    def test_e2e_argv_is_passed_through(self) -> None:
        result = self.run_sandbox("env", "alpha", "beta")
        self.assertIn("ARGV=env alpha beta", result.stdout, self.output(result))

    def test_e2e_host_env_is_not_leaked(self) -> None:
        """H1: --clearenv keeps unrelated host variables out of the sandbox."""
        result = self.run_sandbox("env", extra_env={"SANDBOX_E2E_SECRET": "leaked"})
        self.assertIn("SECRET=<unset>", result.stdout, self.output(result))

    def test_e2e_fresh_config_without_service_json(self) -> None:
        """bwrap needs the ro-bound service.json mountpoint to exist."""
        (self.home / ".config/opencode/service.json").unlink()
        result = self.run_sandbox("env")
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertFalse((self.home / ".config/opencode/service.json").exists())

    def test_e2e_capabilities_are_empty(self) -> None:
        result = self.run_sandbox("caps")
        self.assertIn("CAPEFF=", result.stdout, self.output(result))
        value = int(result.stdout.split("CAPEFF=", 1)[1].strip(), 16)
        self.assertEqual(value, 0, self.output(result))

    def test_e2e_seccomp_blocks_syscalls(self) -> None:
        result = self.run_sandbox("seccomp")
        self.assertEqual(result.returncode, 0, self.output(result))
        # personality would succeed (>= 0) without the filter, so EPERM is the
        # load-bearing assertion. io_uring_setup returning ENOSYS is only
        # informational: kernels built without io_uring do so anyway.
        self.assertIn("PERSONALITY=-1:1", result.stdout, self.output(result))
        self.assertIn("IO_URING=", result.stdout, self.output(result))

    def test_e2e_ipc_namespace_is_isolated(self) -> None:
        host_ipc = os.readlink("/proc/self/ns/ipc")
        result = self.run_sandbox("ns-inode", "ipc")
        self.assertIn("IPC_NS=", result.stdout, self.output(result))
        sandbox_ipc = result.stdout.split("IPC_NS=", 1)[1].strip()
        self.assertNotEqual(sandbox_ipc, host_ipc, self.output(result))

    @unittest.skipUnless(shutil.which("pasta"), "pasta not installed")
    def test_e2e_proxy_mode_project_dir_is_writable(self) -> None:
        result = self.run_sandbox("probe-writes", mode="proxy")
        self.assertEqual(result.stdout.count("WROTE"), 2, self.output(result))
        self.assertTrue(
            (self.project / "project-marker").is_file(), self.output(result)
        )

    @unittest.skipUnless(shutil.which("pasta"), "pasta not installed")
    def test_e2e_proxy_mode_capabilities_are_empty(self) -> None:
        result = self.run_sandbox("caps", mode="proxy")
        self.assertIn("CAPEFF=", result.stdout, self.output(result))
        value = int(result.stdout.split("CAPEFF=", 1)[1].strip(), 16)
        self.assertEqual(value, 0, self.output(result))

    @unittest.skipUnless(shutil.which("pasta"), "pasta not installed")
    def test_e2e_proxy_mode_sets_proxy_env(self) -> None:
        result = self.run_sandbox("env", mode="proxy")
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn(
            "HTTPS_PROXY=http://127.0.0.1:", result.stdout, self.output(result)
        )
        self.assertIn(
            "NO_PROXY=127.0.0.1,localhost,::1", result.stdout, self.output(result)
        )

    @unittest.skipUnless(shutil.which("pasta"), "pasta not installed")
    def test_e2e_proxy_mode_denies_host_outside_allowlist(self) -> None:
        result = self.run_sandbox(
            "proxy-fetch",
            "https://example.org/",
            mode="proxy",
            extra_env={"OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS": "example.com"},
        )
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("403", result.stdout, self.output(result))

    @unittest.skipUnless(shutil.which("pasta"), "pasta not installed")
    def test_e2e_proxy_mode_blocks_direct_connections(self) -> None:
        result = self.run_sandbox(
            "connect",
            "1.1.1.1",
            "443",
            mode="proxy",
            extra_env={"OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS": "example.com"},
        )
        self.assertIn("BLOCKED", result.stdout, self.output(result))

    # --- slirp4netns fallback backend -------------------------------------
    # slirp4netns NATs the sandbox onto the host, so unlike pasta (splice-only)
    # it does not by itself block direct egress; these tests cover the proxy
    # allowlist, which still applies to proxied requests.
    SLIRP = {"OPENCODE_SANDBOX_NETWORK_BACKEND": "slirp4netns"}

    @unittest.skipUnless(shutil.which("slirp4netns"), "slirp4netns not installed")
    def test_e2e_slirp_proxy_mode_sets_proxy_env(self) -> None:
        result = self.run_sandbox("env", mode="proxy", extra_env=self.SLIRP)
        self.assertEqual(result.returncode, 0, self.output(result))
        # slirp4netns exposes the host loopback as 10.0.2.2.
        self.assertIn(
            "HTTPS_PROXY=http://10.0.2.2:", result.stdout, self.output(result)
        )
        self.assertIn(
            "NO_PROXY=127.0.0.1,localhost,::1", result.stdout, self.output(result)
        )

    @unittest.skipUnless(shutil.which("slirp4netns"), "slirp4netns not installed")
    def test_e2e_slirp_proxy_mode_project_dir_is_writable(self) -> None:
        result = self.run_sandbox("probe-writes", mode="proxy", extra_env=self.SLIRP)
        self.assertEqual(result.stdout.count("WROTE"), 2, self.output(result))
        self.assertTrue(
            (self.project / "project-marker").is_file(), self.output(result)
        )

    @unittest.skipUnless(shutil.which("slirp4netns"), "slirp4netns not installed")
    def test_e2e_slirp_proxy_mode_capabilities_are_empty(self) -> None:
        result = self.run_sandbox("caps", mode="proxy", extra_env=self.SLIRP)
        self.assertIn("CAPEFF=", result.stdout, self.output(result))
        value = int(result.stdout.split("CAPEFF=", 1)[1].strip(), 16)
        self.assertEqual(value, 0, self.output(result))

    @unittest.skipUnless(shutil.which("slirp4netns"), "slirp4netns not installed")
    @unittest.skipUnless(
        shutil.which("nft") and shutil.which("nsenter"), "nft/nsenter not installed"
    )
    def test_e2e_slirp_egress_filter_blocks_host_loopback(self) -> None:
        # A host loopback listener outside the proxy port must be unreachable.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            result = self.run_sandbox(
                "connect", "10.0.2.2", str(port), mode="proxy", extra_env=self.SLIRP
            )
        self.assertIn("BLOCKED", result.stdout, self.output(result))

    @unittest.skipUnless(shutil.which("slirp4netns"), "slirp4netns not installed")
    def test_e2e_slirp_proxy_mode_denies_host_outside_allowlist(self) -> None:
        result = self.run_sandbox(
            "proxy-fetch",
            "https://example.org/",
            mode="proxy",
            extra_env={**self.SLIRP, "OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS": "example.com"},
        )
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("403", result.stdout, self.output(result))


if __name__ == "__main__":
    unittest.main()
