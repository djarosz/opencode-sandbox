"""Host/IP/authority matching and BPF/seccomp filter tests for ../opencode-sandbox."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from _support import SCRIPT, run_seccomp_filter, sandbox, seccomp_instructions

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
