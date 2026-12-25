"""SandboxProxy, tunnel caps, network backends and slirp/pasta helper tests for ../opencode-sandbox."""

from __future__ import annotations

import asyncio
import io
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

from _support import exchange, sandbox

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
