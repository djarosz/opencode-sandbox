"""Small process, fd and file/permission helper tests for ../opencode-sandbox."""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

from _support import sandbox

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
