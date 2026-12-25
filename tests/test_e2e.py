"""Opt-in end-to-end runs through real bwrap/pasta with a stub opencode."""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from _support import E2E_ENABLED, SCRIPT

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
