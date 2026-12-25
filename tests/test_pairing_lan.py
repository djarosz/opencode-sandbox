"""Pairing config, LAN relay and LAN run wiring tests for ../opencode-sandbox."""

from __future__ import annotations

import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

from _support import (
    PASTA_STUB,
    SCRIPT,
    make_cert_chain,
    make_openssl_cert,
    openssl_path,
    sandbox,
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
