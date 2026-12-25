"""Project key, identity store, remote routes and persistent run tests for ../opencode-sandbox."""

from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

from _support import SCRIPT, deeply_nested_json, sandbox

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
