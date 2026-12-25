"""bwrap argv assembly and main() mode wiring tests for ../opencode-sandbox."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

from _support import (
    BWRAP_STUB,
    PASTA_STUB,
    SCRIPT,
    env_pairs,
    sandbox,
)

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
