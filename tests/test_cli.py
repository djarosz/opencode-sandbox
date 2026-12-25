"""Black-box CLI behaviour tests for ../opencode-sandbox."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from _support import BWRAP_STUB, SCRIPT, sandbox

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
