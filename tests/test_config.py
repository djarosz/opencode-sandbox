"""Config/YAML/env passing, readonly paths and TTY config tests for ../opencode-sandbox."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

from _support import SCRIPT, env_pairs, sandbox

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
