"""LAN TLS and LAN address/CORS validation tests for ../opencode-sandbox."""

from __future__ import annotations

import datetime
import io
import os
import socket
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

from _support import (
    make_cert_chain,
    make_openssl_cert,
    openssl_path,
    run_openssl,
    sandbox,
)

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
