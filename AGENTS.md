# AGENTS.md

## Overview
This file is the agent codemap for working on `opencode-sandbox`. The user-facing
description, requirements, usage, the full env-var contract (names + defaults),
and the security model live in `README.md` — read it there instead of duplicating
here. Invariants when editing: the `opencode-sandbox` script is the whole product,
stdlib-only Python 3.10+, single file, no build step or packaging.

## Git
Never run `git commit` or `git push`. The user owns all committing and pushing;
leave the changes in the working tree.

## Layout
- `opencode-sandbox` — the whole launcher (~3850 lines, executable, extensions-less module).
- `opencode-sandbox-sample.yaml` — full example config; keep in sync when supported parameters change (pinned by a test).
- `tests/test_opencode_sandbox.py` — the only test file (`unittest`).
- `requirements-dev.txt` — pip-installable tools used by the OpenCode reviewer agents (`ruff`, `mypy`, `bandit`, `pip-audit`, `semgrep`); install into `.venv`.
- `README.md` — landing page: overview, usage, env table, security model.
- `LICENSE` — MIT (Copyright (c) 2026 Dawid Jarosz).
No CI, Makefile, or packaging files. Keep it that way unless asked; keep `README.md`, the module docstring, and this file in sync.

## Tests
Commands (fast unit run, `-k` subset, opt-in `OPENCODE_SANDBOX_E2E=1`) are in
`README.md` → Testing. Baseline: 324 tests, 23 E2E skipped (24 when run as root), ~24s. Keep green.
If a repo-local `.venv/` exists (see `README.md` → Testing), use it as the Python environment (`.venv/bin/python`, or activate it) instead of the system `python3`.

## Architecture map (by region, line refs drift; re-grep names)
- Constants / env schema: top block (`DEFAULT_ALLOW_HOSTS`, `BLOCKED_NETWORKS`, `ENV_PASSTHROUGH`, `RESERVED_ENV`, `KEY_PATTERN`, `SENSITIVE_ENV_PATTERN`); env is parsed in `main()`.
- Seccomp: `BpfAssembler`, `build_seccomp_filter`, `open_seccomp_filter` — hand-built BPF filter written to a fd passed to `bwrap --seccomp`; also denies `ioctl(TIOCSTI)` (guards the `runtime.tty` key). `--new-session` is gated on `OPENCODE_SANDBOX_RUNTIME_TTY` (`isolated` default, `shared` omits it).
- Allowlist matching: `split_patterns`, `matches_host`, `is_public_ip` (blocks `BLOCKED_NETWORKS` even on allowlisted hosts).
- `SandboxProxy` — asyncio HTTPS/`CONNECT` proxy on host loopback, single unauthenticated listener, allowlist + `MAX_TUNNELS` + `TUNNEL_IDLE_TIMEOUT` (0 disables). Runs in a daemon thread; `start()`/`stop()`.
- `PairingHelper` — host-side daemon thread that polls the loopback-published opencode server (`GET /api/info`, `POST /api/pair` with the sandbox password), prints one one-time link, and writes it to `SANDBOX_ROOT/pair/<key>.json` plus a Unicode half-block QR code (`qr_matrix`/`render_qr_text`, stdlib-only byte-mode ECC-M encoder) to `pair/<key>-qr.txt`; `public_server_urls` filters remote tunnel URLs.
- Network backends: `select_net_backend`, `build_pasta_command`, `build_slirp_command`, `run_bwrap_proxy`, `_start_pasta`, `_start_slirp`, plus slirp nft egress filter (`build_slirp_egress_rules`, `install_slirp_egress_filter`). Pasta `-t 127.0.0.1/<publish>:<sandbox>` (`--host-lo-to-ns-lo`) is used for LAN and `pairing.remote` auto-pairing.
- Config/remote-pair machinery: `prepare_writable_config_dir`, `setup_remote_pair_config`, `copy_config_tree`, `write_sandbox_service_config`, `write_sdk_shim`; YAML config: `parse_sandbox_yaml`, `read_sandbox_config_file`, `load_sandbox_config`, `load_sandbox_config_parts`, `apply_sandbox_config` (grouped one level under `CONFIG_GROUPS`/`CONFIG_KEY_ENV`: network/pairing/project/runtime, flat `group.leaf` keys map 1:1 to `OPENCODE_SANDBOX_<GROUP>_<LEAF>`; both files accept all keys; the project file is bound read-only into the sandbox).
- Persistent identity (default-deny: only when `pairing.remote` or `pairing.lan` is enabled): `selected_identity_scope`, `identity_dir_path`, `acquire_identity_lock`, `load_identity_state`/`write_identity_state`, `reset_identity`, `derive_tunnel_hostname`, `valid_route_label`/`new_remote_route_label` (stable `remote.route` label), `extract_remote_identity`, `claim_config_port`. Store is `SANDBOX_ROOT/identity/` with a `project-<key>/` or `shared/` child; only `opentunnel/` is bound into the sandbox.
- LAN surface: `parse_lan_spec`, `parse_lan_cors`, `discover_lan_ip`/`resolve_lan_address`, `LanRelay` (host LAN address -> pasta-published `127.0.0.1:<publish>`), `print_lan_pairing`; `build_pasta_command` adds `-t 127.0.0.1/<publish>:<sandbox_port>` + `--host-lo-to-ns-lo` for LAN and `pairing.remote` auto-pairing, keeping `--splice-only`.
- Process/status helpers: `run_bwrap`, `wait_bwrap_supervised`, `read_status_line`, `terminate_process`, `log_tail`.
- Cleanup: `sweep_stale_files`, `sweep_stale_dirs`, `rotate_proxy_log`, `pid_is_alive`, `trailing_pid`.
- `main()` — assembles the bwrap argv (binds, clearenv, net args, seccomp, status fd), starts the proxy (and LAN relay), dispatches to `run_bwrap` (offline/host) or `run_bwrap_proxy` (proxy). Everything host-side lives in `finally`; the identity lock is released last.

## Conventions & gotchas
- Security-critical code: fail closed, never silently weaken isolation. Update the module docstring when behaviour or trust assumptions change.
- Failures use `die(...)` → `sys.exit` with a message on stderr; tests assert on exit codes and stderr text.
- `bwrap` argv order and mount setup matter; comments explain why (e.g. mountpoint creation for read-only `service.json`, `--unshare-user`+uid 0 so the net helper gets `CAP_SYS_ADMIN` for `setns`).
- Per-run files are PID-suffixed (`service-config-<pid>.json`, `config-<pid>`, `.net-sync-*`) so concurrent launches for one project don't clash; stale sweeps clean SIGKILL debris.
- Files written by the launcher use `O_NOFOLLOW` and mode `0o600`/`0o700` (`write_file_nofollow`, `write_private_text`).
- Tests load the script as a module via `SourceFileLoader` (never run `main()`), plus black-box runs with a temp `HOME`.
- Temporary and scratch files (test artifacts included) belong under the repo-local `tmp/` directory, which is gitignored; keep `tmp/` in `.gitignore` and never scatter temp files elsewhere in the repo.

## Change checklist
1. Edit `opencode-sandbox`; keep it stdlib-only and a single file.
2. Add/adjust a `unittest` case in `tests/test_opencode_sandbox.py` (pin intentional behaviour; use `expectedFailure` only for tracked defects).
3. Run the tests (see `README.md` → Testing); optionally the E2E suite for sandbox/runtime paths.
4. If you add/rename an env var or supported config parameter, update the
   module docstring env/config list, `README.md` → Configuration, and
   `opencode-sandbox-sample.yaml` (test-pinned key coverage).
