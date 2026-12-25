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
- `docs/` — feature/refactor specs. Do NOT read anything under `docs/` unless the user explicitly asks for it (this includes `docs/features/*` and any other files there).
- `opencode-sandbox` — the whole launcher (~4700 lines, executable, extensions-less module).
- `opencode-sandbox-sample.yaml` — full example config; keep in sync when supported parameters change (pinned by a test).
- `tests/` — test modules split by domain (`_support.py` is the shared
  harness: sandbox loader, helpers, cross-module stubs; it holds no tests).
  `unittest` only; add cases to the domain module for the feature (see the
  class-to-module mapping in `docs/features/test-suite-split.md`).
- `requirements-dev.txt` — pip-installable tools used by the OpenCode reviewer agents (`ruff`, `mypy`, `bandit`, `pip-audit`, `semgrep`); install into `.venv`.
- `README.md` — landing page: overview, usage, env table, security model.
- `LICENSE` — MIT (Copyright (c) 2026 Dawid Jarosz).
No CI, Makefile, or packaging files. Keep it that way unless asked; keep `README.md`, the module docstring, and this file in sync.

## Tests
Commands (fast unit run, `-k` subset, opt-in `OPENCODE_SANDBOX_E2E=1`) are in
`README.md` → Testing. Baseline: 434 tests, 25 E2E skipped (26 when run as root), ~32s. Keep green.
If a repo-local `.venv/` exists (see `README.md` → Testing), use it as the Python environment (`.venv/bin/python`, or activate it) instead of the system `python3`.

## Architecture map (by region, line refs drift; re-grep names)
- Constants / env schema: top block (`DEFAULT_ALLOW_HOSTS`, `BLOCKED_NETWORKS`, `ENV_PASSTHROUGH`, `RESERVED_ENV`, `KEY_PATTERN`, `SENSITIVE_ENV_PATTERN`); env is parsed in `main()`.
- Seccomp: `BpfAssembler`, `build_seccomp_filter`, `open_seccomp_filter` — hand-built BPF filter written to a fd passed to `bwrap --seccomp`; also denies `ioctl(TIOCSTI)` (guards the `runtime.tty` key). `--new-session` is gated on `OPENCODE_SANDBOX_RUNTIME_TTY` (`isolated` default, `shared` omits it).
- Allowlist matching: `split_patterns`, `matches_host`, `is_public_ip` (blocks `BLOCKED_NETWORKS` even on allowlisted hosts).
- Extra read-only paths (`runtime.readonly_paths`, user config/env only): `selected_readonly_paths_ignore_missing`, `split_readonly_paths`, `resolve_readonly_paths`, `managed_sandbox_destinations`; validated in `main()` before network/identity setup and appended as same-path `--ro-bind` args to `extra_binds` shallowest-first.
- `SandboxProxy` — asyncio HTTPS/`CONNECT` proxy on host loopback, single unauthenticated listener, allowlist + concurrent tunnel cap (`max_tunnels()` from `OPENCODE_SANDBOX_NETWORK_MAX_TUNNELS`/`network.max_tunnels`, default `MAX_TUNNELS=64`, 0 disables) + `TUNNEL_IDLE_TIMEOUT` (0 disables). Runs in a daemon thread; `start()`/`stop()`.
- Pairing: `selected_pairing_mode` (`off|remote|lan|both`), `selected_tls_mode` (`off|generate|on`); pairing itself is performed inside the sandboxed opencode TUI via `/terminal` (`opencode pair --remote` or `opencode pair --url http(s)://<lan_address>:<port>`). `both` enables the remote and LAN surfaces in one run (one shared identity/password/port/TLS selection) and requires `proxy` mode with the `pasta` backend. No host-side pairing links, QR codes or pairing state files exist.
- Network backends: `select_net_backend` (default `pasta`; `slirp4netns` explicit opt-in; no `auto`), `build_pasta_command`, `build_slirp_command`, `run_bwrap_proxy`, `_start_pasta`, `_start_slirp`, plus slirp nft egress filter (`build_slirp_egress_rules`, `install_slirp_egress_filter`). Pasta `-t 127.0.0.1/<publish>:<sandbox>` (`--host-lo-to-ns-lo`) is used for the LAN relay only.
- Config/remote-pair machinery: `prepare_writable_config_dir`, `setup_remote_pair_config`, `copy_config_tree`, `write_sandbox_service_config`, `write_sdk_shim`; YAML config: `parse_sandbox_yaml`, `read_sandbox_config_file`, `load_sandbox_config`, `load_sandbox_config_parts`, `apply_sandbox_config` (grouped under `CONFIG_GROUPS`/`CONFIG_KEY_ENV`: network/pairing/pairing.tls/project/runtime, flat `group.leaf` keys map 1:1 to `OPENCODE_SANDBOX_<GROUP>_<LEAF>`; nested `pairing.tls` is the only deeper mapping (`CONFIG_NESTED_GROUPS`); both files accept all keys; the project file is bound read-only into the sandbox).
- Persistent identity (default-deny: only when `pairing.mode` is `remote`, `lan`, or `both`): `selected_identity_scope`, `identity_dir_path`, `acquire_identity_lock`, `load_identity_state`/`write_identity_state`, `reset_identity`, `derive_tunnel_hostname`, `valid_route_label`/`new_remote_route_label` (stable `remote.route` label), `extract_remote_identity`, `claim_config_port`. Store is `<instance>/identity/` (`project/<key>/identity/` or `shared/identity/`); only `opentunnel/` is bound into the sandbox.
- LAN surface (`pairing.mode=lan` or `both`): `parse_lan_cors`, `discover_lan_ip`/`resolve_lan_addresses` (non-empty list of IPv4 literals, `private`, or DNS hostnames -> all resolved bind IPv4s; bindability probe), `LanRelay` (all host LAN bind addresses on the same port -> pasta-published `127.0.0.1:<publish>`, optional `ssl_context` TLS termination, all-or-nothing startup), `print_lan_pairing`; `build_pasta_command` adds `-t 127.0.0.1/<publish>:<sandbox_port>` + `--host-lo-to-ns-lo` for the LAN relay, keeping `--splice-only`.
- LAN TLS (only with `pairing.mode=lan` or `both`): `valid_tls_host`, `tls_dir_path` (`project/<key>/tls/` for project/off, `shared/tls/` for shared), `resolve_tls_path`, `lan_advertised_hosts`/`lan_tls_primary_host`/`lan_tls_san_hosts`, `require_openssl`, `select_or_generate_tls_pair` (EC P-384, CN/SAN, `-days 365`, UTC `YYYYMMDD` filenames, primary-identity naming, reuse/regenerate/cleanup of generated pairs, atomic temp+rename), `build_tls_context`, `prepare_lan_tls`. The generated TLS dir is a sibling of the `state/` bind, so it never enters the sandbox (no tmpfs mask). `LanRelay` passes the SSL context to `asyncio.start_server` (loop debug mode + exception handler log TLS handshake failures without crashing).
- State layout: one directory per sandbox instance under `SANDBOX_ROOT` — `project/<project.key>/{state,identity,tls,proxy}` and `shared/{identity,tls}` (`PROJECT_DIR_NAME`/`SHARED_DIR_NAME`, `*_SUBDIR` names; see `docs/features/state-layout.md`). Only `project/<key>/state` is bound to `STATE_DIR`. Reserved keys are exactly `project` and `shared`. Old layouts (`SANDBOX_ROOT/<key>`, `SANDBOX_ROOT/projects/<key>`, `SANDBOX_ROOT/identity/`, `SANDBOX_ROOT/{tls,proxy,pair}`) are ignored and left untouched; sweeps/binds operate under `project/<key>/state` and `project/<key>/proxy`.
- Process/status helpers: `run_bwrap`, `wait_bwrap_supervised`, `read_status_line`, `terminate_process`, `log_tail`.
- Cleanup: `sweep_stale_files`, `sweep_stale_dirs`, `rotate_proxy_log`, `pid_is_alive`, `trailing_pid`. Proxy-side file names are key- and PID-free (the directory already scopes them), append-only, and rotated by size at startup: `proxy/sandbox-proxy.log`, `proxy/lan-relay.log`, `proxy/pasta.log`, `proxy/slirp.log`; `proxy/pasta.pid` is overwritten per run (pasta readiness signal, content compared against the spawned PID). Per-run state files keep their PID suffix (`state/service-config-<pid>.json`, `state/config-<pid>`, `state/.net-sync-<pid>-<ns>`).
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
2. Add/adjust a `unittest` case in the matching domain module under `tests/`
   (see `docs/features/test-suite-split.md` §4; pin intentional behaviour; use
   `expectedFailure` only for tracked defects).
3. Run the tests (see `README.md` → Testing); optionally the E2E suite for sandbox/runtime paths.
4. If you add/rename an env var or supported config parameter, update the
   module docstring env/config list, `README.md` → Configuration, and
   `opencode-sandbox-sample.yaml` (test-pinned key coverage).
