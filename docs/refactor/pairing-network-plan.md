# Pairing and network backend refactor plan

## Goals

1. Replace `pairing.remote` / `pairing.lan` with a single `pairing.mode`.
2. Add `pairing.lan_addr` with IP/domain/`private` resolution.
3. Remove host-side pairing-link and QR handling; pairing is done inside the
   sandbox via `/terminal` + `opencode pair ...`.
4. Remove the `auto` network backend value; make `pasta` the default and
   `slirp4netns` explicit opt-in.
5. Do not add or maintain legacy parameter aliases/migration for the changed
   pairing settings.

## Configuration contract

### Pairing

```yaml
pairing:
  mode: off            # off | remote | lan
  lan_addr: 127.0.0.1  # IP literal | private | DNS hostname
  lan_cors: []
```

Environment variables:

- `OPENCODE_SANDBOX_PAIRING_MODE` — `off` (default), `remote`, `lan`
- `OPENCODE_SANDBOX_PAIRING_LAN_ADDR` — default `127.0.0.1`
- `OPENCODE_SANDBOX_PAIRING_LAN_CORS` — unchanged

Semantics:

- `pairing.mode: off` is the default; a plain run creates no identity store,
  takes no lock, starts no LAN relay and exposes no inbound listener.
- `pairing.mode: remote` replaces `pairing.remote: true`: writable config copy,
  OpenTunnel allowlist hosts, stable route label, tunnel identity persistence.
- `pairing.mode: lan` replaces `pairing.lan: <value>`: host LAN relay, CORS,
  persistent password/endpoint. Requires `network.mode: proxy` and `pasta`.
- LAN port comes only from `OPENCODE_SANDBOX_NETWORK_PORT` / `network.port` /
  auto-claim; the old `pairing.lan` `:port` syntax is removed.
- `pairing.lan_addr` resolution (only when `pairing.mode: lan`):
  - an IP address is used directly;
  - `private` reuses `discover_lan_ip()` (replaces `lan: auto`);
  - any other value is treated as a DNS hostname and resolved to an IPv4
    address;
  - resolution failure prints a `warning:` on stderr and exits non-zero
    before starting proxy/relay/sandbox;
  - the resolved address must still pass the bindability probe.
- Old pairing env vars (`OPENCODE_SANDBOX_PAIRING_REMOTE`,
  `OPENCODE_SANDBOX_PAIRING_LAN`) are not handled or remapped. Remove stale
  pairing entries from `LEGACY_ENV_RENAMES`; do not add new ones.
- Old YAML keys (`pairing.remote`, `pairing.lan`) are rejected by the existing
  unknown-key validation; no migration messages.

### Network backend

```yaml
network:
  mode: proxy                 # proxy | offline | host
  backend: pasta              # pasta | slirp4netns
```

- Remove `auto` from `NET_BACKENDS`.
- `OPENCODE_SANDBOX_NETWORK_BACKEND` defaults to `pasta`.
- Missing `pasta` fails closed with a message pointing to explicit
  `OPENCODE_SANDBOX_NETWORK_BACKEND=slirp4netns`.
- `slirp4netns` is never selected implicitly and keeps its existing feasible
  warning / optional nftables egress filter.

## Implementation steps

### 1. `opencode-sandbox`

Config and constants:
- Update `CONFIG_GROUPS`: `pairing: ("mode", "lan_addr", "lan_cors")`.
- Update `CONFIG_KEY_ENV` for `pairing.mode` and `pairing.lan_addr`.
- Update `_config_file_value`: `pairing.mode` / `pairing.lan_addr` are strings;
  remove `pairing.remote` boolean conversion.
- Add `PAIRING_MODES = ("off", "remote", "lan")`.
- Add `DEFAULT_PAIRING_MODE = "off"` and `DEFAULT_LAN_ADDR = "127.0.0.1"`.
- Remove `REMOTE_PAIR_TRUTHY`; change `NET_BACKENDS` to
  `("pasta", "slirp4netns")`.

Pairing parsing/resolution:
- Add `selected_pairing_mode()` with exact validation and error naming
  `OPENCODE_SANDBOX_PAIRING_MODE`.
- Remove `LanSpec`, `parse_lan_spec`, `_parse_port`, `remote_pair_enabled`.
- Add `resolve_lan_address(value: str) -> str`:
  - `private` → `discover_lan_ip()`, die with warning if unavailable;
  - IP literal via `ipaddress` → validate bindability;
  - hostname → `socket.getaddrinfo(...)` IPv4 result, die with warning on
    resolution failure or no IPv4 address;
  - validate bindability with a temporary socket.
- Keep `discover_lan_ip`, `interface_addresses`, `lan_pairing_addresses`,
  `print_lan_pairing`; update error text to the new setting name.
- Update `select_net_backend()` to default to `"pasta"` and validate against
  `NET_BACKENDS`; keep the missing-pasta suggestion for slirp4netns opt-in.

Remove host-side pairing links/QR:
- Delete `PairingHelper`, `build_pairing_links`,
  `build_pairing_qr_payload`, `public_server_urls`.
- Delete the QR encoder block (`QR_*`, `_qr_*`, `qr_matrix`,
  `render_qr_text`).
- Delete `PAIR_DIR_NAME`, `PAIR_HTTP_TIMEOUT`, `PAIR_POLL_INTERVAL`,
  `PAIR_REMOTE_POLL_INTERVAL`, `PAIR_MAX_RESPONSE_BYTES`,
  `PAIR_CODE_PATTERN`.
- Move QR test constants/functions out with the removed code.
- Remove now-unused imports (`base64`, `http.client` if unused).

`main()`:
- Read `pairing_mode = selected_pairing_mode()`;
  `remote_pair = pairing_mode == "remote"`;
  `lan_enabled = pairing_mode == "lan"`;
  `identity_active = pairing_mode != "off" and identity_scope != "off"`.
- Parse `lan_cors` only when `pairing.mode: lan`.
- Resolve `lan_addr` only when `pairing.mode: lan`.
- Update remote warning to name `OPENCODE_SANDBOX_PAIRING_MODE=remote`.
- Remove `pair_command`, `pair_available`, `pair_state_path`, `pair_qr_path`,
  pair-directory creation/cleanup, and "Pairing link/QR file" output.
- Remove auto-pairing warnings tied to pasta/slirp.
- Remote proxy mode no longer allocates a pasta publish port or passes
  `publish_port`; publish only for LAN relay.
- Remove `PairingHelper` creation/start/stop.
- Remove LAN `:port` conflict handling; use the normal port policy.
- Keep `pair` in `RESERVED_KEYS` to avoid exposing any stale legacy state
  directory.
- Keep remote route/OpenTunnel persistence, identity locks, password
  persistence, LAN relay, and per-run service config behavior otherwise intact.

### 2. Documentation

`README.md`:
- Remove `PairingHelper` and pair state from architecture diagram/ASCII.
- Replace remote/LAN instructions with `pairing.mode` and
  `pairing.lan_addr` examples.
- Document pairing workflow:
  - inside the sandboxed opencode TUI invoke `/terminal`;
  - remote: run `opencode pair --remote`;
  - LAN: run `opencode pair --url http://<lan_addr>:<port>`.
- Remove all auto pairing link/QR/pair-state documentation and security claims.
- Update network backend docs: `pasta` default, `slirp4netns` opt-in, no `auto`
  value.
- Update security model: remove host-loopback publish/pair-file bullets; note
  LAN plain HTTP/Basic auth and `lan_addr` behavior.

`opencode-sandbox-sample.yaml`:
- Pairing section with `mode`, `lan_addr`, `lan_cors` and updated comments.
- `network.backend: pasta`; values `pasta | slirp4netns`.

Module docstring:
- Update env/config documentation, pairing workflow, and network backend
  contract.
- Remove pairing link, QR, auto-pairing and `auto` backend descriptions.

`AGENTS.md`:
- Update architecture map: remove `PairingHelper`/QR description, document
  pairing mode/lan_addr resolution and LAN relay/pasta publish usage.
- Update persistent identity wording (`pairing.mode` remote/lan).

`docs/features/persistent-connections.md`:
- Update config names, mode gating, LAN address resolution, network backend
  defaults, and remove auto-pairing/link/QR sections or mark them superseded.

### 3. Tests (`tests/test_opencode_sandbox.py`)

- Replace `RemotePairTest` boolean tests with pairing mode parsing tests:
  default `off`, valid modes, invalid mode rejected.
- Replace `LanSpecTest` with `lan_addr` tests:
  default, IP literal, `private`, mocked DNS resolution, mocked resolution
  failure warning/fail-fast, bind failure.
- Remove legacy pairing env/YAML tests; ensure old YAML keys fail as unknown.
- Delete `PairingHelperTest`, QR rendering/payload tests, pairing link helper
  tests, and public URL helper tests.
- Update all integration runs to use `OPENCODE_SANDBOX_PAIRING_MODE`.
- Update LAN run tests to configure port through `network.port` /
  `OPENCODE_SANDBOX_NETWORK_PORT` and address through
  `OPENCODE_SANDBOX_PAIRING_LAN_ADDR`; assert no pair directory/files and no
  pairing link/QR output.
- Update remote proxy test: no pasta loopback publish, no pairing files/output.
- Keep `LanRelayTest`.
- Update backend tests:
  - default unset backend selects `pasta`;
  - missing pasta fails closed and suggests slirp4netns;
  - explicit `pasta` / `slirp4netns` behavior;
  - `auto` rejected as invalid.
- Update YAML/sample coverage tests for new keys.
- Run `.venv/bin/python -m unittest discover -s tests` (or system Python if no
  venv) and keep suite green.

## Verification checklist

- No references to `pairing.remote`, `pairing.lan` (as a key),
  `OPENCODE_SANDBOX_PAIRING_REMOTE`, `OPENCODE_SANDBOX_PAIRING_LAN`,
  `PairingHelper`, QR generation, or pairing state files remain in code/docs.
- `network.backend: auto` and `OPENCODE_SANDBOX_NETWORK_BACKEND=auto` are
  rejected; unset backend uses pasta.
- `pairing.mode: off` plain run behaves as before with no identity store,
  lock, relay, or port write-back.
- `pairing.mode: lan` with default `lan_addr: 127.0.0.1` binds relay on
  loopback; `private`, IP, and DNS names resolve/publish as specified.
- DNS failure exits before spawning proxy/relay/sandbox and prints a warning.
- `pytest`/unittest passes and E2E suite remains opt-in unchanged.
