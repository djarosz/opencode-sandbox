# Simultaneous remote and LAN pairing (`pairing.mode: both`)

Status: **proposed** (implementation plan; not implemented)
Audience: coding agents implementing the change and reviewers checking exposure,
TLS, identity persistence and config behaviour.
Scope: `opencode-sandbox` (the single-file launcher), YAML config, tests,
README, sample config, module docstring and agent codemap.

---

## 1. Summary

`pairing.mode` currently selects one exposure surface at a time:

- `off` (default) — no inbound listener or tunnel;
- `remote` — the sandbox server is exposed through OpenTunnel;
- `lan` — the sandbox server is exposed on the LAN through the host-side
  `LanRelay`.

Add a fourth value, `both`, that enables the remote and LAN surfaces in the
same run. It is a combination of the two existing modes, not a new network
path.

The requested setting was written as `paring.tls.mode=both`; this plan treats
that as a typo for `pairing.mode: both`. `pairing.tls.mode` remains
`off | generate | on` and continues to control TLS termination only for the
LAN relay. Remote traffic is always carried by OpenTunnel.

```yaml
pairing:
  mode: both
  tls:
    mode: off
```

Out of scope:

- a new `pairing.tls.mode` value;
- TLS termination inside opencode itself;
- changes to the outbound proxy allowlist model;
- host-side pairing links, QR codes or pairing state files;
- multiple simultaneous runs sharing one persistent identity.

---

## 2. Required behaviour

With `pairing.mode: both`:

1. The run requires `network.mode: proxy` and the `pasta` backend, for the same
   reasons as `pairing.mode: lan`. `offline`, `host` and `slirp4netns` are
   rejected before startup.
2. The proxy allowlist is extended with `REMOTE_PAIR_ALLOW_HOSTS`, as in
   `remote`.
3. The sandbox gets a writable per-run copy of `CONFIG_DIR` and a
   `service.json` containing:
   - the sandbox-only password;
   - the sandbox port;
   - `remote.route` (stable route label) and `remoteAccepted`;
   - the parsed `pairing.lan_cors` list, when non-empty.
4. The OpenTunnel identity and stable route label are prepared, persisted and
   bound into the sandbox exactly as for `remote`.
5. The pasta-published sandbox port and the host `LanRelay` are started exactly
   as for `lan`, including optional `pairing.tls` termination.
6. The LAN advertisement/hint is printed as for `lan`; the startup warning
   describes both exposed surfaces.
7. One persistent identity scope is used for both surfaces: one lock, one state
   file, one password, one port, one OpenTunnel route and one TLS directory
   selection (`project` or `shared`).
8. Cleanup and post-run extraction are unchanged in shape: stop the LAN relay
   and proxy, remove the per-run config copy, extract any accepted remote
   route from the copy and release the identity lock last.

`remote` and `lan` remain unchanged and mutually exclusive with each other.
`off` remains default-deny and creates no identity store, lock, relay or
listener.

---

## 3. Config surface and validation

### 3.1 Setting

No new YAML key or environment variable is added. The existing
`pairing.mode` / `OPENCODE_SANDBOX_PAIRING_MODE` enum gains one value:

| YAML key | Env var | Values / default |
| --- | --- | --- |
| `pairing.mode` | `OPENCODE_SANDBOX_PAIRING_MODE` | `off` (default), `remote`, `lan`, `both` |

`pairing.tls.mode`, `pairing.tls.host`, `pairing.tls.cert`,
`pairing.tls.key`, `pairing.lan_addr`, `pairing.lan_cors` and
`project.identity` keep their existing names and defaults.

### 3.2 Validation rules

- Unknown `pairing.mode` values fail with the usual clear error listing
  `off|remote|lan|both`.
- `both` requires `network.mode: proxy`; otherwise die before proxy, relay and
  sandbox start.
- `both` requires the `pasta` network backend, same as `lan`.
- `pairing.lan_addr` is resolved and bindability-probed for `both`; resolution
  failure exits non-zero before startup.
- `pairing.lan_cors` is parsed and validated for `both`.
- `pairing.tls.*` is active for the LAN listener in `both`, with the same
  validation, fail-closed behaviour and generated-certificate lifecycle as
  `pairing.mode: lan`.
- `project.identity: off` is allowed and warns about disabled persistence; the
  run still uses an ephemeral password/route and starts both surfaces.
- `project.identity: shared` keeps its existing single-active-run lock
  semantics for the shared identity.
- Existing `pairing.mode: remote` and `pairing.mode: lan` error messages and
  behaviour stay compatible. Where the LAN requirements error text names the
  mode, include `both` (or use the selected mode name).

---

## 4. Runtime wiring and invariants

### 4.1 Mode derivation

In `main()`, derive the two independent capabilities from the selected mode:

```python
remote_pair = pairing_mode in ("remote", "both")
lan_enabled = pairing_mode in ("lan", "both")
```

Every existing `pairing_mode == "remote"` check that controls remote behaviour
must use `remote_pair`; every existing `pairing_mode == "lan"` check that
controls LAN behaviour must use `lan_enabled`. `identity_active` remains
`pairing_mode != "off" and identity_scope != "off"`.

### 4.2 Startup sequence

The existing ordering is preserved:

1. Parse config/env and select pairing/TLS modes.
2. Extend proxy allowlist when `remote_pair` and `network.mode == proxy`.
3. Resolve/validate LAN requirements when `lan_enabled`.
4. Parse CORS and resolve `pairing.lan_addr` when `lan_enabled`.
5. Print the exposure warning when `remote_pair`, covering both surfaces when
   `pairing_mode == both`.
6. Select the network backend and reject non-pasta when `lan_enabled`.
7. Prepare the identity store/lock when `identity_active`; prepare/recreate
   `opentunnel/` when `remote_pair`; load or generate the password and stable
   remote route when `remote_pair`.
8. Prepare LAN TLS when `lan_enabled`.
9. Apply port policy, config port claim, backend checks and sandbox binds.
10. Start the proxy; start `LanRelay` when `lan_enabled`.
11. Run the sandbox; in `finally`, extract persisted remote identity when
    `remote_pair`, warn on missing tunnel identity when `remote_pair`, stop the
    relay/proxy and clean up as today.

### 4.3 Per-run service config

`prepare_writable_config_dir()` already accepts `cors`, writes `remote`,
`remoteAccepted` and `cors` fields, and is used by the writable config copy.
`setup_remote_pair_config()` currently does not accept or forward `cors`.

Required change:

- add `cors: Sequence[str] | None = None` to `setup_remote_pair_config()`;
- forward it to `prepare_writable_config_dir()`;
- pass `cors=lan_cors if lan_enabled else None` from `main()`.

Thus `pairing.mode: both` writes one `service.json` containing both remote and
LAN settings. The non-writable-config path (`lan` and `off`) continues to use
`write_sandbox_service_config()` directly.

### 4.4 LAN and remote interaction

- The remote tunnel and LAN relay both point at the same sandbox server and
  port.
- The sandbox password is the single persisted password for both surfaces.
- `remote.route`/`remoteAccepted` and `cors` coexist in the same service
  config.
- The writable config-copy bind required by remote pairing remains active in
  `both`; it does not replace the LAN relay path or its TLS context.
- `extract_remote_identity()` and the missing-tunnel warning remain gated on
  `remote_pair`.
- Host-side LAN TLS setup and `LanRelay` remain gated on `lan_enabled`.

---

## 5. State layout and persistence

No new directories are introduced.

For `project.identity: project` (default), `pairing.mode: both` uses:

```text
~/.local/state/opencode-sandbox/
  project/<project.key>/
    state/       # sandbox state, per-run service config, per-run config-<pid>
    identity/    # persistent password, remote route, remoteAccepted, opentunnel/
    tls/         # generated LAN TLS cert/key (mode=generate only)
    proxy/       # proxy, LAN relay, pasta logs and pid file
```

For `project.identity: shared`:

```text
~/.local/state/opencode-sandbox/
  shared/
    identity/    # shared persistent password, remote route, remoteAccepted, opentunnel/
    tls/         # shared generated LAN TLS cert/key
```

Notes:

- The identity lock remains one lock per selected scope and covers both
  surfaces for the whole run.
- The persistent port claim (`network.port`) uses the same logic; because
  `lan_enabled` is true, failure to record the port is fatal as in LAN mode.
- `project.identity: off` disables persistence lock/store while `both` still
  runs with an ephemeral password/route; generated TLS still uses the project
  TLS path per existing scope rules.
- The host-only TLS directory remains a sibling of the state bind and is never
  mounted into the sandbox.
- Old state layouts remain ignored and untouched.

---

## 6. Security and trust implications

- `pairing.mode: both` deliberately exposes the sandbox server through two
  independent surfaces at once:
  - the internet-reachable OpenTunnel tunnel (subject to OpenTunnel consent);
  - the host LAN listener on `pairing.lan_addr` (default `127.0.0.1`; use an
    explicit LAN address/`private`/`0.0.0.0` to expose it to other hosts).
- Both surfaces are protected only by the sandbox-only opencode password.
  LAN traffic is plain HTTP unless `pairing.tls` is enabled; remote traffic
  uses OpenTunnel's transport.
- Remote pairing extends the outbound proxy allowlist with
  `REMOTE_PAIR_ALLOW_HOSTS`; LAN ingress does not widen egress beyond that
  allowlist.
- The sandbox still receives a writable copy of the config tree because of the
  remote half of `both`; the host config is not modified by the sandbox.
- Generated TLS keys/certs and OpenTunnel identities remain host-only and
  private (`0700` dirs / `0600` files); only `opentunnel/` is bound into the
  sandbox.
- Startup warning must make the dual exposure explicit and retain the warning
  when `project.identity: off` disables persistence.

---

## 7. Implementation map

### `opencode-sandbox`

- Constants/validation:
  - extend `PAIRING_MODES` with `"both"`;
  - update `selected_pairing_mode()` docstring.
- `main()`:
  - derive `remote_pair`/`lan_enabled` with membership checks;
  - update LAN requirement checks/errors for `both`;
  - update remote/LAN startup warning text for `both`;
  - pass `cors` through the writable config-copy path;
  - verify all current `remote_pair`/`lan_enabled` gates cover `both` as
    described in §4.
- Config/remote machinery:
  - add `cors` parameter to `setup_remote_pair_config()` and forward it to
    `prepare_writable_config_dir()`.
- LAN/TLS helpers:
  - update comments/docstrings that say TLS is only active for
    `pairing.mode=lan` to mention `lan` and `both`;
  - no functional change to `prepare_lan_tls()`, `LanRelay` or certificate
    generation expected beyond gate/doc updates.
- Module docstring:
  - update `OPENCODE_SANDBOX_PAIRING_MODE` (`off|remote|lan|both`);
  - describe `both` and its proxy/pasta requirement;
  - describe pairing inside the TUI with both `opencode pair --remote` and
    `opencode pair --url ...`;
  - update state/security notes where they refer only to remote or LAN.

### `opencode-sandbox-sample.yaml`

- Update the `pairing.mode` comment/values to include `both` and explain that
  it combines the remote and LAN surfaces and requires `network.mode: proxy`
  and the pasta backend.
- Update TLS comments to say it applies to the LAN relay in `lan` and `both`.
- Keep all keys unchanged; the sample-key coverage test remains pinned.

### `README.md`

- Update the pairing feature overview, configuration section and security
  model:
  - mode list `off|remote|lan|both`;
  - dual exposure and shared identity/password;
  - proxy/pasta requirement for `both`;
  - `pairing.tls` applies to LAN in `lan` and `both`.
- Keep the env-var contract/defaults synchronized with the module docstring.

### `AGENTS.md`

- Update architecture notes that describe pairing modes as mutually exclusive
  and TLS/LAN as `pairing.mode=lan` only.

### Existing feature docs

- Cross-reference this plan where `docs/features/pairing-tls.md` and
  `docs/features/persistent-connections.md` state that remote/LAN modes are
  mutually exclusive or that TLS is active only for `pairing.mode=lan`.
- Avoid rewriting historical implementation notes except where they would
  otherwise contradict the new mode.

---

## 8. Testing plan

Add/adjust tests in `tests/test_opencode_sandbox.py`:

- Mode/config parsing:
  - `selected_pairing_mode()` accepts `both`;
  - invalid values still fail and list `both` in expected values;
  - YAML `pairing.mode: both` and env `OPENCODE_SANDBOX_PAIRING_MODE=both`
    parse and apply with existing precedence;
  - sample config remains valid and key coverage unchanged.
- Validation:
  - `both` rejected with `network.mode: offline` and `host`;
  - `both` rejected with `slirp4netns`;
  - `both` resolves/validates `pairing.lan_addr` and `pairing.lan_cors`;
  - `pairing.tls` validation/failure paths apply in `both` as in `lan`;
  - exact stderr assertions updated for generalized mode error/warning text.
- Behaviour (unit/mocked and black-box as appropriate):
  - allowlist contains `REMOTE_PAIR_ALLOW_HOSTS` in `both` (proxy only);
  - writable config copy is created and its `service.json` contains password,
    port, `remote.route`, `remoteAccepted` and `cors`;
  - proxy, pasta publish and `LanRelay` start; `LanRelay` receives the TLS
    context when `pairing.tls` is enabled;
  - identity store/lock/state, stable route label, opentunnel bind and port
    claim behave as in `remote` + `lan`;
  - startup warning mentions both surfaces;
  - cleanup stops relay/proxy, removes per-run config copy, extracts remote
    identity and releases the identity lock;
  - `project.identity: off` runs both surfaces without persistence and warns.
- Regression:
  - `off` still creates nothing and starts no listener/tunnel;
  - `remote` still does not start `LanRelay` or write CORS;
  - `lan` still does not extend the allowlist, write remote config, prepare
    OpenTunnel state or extract remote identity.

Run the full unit suite and, where supported by the existing E2E harness, add an
E2E case for `both` startup/cleanup. Use the repo-local `.venv` if present and
keep temporary artifacts under `tmp/`.

---

## 9. Documentation synchronization checklist

1. Implement changes without changing config key names.
2. Update module docstring, `README.md`, `opencode-sandbox-sample.yaml` and
   `AGENTS.md`.
3. Add cross-references from existing pairing/TLS feature docs.
4. Add/update tests as in §8; do not leave mode list or error-message
   expectations stale.
5. Do not commit or push; leave changes in the working tree.
