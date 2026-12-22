# Persistent remote and LAN connections

Status: **implemented** (unit/behavioural coverage in `tests/`; the real-network
runtime gates in §18 remain environment-dependent)
Audience: coding agents maintaining the feature, and reviewers checking
security and behaviour.
Scope: `opencode-sandbox` (the single-file launcher), its YAML config, tests,
README and sample config.

---

## 1. Summary

`opencode-sandbox` currently creates a new server identity on every run: a new
random password, a new random port, and (for `remote_pair`) a temporary
writable config copy and a temporary OpenTunnel identity. A client that paired
with run N can never reconnect to run N+1.

This feature makes the following survive across runs:

- the sandbox-only server **password**;
- the **OpenTunnel identity** (key, certificate, hostname, route) when
  `remote_pair` is enabled;
- the **LAN endpoint** (address/port/password) when LAN access is enabled;
- the **desired port** from the config file, with an explicit write-back on
  first claim.

Two identity scopes are supported and selected by config:

- `project` (**default**): one identity per project sandbox key.
- `shared`: one identity shared by all projects; only one run at a time.

Remote pairing and LAN access are **mutually exclusive surfaces**. Both keep
using the existing outbound allowlisted proxy.

The design is **C1**: a new server process per run, but the same identity,
credential, route and endpoint, so clients reconnect automatically. It does
not keep a server alive across runs.

### 1.1 Default posture: no connections

This feature is **default-deny**. A plain run has exactly the same exposure as
today: the sandbox has no inbound listener, no remote tunnel, and only reaches
the allowlisted outbound proxy. The launcher MUST NOT, unless the user
explicitly enables a surface:

- start the LAN relay or bind any host LAN port;
- add the OpenTunnel allowlist hosts, start the tunnel, or create a tunnel
  identity;
- create the identity store, acquire the identity lock, claim/write a `port`
  into YAML, or persist a password.

A surface is enabled only by one of:

- `OPENCODE_SANDBOX_PAIRING_REMOTE=1` (remote), or
- `OPENCODE_SANDBOX_PAIRING_LAN=<value>` (LAN),

set in the process environment, the user config
`~/.config/opencode-sandbox/opencode-sandbox.yaml`, or the project file
`./opencode-sandbox.yaml` (which is bound read-only into the sandbox).

`identity: project` is the default **scope**, not an enablement. Without a
surface it is inert. `identity: shared` likewise. `identity: off` is an
explicit opt-out of persistence even when a surface is enabled (with a
reconnection warning).

No `0.0.0.0` bind is implicit: `lan` must explicitly be `0.0.0.0` (or an
explicit LAN IP); `lan: auto` binds only the discovered private IPv4.

---

## 2. Current behaviour and why it breaks persistence

Four independent pieces are ephemeral today:

| Piece | Current location | Current behaviour | Why reconnection fails |
| --- | --- | --- | --- |
| Server password | `CONFIG_DIR/service.json` (`~/.config/opencode/service.json`) | `write_sandbox_service_config()` generates `secrets.token_hex(32)` every run | Clients' saved credential is invalid next run |
| Remote route / consent | same `service.json`: `remote.route`, `remoteAccepted` | `remote_pair` uses a per-run writable copy `config-<pid>` removed in `finally` | OpenTunnel hostname/route and consent are recreated every run |
| Tunnel identity | `$XDG_DATA_HOME/opentunnel/<profile>/` → default `~/.local/share/opentunnel/default/` | `--tmpfs HOME` leaves it on ephemeral tmpfs; it is never bound | New key/cert/hostname every run; the old tunnel URL is dead |
| Advertised endpoint | `service.json` `port` (and LAN has no ingress) | `pick_port()` picks 42000–49999; only `password` + `port` are written | Pairing URL/port changes every run |

Relevant current functions (names are stable; line numbers drift):

- `write_sandbox_service_config()`
- `prepare_writable_config_dir()`
- `setup_remote_pair_config()`
- `pick_port()`
- `main()`
- `build_pasta_command()` / `_start_pasta()` / `run_bwrap_proxy()`
- `SandboxProxy`

---

## 3. Goals and non-goals

### Goals

1. A client paired in run N reconnects in run N+1 without re-pairing:
   - remote: same OpenTunnel hostname/route/password;
   - LAN: same address/port/password.
2. Identity scope selectable by env or user YAML: `project` (default) or
   `shared`.
3. LAN access on an explicit address or `auto`, using the host loopback
   publish and a host-side relay, **without weakening** the proxy-only egress
   model.
4. Explicit, reviewable file formats and paths; no hidden state.
5. Fail closed on ambiguity, lock contention, unsafe files, or unsupported
   network modes.

### Non-goals

- Keeping a server/tunnel alive while no sandbox run is active (C2/C3).
- Exposing the host opencode server; all identity remains sandbox-only.
- Per-client accounts, revocation lists, TLS termination, or peer allowlists.
- IPv6 LAN access; pasta is invoked with `-4`.
- Changing the existing proxy allowlist model or the seccomp filter.

---

## 4. Terminology

- **identity**: the persisted state that makes a client reconnect: password,
  OpenTunnel key/cert/route, and the desired port/endpoint.
- **scope**: `project-<key>` or `shared`.
- **surface**: the exposure mode: `remote` (`remote_pair`) or `lan`.
- **desired port**: the port stored in config, as opposed to the port used for
  one run.
- **per-run service file**: the `service.json` written for the current run and
  overlaid on `CONFIG_DIR/service.json`.
- **identity store**: launcher-owned directory
  `SANDBOX_ROOT/identity/<scope>/`.

---

## 5. Verified platform facts

These were verified against the installed `opencode` 2.6.7 binary and a real
`bwrap` + `pasta` stack. They are requirements, not assumptions. Runtime gates
that still need verification are listed in §18.

### 5.1 Pasta host-loopback publish

Using the launcher's exact PID mode:

```
bwrap --unshare-net --unshare-user --uid 0 --gid 0 --unshare-pid
      --json-status-fd <fd>   → child-pid
pasta --foreground --splice-only -4
      -T <proxy>:127.0.0.1/<proxy>
      -t 127.0.0.1/<publish>:<lan_port>
      --host-lo-to-ns-lo <child-pid>
```

- Host `127.0.0.1:<publish>` reaches the sandbox server on
  `127.0.0.1:<lan_port>`. **Works**, including a server bound only to
  `127.0.0.1`.
- `-T` (namespace → host loopback) and `-t` (host loopback → namespace)
  coexist in one pasta invocation. The sandbox can reach the host proxy and
  the host can reach the LAN publish port.
- `--splice-only` refuses non-loopback publish destinations (`-t <lan-ip>/...`
  is reset). Direct LAN publish is not an option unless `--splice-only` is
  dropped, which would weaken egress isolation. **Do not drop it.**
- The splice-only netns contains only `lo`; it has no LAN address. Therefore
  `opencode pair` inside the sandbox cannot advertise a LAN URL. LAN pairing
  **must** use `opencode pair --url http://<host-lan-ip>:<port>`.
- A host relay on `0.0.0.0:<lan_port>` can forward to
  `127.0.0.1:<publish>` while the sandbox server binds
  `127.0.0.1:<lan_port>` in its own netns. Same port number, different
  namespaces; verified from several host IPs and repeated connections.
- Startup race: the relay can accept before the sandbox server binds. The
  relay must retry the upstream briefly (or close and let the client retry).
- A test server that closes without reading its request causes a TCP RST; this
  is a stub artifact, not a pasta defect. The real server reads the request.

### 5.2 `--tmpfs HOME` and the tunnel identity bind

- `--tmpfs $HOME` followed by
  `--bind <identity>/opentunnel $HOME/.local/share/opentunnel` works; `bwrap`
  creates the `.local/share` parents.
- Writes inside the sandbox persist in the host source directory and are owned
  by the host user (uid 0 in the rootless userns maps to the host uid).
- The source directory must exist and be `0700`. The tunnel client creates
  `0700` dirs and `0600` files itself.

### 5.3 `opencode` service config

Verified with a throwaway `HOME` and the real background service:

| Field | Behaviour |
| --- | --- |
| `port` | **Honoured.** Listener and state URL use exactly this port. |
| `password` | **Honoured exactly.** State password equals the config password (64 hex). |
| `cors` | **Must be a JSON array** (`["http://origin"]`). A string is a fatal `ServiceConfig.InvalidError`. The array produces `access-control-allow-origin`. |
| `hostname` | Not needed. The server binds `127.0.0.1` by default. |
| `remote` / `remoteAccepted` | Schema confirmed; runtime tunnel behaviour is a gate (§18). |
| `env` | Schema confirmed; runtime proxy inheritance is a gate (§18). |
| Host header | LAN and arbitrary Host headers are accepted (`200`). |
| `GET /` | `200` web UI. |
| `GET /api` | `401` without auth; Basic auth with the configured password passes. |
| No `port` | `service start` **hangs** in a fresh HOME. Always write a port. |
| Busy port | `service start` **hangs** (no error, no fallback) when the bind is in the same namespace. The launcher must ensure the port is free for the binding namespace. |
| Stale state after SIGKILL | Restart works even if `state/service.json` has a dead pid/different URL. No unlink required. |
| Clean `service stop` | Removes `state/service.json`. |

### 5.4 `opencode pair`

- `--remote` and `--url` are mutually exclusive
  (`Error: --remote cannot be combined with --url`).
- `--url` accepts an HTTP(S) URL or a host; a LAN URL is valid.
- opencode builds the public URL as `https://<remote.route>.<tunnel.hostname>`
  and validates `remote.route` as a single DNS label (no dots). The launcher
  therefore persists a stable route label (16 hex chars) separately from the
  tunnel hostname in `opentunnel/*/tunnel.json`.
- `server.info().urls` advertises that public URL once the tunnel connects;
  `opencode pair --remote` waits for it.
- `remote !== undefined` already implies consent in the pair code.
- The launcher auto-pairs host-side by calling `GET /api/info` then
  `POST /api/pair` (Basic auth `opencode:<sandbox password>`) against the
  loopback-published sandbox server and printing/writing
  `<url>/auth/connect/<code>` (single-use, expires in ~5 minutes).

### 5.5 OpenTunnel identity storage

From the `opencode` 2.6.7 binary:

- Root: `$XDG_DATA_HOME/opentunnel/<profile>/`, default
  `~/.local/share/opentunnel/default/`.
- Files: `tunnel.json`, `token`, `private-key.pem`, `certificate.pem`,
  `chain.pem`, and `pending.json` while issuance is incomplete.
- `tunnel.json` contains `id`, `hostname`, `certificateExpiry`.
- `pending.json` contains `id`, `hostname`, `csr`.
- Identity dir mode `0700`; files `0600`.
- The profile defaults to `default`.

### 5.6 YAML config writer/parser

- Appending a top-level `port: N` to an existing user or project YAML
  (comments, block lists, flow lists) parses correctly.
- `port` is allowed in the project file; every other key is too (the project
  file is bound read-only into the sandbox, so the workload cannot change it).
- A duplicate `port` key is a fatal parser error. The claim helper must parse
  and check for an existing `port` **before** appending.
- `port: auto` is **not** a supported value; absence of `port` means auto.

### 5.7 Lock inheritance

A `flock` file descriptor held by the launcher is **not** inherited by
`subprocess.Popen` children. The sandbox cannot keep the identity lock after
the launcher exits. Do not add the lock fd to `pass_fds`.

### 5.8 `auto` LAN address discovery

- Default-route IPv4 is the right first choice; in the test environment it was
  the Wi-Fi address, not docker/virbr.
- `lo` may carry a private IPv4 (e.g. `192.168.168.168/32`). Exclude interface
  `lo` by name, not only `127.0.0.0/8`.
- Private candidates on docker/virbr must lose to the default-route address.
- If no private non-`lo` IPv4 exists, fail closed.

---

## 6. Configuration contract

### 6.1 New keys

| Env | YAML | Values | Default |
| --- | --- | --- | --- |
| `OPENCODE_SANDBOX_PROJECT_IDENTITY` | `identity` | `project`, `shared`, `off` | `project` |
| `OPENCODE_SANDBOX_PAIRING_LAN` | `lan` | `off`, `auto`, `auto:<port>`, `<ipv4>`, `<ipv4>:<port>`, `0.0.0.0[:<port>]` | `off` |
| `OPENCODE_SANDBOX_PAIRING_LAN_CORS` | `lan_cors` | list of origins, or space/comma-separated string | empty |
| `OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET` | — | `1` | unset |

Add all three env-mapped keys to `CONFIG_KEY_ENV`. There is no project-key
restriction (`PROJECT_CONFIG_KEYS` is removed): the project file accepts every
key, including these. `identity_reset` is env-only and is not a YAML key (a
YAML occurrence is an unknown-key error).

Both surfaces default to off. `identity` is a **scope selector**, not an
enablement: it has no effect unless `remote_pair` or `lan` is explicitly
enabled. The project-local file can enable either surface; it is bound
read-only into the sandbox and must not move the shared endpoint (rule 8).

### 6.2 Validation rules (all fatal)

0. Neither `remote_pair` nor `lan` is enabled: do not create the identity
   store, acquire the identity lock, start a relay, start a tunnel, claim a
   port, or write YAML. This is the default posture (§1.1).
1. Unknown `identity` value.
2. `lan` is set (not `off`) and `remote_pair` is truthy: **choose one surface**.
3. `lan` is set and `net` is not `proxy`.
4. `lan` is set and the selected backend is not `pasta` (including forced
   `slirp4netns`; `auto` resolves to `pasta` or dies earlier).
5. `lan` has an unsupported address (hostname, IPv6, `localhost`, unbindable
   IPv4). `0.0.0.0` is allowed.
6. `lan` includes a port and it conflicts with `OPENCODE_SANDBOX_NETWORK_PORT` or a
   `port` in the applicable config file (different value).
7. `lan: auto` and no private non-`lo` IPv4 can be found.
8. `identity=shared` and a **project** file sets `port`: ignore that value
   with a warning. A project file must never move the shared endpoint; the
   shared port comes from the user file or environment.
9. Identity state is corrupt: bad JSON, wrong types, bad password shape, bad
   route shape, or symlinked path. Fail with a reset hint; do not silently
   regenerate.
10. `identity=off` is allowed with `remote_pair`/`lan`, but warn that clients
    cannot reconnect (no persistence).

### 6.3 Precedence and project restrictions

Existing precedence is unchanged:

```
real env var > ./opencode-sandbox.yaml > ~/.config/opencode-sandbox/opencode-sandbox.yaml > built-in
```

Every key is project-settable. The project file is bound read-only into the
sandbox (an empty read-only placeholder is mounted when it is absent), so the
sandboxed workload cannot weaken a later run. The write-back of `port` into the
applicable config file (§9.2) is the only launcher write into a config file and
happens host-side before the sandbox starts.

### 6.4 Examples

```yaml
# ~/.config/opencode-sandbox/opencode-sandbox.yaml
identity: shared
lan: auto
lan_cors:
  - http://192.168.1.50:3000
  - https://phone.example
```

```sh
# Per-project identity, explicit LAN endpoint
OPENCODE_SANDBOX_PROJECT_IDENTITY=project \
OPENCODE_SANDBOX_PAIRING_LAN=192.168.1.10:42000 \
opencode-sandbox run "..."

# Remote persistence, reset first
OPENCODE_SANDBOX_PAIRING_REMOTE=1 \
OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET=1 \
opencode-sandbox pair --remote
```

---

## 7. State model

### 7.1 Paths

```
~/.local/state/opencode-sandbox/                 # 0700 (SANDBOX_ROOT)
├── <project_key>/                               # existing per-project state
│   ├── config-<pid>/                            # remote_pair writable copy (ephemeral)
│   ├── service-config-<pid>.json                # per-run service file (non-pair)
│   └── .net-sync-*
├── proxy/
│   ├── <project_key>.log
│   └── <project_key>.lan.log
└── identity/                                    # 0700; never bound into the sandbox
    ├── project-<project_key>/
    │   ├── .lock                                # 0600
    │   ├── service.json                         # 0600, launcher-owned
    │   └── opentunnel/                          # 0700, bind -> $HOME/.local/share/opentunnel
    └── shared/
        ├── .lock
        ├── service.json
        └── opentunnel/
```

- `identity/` is deliberately **outside** `STATE_DIR` and all sandbox-writable
  binds.
- Only `opentunnel/` is exposed to the sandbox, bound over
  `$HOME/.local/share/opentunnel`.
- The per-run service file remains where it is today (`config-<pid>/service.json`
  in `remote_pair` mode, `service-config-<pid>.json` otherwise).
- Do not sweep `identity/`. Existing sweeps only look inside `<project_key>/`.

### 7.2 Persisted `service.json` format

Launcher-owned, written atomically, mode `0600`:

```json
{
  "password": "<64 lowercase hex>",
  "remote": { "route": "abc123def4567890" },
  "remoteAccepted": true
}
```

- `password` is always present after the first identity start.
- `remote` and `remoteAccepted` are present only for remote identities.
- **Do not store** `port`, `hostname`, `cors`, or `env` here. The port comes
  from config; `cors` comes from `lan_cors`; the server binds loopback.
- `remote.route` is a stable route label (no dots); the OpenTunnel identity's
  `hostname` is read separately from `opentunnel/*/tunnel.json`. Legacy
  full-hostname route values are replaced with a fresh label at startup.

### 7.3 Ownership, modes, safe I/O

- Identity dir `0700`; `service.json` and `.lock` `0600`; `opentunnel/` `0700`.
- Read and write `service.json` with `O_NOFOLLOW`; use temp file +
  `os.replace` for atomic replacement.
- Read `opentunnel/*/tunnel.json` / `pending.json` with `O_NOFOLLOW` at every
  path component. The sandbox can create symlinks inside the bind source; a
  host-side read must never follow them.
- Validate route/hostname against a hostname pattern (length ≤ 253, labels
  `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`).
- The project YAML file is sandbox-writable; the write-back must refuse
  symlinks and use `O_NOFOLLOW` as well.

---

## 8. Identity scopes and locking

### 8.1 Scope selection

- `identity=project` → `identity/project-<project_key>/`.
- `identity=shared` → `identity/shared/`.
- `identity=off` → no identity dir, no lock, no persistence; current random
  per-run behaviour. Warn when `remote_pair`/`lan` is enabled.

The effective `project_key` is `project_key_from_env()`; a custom
`OPENCODE_SANDBOX_PROJECT_KEY` therefore gets an independent project identity.

### 8.2 Locking

- Acquire `flock(LOCK_EX | LOCK_NB)` on `identity/<scope>/.lock` before
  touching the identity or claiming a port.
- Fail fast on contention. Suggested message:

  ```
  another opencode-sandbox run holds the <project|shared> identity lock;
  wait for it to exit, use OPENCODE_SANDBOX_PROJECT_KEY=<other> for an independent
  identity, or set OPENCODE_SANDBOX_PROJECT_IDENTITY=off for a non-persistent session
  ```

- Keep the fd open for the whole run; close in `finally` after persisting the
  extracted remote state.
- Do not pass the lock fd to `bwrap`/`pasta` (`pass_fds` only carries the
  status/seccomp fds).
- `identity_reset` must remove `service.json` and `opentunnel/` but **keep
  `.lock`** while held. Unlinking the lock inode would let a second run lock a
  new inode and run concurrently.

### 8.3 Shared scope

- One global lock: all projects using `identity=shared` are mutually
  exclusive.
- One password, one tunnel hostname/route, one LAN endpoint.
- The project file must not move the shared port; ignore its `port` with a
  warning.

---

## 9. Port policy

### 9.1 Resolution order

```
OPENCODE_SANDBOX_NETWORK_PORT (env)
  > explicit port inside `lan`
  > port: in the applicable YAML
  > auto-claim
```

- If `lan` carries a port and `OPENCODE_SANDBOX_NETWORK_PORT`/`port` carries a
  different value → fatal.
- If `lan` carries a port, it is both the in-sandbox server port and the host
  relay port. The publish port is separate.
- If `lan` has no port, use the normal port resolution; on auto-claim write
  `port:` (not a port inside `lan`).
- `port: auto` is not supported. Absence means auto.

### 9.2 First-claim write-back

Write-back target (confirmed):

| Scope | Target file |
| --- | --- |
| `project` | `./opencode-sandbox.yaml` (project file) |
| `shared` | `~/.config/opencode-sandbox/opencode-sandbox.yaml` (user file) |

Rules:

- Claim only when identity is active, no env port, no `lan` port, and the
  target file has no `port`.
- Read the target with `O_NOFOLLOW`; parse it; if `"port"` is present, do
  nothing. A duplicate key is fatal at parse time.
- Append only, preserving existing text/comments:

  ```yaml
  # Added by opencode-sandbox: persistent sandbox port.
  # Remove or change this value to claim a different port.
  port: 42000
  ```

- Use a temp file in the same directory, `fsync`, `os.replace`; preserve the
  existing mode; new project file `0644`, user file `0600`; user config dir
  `0700`.
- If the project file is read-only or a symlink:
  - LAN: fatal (the endpoint cannot be made stable).
  - Remote-only: warn and continue (the public tunnel hostname is stable; the
    local port may vary).
- `OPENCODE_SANDBOX_NETWORK_PORT` or an existing `port` never rewrites the file.
- A re-pick (§9.3) never rewrites the file. The desired port can be reclaimed
  on a later run. To make a re-pick persistent, the user edits the value or
  removes the line to claim a new one.

### 9.3 Busy-port behaviour (namespace-aware)

The server runs **inside the sandbox netns** and binds `127.0.0.1:<port>`.
A host listener on the same port is irrelevant in `proxy` mode remote-only.

| Case | Binding namespace | Check | Action |
| --- | --- | --- | --- |
| LAN | host `lan_addr:lan_port` (relay) | `bind(lan_addr, lan_port)` | busy → **fatal**; the advertised endpoint must not change |
| `proxy` remote-only | netns `127.0.0.1:port` | must differ from the proxy/publish ports | keep the desired port; move the **proxy** port |
| `host` remote-only (legacy) | host `127.0.0.1:port` | `bind(127.0.0.1, port)` | busy → re-pick for this run, warn, do not write YAML |

Additional invariants:

- `sandbox_port` / `lan_port` ≠ `proxy_port`.
- `publish_port` ≠ `lan_port` and ≠ `proxy_port`.
- `publish_port` is per-run; it is not persisted.
- For LAN, the relay bind is authoritative. There is a small race between the
  check and relay start; let `LanRelay.start()` fail fatally if the bind fails.
- Review note: this narrows the literal “re-pick on busy port” rule for
  `proxy` remote-only. Re-picking there would unnecessarily change the
  stable port, because the host port is not a resource the sandbox uses.

### 9.4 `identity=off`

- No claim or YAML write; explicit port or `pick_port()`.
- No identity lock.
- Warn if a persistent surface is enabled.

---

## 10. Per-run `service.json`

### 10.1 Shape

Always:

```json
{
  "password": "<64 lowercase hex>",
  "port": 42000
}
```

Remote mode additionally:

```json
{
  "remote": { "route": "abc123def4567890" },
  "remoteAccepted": true
}
```

LAN mode additionally:

```json
{
  "cors": ["http://192.168.1.50:3000"]
}
```

Never write `remote`/`remoteAccepted` in LAN mode, even if the identity has
them (prevents the tunnel from starting). Never write `cors` in remote mode
unless a future LAN/remote combination is explicitly designed.

### 10.2 Password

- Generate once with `secrets.token_hex(32)` when the identity has no
  password.
- Persist it launcher-side. Never read or reuse the host opencode password.
- The sandbox writes the same password into state; that is expected and
  verified.
- On exit, **never** accept a sandbox-written password for future runs.

### 10.3 Extraction on exit

After the sandboxed process exits and before deleting the per-run config copy:

- Read the per-run `service.json`.
- In remote mode only, extract `remote` and `remoteAccepted`.
  - `remote` must be an object with a string `route` that is a valid route
    label (one DNS label, no dots).
  - If a launcher-owned route label was injected, the extracted route must
    equal it; otherwise ignore the extracted value and keep the persisted
    route (§11.2).
- Do **not** extract `password`, `port`, `hostname`, `cors`, or `env`.
- Merge with the launcher-owned state atomically. On read/parse failure, keep
  the previous state; do not clobber it.
- If the launcher is SIGKILLed, the tunnel key/cert already persisted live in
  `opentunnel/`; the route may be recovered from `tunnel.json` next run.

---

## 11. Remote persistence

### 11.1 Start

- `remote_pair` must be truthy; extend the allowlist with
  `REMOTE_PAIR_ALLOW_HOSTS` as today.
- Bind `identity/<scope>/opentunnel` over `$HOME/.local/share/opentunnel`
  (writable).
- Build the per-run `service.json` with the persisted password and port, plus
  the identity-derived `remote` route.
- Keep the existing writable per-run config copy.

### 11.2 Route derivation (route label is launcher-owned)

opencode treats `remote.route` as a route label under the OpenTunnel hostname
(`https://<route>.<hostname>`), not as the full hostname. The label and the
tunnel identity have separate lifecycles:

1. On start, read the persisted `remote.route` from the identity state.
2. If it is a valid route label, reuse it; this keeps the public URL stable
   across runs.
3. If it is missing or a legacy full hostname (contains a dot), generate a new
   label (`secrets.token_hex(8)`) and persist it, warning when replacing a
   legacy value.
4. Inject `remote = {"route": label}` into the per-run `service.json` so the
   server connects the OpenTunnel tunnel on startup (provisioning its identity
   in the bound `opentunnel/` directory if absent). With `identity: off`, use a
   fresh per-run label and ephemeral tunnel identity.
5. `remoteAccepted`: inject the persisted value when present, defaulting true.
   `remote_pair=1` remains the launcher gate. Offline mode cannot reach the
   relay; slirp4netns has no host-loopback publish for auto-pairing.

### 11.3 Exit

- Extract and validate `remote`/`remoteAccepted` (§10.3).
- Persist the route label when it matches the launcher-owned label (or when no
  label was injected and the sandbox created a valid one).
- Do not persist anything from `hostname`/`port`/`password`/`cors`.

### 11.4 Reset

`OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET=1`:

- applies to the selected scope only;
- acquires the lock first;
- removes `service.json` and `opentunnel/`, keeps `.lock`;
- recreates `opentunnel/` `0700` for remote identities (a LAN-only scope has
  none);
- leaves the YAML `port` untouched;
- forces re-pairing (new tunnel hostname/cert, new password).

### 11.5 Consent and revocation

- `remote_pair=1` is the launcher-level opt-in. Once a route is persisted,
  OpenTunnel can re-establish automatically on later runs.
- Setting `remote_pair=0` stops the tunnel (allowlist not extended, identity
  not injected) but keeps the persisted identity for later.
- `identity_reset` revokes the identity and the route.
- Update the `remote_pair` warning to say that the password, tunnel identity,
  hostname/route and endpoint persist across runs.

---

## 12. LAN access

### 12.1 Address resolution

- `lan: off` → no relay, no LAN.
- `lan: auto` → resolve:
  1. default-route IPv4 via a UDP socket `connect()` to a documentation
     address and `getsockname()`; accept only RFC1918 and only if the interface
     is not `lo`;
  2. otherwise the first RFC1918 IPv4 on a non-`lo` interface;
  3. otherwise `die`.
- `auto` is **dynamic**: do not write the resolved address back to YAML.
- Explicit `<ipv4>` / `0.0.0.0`: validate by attempting `bind((addr, 0))`;
  unbindable → `die`.
- IPv6 and hostnames are rejected. `127.0.0.1` is allowed only for tests and
  must warn (not a LAN address).
- `0.0.0.0` exposes on all interfaces; password-only exposure is accepted, but
  document the firewall/sniffing risk.

### 12.2 Host relay (`LanRelay`)

New class in the launcher, modelled on `SandboxProxy`:

- asyncio server in a daemon thread;
- bind `lan_addr:lan_port`;
- upstream always `127.0.0.1:<publish_port>` (fixed, not an open proxy);
- raw TCP pump in both directions (HTTP, WebSocket, SSE);
- connection cap: `LAN_MAX_CONNECTIONS` (default 64; browsers open many);
- idle timeout: reuse `TUNNEL_IDLE` (`0` disables);
- on accept, retry the upstream briefly (≈2 s) to cover the startup race;
- log peer address and bytes/closure only; never parse or log headers or the
  password;
- `start()` raises on bind failure; `stop()` mirrors `SandboxProxy.stop()`;
- log to `proxy/<project_key>.lan.log`, rotated like the proxy log.

Start it after the proxy, before `bwrap`; stop it in `main()`'s `finally`.
Its bind failure is fatal.

### 12.3 Pasta arguments

No LAN:

```
--splice-only -T <proxy>:127.0.0.1/<proxy> -t none ...
```

LAN:

```
--splice-only
-T <proxy>:127.0.0.1/<proxy>
-t 127.0.0.1/<publish_port>:<lan_port>
--host-lo-to-ns-lo
...
```

Keep `--splice-only`, `-4`, `-u none`, `-U none`, and the existing
`--no-*` flags. Do not add a non-loopback `-t`.

### 12.4 Per-run service config

- `password` = persisted or fresh.
- `port` = `lan_port`.
- `cors` = the parsed `lan_cors` array (omit if empty).
- Do **not** write `remote`/`remoteAccepted`.
- Do **not** set `hostname`; the server binds `127.0.0.1`.

### 12.5 Pairing

Because the netns has only `lo`, the sandbox cannot advertise a LAN IP. The
launcher prints the stable endpoint and creates the one-time link itself:

```
Pairing link file: ~/.local/state/opencode-sandbox/pair/<key>.json
LAN: http://<ip>:<lan_port>
Pairing link: http://<ip>:<lan_port>/auth/connect/<code>
```

- For `auto` or an explicit IP: print that IP.
- For `0.0.0.0`: print every private non-`lo` IPv4.
- Mention `lan_cors` if browser clients are used.
- A host-side daemon thread polls `GET /api/info` on the pasta-published
  loopback port, calls `POST /api/pair` once, prints the link once on stderr,
  and atomically writes `{"mode", "links", "created_at", "expires_at"}` (0600,
  outside the sandbox state bind) to the pairing state file, plus a
  terminal-scannable QR code of opencode's compact JSON payload
  `{"code": ..., "urls": [...]}` to `<key>-qr.txt` (0600; Unicode half blocks,
  4-module quiet border). The same helper
  runs for `remote_pair`, waiting for a public tunnel URL in `/api/info`
  (proxy mode publishes the sandbox loopback port with pasta; host mode uses
  the server's host-loopback port).
- The pair link is one-time and expires; the saved endpoint/password is what
  persists. The launcher skips auto-pairing when the sandbox command itself is
  `opencode pair ...`.

### 12.6 Auth, CORS, transport

- The opencode API uses **Basic** auth with the configured password; `/` is
  the web UI; Host headers are accepted.
- `cors` must be an array. `lan_cors` accepts a YAML list or a
  space/comma-separated string; parse it into a list; validate each origin as
  an HTTP(S) origin without path/query/fragment/credentials; do not allow
  `*` with credentials.
- LAN traffic is plain HTTP; the Basic password and session data are sniffable
  by anyone on the same network. Password-only exposure was accepted; document
  it. TLS termination is out of scope.
- The relay is transparent; it adds no authentication.

---

## 13. Lifecycle in `main()`

Normative order:

1. `apply_sandbox_config(project_dir)`; parse/validate the new keys; enforce
   surface exclusivity and LAN backend restrictions.
2. If a surface is explicitly enabled (`remote_pair || lan`) and scope !=
   `off`:
   - resolve `identity_dir`;
   - `ensure_private_dir`;
   - acquire the scope lock (fail fast);
   - if `identity_reset`, remove `service.json` + `opentunnel/` (keep
     `.lock`) and recreate `opentunnel/`.
3. Resolve the LAN address (if LAN).
4. Resolve the port (§9.1); auto-claim/write-back (§9.2); apply the busy rule
   (§9.3).
5. Load the persisted identity; derive/validate the remote route (§11.2).
6. Write the per-run service config (§10, §12.4).
7. Start `SandboxProxy`.
8. Pick `publish_port`; start `LanRelay` (if LAN); die on bind failure.
9. Build the bwrap argv; in LAN mode pass `-t`/`--host-lo-to-ns-lo` to pasta.
10. Run (`run_bwrap_proxy` or `run_bwrap`).
11. `finally`:
    - extract/persist the remote identity **before** deleting the per-run
      config copy;
    - stop the LAN relay and the proxy;
    - close seccomp/status fds;
    - unlink per-run service files and the legacy mountpoint;
    - remove the per-run config copy;
    - release the identity lock last.

The stale per-project `STATE_DIR/service.json` is handled by opencode; do not
delete it.

---

## 14. Security model

### 14.1 Trust boundaries

- **Launcher-owned, not sandbox-writable**: `identity/<scope>/service.json`,
  `.lock`, and the user config file.
- **Sandbox-writable**: the project tree (including the claimed `port` in
  `./opencode-sandbox.yaml`), the per-run service file, and
  `identity/<scope>/opentunnel/`.
- The sandbox can read/write the tunnel private key and certificate; this is
  inherent to running the tunnel client inside the sandbox. Per-project scope
  limits the blast radius; shared scope shares it across projects.

### 14.2 Credentials

- The persisted sandbox password is a long-lived credential. It is distinct
  from the host password and never reused from the host.
- The tunnel private key/cert/token are long-lived credentials.
- `identity_reset` rotates both.
- Document the paths so a user can remove them manually.

### 14.3 Sandbox-controlled inputs

- `opentunnel/*/tunnel.json` and `pending.json` are read with `O_NOFOLLOW` at
  every component; a sandbox-planted symlink must not make the host read
  arbitrary files.
- The extracted `remote.route` is validated as a route label and against the
  launcher-owned label when one was injected.
- The sandbox can replace the tunnel key/route, changing the next run's
  identity (DoS/impersonation within the sandbox trust domain). Validate the
  route shape; do not treat the tunnel dir as host-trusted.
- The project YAML is bound read-only into the sandbox: the workload can
  neither modify nor create it (an empty read-only placeholder covers the
  absent case).

### 14.4 LAN exposure

- Plain HTTP + Basic password; sniffable on the LAN.
- `0.0.0.0` exposes on every network; prefer `auto` or an explicit LAN IP.
- The relay only forwards to the fixed sandbox port; it is not an open proxy.
- The existing proxy allowlist still constrains outbound traffic. LAN ingress
  does not widen egress.
- No remote and LAN at the same time.

### 14.5 Shared scope

- One tunnel hostname/route/password for all projects; one active run
  globally.
- A compromised project can affect the shared identity used by other
  projects. Document this and keep `project` the default.

### 14.6 Environment

- Do not pass `XDG_DATA_HOME` (and ideally other `XDG_*`) through
  `OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV`; add them to `RESERVED_ENV` or explicitly reject
  them so the tunnel identity path stays `$HOME/.local/share/opentunnel`.
- The existing secret-name rejection and reserved env list are unchanged.

---

## 15. Failure handling and messages

Use `die()` (stderr, exit 1) for all fatal cases. Suggested messages:

- Identity lock busy:
  `another opencode-sandbox run holds the <scope> identity lock; ...`
- Both surfaces:
  `OPENCODE_SANDBOX_PAIRING_REMOTE and OPENCODE_SANDBOX_PAIRING_LAN are mutually exclusive`
- LAN mode unsupported:
  `LAN access requires OPENCODE_SANDBOX_NETWORK_MODE=proxy and the pasta backend`
- Bad LAN address:
  `invalid OPENCODE_SANDBOX_PAIRING_LAN: <value> (expected off|auto|<ipv4>[:port]|0.0.0.0[:port])`
- No private IPv4:
  `OPENCODE_SANDBOX_PAIRING_LAN=auto found no private IPv4 LAN address; set it explicitly`
- LAN port busy:
  `port <n> for LAN address <addr> is in use; stop the other process or change/remove port in <config>`
- Port conflict:
  `port <n> in lan conflicts with OPENCODE_SANDBOX_NETWORK_PORT=<m>`
- Claim failure:
  LAN: `cannot record the persistent port in <config>: <err>`
  remote: warn and continue.
- Corrupt identity:
  `invalid identity state at <path>: <reason>; set OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET=1 to re-pair`
- Remote identity missing with a stale route: warn and clear the route rather
  than waiting 3 minutes.

Warnings go to stderr and must not leak the password or private key.

---

## 16. Compatibility

- Plain runs (no `remote_pair`, no `lan`) are unchanged: random per-run
  password/port, no identity dir, no lock, no YAML write.
- `remote_pair` behaviour changes: password/port/route/tunnel identity
  persist; a second concurrent run of the same project (or any run in shared
  scope) fails fast. Document the escape hatches:
  `OPENCODE_SANDBOX_PROJECT_KEY=<other>` for an independent identity, or
  `OPENCODE_SANDBOX_PROJECT_IDENTITY=off` for a non-persistent session.
- Existing users' first run after upgrade creates a fresh identity; clients
  re-pair once, then persist.
- The opencode service config schema and the OpenTunnel storage path are
  version-coupled to the installed `opencode` (verified 2.6.7). Add a comment
  and a sanity warning if a remote run produces no
  `opentunnel/*/tunnel.json`.
- The launcher remains a single stdlib-only Python file. No packaging or build
  step.

---

## 17. Test plan

### 17.1 Unit tests

Default posture:

- a plain run (no `remote_pair`, no `lan`) creates no identity dir, acquires
  no lock, starts no relay, adds no OpenTunnel allowlist hosts, claims/writes
  no YAML, and binds no host LAN port.
- the project file accepts `identity`/`lan`/`lan_cors` (all keys) and is bound
  read-only into the sandbox; a surface can be enabled from it.
- `identity` alone (with no surface) is inert.

Configuration:

- `identity` parsing/default/unknown value.
- `lan` parsing: `off`, `auto`, `auto:<port>`, IP, IP:port, `0.0.0.0`.
- mutual exclusion with `remote_pair`.
- LAN rejected for offline/host/slirp.
- project file accepts every key (`identity`/`lan`/`lan_cors` included) and is
  bound read-only; allows `port`.
- invalid CORS origins.
- `identity_reset` env-only.

Identity store:

- project vs shared paths; `off` creates nothing.
- create/load/save round-trip; atomic replace; `0600`/`0700`.
- corrupt JSON, wrong types, bad password/route shape → die.
- symlink at `service.json`, identity dir, or `opentunnel/` → refuse.
- reset removes `service.json` + `opentunnel`, keeps `.lock`.
- lock: second lock fails; different projects coexist; shared is global;
  lock fd not passed to children.

Port policy:

- env > `lan` port > YAML `port` > pick.
- initial claim appends to project file (project scope) / user file (shared).
- claim preserves comments/keys; duplicate `port` is not appended.
- no write when env/`lan`/existing `port` is present.
- claim failure: LAN die, remote warn.
- re-pick does not modify YAML; next run reclaims the desired port.
- shared mode ignores a project-file `port` with a warning.
- port/publish/proxy/lan distinctness.

Service config:

- password generated once, reused, never the host password.
- remote fields injected only in remote mode.
- LAN never injects remote; `cors` array from `lan_cors`.
- extraction: sandbox-written password/port/hostname ignored; `remote` only
  accepted when it matches the identity hostname.
- route derivation from `tunnel.json` / `pending.json`; missing identity clears
  a stale route.
- no-follow route read rejects symlinks.

Pasta/relay:

- `build_pasta_command` exact args: no LAN (`-t none`, no
  `--host-lo-to-ns-lo`); LAN (`-t 127.0.0.1/<pub>:<port>`,
  `--host-lo-to-ns-lo`, `--splice-only` still present).
- `LanRelay`: byte round-trip to a fake upstream; connection cap; idle
  timeout; upstream failure/retry; stop; bind failure.
- `auto` address discovery: default-route private, fallback, no-private die,
  `lo` exclusion.

### 17.2 E2E (opt-in, `OPENCODE_SANDBOX_E2E=1`)

Remote:

- run 1 with a stub `opencode` that writes a fake `service.json.remote` and
  `opentunnel/default/tunnel.json`; record password/port/route.
- run 2: same password/port/route, `opentunnel` bind present, no host password
  leakage.
- second concurrent run of the same project fails fast; `identity=shared`
  fails across projects.
- `identity=off` creates no identity and no YAML write.

LAN:

- start a stub server in the sandbox on `lan_port`, bind `127.0.0.1`.
- start the host relay; connect from the host to the relay address and
  exchange bytes.
- assert the non-published sandbox ports are unreachable.
- assert `--splice-only` is still present and the proxy path still works.
- repeat connections to catch the startup race and idle handling.
- verify `cors` array appears in the per-run `service.json`.

YAML:

- two runs: first claims and writes `port`; second reuses it; busy port in a
  host/simulated namespace re-picks for one run without rewriting; removing
  the line claims a new port.
- project scope writes `./opencode-sandbox.yaml`; shared writes the user file;
  switching scope preserves both identities.

### 17.3 Existing tests to update

- `test_writes_private_random_password`
- `test_password_is_unique_per_run`
- `test_host_password_is_never_reused`
- `prepare_writable_config_dir` / `setup_remote_pair_config` tests
- `build_pasta_command` test (`--splice-only`, `-t none`)
- sample-YAML key coverage
- env/config parsing tests for the new keys
- baseline test count in `AGENTS.md` (update after adding tests)

### 17.4 Acceptance criteria

- A default run (no explicit surface) has no inbound listener, no relay, no
  tunnel, no identity store, no lock, and no YAML write; only the allowlisted
  outbound proxy remains.
- A remote client paired in run 1 reconnects in run 2 with the same hostname,
  password and route, without re-pairing.
- A LAN client with a saved `http://<ip>:<port>` and password reconnects after
  a restart, provided the address is unchanged.
- `identity=project` gives different endpoints per project; `shared` gives one
  endpoint and enforces one active run.
- Host password never appears in sandbox state.
- LAN does not weaken the proxy-only egress model.
- All failures are fail-closed with actionable messages.
- No regression for plain runs.

---

## 18. Open runtime gates and review points

These need a real runtime check before or during implementation:

1. **Real `pair --remote` across two runs**: confirm the persisted
   `opentunnel/` identity + stable `remote.route` label yields the same public
   URL (`<route>.<tunnel-hostname>`) and the tunnel re-establishes. This is
   network-dependent; use a controlled test or a manual run.
2. **Real `pair --url` through the relay**: confirm the one-time link works
   with the LAN URL and the client can connect.
3. **Proxy inheritance**: confirm the background service uses
   `HTTPS_PROXY`/`NO_PROXY` from the process env. If not, inject
   `service.json.env` with the per-run proxy URL; this requires starting the
   proxy before writing the service config.
4. **`remote` runtime**: confirm the service reads `remote`/`remoteAccepted`
   and starts the tunnel; the schema is confirmed, runtime is not.
5. **Version coupling**: confirm the `opentunnel` storage path/profile and the
   `service.json` schema on the target opencode version (2.6.7 tested).
6. **Browser/WebSocket/SSE** through `LanRelay`: raw TCP should pass; test with
   a real client, including multiple parallel connections and long-lived SSE.
7. **Pasta port reuse** across sequential runs: confirm no `SO_REUSEADDR`
   issue on `lan_port`/`publish_port`.
8. **`MAX_TUNNELS=8`** with a remote tunnel plus model calls: consider raising
   or documenting the tuning.
9. **Port-busy policy review**: confirm the namespace-aware rule in §9.3
   (LAN fatal, `proxy` remote keeps the port, `host` remote re-picks) matches
   the intended behaviour; it narrows the literal "re-pick on busy port" rule
   for proxy-mode remote.

---

## Appendix A: verification log

| Experiment | Result |
| --- | --- |
| `bwrap` PID mode + `pasta --splice-only -t 127.0.0.1/<pub>:<port> --host-lo-to-ns-lo` | host loopback publish works, server may bind `127.0.0.1` |
| Same invocation with `-T <proxy>:127.0.0.1/<proxy>` | sandbox reaches the host proxy; both rules coexist |
| `-t <lan-ip>/<port>` under `--splice-only` | connection reset; direct LAN publish unsupported |
| `/proc/net/dev` inside the splice-only netns | only `lo`; no LAN address |
| Host relay `0.0.0.0:<lan>` → `127.0.0.1:<pub>` + pasta + netns server | works from multiple host IPs, repeated |
| `bwrap --tmpfs HOME` + bind `opentunnel/` | writable, persists to host source, host-owned |
| Append `port:` to existing YAML (comments/block/flow lists) | parses; `port` accepted in project file |
| Duplicate `port` | fatal parser error |
| `service.json` `port` | honoured; listener/state URL match |
| `service.json` `password` | honoured exactly; state matches |
| `service.json` `cors` as string | fatal `ServiceConfig.InvalidError` |
| `service.json` `cors` as array | `access-control-allow-origin` returned |
| `service start` with no `port` | hangs; always write a port |
| `service start` with a busy host port | hangs; no error/fallback |
| Stale `state/service.json` after SIGKILL | restart works; no unlink needed |
| Clean `service stop` | state registration removed |
| `Host: <lan-ip>` / arbitrary Host | `200`; accepted |
| `/api` without auth / Basic with password | `401` / passes |
| `pair --remote --url` | rejected |
| Lock fd held by parent, child `sleep` | not inherited |
| `lan: auto` default-route selection | private Wi-Fi IP; excludes `lo`, docker, virbr |

## Appendix B: opencode paths and schema (2.6.7)

- Config service file: `~/.config/opencode/service.json`
- State service registration: `~/.local/state/opencode/service.json`
- Tunnel identity: `~/.local/share/opentunnel/<profile>/`
- Service config fields: `disabled`, `remote` (`{route}`), `remoteAccepted`,
  `hostname`, `port`, `password`, `cors` (array), `env` (record).
- Pair semantics: `--url` accepts an HTTP(S) URL/host; `--remote` waits for a
  server URL whose hostname equals `<remote.route>.<tunnel-hostname>`; `remote`
  implies consent. `POST /api/pair` returns `{code, expires_in}` and links are
  `<url>/auth/connect/<code>`.
- Default server bind: `127.0.0.1`.
