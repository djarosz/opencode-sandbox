# opencode-sandbox

Run the [opencode](https://opencode.ai) CLI inside a [bubblewrap](https://github.com/containers/bubblewrap) sandbox with configurable network isolation.

`opencode-sandbox` is a single-file, dependency-free Python launcher. It wraps the real `opencode` binary in a `bwrap` sandbox, clears the environment, locks down the writable scope, and — by default — routes all outbound traffic through a host-side HTTPS `CONNECT` proxy with a host allowlist, so the sandboxed agent can only reach the services you approve.

> **Scope:** this is a *write-scope and network* sandbox, not a confidentiality boundary. See [Security model](#security-model).

## Features

- **Single file, no packaging.** The `opencode-sandbox` script *is* the product — stdlib-only Python 3, no installer, no build step.
- **Network isolation in three modes.** `proxy` (allowlisted `CONNECT` proxy, default), `offline` (loopback only), or `host` (legacy, shared network).
- **Host allowlist.** Exact hosts and `*.domain` wildcards, enforced by a host-side asyncio proxy. Even allowlisted names are refused if they resolve to private/reserved ranges.
- **Persistent remote/LAN endpoints.** Optionally keep the sandbox password, OpenTunnel identity/route and LAN endpoint across runs (`project.identity: project|shared`) with `pairing.mode: remote|lan|both`, so paired clients reconnect. `remote` and `lan` are mutually exclusive; `both` enables both surfaces in one run with one identity/password/port. Pairing modes are opt-in, and a plain run (`pairing.mode: off`) still has no inbound listener.
- **LAN TLS.** Optional TLS termination at the host-side LAN relay (`pairing.tls.mode: off|generate|on`, for the LAN side in `pairing.mode: lan` or `both`) keeps the LAN password and traffic off plain HTTP. Generated self-signed certificates are host-only (`project/<key>/tls/`); user-supplied cert/key are never bound into the sandbox.
- **Transport backends.** `pasta` (splice-only, egress limited to the proxy) by default; `slirp4netns` as an opt-in fallback with an automatic nftables egress lock when `nft`/`nsenter` are present.
- **Defense in depth.** A hand-built seccomp BPF filter passed to `bwrap --seccomp` (toggle with `OPENCODE_SANDBOX_RUNTIME_SECCOMP=0`).
- **Tidy isolation.** Read-only `~/.config/opencode`, cleared environment, `O_NOFOLLOW` + `0600`/`0700` files, PID-suffixed per-run state so concurrent launches don't clash, and stale-artifact sweeping for SIGKILL debris.

## Architecture

```mermaid
flowchart TB
    subgraph Host["Host (your user)"]
        Launcher["opencode-sandbox launcher<br/>(single-file Python)"]
        Config["env vars + YAML config<br/>(user, project)"]
        subgraph Services["Host-side services"]
            Proxy["SandboxProxy<br/>HTTPS CONNECT allowlist<br/>127.0.0.1:proxy_port"]
            LAN["LanRelay (opt-in)<br/>LAN IP:port<br/>optional TLS"]
        end
        State["~/.local/state/opencode-sandbox/project/&lt;key&gt;/ state, identity, tls (0700/0600)"]
        Bwrap["bubblewrap (bwrap)<br/>namespaces, mounts, seccomp"]
    end

    subgraph Sandbox["Sandboxed process"]
        Opencode["opencode + arguments<br/>cleared env, cap-drop ALL,<br/>unshared namespaces, seccomp BPF"]
    end

    Helper["pasta (default, splice-only)<br/>or slirp4netns (+ optional nft filter)"]
    Internet["Allowlisted hosts<br/>(exact or *.domain)"]

    Config --> Launcher
    Launcher --> Bwrap
    Bwrap --> Opencode
    Launcher --> Proxy
    Launcher -.-> LAN
    Launcher -.-> State
    Opencode -->|"loopback only"| Helper
    Helper -->|"only proxy port"| Proxy
    Proxy --> Internet
    Helper -.->|"slirp4netns only:<br/>NAT, weaker"| Internet
    LAN -.->|"HTTP(S) + Basic auth"| Opencode
```

<details>
<summary>ASCII fallback</summary>

```text
                       HOST (your user)                     SANDBOXED PROCESS
 +------------------------------------------------+      +---------------------------+
 |  env / YAML config ---> opencode-sandbox       |      |  opencode + arguments     |
 |                         launcher               |      |  cleared env              |
 |                            |                   |      |  cap-drop ALL             |
 |                            | bwrap argv        |      |  seccomp BPF filter       |
 |                            v                   |      |  unshared pid/net/ipc/uts |
 |                         bwrap ---------------->|----->|                           |
 |                                                |      +-------------+-------------+
 |  +------------------+   loopback only          |                    |
 |  | SandboxProxy     |<-------- pasta -----------|--------------------+
 |  | CONNECT allowlist|   (splice-only; only      |
 |  | 127.0.0.1:port   |----> proxy port)          |
 |  +--------+---------+                          |
 |           | allowed hosts only                 |
 |           v                                    |
 |   Internet (exact / *.domain allowlist)        |
 |                                                |
 |  LanRelay --------HTTP(S) + Basic auth> sandbox|
 |  ~/.local/state/opencode-sandbox/ (0700)       |
 |    project/<key>/{state,identity,tls,proxy}    |
 |    shared/{identity,tls}                       |
 +------------------------------------------------+

  opt-in only: pairing.mode remote/lan/both; "slirp4netns" backend can also
  NAT directly to the internet unless the nftables egress filter is installed.
```

</details>

Key points:

- **Host side:** the launcher reads env vars and YAML config, starts the
  `SandboxProxy` (and optional LAN relay), generates a per-run `service.json`
  with a sandbox-only password, and builds the `bwrap` argv.
- **Sandbox side:** `bwrap` drops all capabilities, clears the environment,
  binds only the needed paths (project and data writable; `~/.config/opencode`
  read-only by default), and applies the seccomp BPF filter.
- **Network:** `proxy` mode unshares the network namespace and starts `pasta`
  (or opt-in `slirp4netns`) to expose only the host proxy port on loopback;
  `offline` unshares with no helper; `host` shares the host network.
  Persistent identity lives outside the sandbox binds.

## Requirements

- Linux with `bubblewrap` (`bwrap`).
- Python 3.10 or newer.
- `opencode` on `PATH`.
- **Network backends** (for `proxy` mode): `pasta` from the `passt` package (default, required unless you opt into `slirp4netns`). Optionally `slirp4netns`; and `nft` + `nsenter` to lock egress when using it.
- **OpenSSL** (optional, for `pairing.tls.mode: generate`).

## Install

No build step. Clone and (optionally) put it on your `PATH`:

```sh
git clone https://github.com/<you>/opencode-sandbox.git
cd opencode-sandbox
install -m 0755 opencode-sandbox ~/.local/bin/opencode-sandbox
```

## Usage

All arguments are passed straight through to the real `opencode`; the launcher takes no CLI flags of its own. Run it from the project directory you want to sandbox:

```sh
cd ~/opencode-sandbox
opencode-sandbox run "summarize this repo"
```

Everything after `opencode-sandbox` is forwarded verbatim:

```sh
opencode-sandbox --help
opencode-sandbox auth login
```

### Network modes

```sh
# Default: allowlisted CONNECT proxy (needs pasta)
OPENCODE_SANDBOX_NETWORK_MODE=proxy opencode-sandbox run "..."

# No network at all (loopback only)
OPENCODE_SANDBOX_NETWORK_MODE=offline opencode-sandbox run "..."

# Legacy: share the host network (no isolation)
OPENCODE_SANDBOX_NETWORK_MODE=host opencode-sandbox run "..."
```

### Overriding the allowlist

`OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS` replaces the default allowlist (it does
not append to it). Include any default hosts you still need:

```sh
OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS="api.example.com *.example.com openrouter.ai models.dev" \
  opencode-sandbox run "..."
```

### Remote pairing

Expose the sandbox server through OpenTunnel (adds a writable copy of
`~/.config/opencode` and the relay hosts to the allowlist):

```sh
OPENCODE_SANDBOX_PAIRING_MODE=remote opencode-sandbox
```

> This exposes the sandbox's own server to the internet and lets the sandbox
> modify a copy of your config tree. Off by default (`pairing.mode: off`).

When enabled, the launcher injects a stable remote route label into the
sandbox `service.json`, so the server establishes the tunnel on startup. No
pairing link, code or QR file is created host-side: inside the sandboxed
opencode TUI invoke `/terminal` and run `opencode pair --remote` (use
`opencode pair --url <lan_url>` for LAN or `both`).

By default (`project.identity: project`) the sandbox password, the OpenTunnel identity
and the route label persist across runs, so a paired client reconnects without
re-pairing. A second concurrent run of the same project fails fast; use
`OPENCODE_SANDBOX_PROJECT_KEY=<other>` for an independent identity or
`OPENCODE_SANDBOX_PROJECT_IDENTITY=off` for a non-persistent session.
`OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET=1` rotates the password and tunnel identity.

### LAN access

Serve the sandbox server on the LAN through a host relay (`pairing.mode: lan`;
requires `proxy` mode and the `pasta` backend):

```sh
OPENCODE_SANDBOX_PAIRING_MODE=lan \
  OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES=private \
  opencode-sandbox run "..."

OPENCODE_SANDBOX_PAIRING_MODE=lan \
  OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES="192.168.1.10 192.168.1.11" \
  OPENCODE_SANDBOX_NETWORK_PORT=42000 \
  OPENCODE_SANDBOX_PAIRING_LAN_CORS="http://192.168.1.50:3000" \
  opencode-sandbox run "..."
```

`pairing.lan_addresses` accepts a non-empty list (or one space/comma-separated
string) of IPv4 literals, `private` (the discovered private IPv4 LAN address),
or DNS hostnames. Hostnames are resolved to all of their IPv4 addresses; the
relay binds every resolved address on the same port and advertises the
configured hostname. `0.0.0.0` is allowed only as the sole entry. The default
is `[127.0.0.1]`. Resolution failure prints a `warning:` on stderr and exits
non-zero before the proxy, relay and sandbox start; every resolved address must
also pass a bindability probe. The port comes from
`OPENCODE_SANDBOX_NETWORK_PORT` / `network.port` or is auto-claimed.

The launcher prints the stable `LAN: http://<host>:<port>` URLs (or `https://`
when `pairing.tls` is enabled) for every configured entry in order. Inside the
sandboxed opencode TUI invoke `/terminal` and run
`opencode pair --url http://<lan_address>:<port>` to pair (use `https://...`
with TLS). Without TLS, LAN traffic is plain HTTP protected only by the sandbox
password (sniffable on the network); the relay only forwards to the fixed
sandbox port and does not widen egress. `pairing.lan_addresses: private` is
dynamic and never written back to YAML.

#### LAN TLS (`pairing.tls`)

Terminate TLS at the host-side relay (the sandboxed server stays plain HTTP on
loopback; cert/key never enter the sandbox):

```yaml
pairing:
  mode: lan
  tls:
    mode: generate        # off (default) | generate | on
    host: ""              # optional hostname/IP override; mandatory for
                          # generate with lan_addresses: 0.0.0.0
    cert: ""              # mode=on only; leaf or fullchain PEM
    key: ""               # mode=on only
```

Or via env: `OPENCODE_SANDBOX_PAIRING_TLS_MODE`, `..._HOST`, `..._CERT`,
`..._KEY`. `mode: generate` needs `openssl` and writes a self-signed EC P-384
certificate (CN = `host` or the first `lan_addresses` entry, SAN covering all
configured entries plus `host`, one-year validity; file-name prefix = CN) to
`~/.local/state/opencode-sandbox/project/<project.key>/tls/` (`.../tls/` for
shared identity), reusing a valid unexpired matching pair and regenerating on
expiry or identity change. `mode: on` loads the supplied cert/key and fails
closed when missing or mismatched (only when `pairing.mode` is `lan` or
`both`). TLS is off by default; `host`/`cert`/`key` are ignored when `mode: off`.

#### Simultaneous remote and LAN (`pairing.mode: both`)

`pairing.mode: both` combines the remote and LAN surfaces in one run:

```yaml
pairing:
  mode: both
  tls:
    mode: off
```

It requires network mode `proxy` and the `pasta` backend (same as `lan`),
adds the OpenTunnel hosts to the proxy allowlist, and starts both the
OpenTunnel tunnel and the host LAN relay against the same sandbox server and
port. One persistent identity scope supplies a single sandbox password,
OpenTunnel route/identity and port for both surfaces; `pairing.tls` terminates
TLS on the LAN relay only. No new network path is introduced: `both` exposes
the server to the internet through OpenTunnel and, subject to
`pairing.lan_addresses`, on the LAN at the same time. Pair via `/terminal` with
either `opencode pair --remote` or `opencode pair --url http(s)://...`.

## Configuration

Settings can be placed in `~/.config/opencode-sandbox/opencode-sandbox.yaml`
(user-wide, all keys) or `./opencode-sandbox.yaml` (project, all keys except
the user-config/env-only `runtime.readonly_paths` and
`runtime.readonly_paths_ignore_missing`; overrides the user file per key).
Setting either read-only path key in the project file is fatal. Real
`OPENCODE_SANDBOX_*` environment variables override both files per key.
Precedence, highest to lowest: environment variable → project config file →
user config file → built-in default.

See [`opencode-sandbox-sample.yaml`](opencode-sandbox-sample.yaml) for every
parameter, accepted values, defaults (including the default allowlist) and the
environment variable that overrides each one.

The project file is untrusted repository content, so it is
bind-mounted read-only into the sandbox (an empty read-only placeholder when it
is absent): the sandboxed workload can neither modify nor create it, and any
write-back (the persistent port) happens host-side before the sandbox starts.
The file is parsed with a small built-in YAML-subset reader (comments, scalars,
booleans, ints/floats, quoted strings, block/flow lists and nested mappings up
to `pairing.tls`; no deeper nesting, anchors or tabs). Unknown groups/keys,
wrong types and malformed YAML are fatal.

Settings are grouped by `<group>.<leaf>` (plus the nested `pairing.tls.<leaf>`);
each leaf maps to `OPENCODE_SANDBOX_<GROUP>_<LEAF>` (e.g.
`pairing.tls.mode` -> `OPENCODE_SANDBOX_PAIRING_TLS_MODE`). Flat (pre-grouping)
keys are rejected as unknown. Identity reset is environment-only
(`OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET=1`) and is not a YAML key.

### Extra read-only paths (`runtime.readonly_paths`)

`runtime.readonly_paths` (env `OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS`,
colon-separated) bind-mounts additional existing host paths read-only into the
sandbox at the same canonical absolute path (`bwrap --ro-bind <canonical>
<canonical>`). Accept a YAML list of non-empty paths or one colon-separated
string (YAML list entries cannot contain `:`); `~` expands from `HOME`
(only `~`/`~/...`; `~user` is rejected), redundant leading `//` collapses to
`/` before and after resolution, NUL bytes are rejected, relative paths resolve
from the project directory, and symlinks resolve strictly. Accepted paths are
sorted shallowest-first and appended after launcher-managed mounts;
`--ro-bind-try` is never used.

Both this key and `runtime.readonly_paths_ignore_missing` (env
`OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS_IGNORE_MISSING`, env `1`/`0`, YAML
`true`/`false`, default `false`) are accepted only from the user-wide config
file and environment — never from the untrusted project file.

Missing paths fail startup by default; with
`runtime.readonly_paths_ignore_missing: true` each missing path is skipped with
a `warning:` on stderr. Structural violations (`/`, duplicates, virtual
filesystems `/proc`/`/dev`/`/sys`, paths equal to or ancestors of
launcher-managed mount destinations, and paths overlapping
`~/.local/state/opencode-sandbox`, including via symlinks) and non-missing stat
errors remain fatal.

The sandboxed process starts from a cleared environment: only `HOME`, `PATH`,
the proxy variables, and a small locale/terminal passthrough list are
forwarded. The in-sandbox `service.json` gets a
sandbox-only password and never the host one; with a persistent identity
(remote pairing, LAN or both) the password, route and endpoint are reused across
runs so clients reconnect.

## Security model

The sandbox constrains **writes** and **network egress**. It is **not** a
confidentiality boundary:

- The workload can read (and write) the host opencode state in
  `~/.local/share/opencode`, including `auth.json` with your provider keys, and
  can read `~/.config/opencode`.
- The proxy allowlist includes the providers those keys belong to, so proxied
  egress is not credential isolation. Point the share directory at a scratch tree
  when running untrusted projects.
- `slirp4netns` is weaker than `pasta`: it NATs the sandbox and can reach host
  loopback at `10.0.2.2` and the public internet, which the allowlist does not
  constrain unless the nftables egress filter is installed. Prefer `pasta`.
- `./opencode-sandbox.yaml` is project-local, untrusted input and accepts every
  key except `runtime.readonly_paths` / `runtime.readonly_paths_ignore_missing`
  (user-config/env only, so a repository cannot request host-file mounts). It is
  mounted read-only into the sandbox (an empty read-only placeholder when it is
  absent), so the sandboxed workload cannot modify or create it, and the
  launcher's only write (the persistent port) happens host-side before the
  sandbox starts. A config an untrusted repository ships is still applied
  as-is: review it before running an untrusted project, since it can weaken
  network, seccomp, env, pairing, identity or LAN/TLS isolation.
  `pairing.mode: both` deliberately enables dual exposure (internet OpenTunnel
  and host LAN relay) from one persistent identity, password, port and TLS
  selection.
- Extra read-only paths only expose additional host files to the sandbox; they
  never grant write access and do not make it a confidentiality boundary.
  Sources inside or overlapping `~/.local/state/opencode-sandbox` are rejected
  so host-only identity, TLS, proxy logs and per-run state stay private, and
  mounts that would shadow launcher-managed destinations are refused.
- Persistent identities live in `~/.local/state/opencode-sandbox/project/<key>/identity/`
  (or `.../shared/identity/`) and are never bound into the sandbox; only the
  OpenTunnel key/certificate directory is exposed there (writable). The sandbox
  password and route are launcher-owned `0600` files, distinct from the host
  password.
- LAN access is plain HTTP with Basic auth unless `pairing.tls` is enabled: the
  password and session data are sniffable by anyone on the same network, and
  `0.0.0.0` exposes on every interface. The relay forwards only to the fixed
  sandbox port, so it does not widen egress. Prefer
  `pairing.lan_addresses: private` or an explicit LAN address, and enable
  `pairing.tls` on untrusted networks (applies to the LAN relay in `lan` and
  `both`).
  Generated certificates and supplied cert/key stay host-side and are never
  bound into the sandbox; generated project TLS directories are masked out of
  the sandbox state bind.
- Project state lives under `~/.local/state/opencode-sandbox/project/<key>/`
  with subdirectories: `state/` (bound into the sandbox), `identity/`, `tls/`
  and `proxy/` (host-only); shared-scope identity/TLS live under
  `.../shared/`. Old layouts (flat `opencode-sandbox/<key>`, `projects/<key>`,
  `identity/`, `tls/`, `proxy/`, `pair/`) are ignored and left untouched.
  `project` and `shared` are reserved project keys.
- Remote pairing (`pairing.mode: remote` or `both`) adds the OpenTunnel hosts
  to the proxy allowlist, gives the sandbox a writable copy of the config
  directory, and exposes the sandbox server to the internet through OpenTunnel.
  `both` also starts the host LAN relay on the configured LAN addresses at the
  same time, using the same sandbox-only password and persisted identity, so the
  server is exposed on both surfaces simultaneously. Pairing is performed
  inside the sandbox via `/terminal` with `opencode pair --remote` and/or
  `opencode pair --url http(s)://...`; no one-time pairing links, QR codes or
  pairing state files are created host-side.
- The default `runtime.tty: isolated` starts the sandboxed command in its own terminal
  session (bwrap `--new-session`), so the kernel blocks `TIOCSTI` keystroke
  injection into your host terminal; the trade-off is that the TUI does not
  receive `SIGWINCH`, so resizing the terminal or a tmux pane renders
  incorrectly. `runtime.tty: shared` shares the terminal's session so resizing works
  (it also lets the sandbox signal the launcher/shell — a same-uid process can
  already `kill(-1)`, so this is not a new boundary); `TIOCSTI` is then blocked
  by the seccomp filter, and `shared` is rejected when that filter is off
  (`runtime.seccomp: false`) or unsupported, so the guard is never silently dropped.
  This blocks terminal keystroke *injection* only; the sandbox still controls
  its own terminal output, so it is not a claim that the terminal is safe.

The correct default is **fail closed**: if the required network helper is
missing, the launcher reports a startup failure rather than silently weakening
isolation.

## Testing

Create a local developer virtualenv (gitignored) with the reviewer tooling used by
the `python-reviewer` and `security-reviewer` agents:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
```

If `.venv/` exists, use its interpreter (activate it or call `.venv/bin/python`)
for the commands below.

```sh
# Fast unit + behavioural tests (no sandbox needed)
python3 -m unittest discover -s tests

# Subset by class name
python3 -m unittest discover -s tests -v -k Proxy

# Subset by file
python3 -m unittest discover -s tests -p 'test_pairing_lan.py' -v

# End-to-end through real bwrap/pasta with a stub `opencode` (opt-in)
OPENCODE_SANDBOX_E2E=1 python3 -m unittest discover -s tests -v
```

Tests are split by domain: `tests/test_allowlist_seccomp.py`,
`test_process_files.py`, `test_config.py`, `test_bwrap_main.py`,
`test_proxy_network.py`, `test_pairing_lan.py`, `test_lan_tls.py`,
`test_identity_state.py`, `test_cli.py`, and `test_e2e.py`. The shared loader,
helpers and cross-module stubs live in `tests/_support.py`, which is the
harness, not a test module: it holds no tests and is imported, never discovered.

Tests never write into the repository: every run uses a temporary `HOME`.

## License

MIT — see [LICENSE](LICENSE).
