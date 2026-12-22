# opencode-sandbox

Run the [opencode](https://opencode.ai) CLI inside a [bubblewrap](https://github.com/containers/bubblewrap) sandbox with configurable network isolation.

`opencode-sandbox` is a single-file, dependency-free Python launcher. It wraps the real `opencode` binary in a `bwrap` sandbox, clears the environment, locks down the writable scope, and — by default — routes all outbound traffic through a host-side HTTPS `CONNECT` proxy with a host allowlist, so the sandboxed agent can only reach the services you approve.

> **Scope:** this is a *write-scope and network* sandbox, not a confidentiality boundary. See [Security model](#security-model).

## Features

- **Single file, no packaging.** The `opencode-sandbox` script *is* the product — stdlib-only Python 3, no installer, no build step.
- **Network isolation in three modes.** `proxy` (allowlisted `CONNECT` proxy, default), `offline` (loopback only), or `host` (legacy, shared network).
- **Host allowlist.** Exact hosts and `*.domain` wildcards, enforced by a host-side asyncio proxy. Even allowlisted names are refused if they resolve to private/reserved ranges.
- **Persistent remote/LAN endpoints.** Optionally keep the sandbox password, OpenTunnel identity/route and LAN address across runs (`project.identity: project|shared`), so paired clients reconnect. Remote pairing and LAN access are opt-in and mutually exclusive; a plain run still has no inbound listener.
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
            Pair["PairingHelper (opt-in)<br/>one-time link + QR"]
            LAN["LanRelay (opt-in)<br/>LAN IP:port"]
        end
        State["~/.local/state/opencode-sandbox/<br/>password, identity, pair links (0600)"]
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
    Launcher -.-> Pair
    Launcher -.-> LAN
    Launcher -.-> State
    Opencode -->|"loopback only"| Helper
    Helper -->|"only proxy port"| Proxy
    Proxy --> Internet
    Helper -.->|"slirp4netns only:<br/>NAT, weaker"| Internet
    LAN -.->|"HTTP + Basic auth"| Opencode
    Pair -.->|"loopback /api/pair"| Opencode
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
 |  PairingHelper --loopback /api/pair--> sandbox |
 |  LanRelay --------HTTP + Basic auth--> sandbox |
 |  ~/.local/state/opencode-sandbox/ (0600)       |
 +------------------------------------------------+

  opt-in only: pairing.remote / pairing.lan; "slirp4netns" backend can also
  NAT directly to the internet unless the nftables egress filter is installed.
```

</details>

Key points:

- **Host side:** the launcher reads env vars and YAML config, starts the
  `SandboxProxy` (and optional pairing/LAN services), generates a per-run
  `service.json` with a sandbox-only password, and builds the `bwrap` argv.
- **Sandbox side:** `bwrap` drops all capabilities, clears the environment,
  binds only the needed paths (project and data writable; `~/.config/opencode`
  read-only by default), and applies the seccomp BPF filter.
- **Network:** `proxy` mode unshares the network namespace and starts `pasta`
  (or opt-in `slirp4netns`) to expose only the host proxy port on loopback;
  `offline` unshares with no helper; `host` shares the host network.
  Persistent identity and pairing state live outside the sandbox binds.

## Requirements

- Linux with `bubblewrap` (`bwrap`).
- Python 3.10 or newer.
- `opencode` on `PATH`.
- **Network backends** (for `proxy` mode): `pasta` from the `passt` package (recommended, required by the `auto` default). Optionally `slirp4netns`; and `nft` + `nsenter` to lock egress when using it.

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

### Extending the allowlist

```sh
OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS="api.example.com *.example.com" \
  opencode-sandbox run "..."
```

### Remote pairing

Expose the sandbox server through OpenTunnel (adds a writable copy of
`~/.config/opencode` and the relay hosts to the allowlist):

```sh
OPENCODE_SANDBOX_PAIRING_REMOTE=1 opencode-sandbox
OPENCODE_SANDBOX_PAIRING_REMOTE=1 opencode-sandbox pair --remote
```

> This exposes the sandbox's own server to the internet and lets the sandbox
> modify a copy of your config tree. Off by default.

When enabled, the launcher injects a stable remote route label into the
sandbox `service.json`, so the server establishes the tunnel without a separate
`pair` command. It prints one one-time pairing link when the tunnel URL is
advertised and writes it to
`~/.local/state/opencode-sandbox/pair/<project-key>.json`. A terminal-scannable
QR code of opencode's pairing payload is written to
`~/.local/state/opencode-sandbox/pair/<project-key>-qr.txt`. The sandbox server
is also published on host loopback (password-protected) so the launcher can
create those files; with `slirp4netns` or `offline` mode auto-pairing is
unavailable.

By default (`project.identity: project`) the sandbox password, the OpenTunnel identity
and the route label persist across runs, so a paired client reconnects without
re-pairing. A second concurrent run of the same project fails fast; use
`OPENCODE_SANDBOX_PROJECT_KEY=<other>` for an independent identity or
`OPENCODE_SANDBOX_PROJECT_IDENTITY=off` for a non-persistent session.
`OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET=1` rotates the password and tunnel identity.

Pairing links are single-use and expire (typically after five minutes). The
pairing state file is mode `0600` and contains only the links and timestamps,
never the password.

### LAN access

Serve the sandbox server on the LAN through a host relay (mutually exclusive
with remote pairing; requires `proxy` mode and the `pasta` backend):

```sh
OPENCODE_SANDBOX_PAIRING_LAN=auto opencode-sandbox run "..."
OPENCODE_SANDBOX_PAIRING_LAN=192.168.1.10:42000 \
  OPENCODE_SANDBOX_PAIRING_LAN_CORS="http://192.168.1.50:3000" \
  opencode-sandbox run "..."
```

The launcher prints the stable `LAN: http://<ip>:<port>` URL. Once the sandbox
server is ready it creates one one-time pairing link host-side
(`http://<ip>:<port>/auth/connect/<code>`), prints it once on stderr, and
writes it to `~/.local/state/opencode-sandbox/pair/<project-key>.json`, plus
a terminal-scannable QR code to `pair/<project-key>-qr.txt`; no in-sandbox
`opencode pair` invocation is needed. LAN traffic is plain HTTP
protected only by the sandbox password (sniffable on the network); the relay
only forwards to the sandbox port and does not widen egress. `pairing.lan: auto` is
dynamic and never written back to YAML.

## Configuration

Settings can be placed in `~/.config/opencode-sandbox/opencode-sandbox.yaml`
(user-wide, all keys) or `./opencode-sandbox.yaml` (project, all keys; overrides
the user file per key). Real `OPENCODE_SANDBOX_*` environment variables override
both files per key. Precedence, highest to lowest: environment variable →
project config file → user config file → built-in default.

The project file is untrusted repository content, so it is
bind-mounted read-only into the sandbox (an empty read-only placeholder when it
is absent): the sandboxed workload can neither modify nor create it, and any
write-back (the persistent port) happens host-side before the sandbox starts.
The file is parsed with a small built-in YAML-subset reader (comments, scalars,
booleans, ints/floats, quoted strings, block/flow lists and one level of nested
mapping; no deeper nesting, anchors or tabs). Unknown groups/keys, wrong types
and malformed YAML are fatal.

```yaml
network:
  mode: proxy              # proxy | offline | host
  backend: auto            # auto | pasta | slirp4netns
  allow_hosts:             # list or a space/comma-separated string
    - openrouter.ai
    - models.dev
    - "*.opencode.ai"
  port: 42000              # optional, 1-65535
  tunnel_idle: 1800        # seconds; 0 disables

pairing:
  remote: false            # true | false
  lan: off                 # off | auto | <ipv4>[:port] | 0.0.0.0[:port]
  lan_cors: []             # list or comma-separated http(s) origins

project:
  key: opencode-sandbox-key # optional state-dir key
  identity: project        # project | shared | off

runtime:
  seccomp: true            # false disables the seccomp filter
  tty: isolated            # isolated | shared
  extra_env:               # list or comma-separated string
    - EDITOR
    - PAGER
```

Settings are grouped one level deep and each leaf maps to
`OPENCODE_SANDBOX_<GROUP>_<LEAF>`: `network.mode` →
`OPENCODE_SANDBOX_NETWORK_MODE`, `network.backend` →
`OPENCODE_SANDBOX_NETWORK_BACKEND`, `network.allow_hosts` →
`OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS`, `network.port` →
`OPENCODE_SANDBOX_NETWORK_PORT`, `network.tunnel_idle` →
`OPENCODE_SANDBOX_NETWORK_TUNNEL_IDLE`, `pairing.remote` →
`OPENCODE_SANDBOX_PAIRING_REMOTE`, `pairing.lan` →
`OPENCODE_SANDBOX_PAIRING_LAN`, `pairing.lan_cors` →
`OPENCODE_SANDBOX_PAIRING_LAN_CORS`, `project.key` →
`OPENCODE_SANDBOX_PROJECT_KEY`, `project.identity` →
`OPENCODE_SANDBOX_PROJECT_IDENTITY`, `runtime.seccomp` →
`OPENCODE_SANDBOX_RUNTIME_SECCOMP`, `runtime.tty` →
`OPENCODE_SANDBOX_RUNTIME_TTY`, `runtime.extra_env` →
`OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV`. `project.identity_reset` is not a YAML
key: identity reset is environment-only (`OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET`).
`project.identity` and `pairing.lan` values are case-sensitive and must be lowercase.

Flat (pre-grouping) keys are rejected as unknown; rename them to the grouped
form above.

See `opencode-sandbox-sample.yaml` in the repository for the full example.

### Environment variables

These environment variables override the matching YAML config keys above (and
are the only way to set the env-only entries).

| Variable | Default | Description |
| --- | --- | --- |
| `OPENCODE_SANDBOX_NETWORK_MODE` | `proxy` | Network mode: `proxy`, `offline`, or `host`. Overrides `network.mode`. |
| `OPENCODE_SANDBOX_NETWORK_BACKEND` | `auto` | Userspace helper for `proxy` mode: `auto` (require pasta, fail closed), `pasta`, or `slirp4netns` (weaker, opt-in). Overrides `network.backend`. |
| `OPENCODE_SANDBOX_NETWORK_ALLOW_HOSTS` | provider list | Space/comma-separated host allowlist; exact hosts and `*.domain`. Empty is a fatal error in `proxy` mode. Overrides `network.allow_hosts`. |
| `OPENCODE_SANDBOX_PROJECT_KEY` | basename + path hash | Override the per-project state key. Default is the project directory basename (spaces/disallowed chars normalized to `_`, capped at 47 chars) plus `-` and the first 16 hex chars of sha256 of the project path. Must match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` and must not be the reserved names `identity`, `proxy` or `pair`. Overrides `project.key`. |
| `OPENCODE_SANDBOX_NETWORK_PORT` | random 42000–49999 | In-sandbox opencode server port (1–65535). With a persistent identity it is claimed on first use and written back to the config file. Overrides `network.port`. |
| `OPENCODE_SANDBOX_PAIRING_REMOTE` | off | `1`/`true`/`yes`/`on` enables OpenTunnel remote pairing and auto-pairing links. Overrides `pairing.remote`. |
| `OPENCODE_SANDBOX_PROJECT_IDENTITY` | `project` | Persistence scope: `project`, `shared`, or `off`. Inert unless remote pairing or LAN is enabled. Overrides `project.identity`. |
| `OPENCODE_SANDBOX_PAIRING_LAN` | `off` | LAN access: `off`, `auto`, `auto:<port>`, `<ipv4>[:port]`, or `0.0.0.0[:port]`. Requires `proxy` + pasta; mutually exclusive with remote pairing. Overrides `pairing.lan`. |
| `OPENCODE_SANDBOX_PAIRING_LAN_CORS` | _(none)_ | Space/comma-separated HTTP(S) origins allowed for LAN browser clients. Overrides `pairing.lan_cors`. |
| `OPENCODE_SANDBOX_PROJECT_IDENTITY_RESET` | unset | `1` removes the selected scope's password and OpenTunnel identity (forces re-pairing). Env-only. |
| `OPENCODE_SANDBOX_RUNTIME_SECCOMP` | on | `0` disables the extra seccomp filter. Overrides `runtime.seccomp`. |
| `OPENCODE_SANDBOX_RUNTIME_TTY` | `isolated` | Terminal attachment. `isolated` runs the sandboxed command in its own terminal session (bwrap `--new-session`), blocking `TIOCSTI` injection but breaking TUI resize in tmux/terminals; `shared` keeps the TUI in the terminal's session so resizing works and blocks `TIOCSTI` via the seccomp filter instead (fatal with `runtime.seccomp: false`). Overrides `runtime.tty`. |
| `OPENCODE_SANDBOX_RUNTIME_EXTRA_ENV` | _(none)_ | Extra env var names to forward (e.g. `"EDITOR, PAGER"`). Secret-like names are rejected. Overrides `runtime.extra_env`. |
| `OPENCODE_SANDBOX_NETWORK_TUNNEL_IDLE` | `1800` | Seconds without traffic before a proxy tunnel closes. `0` disables the limit. Overrides `network.tunnel_idle`. |
| `SDKMAN_DIR` | `$HOME/.sdkman` | SDKMAN directory; its `var/` is bound writable when present. Env-only. |
| `JAVA_HOME` | `$SDKMAN_DIR/candidates/java/current` | Java home added to the sandbox `PATH`. Env-only. |

The sandboxed process starts from a cleared environment: only `HOME`, `PATH`,
`SDKMAN_DIR`, `JAVA_HOME`, the proxy variables, and a small locale/terminal
passthrough list are forwarded. The in-sandbox `service.json` gets a
sandbox-only password and never the host one; with a persistent identity
(remote pairing or LAN) the password, route and endpoint are reused across runs
so clients reconnect.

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
- `./opencode-sandbox.yaml` is project-local, untrusted input but accepts every
  key. It is mounted read-only into the sandbox (an empty read-only placeholder
  when it is absent), so the sandboxed workload cannot modify or create it, and
  the launcher's only write (the persistent port) happens host-side before the
  sandbox starts. A config an untrusted repository ships is still applied as-is:
  review it before running an untrusted project, since it can weaken network,
  seccomp, env, remote-pair, identity or LAN isolation.
- Persistent identities live in `~/.local/state/opencode-sandbox/identity/` and
  are never bound into the sandbox; only the OpenTunnel key/certificate
  directory is exposed there (writable). The sandbox password and route are
  launcher-owned `0600` files, distinct from the host password.
- LAN access is plain HTTP with Basic auth: the password and session data are
  sniffable by anyone on the same network, and `0.0.0.0` exposes on every
  interface. The relay forwards only to the fixed sandbox port, so it does not
  widen egress. Prefer `pairing.lan: auto` or an explicit LAN address.
- Remote pairing publishes the sandbox server on host loopback (still behind
  the sandbox password) so the launcher can request a pairing code. One-time
  pairing links live in `~/.local/state/opencode-sandbox/pair/<key>.json` and
  `pair/<key>-qr.txt` (`0600`, outside the sandbox binds) until they expire.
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

# End-to-end through real bwrap/pasta with a stub `opencode` (opt-in)
OPENCODE_SANDBOX_E2E=1 python3 -m unittest discover -s tests -v
```

Tests never write into the repository: every run uses a temporary `HOME`.

## License

MIT — see [LICENSE](LICENSE).
