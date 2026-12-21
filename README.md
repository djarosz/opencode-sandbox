# opencode-sandbox

Run the [opencode](https://opencode.ai) CLI inside a [bubblewrap](https://github.com/containers/bubblewrap) sandbox with configurable network isolation.

`opencode-sandbox` is a single-file, dependency-free Python launcher. It wraps the real `opencode` binary in a `bwrap` sandbox, clears the environment, locks down the writable scope, and — by default — routes all outbound traffic through a host-side HTTPS `CONNECT` proxy with a host allowlist, so the sandboxed agent can only reach the services you approve.

> **Scope:** this is a *write-scope and network* sandbox, not a confidentiality boundary. See [Security model](#security-model).

## Features

- **Single file, no packaging.** The `opencode-sandbox` script *is* the product — stdlib-only Python 3, no installer, no build step.
- **Network isolation in three modes.** `proxy` (allowlisted `CONNECT` proxy, default), `offline` (loopback only), or `host` (legacy, shared network).
- **Host allowlist.** Exact hosts and `*.domain` wildcards, enforced by a host-side asyncio proxy. Even allowlisted names are refused if they resolve to private/reserved ranges.
- **Transport backends.** `pasta` (splice-only, egress limited to the proxy) by default; `slirp4netns` as an opt-in fallback with an automatic nftables egress lock when `nft`/`nsenter` are present.
- **Defense in depth.** A hand-built seccomp BPF filter passed to `bwrap --seccomp` (toggle with `OPENCODE_SANDBOX_SECCOMP=0`).
- **Tidy isolation.** Read-only `~/.config/opencode`, cleared environment, `O_NOFOLLOW` + `0600`/`0700` files, PID-suffixed per-run state so concurrent launches don't clash, and stale-artifact sweeping for SIGKILL debris.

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
cd ~/my-project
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
OPENCODE_SANDBOX_NET=proxy opencode-sandbox run "..."

# No network at all (loopback only)
OPENCODE_SANDBOX_NET=offline opencode-sandbox run "..."

# Legacy: share the host network (no isolation)
OPENCODE_SANDBOX_NET=host opencode-sandbox run "..."
```

### Extending the allowlist

```sh
OPENCODE_SANDBOX_ALLOW_HOSTS="api.example.com *.example.com" \
  opencode-sandbox run "..."
```

### Remote pairing

Let `opencode pair --remote` work from inside the sandbox (adds a writable copy
of `~/.config/opencode` and the relay hosts to the allowlist):

```sh
OPENCODE_SANDBOX_REMOTE_PAIR=1 opencode-sandbox pair --remote
```

> This exposes the sandbox's own server to the internet and lets the sandbox
> modify a copy of your config tree. Off by default.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `OPENCODE_SANDBOX_NET` | `proxy` | Network mode: `proxy`, `offline`, or `host`. |
| `OPENCODE_SANDBOX_NET_BACKEND` | `auto` | Userspace helper for `proxy` mode: `auto` (require pasta, fail closed), `pasta`, or `slirp4netns` (weaker, opt-in). |
| `OPENCODE_SANDBOX_ALLOW_HOSTS` | provider list | Space/comma-separated host allowlist; exact hosts and `*.domain`. Empty is a fatal error in `proxy` mode. |
| `OPENCODE_SANDBOX_KEY` | hash of project path | Override the per-project state key. Must match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. |
| `OPENCODE_SANDBOX_PORT` | random 42000–49999 | In-sandbox opencode server port (1–65535). |
| `OPENCODE_SANDBOX_REMOTE_PAIR` | off | `1`/`true`/`yes`/`on` enables `opencode pair --remote` support. |
| `OPENCODE_SANDBOX_SECCOMP` | on | `0` disables the extra seccomp filter. |
| `OPENCODE_SANDBOX_PASS_ENV` | _(none)_ | Extra env var names to forward (e.g. `"EDITOR, PAGER"`). Secret-like names are rejected. |
| `OPENCODE_SANDBOX_TUNNEL_IDLE` | `1800` | Seconds without traffic before a proxy tunnel closes. `0` disables the limit. |
| `SDKMAN_DIR` | `$HOME/.sdkman` | SDKMAN directory; its `var/` is bound writable when present. |
| `JAVA_HOME` | `$SDKMAN_DIR/candidates/java/current` | Java home added to the sandbox `PATH`. |

The sandboxed process starts from a cleared environment: only `HOME`, `PATH`,
`SDKMAN_DIR`, `JAVA_HOME`, the proxy variables, and a small locale/terminal
passthrough list are forwarded. The in-sandbox `service.json` gets a random
per-run password and never the host one.

### YAML config file

Settings can also be placed in `~/.config/opencode-sandbox/opencode-sandbox.yaml`
(user-wide, all keys) or `./opencode-sandbox.yaml` (project; overrides the user
file per key). Real `OPENCODE_SANDBOX_*` environment variables always take
precedence. Because the project tree is writable from inside the sandbox and may
come from an untrusted repository, the project file may only set `port` and
`tunnel_idle`; isolation-affecting keys (`net`, `net_backend`, `allow_hosts`,
`key`, `remote_pair`, `seccomp`, `pass_env`) are rejected there and must be set
in the user config or environment. The file is parsed with a small built-in
YAML-subset reader (comments, scalars, booleans, ints/floats, quoted strings,
block/flow lists; no nested mappings, anchors or tabs). Unknown keys, wrong
types and malformed YAML are fatal.

```yaml
net: proxy                 # proxy | offline | host
net_backend: auto          # auto | pasta | slirp4netns
allow_hosts:               # list or a space/comma-separated string
  - openrouter.ai
  - models.dev
  - "*.opencode.ai"
key: my-project-key        # optional state-dir key
port: 42000                # optional, 1-65535
remote_pair: false         # true | false
seccomp: true              # false disables the seccomp filter
pass_env:                  # list or comma-separated string
  - EDITOR
  - PAGER
tunnel_idle: 1800          # seconds; 0 disables
```

Keys map to the env vars above: `net` → `OPENCODE_SANDBOX_NET`,
`net_backend` → `OPENCODE_SANDBOX_NET_BACKEND`, `allow_hosts` →
`OPENCODE_SANDBOX_ALLOW_HOSTS`, `key` → `OPENCODE_SANDBOX_KEY`, `port` →
`OPENCODE_SANDBOX_PORT`, `remote_pair` → `OPENCODE_SANDBOX_REMOTE_PAIR`,
`seccomp` → `OPENCODE_SANDBOX_SECCOMP`, `pass_env` →
`OPENCODE_SANDBOX_PASS_ENV`, `tunnel_idle` → `OPENCODE_SANDBOX_TUNNEL_IDLE`.

See `opencode-sandbox-sample.yaml` in the repository for the full example.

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
- `./opencode-sandbox.yaml` is project-local, untrusted input: it may only set
  `port` and `tunnel_idle`, so an untrusted repository or the sandboxed workload
  cannot use it to weaken network, seccomp, env or remote-pair isolation on a
  later run. Isolation-affecting settings belong in the user config or env.

The correct default is **fail closed**: if the required network helper is
missing, the launcher reports a startup failure rather than silently weakening
isolation.

## Testing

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
