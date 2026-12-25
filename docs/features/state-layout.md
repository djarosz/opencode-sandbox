# Host state layout (`project/<key>` + `shared`)

Status: **implemented**
Audience: coding agents working on the launcher and reviewers checking state
paths, sandbox binds and identity/TLS scoping.
Scope: `opencode-sandbox` (the single-file launcher), project state directory,
identity store, generated TLS directory, proxy logs, tests, README and sample
config.

---

## 1. Summary

The launcher keeps all persistent host-side state under
`~/.local/state/opencode-sandbox/` (`SANDBOX_ROOT`). Earlier versions split one
logical sandbox across several top-level directories (`identity/project-<key>/`,
`projects/<key>/`, `proxy/`, `tls/`), which made it unclear what lives where.

This spec defines the layout: **one directory per sandbox instance**, with
subdirectories per concern, and a single `shared/` root for the shared identity
scope.

```
~/.local/state/opencode-sandbox/          (0700)
├── project/                              (0700, per-project parent)
│   └── <project.key>/                    (0700, one per sandbox instance)
│       ├── state/                        (0700, bound into the sandbox)
│       │   ├── service-config-<pid>.json
│       │   ├── config-<pid>/             (writable config copy; remote pair)
│       │   └── .net-sync-<pid>-<ns>
│       ├── identity/                     (0700, project identity scope)
│       │   ├── .lock
│       │   ├── service.json              (password, remote.route, remoteAccepted)
│       │   └── opentunnel/               (tunnel keys; bound into sandbox for remote)
│       ├── tls/                          (0700, generated TLS pair)
│       │   ├── <primary>_<YYYYMMDD>.crt
│       │   └── <primary>_<YYYYMMDD>.key
│       └── proxy/                        (0700, launcher-side network logs)
│           ├── sandbox-proxy.log
│           ├── lan-relay.log
│           ├── pasta.pid
│           ├── pasta.log
│           └── slirp.log
└── shared/                               (0700, shared identity scope)
    ├── identity/                         (.lock, service.json, opentunnel/)
    └── tls/                              (generated TLS pair for shared scope)
```

Rules:

- A sandbox instance is either `project/<project.key>/` or (for
  `project.identity: shared`) the `shared/` root itself.
- Only `<instance>/state/` is bound into the sandbox (as the in-sandbox
  `~/.local/state/opencode`). `identity/`, `tls/` and `proxy/` are siblings of
  `state/`, so they are never exposed to the sandboxed process — including the
  generated TLS private key, which therefore needs no `--tmpfs` masking.
- The identity lock lives inside the identity directory
  (`<instance>/identity/.lock`), so the lock scope equals the identity scope.
- File names inside `<instance>/` are key-free and (except the per-run state
  files) PID-free: the directory already scopes them per project. Network logs
  are append-only and rotated by size at startup (`proxy/sandbox-proxy.log`,
  `proxy/lan-relay.log`, `proxy/pasta.log`, `proxy/slirp.log`); `pasta.pid` is
  overwritten every run (it is pasta's readiness signal, content-checked
  against the spawned PID). Only per-run state files keep a PID suffix
  (`state/service-config-<pid>.json`, `state/config-<pid>`,
  `state/.net-sync-<pid>-<ns>`) so concurrent launches of one project do not
  rewrite each other's port or config copy. Generated TLS file names encode
  the certificate primary identity (`pairing.tls.host` or the first
  `pairing.lan_addresses` entry) and UTC expiry date, not the project key.
- Files are created with no-follow/atomic semantics (`O_NOFOLLOW`, `0600`
  files, `0700` directories) consistent with the launcher's other private
  files.

---

## 2. Constants and helpers

- `PROJECT_DIR_NAME = "project"`, `SHARED_DIR_NAME = "shared"`.
- Subdirectory names: `STATE_SUBDIR = "state"`, `IDENTITY_SUBDIR = "identity"`,
  `TLS_SUBDIR = "tls"`, `PROXY_SUBDIR = "proxy"`.
- `RESERVED_KEYS = frozenset({PROJECT_DIR_NAME, SHARED_DIR_NAME})`: a project
  key (`OPENCODE_SANDBOX_PROJECT_KEY` / `project.key`) must never collide with
  a top-level launcher-owned directory. Legacy reserved names (`identity`,
  `pair`, `proxy`, `projects`, `tls`) are no longer reserved.
- `identity_dir_path(scope, project_key)` →
  `SANDBOX_ROOT/project/<key>/identity` or `SANDBOX_ROOT/shared/identity`.
- `tls_dir_path(scope, project_key)` → `SANDBOX_ROOT/project/<key>/tls` or
  `SANDBOX_ROOT/shared/tls` (off scope is treated as project scope).
- `main()` computes `project_state_root = SANDBOX_ROOT/project/<key>` and
  `sandbox_state_dir = project_state_root/state`; the proxy/LAN/backend log
  directory is `project_state_root/proxy`.

---

## 3. Migration (clean break)

Directories from earlier layouts are **never read and left untouched**; the
user cleans them up manually:

- v1 flat layout: `~/.local/state/opencode-sandbox/<project.key>/`
- interim layout: `~/.local/state/opencode-sandbox/projects/<project.key>/`
- identity store: `~/.local/state/opencode-sandbox/identity/`
  (`project-<key>/` and `shared/` children)
- generated TLS: `~/.local/state/opencode-sandbox/tls/`
- network logs: `~/.local/state/opencode-sandbox/proxy/`
- unused: `~/.local/state/opencode-sandbox/pair/`

Consequence: a persisted pairing (sandbox password, remote route, OpenTunnel
identity) from a previous version is not picked up; the next run re-pairs and
re-claims the port. This is accepted (explicit project decision) because the
state is cheap to recreate and migration code would permanently complicate the
path helpers.

---

## 4. Testing

- Per-project layout: `project/<key>/state` exists (0700); `identity/`, `tls/`,
  `proxy/` are absent for a default offline run.
- Shared scope: `shared/identity/.lock` exists; `project/<key>/identity` is not
  created.
- Proxy mode: proxy and LAN relay logs are `project/<key>/proxy/sandbox-proxy.log`
  and `project/<key>/proxy/lan-relay.log`; no top-level `proxy/` is created.
- Reserved keys: `project` and `shared` are rejected as project keys.
- Old layouts are untouched by new runs (flat `<key>/` and `projects/<key>/`
  markers survive a run with the same key).
- Generated TLS never appears in the sandbox `bwrap` argv (no tmpfs mask, no
  bind of the TLS directory).
