# LAN pairing TLS (`pairing.tls`)

> Note: `pairing.mode: both` also enables the LAN relay and `pairing.tls` for
> it; see `docs/features/pairing-both.md`.

Status: **implemented**
Audience: coding agents implementing the feature and reviewers checking config,
TLS and state-layout behaviour.
Scope: `opencode-sandbox` (the single-file launcher), YAML config, project state
layout, `LanRelay`, tests, README and sample config.

---

## 1. Summary

LAN pairing currently serves plain HTTP through the host-side `LanRelay`
(`pairing.mode: lan`). Traffic — including the sandbox password (Basic auth),
session cookies and API/WebSocket data — is sniffable by anyone on the LAN.

This feature adds TLS termination at the host-side relay, configured through a
new nested config group:

```yaml
pairing:
  tls:
    mode: off       # off | generate | on
    host: ""        # optional hostname override; mandatory with lan_addresses=0.0.0.0
    cert: ""        # mode=on only; may be a fullchain PEM
    key: ""         # mode=on only
```

Default remains `mode: off` (plain HTTP, unchanged behaviour). When TLS is
enabled the LAN URL becomes `https://<effective_host>:<port>` and pairing is
performed inside the sandboxed TUI with:

```sh
opencode pair --url https://<effective_host>:<port>
```

TLS is terminated on the host by `LanRelay`; the sandboxed opencode server
remains plain HTTP on its loopback port. Certificate and private key never enter
the sandbox.

Out of scope: native TLS in opencode itself (upstream `serve`/`service` exposes
no cert/key options), a bundled external reverse proxy, and client certificate
authentication.

---

## 2. Config surface

### 2.1 Keys and environment variables

| YAML key | Env var | Values / default |
| --- | --- | --- |
| `pairing.tls.mode` | `OPENCODE_SANDBOX_PAIRING_TLS_MODE` | `off` (default), `generate`, `on` |
| `pairing.tls.host` | `OPENCODE_SANDBOX_PAIRING_TLS_HOST` | hostname string, default empty |
| `pairing.tls.cert` | `OPENCODE_SANDBOX_PAIRING_TLS_CERT` | path to cert or fullchain PEM, default empty |
| `pairing.tls.key` | `OPENCODE_SANDBOX_PAIRING_TLS_KEY` | path to private key PEM, default empty |

The built-in YAML reader currently rejects nesting deeper than one level. It
must support `pairing` → `tls` → leaves. Extend `CONFIG_GROUPS` /
`CONFIG_KEY_ENV` (or equivalent schema) so `pairing.tls.mode`,
`pairing.tls.host`, `pairing.tls.cert`, `pairing.tls.key` map 1:1 to the env
vars above, with the usual precedence (env > project YAML > user YAML >
default). Unknown groups/keys, wrong types and malformed YAML remain fatal.

### 2.2 Validation rules

- `mode` must be one of `off`, `generate`, `on`.
- `mode=off`: `host`, `cert`, `key` are ignored (no path access or validation).
- `mode=generate`: `cert` and `key` are ignored; `host` is used for the
  certificate CN/SAN. `openssl` is required when generation/selection runs.
- `mode=on`: `cert` and `key` must both be given, non-empty, readable and a
  valid matching cert/key pair when the LAN relay is active. They are ignored
  when `pairing.mode` is neither `lan` nor `both` (no error for missing params
  outside LAN modes).
- `cert` may contain a leaf certificate followed by intermediate/CA certificates
  (fullchain PEM). Pass the whole file to `SSLContext.load_cert_chain()` so the
  fullchain is presented in the TLS handshake.
- Paths for `cert`/`key`: expand `~`; resolve relative paths from the launcher's
  working/project directory.
- `pairing.tls.host` accepts an IP literal or a valid DNS hostname.
- TLS settings are only active when `pairing.mode` is `lan` or `both` (the
  modes that start `LanRelay`).

---

## 3. Hostname, CN and advertised URL

Effective host selection, in order:

1. `pairing.tls.host` if set.
2. Otherwise the normalized first entry of `pairing.lan_addresses`:
   - configured DNS hostname -> lowercase hostname;
   - IPv4 literal -> its IPv4 string;
   - `private` -> resolved private IPv4;
   - `0.0.0.0` -> fatal in `mode=generate` (requires `pairing.tls.host`).

In `mode=generate`, `pairing.lan_addresses=0.0.0.0` still requires
`pairing.tls.host`. The generated certificate SAN covers all configured
addresses (hostnames as DNS names, IPv4s/`private`/`0.0.0.0` expansion as IP
SANs) plus `pairing.tls.host` when set. Advertised URLs list every configured
entry in order, with `pairing.tls.host` prepended as primary; in `mode=on`
`host` is optional and without it each configured entry (all advertised
private IPv4s for `0.0.0.0`) is advertised.

Binding uses every resolved IPv4 from `resolve_lan_addresses()`. For a
hostname `lan_addresses` entry (or `tls.host`), the advertised/pairing URL uses
the name, not the resolved IP, so TLS hostname verification matches.

`print_lan_pairing` prints `https://<effective_host>:<port>` when TLS is active
and `http://<address>:<port>` otherwise. Update the pairing hint and docs to show
`opencode pair --url https://...`. CORS origins must use the matching scheme.

---

## 4. `mode=generate` certificate lifecycle

### 4.1 Generation

Requires `openssl` on the host; fail closed with a clear error when missing.

Generate a self-signed certificate:

- EC P-384 key (`secp384r1`).
- CN = effective host/IP from §3.
- SAN extension covering the effective DNS name and/or IP address(es); CN alone
  is not sufficient for modern clients.
- One-year validity (`-days 365`).
- Self-signed; no CA chain needed for generated certs.

### 4.2 Storage

| `project.identity` | Generated TLS directory |
| --- | --- |
| `project` (default) | `~/.local/state/opencode-sandbox/project/<project.key>/tls/` |
| `shared` | `~/.local/state/opencode-sandbox/shared/tls/` |
| `off` | treat as project scope: `~/.local/state/opencode-sandbox/project/<project.key>/tls/` |

Generated files are host-only and never bind-mounted into the sandbox.

Permissions: directory `0700`; key and cert files `0600`; created with
no-follow/atomic semantics consistent with the launcher's other private files.

### 4.3 File names and selection

For the current primary identity (see §3):

- `<primary>_<YYYYMMDD>.key`
- `<primary>_<YYYYMMDD>.crt`

`YYYYMMDD` is the UTC expiration date. Selection scans the TLS directory for
`<primary>_<YYYYMMDD>.crt` with matching `.key` stem and cleans up stale
generated pairs for other primary identities in the same directory:

- Valid, unexpired and identity matches effective CN/SAN: reuse it.
- Missing pair: generate a new pair.
- Expired pair: generate a new pair and remove the previous expired pair.
- Key missing/mismatched, cert unreadable, or identity (CN/SAN) does not match
  the current effective host/IP (e.g. `pairing.tls.host` changed): regenerate and
  remove the previous generated pair.
- Only remove generated files matching the `<host>_<YYYYMMDD>.{crt,key}`
  pattern in the TLS directory; never remove unrelated files or user-supplied
  `mode=on` certificates/keys.

Concurrency: shared scope already holds the identity lock; project scope should
use atomic temp generation/rename so concurrent runs cannot observe a partial
pair.

---

## 5. `mode=on` behaviour

- Load supplied `cert` + `key` into `ssl.SSLContext(PROTOCOL_TLS_SERVER)`.
- Fail closed with a clear `die()` if files are missing/unreadable, invalid, or
  key does not match certificate (only when LAN relay is active).
- Accept leaf+chain fullchain PEM in `cert`.
- Advertise `https://<effective_host>:<port>` using `tls.host` if given,
  otherwise §3 (for `lan_addresses=0.0.0.0` without `host`, advertise each
  `https://<advertised_ip>:<port>`).
- No automatic generation or removal of supplied files.
- Trust the user: do not validate that the supplied certificate CN/SAN matches
  the advertised host.

---

## 6. `LanRelay` TLS termination

- `LanRelay.__init__` accepts an optional `ssl.SSLContext`.
- Pass the context to `asyncio.start_server` when active; leave existing
  connection limit, idle timeout, fixed upstream, logging and shutdown logic
  unchanged.
- Log TLS handshake failures without crashing the relay or dropping other
  connections.
- Upgrade originates only from `LanRelay`; `SandboxProxy` (outbound allowlist)
  is unchanged.

---

## 7. Project state directory unification

Unify project-scoped state under a `projects/` parent:

- Old: `~/.local/state/opencode-sandbox/<project.key>/...`
- New: `~/.local/state/opencode-sandbox/projects/<project.key>/...`
- Superseded by `docs/features/state-layout.md`
  (`project/<project.key>/...`); this section is kept for historical context.

Update all project-state references:

- `sandbox_state_dir` and `service-config-<pid>.json`
- per-run config directory `config-<pid>`
- `.net-sync-*` files
- stale-file/dir sweeps
- state bind mount target
- generated TLS directory (project scope)

Reserved top-level names under `SANDBOX_ROOT` must include `projects` and `tls`
(alongside `identity`, `pair`, `proxy`). Old flat per-project directories from earlier versions are ignored and left
untouched; the user cleans them up manually. The launcher creates and uses only
the new `projects/<project.key>` path.

> Superseded: reserved names are now exactly `project` and `shared`, and the
> layout is `project/<project.key>/{state,identity,tls,proxy}` +
> `shared/{identity,tls}` — see `docs/features/state-layout.md`.

---

## 8. Implementation map

- Config schema/parser: nested `pairing.tls` support, env mapping, validation in
  `parse_sandbox_yaml`, `read_sandbox_config_file`, `apply_sandbox_config`,
  `CONFIG_GROUPS`, `CONFIG_KEY_ENV`.
- TLS helpers: resolve effective host, select/load/generate certificate pairs,
  openssl invocation (P-384, CN/SAN, `-days 365`, `YYYYMMDD` expiry check),
  private-dir/file permissions, cleanup of expired/mismatched pairs.
- Runtime wiring: only when `pairing.mode` is `lan` or `both`; construct
  `SSLContext` or generated pair before starting `LanRelay`; pass to
  `LanRelay`.
- Output/docs: `print_lan_pairing` scheme and host, module docstring, README,
  `opencode-sandbox-sample.yaml`.
- State layout: `projects/<project.key>` path change and reserved names.

---

## 9. Testing plan

- Nested YAML parsing and env/validation for `pairing.tls.*` (including type
  errors, unknown nested keys, precedence).
- `mode=off` ignores invalid `cert`/`key`/`host` paths.
- `mode=on` requires `cert`+`key` when LAN is active; missing params ignored
  when `pairing.mode` is not `lan`/`both`; fullchain PEM loads and handshake
  presents chain.
- `mode=generate`:
  - `openssl` missing fails closed.
  - P-384, CN/host override, SAN for DNS/IP, one-year validity, `YYYYMMDD` name.
  - reuse valid pair; regenerate expired and remove previous; regenerate on
    host/identity mismatch; remove previous generated pair only.
  - permissions `0700`/`0600`; project vs shared directory selection.
  - `lan_addresses=0.0.0.0` requires `tls.host`; hostname entry URL uses name.
- `LanRelay` TLS handshake succeeds and forwards to a loopback test upstream;
  plain HTTP still works in `mode=off`.
- Project state moves to `projects/<project.key>`; reserved keys include
  `projects` and `tls`; update existing path assertions and baseline count.
  (Later superseded by `docs/features/state-layout.md`.)
- `~` expansion and relative `cert`/`key` paths.

---

## 10. Resolved decisions

1. `pairing.tls.host` is required only in `mode=generate` (including
   `lan_addresses=0.0.0.0`). In `mode=on` the user supplies their own
   certificate and `host` is optional.
2. `mode=on` trusts the user's certificate; do not validate CN/SAN against the
   advertised host.
3. Old flat `SANDBOX_ROOT/<project.key>` state directories are ignored and left
   untouched for the user to clean up manually.
4. `pairing.tls.host` accepts an IP literal or a DNS hostname.
