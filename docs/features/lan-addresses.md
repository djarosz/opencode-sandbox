# Multiple LAN addresses (`pairing.lan_addresses`)

Status: **proposed** (task definition; not implemented)
Audience: coding agents implementing the change and reviewers checking config,
LAN exposure, TLS and state-layout behaviour.
Scope: `opencode-sandbox` (single-file launcher), YAML config, env vars,
`LanRelay`, generated TLS certificate naming/SAN/CN, tests, README, sample
config and module docstring.

---

## 1. Summary

Replace the single `pairing.lan_addr` with `pairing.lan_addresses`, a list of
IPv4 addresses and/or DNS hostnames. The LAN relay exposes the sandbox server
on **all** configured addresses (and on every IPv4 address a configured
hostname resolves to), not just the first.

In `pairing.tls.mode=generate`:

- All configured entries are included in the certificate SAN (IP entries as IP
  SANs, hostname entries as DNS SANs; `private`/`0.0.0.0` expand as below).
- Without `pairing.tls.host`, the first configured entry is the certificate CN
  and the generated-file name prefix.
- With `pairing.tls.host`, `pairing.tls.host` is the CN and file-name prefix,
  and all configured entries are added to the SAN (including `tls.host`
  itself).

Hard rename: `pairing.lan_addr` / `OPENCODE_SANDBOX_PAIRING_LAN_ADDR` are
removed; no compatibility alias is kept.

---

## 2. Config surface

### 2.1 Keys and environment variables

| YAML key | Env var | Values / default |
| --- | --- | --- |
| `pairing.lan_addresses` | `OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES` | non-empty list of IPv4 literals, `private`, or DNS hostnames; default `[127.0.0.1]` |

- Env var accepts the usual space/comma-separated form (`split_patterns`).
- YAML accepts a list of strings, or a single string using the same
  space/comma-separated form (consistent with `network.allow_hosts` and
  `pairing.lan_cors`).
- Update `CONFIG_GROUPS`, `CONFIG_KEY_ENV`, `_config_file_value`,
  `DEFAULT_LAN_ADDR` (rename/replace with list default), module docstring,
  `README.md`, `opencode-sandbox-sample.yaml`, and existing docs
  (`pairing-tls.md`, `state-layout.md`) that reference `lan_addr`.
- Reject `OPENCODE_SANDBOX_PAIRING_LAN_ADDR` at startup with a clear error
  naming `OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES` (same fail-closed style as
  other legacy env renames). An old YAML `pairing.lan_addr` already fails as an
  unknown key.
- Update config validation tests, including the existing invalid-type case for
  `pairing.lan_addr` (e.g. a non-string/non-list value and an empty list must
  fail).

### 2.2 Validation

- List must be non-empty; blank items, non-string items and malformed entries
  are fatal.
- Each entry is one of:
  - IPv4 literal (`0.0.0.0` allowed only as a sole list entry; mixing it with
    other entries is fatal);
  - `private` (discover the private non-loopback IPv4 as today);
  - DNS hostname resolved to IPv4 (all returned IPv4 addresses are used, in
    resolver order, deduplicated).
- Every resolved bind IPv4 must pass a bindability probe (bind to port 0).
  Resolution failure, no IPv4 result, or a non-bindable address warns/exits
  non-zero before the proxy, relay and sandbox start (current behaviour).
- Duplicate resolved values are deduplicated while preserving order.
- CORS validation and semantics are unchanged.

---

## 3. Exposure / binding semantics

- Replace the single `LanRelay` listener with listeners on **all** resolved
  IPv4 bind addresses, all serving the same TLS context (if any) and forwarding
  to the same pasta-published upstream `127.0.0.1:<publish_port>` on the same
  sandbox port.
- `0.0.0.0` remains a single wildcard listener.
- A hostname entry binds every IPv4 address it resolves to; the advertised URL
  uses the configured hostname (not the resolved IP).
- Startup is all-or-nothing: if any listener fails to bind (e.g. port in use)
  or starts late, stop the already-started listeners/proxy and `die()` with a
  message naming the failing address and port. Clean up all listeners in
  `finally` as today.
- The error message for an in-use port covers multi-address binds; existing
  single-address wording may be generalized.
- Advertised/pairing URLs (`print_lan_pairing`) list every configured entry in
  order, with:
  - `private` → discovered private IPv4;
  - `0.0.0.0` → all advertised private IPv4s with route IP first (current
    `lan_pairing_addresses` behaviour);
  - hostname/IP literal → preserved as configured;
  - `pairing.tls.host`, when set, prepended as the primary advertised host;
  - duplicates removed, preserving order.
- Scheme stays `https` when TLS is active, `http` otherwise; CORS hint logic is
  unchanged.
- Pasta invocation and `--splice-only` upstream remain single-publish/loopback;
  the host relay is still the only LAN ingress and is not an open proxy.
- `LanRelay` API may accept a sequence of bind hosts (preferred: one asyncio
  loop/server set sharing handlers/log/TLS and shutdown) or the launcher may
  manage one relay per address; tests assert behaviour, not the internal shape.

---

## 4. `pairing.tls.mode=generate`

### 4.1 CN, SAN and file-name base

Define the **primary identity**:

1. `pairing.tls.host` if set (validated IP literal or DNS hostname as today);
2. otherwise the normalized first entry of `pairing.lan_addresses`:
   - IPv4 literal → its IPv4 string;
   - hostname → lowercase hostname;
   - `private` → resolved private IPv4;
   - `0.0.0.0` → fatal: still requires `pairing.tls.host` (wildcard has no
     single certificate identity), as today.

Rules:

- Certificate CN = primary identity.
- File-name prefix = primary identity (`<primary>_<YYYYMMDD>.crt/.key`),
  including when `pairing.tls.host` is set. This deliberately changes the old
  behaviour where filenames followed the raw `lan_addr` even with `tls.host`.
- SAN = all certificate identities, deduplicated:
  - every entry in `pairing.lan_addresses` expanded as: IPv4 → IP SAN,
    hostname → DNS SAN (configured name, not resolved IP), `private` →
    discovered IPv4, `0.0.0.0` → all advertised private IPv4s (requires
    `tls.host`);
  - `pairing.tls.host`, when set, always included as an IP/DNS SAN in addition
    to being CN.
- Existing reuse/regeneration logic compares CN and the full SAN set; any
  change in order/first entry/`tls_host`/expanded IPs regenerates. Reuse still
  requires valid unexpired matching cert/key.
- Generated files remain `<primary>_<YYYYMMDD>.{crt,key}` (UTC expiry date,
  mode `0600`, dir `0700`, atomic temp+rename, host-only).
- Cleanup removes superseded generated pairs for the current primary prefix as
  today, and should also remove stale generated pairs left by a previous
  primary identity when they belong to the generated
  `<host>_<YYYYMMDD>.{crt,key}` pattern in the same TLS directory. Never remove
  unrelated files or user-supplied `mode=on` certificates/keys.

`mode=on` is unchanged in trust model (no CN/SAN validation), but advertises
all configured entries as in §3. `mode=off` ignores `tls.host` as today.

---

## 5. Implementation map

- Constants/config: `DEFAULT_LAN_ADDR` replacement, `CONFIG_GROUPS`,
  `CONFIG_KEY_ENV`, `_config_file_value`, legacy env rejection list, module
  docstring.
- Resolution: replace `resolve_lan_address`/single raw value with a list-aware
  resolver returning resolved bind IPv4 list + advertised hosts + display
  entries; keep `discover_lan_ip`, `lan_pairing_addresses`,
  `valid_tls_host` semantics.
- Relay/runtime: `LanRelay` multi-listen (or multi-instance lifecycle), startup
  all-or-nothing and cleanup; `main()` passes the resolved bind list and prints
  all advertised hosts.
- TLS: `lan_advertised_hosts`, `lan_tls_primary_host`, `lan_tls_san_hosts`,
  `prepare_lan_tls`, `select_or_generate_tls_pair`, `generate_tls_pair` updated
  for lists and primary-based naming/cleanup.
- Docs/config: README, sample YAML, `pairing-tls.md`, `state-layout.md`,
  module docstring.

---

## 6. Testing plan

- Config parsing/env/validation for `pairing.lan_addresses`:
  YAML block/inline list, scalar comma/space string, env list, empty list,
  blank/non-string items, invalid IPv4/hostname, `0.0.0.0` alone vs mixed,
  duplicates, default `[127.0.0.1]`, legacy env rejection.
- Multi-address resolution:
  - two IP literals → two listeners, each forwards to the published upstream;
  - hostname resolving to multiple IPv4s → listeners on all, advertised URL
    uses hostname;
  - `private` plus explicit IP; duplicate resolution deduped;
  - non-bindable/failed entry fails before proxy/relay/sandbox starts;
  - bind failure on the second address cleans up the first and proxy;
  - `0.0.0.0` still advertises discovered private IPs.
- `print_lan_pairing` output order/scheme for all entries and `tls.host`.
- TLS `generate`:
  - no `tls.host`: first entry is CN and filename prefix; all entries in SAN
    (IP vs DNS SAN types); hostname first uses name; `private` first uses
    resolved IP/name;
  - `tls.host` set: CN and filename use `tls.host`; all `lan_addresses` plus
    `tls.host` in SAN;
  - `0.0.0.0` without `tls.host` still fails; with `tls.host` includes all
    advertised private IPs in SAN;
  - reuse when CN/SAN match; regenerate and cleanup when list/order/host
    changes; stale previous-prefix generated files removed, unrelated files
    kept;
  - existing P-384/expiry/permissions/project-vs-shared tests updated.
- `mode=on` advertises all entries, unchanged cert trust; `mode=off` works with
  multiple addresses.
- Update baseline test count/README references; optionally cover multi-listener
  path in E2E LAN test.

---

## 7. Resolved decisions / acceptance checkpoints

1. Hard rename `pairing.lan_addr` → `pairing.lan_addresses` and
   `OPENCODE_SANDBOX_PAIRING_LAN_ADDR` → `OPENCODE_SANDBOX_PAIRING_LAN_ADDRESSES`
   (no alias; legacy env rejected with a pointed error).
2. Service is exposed on every configured/resolved address, on the same port,
   with all-or-nothing startup and cleanup.
3. DNS entries are advertised by name but bound on every resolved IPv4.
4. `0.0.0.0` remains valid only as a sole entry and still requires
   `pairing.tls.host` in `mode=generate`.
5. Generated certificate CN and file-name prefix are `pairing.tls.host` when
   set, otherwise the first `lan_addresses` entry's normalized identity
   (`private` resolves to its IPv4). SAN contains all entries plus `tls.host`.
6. No implementation in this task; review/accept this definition before code
   changes.
