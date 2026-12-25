# Read-only extra paths (`runtime.readonly_paths`)

Status: **implemented**
Audience: coding agents implementing the feature and reviewers checking config
parsing, mount ordering and fail-closed validation.
Scope: `opencode-sandbox` (the single-file launcher), YAML config, bwrap mount
arguments, tests, README, sample config and the module docstring.

---

## 1. Summary

Add a user-controlled config setting that bind-mounts additional existing host
paths into the sandbox read-only, at the same path:

```yaml
runtime:
  readonly_paths:
    - /opt/toolchain
    - ~/reference-data
  readonly_paths_ignore_missing: false
```

Each configured path is resolved to a canonical absolute host path and mounted
with bwrap `--ro-bind <canonical> <canonical>` so the workload can read it but
cannot write it. The feature does not widen writable or network access.

Out of scope: writable extra binds, relative remapping (source path !=
destination path), overlay/recursive-symlink handling beyond canonical
resolution, and giving the project-local config file any role in selecting host
mounts.

---

## 2. Config surface

### 2.1 Keys and environment variables

| YAML key | Env var | Values / default |
| --- | --- | --- |
| `runtime.readonly_paths` | `OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS` | YAML list of non-empty path strings, or one colon-separated string; env is colon-separated; default empty (no extra mounts) |
| `runtime.readonly_paths_ignore_missing` | `OPENCODE_SANDBOX_RUNTIME_READONLY_PATHS_IGNORE_MISSING` | boolean; default `false` (missing paths are fatal) |

Both keys are added to `CONFIG_GROUPS["runtime"]`, `CONFIG_KEY_ENV` and the
sample config (pinned by the sample-key coverage test). The env names follow the
existing `group.leaf` → `OPENCODE_SANDBOX_<GROUP>_<LEAF>` mapping.

Precedence is the usual `env > project YAML > user YAML > default`, **except**
for the source restriction in §2.3.

Parsing rules:

- YAML list entries preserve spaces verbatim; entries containing `:` are
  rejected because the list is joined into the colon-separated value.
- A YAML scalar or env value is split on `:` (PATH-style). Empty entries in a
  colon-separated string (for example a trailing `:`) are fatal, not silently
  dropped.
- `""` / `[]` means no extra mounts (valid no-op).
- `runtime.readonly_paths_ignore_missing` accepts a YAML boolean
  (`true`/`false`). Through env or the YAML-to-env mapping it is `1`
  (true) or `0` (false), matching the launcher's existing boolean convention;
  any other value (including empty) is fatal.

### 2.2 Path resolution

- Expand a leading `~` to the host `HOME`.
- Resolve relative paths from the launcher's project directory, matching the
  existing `pairing.tls.cert`/`key` path convention.
- Resolve symlinks with strict canonical resolution (`Path.resolve(strict=True)`).
  Mount the canonical source at the **same canonical path** in the sandbox.
- A path that exists as a symlink to a missing target counts as missing.

### 2.3 User-only source restriction

`./opencode-sandbox.yaml` is untrusted repository content. Allowing it to name
arbitrary host paths would let a repository expose files such as `~/.ssh` to the
sandboxed workload. Therefore:

- Both `runtime.readonly_paths` and `runtime.readonly_paths_ignore_missing` are
  accepted only from the user-wide config file
  (`~/.config/opencode-sandbox/opencode-sandbox.yaml`) and from the real
  environment variables.
- If the project-local `./opencode-sandbox.yaml` sets either key, startup fails
  with an error naming the key and stating that it is user-config/env only.
  Even an empty value is rejected, rather than silently ignored.
- Enforce this where user and project files are distinguished
  (`load_sandbox_config`, `load_sandbox_config_parts`), not inside the shared
  YAML value converter which does not know the source file. `apply_sandbox_config`
  continues to use the restricted merge.
- Document this as the single exception to “both files accept every key” in the
  module docstring, README and sample config.

---

## 3. Validation

Run validation in `main()` on the host before preparing any network helpers,
relay or proxy; a bad value fails closed before any sandbox starts.

### 3.1 Structural checks (always fatal)

1. Reject `/` as a configured path.
2. Canonicalise each path (with `~` expansion and project-relative resolution).
3. Reject duplicate canonical paths.
4. Reject any canonical path equal to, or an ancestor of, a launcher-managed
   sandbox destination. This prevents a later mount from shadowing a mount the
   launcher owns. The managed set includes at least:
   - `/usr`, `/bin`, `/lib`, `/lib64`, `/proc`, `/dev`, `/sys`, `/tmp`, `/run`;
   - `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/hosts`, `/etc/ssl`,
     `/etc/ca-certificates`;
   - `HOME`, `project_dir`, `CONFIG_DIR`, `SHARE_DIR`, `STATE_DIR`, `CACHE_DIR`;
   - `project_dir / opencode-sandbox.yaml`;
   - `CONFIG_DIR / service.json` and `CONFIG_DIR / sandbox-bin`.
   A path *inside* one of these is allowed only where that is the feature (for
   example `~/reference-data` inside the sandbox `HOME` tmpfs, or a subdirectory
   of the writable project tree), provided the checks below pass.
5. Reject any canonical host source inside `SANDBOX_ROOT`
   (`~/.local/state/opencode-sandbox`). Those directories hold host-only
   identity, TLS, proxy logs and per-run state; a read-only bind must not expose
   them into the sandbox. Check the canonical target, so symlinks into the state
   root are caught too.
6. Reject paths on virtual/pseudo filesystems where a same-path ro bind is
   meaningless or unsafe (`/proc`, `/dev`, `/sys`, and their descendants), even
   when the source path exists on the host.

### 3.2 Existence checks

- Default (`readonly_paths_ignore_missing: false`): a missing source fails
  startup with a clear error naming the path. Only genuine “does not exist”
  errors (`FileNotFoundError`, including a dangling symlink) are treated as
  missing.
- With `readonly_paths_ignore_missing: true`: missing sources are skipped with a
  `warning: ...` on stderr, and the run continues.
- Structural violations from §3.1 and non-missing stat errors remain fatal under
  the ignore option.
- When all paths are ignored/empty, the renderer produces no extra argv.

### 3.3 Mount arguments

- Emit `--ro-bind <canonical> <canonical>` per accepted path, never
  `--ro-bind-try` (so a bind cannot silently disappear after validation).
- Append them to `extra_binds` after all launcher-managed binds (config, share,
  state, cache, system files and the existing extra binds), then let bwrap fail
  startup if a mount cannot be established.
- Sort accepted paths shallowest-first (then lexically) so nested mounts such as
  `/data` and `/data/sub` are applied parent before child deterministically.
- Do not change mount destination, permissions or ownership; `--ro-bind` is the
  only mount primitive. The workload sees files as read-only exactly like the
  existing `/usr` and `CONFIG_DIR` binds.

---

## 4. Security model

- Read-only binds never grant write access; they only expose additional host
  files to the sandbox. This does not turn the sandbox into a confidentiality
  boundary — it is already documented as a write-scope and network sandbox.
- The user-wide config/env restriction prevents an untrusted repository from
  requesting host-file mounts without explicit user action.
- Rejecting `SANDBOX_ROOT` sources keeps host-only identity/TLS/proxy state out
  of the sandbox even when the user configures a broad parent path; parent paths
  that would cover it via a different canonical spelling are covered by canonical
  resolution and the ancestor/destination checks.
- Rejecting shadowing destinations keeps `--ro-bind` entries from replacing the
  config, share, state, cache or system mounts the launcher relies on.
- Missing-path ignoring is opt-in and warns on every skipped entry, so a typo
  does not silently change isolation; the default stays fail fast.

---

## 5. Implementation map

- `opencode-sandbox`:
  - Add the two keys to `CONFIG_GROUPS["runtime"]` and `CONFIG_KEY_ENV`.
  - Extend `_config_file_value` for the path list/string and the boolean.
  - Enforce the user-only source restriction in `load_sandbox_config` /
    `load_sandbox_config_parts` (keep their signatures/behaviour otherwise).
  - Add helpers for boolean parsing, path splitting/canonicalisation and
    managed-destination overlap validation; resolve the list once in `main()`.
  - Append `--ro-bind` args to `extra_binds` and include them in the existing
    bwrap argv construction (all network modes).
  - Update the module docstring env/config list, path rules, security notes and
    the “both files accept every key” exception.
- `opencode-sandbox-sample.yaml`: add both keys with accepted values, defaults,
  env names, path rules, user-only note and missing-path behaviour.
- `README.md`: Configuration section (keys, source restriction, ignore option)
  and Security model note.
- `tests/test_opencode_sandbox.py`: tests in §6; keep the existing suite green
  and update the baseline count in `AGENTS.md` only if the suite count checks
  require it.

---

## 6. Test plan

Unit / behavioural:

- Config parsing: list form, scalar colon-separated form, empty default,
  spaces in list entries, `~` and project-relative resolution, invalid boolean,
  empty colon entry, wrong YAML types.
- Sample coverage: `runtime.readonly_paths` and
  `runtime.readonly_paths_ignore_missing` present and correct in the sample.
- Source restriction: user config accepted; env accepted; project config setting
  either key dies with the user-only error, even when the value is empty.
- Validation: missing path fatal by default; warning + skip with
  `readonly_paths_ignore_missing: true`; `/`, duplicates, managed-destination
  equal/ancestor (e.g. `HOME`, `/home/<user>`, `/usr`), virtual filesystems and
  sources inside `SANDBOX_ROOT` (including via symlink) are fatal regardless of
  the ignore option; dangling symlink treated as missing.
- Argv: accepted paths emit `--ro-bind <canonical> <canonical>` in
  `extra_binds` after managed mounts, shallowest-first; no `--ro-bind-try`;
  ignored/empty list emits no args; ordering holds across all network modes.
- E2E (opt-in): mounted file/directory is readable inside the sandbox and a
  write attempt fails; a missing path skips with the ignore option and the
  sandbox still starts.
- Regression: project config still binds read-only, and the untrusted project
  file cannot enable or configure this feature.

---

## 7. Resolved decisions

1. Project-local config cannot set either read-only path key; only user config
   and environment variables can.
2. Missing paths fail fast by default; opting into ignoring them requires
   `runtime.readonly_paths_ignore_missing: true` and prints a warning per
   skipped path.
3. Paths are mounted at the same canonical absolute path; no arbitrary
   source→destination remapping.
4. `--ro-bind` only; writable extra mounts are not part of this feature.
