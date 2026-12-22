# Terminal attachment (`OPENCODE_SANDBOX_RUNTIME_TTY`)

Status: **implemented** (unit/behavioural coverage in `tests/`; the resize
behaviour itself is verified manually).
Audience: coding agents maintaining the feature, and reviewers checking the
terminal/TTY boundary and the `TIOCSTI` security guarantee.
Scope: `opencode-sandbox` (the single-file launcher), the seccomp filter, tests,
README, sample config and the module docstring.

---

## 1. Summary

Running `opencode-sandbox` inside `tmux` (or any multiplexer / GUI terminal)
produced a corrupted TUI after the window was resized or a pane was split: the
opencode TUI kept painting at its previous dimensions and only recovered on
restart. The cause is `bwrap --new-session`, which the launcher used to pass
unconditionally.

This feature puts terminal attachment behind a config key:

- `OPENCODE_SANDBOX_RUNTIME_TTY=isolated` (**default**): keep `bwrap --new-session`. The
  sandboxed command runs in its own terminal session, so the kernel blocks
  `TIOCSTI` keystroke injection into the host terminal. Cost: the TUI does not
  receive `SIGWINCH`, so resize renders incorrectly.
- `OPENCODE_SANDBOX_RUNTIME_TTY=shared`: drop `--new-session`. The sandbox stays in the
  terminal's session, the TUI receives `SIGWINCH` and tracks resizes, and
  `TIOCSTI` is blocked by the seccomp filter (`ioctl` request `TIOCSTI` →
  `EPERM`) instead.

The default is deliberately unchanged from the historical behaviour, so a
plain run keeps the strongest terminal-isolation posture; `shared` is opt-in,
and the launcher refuses it when the seccomp filter is unavailable.

---

## 2. Symptom and root cause

### 2.1 Symptom

- Start `opencode-sandbox` in a `tmux` pane; the TUI renders correctly.
- Resize the terminal window, or split / resize / close a pane: the TUI does not
  reflow. Output looks garbled / duplicated / clipped until the process is
  restarted.
- The same `opencode` binary run directly in the same pane resizes correctly.

### 2.2 Root cause

`bwrap --new-session` runs the sandboxed command in a **new terminal session**
(`setsid()`), detaching it from the controlling terminal. The tmux pane's pty is
owned by tmux; the kernel delivers `SIGWINCH` on a size change only to the
**foreground process group of the terminal's session** — the launcher's group.

Because the sandboxed `opencode` is in its own session and process group, it
never receives `SIGWINCH`. Bubble Tea (opencode's TUI framework) only re-reads
the window size with `TIOCGWINSZ` when it gets `SIGWINCH`, so it never notices
the resize. Reads/writes on the inherited pty still work, which is why the TUI
keeps running — just at stale dimensions.

The launcher itself does not call `setsid` / `start_new_session`
(`run_bwrap`/`run_bwrap_proxy` use a plain `subprocess.Popen`), so
`--new-session` was the sole cause.

### 2.3 Why `--new-session` was there

It is the standard bubblewrap mitigation against `ioctl(fd, TIOCSTI, …)`: with
no controlling terminal, the sandboxed process cannot push characters into the
host terminal's input queue (which could otherwise make the *host* shell, outside
the sandbox, run commands). The launcher's seccomp filter did not touch `ioctl`,
so `--new-session` was the only thing providing that guarantee — which is why it
is kept as the default and only dropped when the filter replaces it.

---

## 3. Configuration contract

| Env | YAML | Values | Default |
| --- | --- | --- | --- |
| `OPENCODE_SANDBOX_RUNTIME_TTY` | `tty` | `isolated`, `shared` | `isolated` |

- Both files accept the key; precedence is the usual
  `env > ./opencode-sandbox.yaml > ~/.config/…/opencode-sandbox.yaml > built-in`.
- Unknown value → `die("invalid OPENCODE_SANDBOX_RUNTIME_TTY: '…' (expected isolated|shared)")`.
- `tty` is a string key in `_config_file_value`; it is added to
  `CONFIG_KEY_ENV` and to `opencode-sandbox-sample.yaml` (pinned by the
  sample-coverage test).

### 3.1 Validation / fail-closed rule

`tty=shared` is only safe while the seccomp filter is active. If
`open_seccomp_filter()` returns `None` — because `OPENCODE_SANDBOX_RUNTIME_SECCOMP=0`
or because `build_seccomp_filter()` has no table for the architecture — the
launcher dies instead of running without any `TIOCSTI` guard:

```
OPENCODE_SANDBOX_RUNTIME_TTY=shared needs the seccomp filter to block TIOCSTI (ioctl);
enable seccomp or use tty=isolated
```

`isolated` is always accepted (the kernel, not the filter, provides the guard).

---

## 4. Design

### 4.1 Terminal mode in `main()`

`tty_mode = selected_tty_mode()` is resolved next to `net_mode`. The bwrap argv
conditionally includes the session flag:

```python
*(["--new-session"] if tty_mode == "isolated" else []),
```

and the fail-closed check runs right after the seccomp filter is created:

```python
if seccomp_file is not None:
    ...pass_fds.append(seccomp_fd)
elif tty_mode == "shared":
    die("OPENCODE_SANDBOX_RUNTIME_TTY=shared needs the seccomp filter ...")
```

Everything else in the argv (namespaces, `--die-with-parent`, binds, `--seccomp`,
status fd) is unchanged.

### 4.2 Seccomp rule for `TIOCSTI`

`build_seccomp_filter` gains a targeted `ioctl` arm:

1. `"ioctl": 16` added to `SYSCALLS_X86_64`, `"ioctl": 29` to `SYSCALLS_GENERIC`.
2. `TIOCSTI = 0x5412` constant.
3. `ioctl` is excluded from the generic per-syscall deny loop (like `clone`,
   `clone3`, `socket`) and handled explicitly:

   ```
   asm.jeq(table["ioctl"], "ioctl")
   ...
   asm.label("ioctl")
   asm.ld(24)                 # args[1] low 32 bits: the ioctl request
   asm.jeq(TIOCSTI, "deny")   # -> SECCOMP_RET_ERRNO_EPERM
   asm.ja("allow")
   ```

The rule is unconditional (not gated on `tty`), so the filter stays static and
deterministic (`test_filter_is_deterministic`); it is dormant under `isolated`
where the kernel already blocks the injection. Every other `ioctl` request
(`TIOCGWINSZ`, `TCGETS`, `TIOCSWINSZ`, `TIOCGPGRP`, …) is allowed, so the TUI and
the terminal layer keep working. The rule returns `EPERM`, not a kill, so callers
see a normal failure.

### 4.3 Optional hardening (not implemented)

`TIOCLINUX = 0x541C` is the other console-injection ioctl. Most subcommands
already require `CAP_SYS_ADMIN` (dropped) and it is meaningless on a pty, so it
is not handled. If added later, allow it by default and deny only its
known-injection subcommands — do not blanket-deny it.

---

## 5. Security model

| Mode | `--new-session` | `TIOCSTI` blocked by | Resize / job control |
| --- | --- | --- | --- |
| `isolated` (default) | yes | kernel (no controlling tty) | broken |
| `shared` | no | seccomp `ioctl(TIOCSTI)` → `EPERM` | works |

- `TIOCSTI` is blocked in both modes; `shared` fails closed if the filter is
  inactive, so there is no configuration that leaves it unblocked. This covers
  *injection*, not terminal *output*: the sandbox always controls whatever its
  own pty emits (OSC 52 clipboard writes, DECSET/bracketed-paste tricks), so a
  "TIOCSTI is blocked" guarantee must not be read as "the terminal is safe".
- `shared` shares the terminal's session/foreground process group, so the
  sandbox can signal the launcher and the shell, and can make itself the
  foreground group (`tcsetpgrp`, same-session) to read keystrokes — plain input
  *theft*, inherent to any foregrounded CLI, and again not injection. Signalling
  is not a new boundary: a same-uid process can already `kill(-1)`, and the
  sandbox is explicitly not a confidentiality boundary.
- `shared` also restores normal job control (`Ctrl-Z`, `Ctrl-C` as a signal) —
  the behaviour expected from an interactive TUI.
- No other isolation property changes: namespaces, `--cap-drop ALL`,
  `--die-with-parent`, the rest of the seccomp filter and all binds are intact.

---

## 6. Alternatives considered

1. **Keep `--new-session` and have the launcher forward `SIGWINCH`** by
   installing a handler and signalling the sandbox process group. Rejected: the
   launcher only reads the sandbox pid from `--json-status-fd` in proxy mode, so
   it would have to read the status fd in every mode and track the child group;
   it stays racy (the pgroup exists only after `bwrap` execs the command) and
   does not fix child processes that create their own groups.
2. **Re-parent/move the sandbox pgroup into the foreground with `tcsetpgrp`.**
   Rejected: `tcsetpgrp` cannot cross sessions.
3. **Flip the default to `shared` and keep `--new-session` as opt-in.**
   Rejected by the maintainer: the default should keep the kernel-level
   `TIOCSTI` guarantee; resize is the opt-in convenience.

---

## 7. Test plan (implemented)

Unit / behavioural (`tests/test_opencode_sandbox.py`):

- `TtyConfigTest`: default `isolated`; both values accepted; unknown values
  (including empty, case variants and whitespace) rejected; YAML value honoured
  with env taking precedence.
- `CliBehaviourTest`: invalid value dies; `tty=shared` with
  `OPENCODE_SANDBOX_RUNTIME_SECCOMP=0` dies with the fail-closed message.
- `BwrapArgvTest`: `--new-session` present by default (`isolated`) and absent
  for `tty=shared` (still present in the default isolation-flag assertion).
- `SeccompFilterTest`: `ioctl(TIOCSTI=0x5412)` → `EPERM`; `ioctl(TIOCGWINSZ)`
  and default `ioctl` → `ALLOW`; `TIOCSTI` constant pinned; `ioctl` present in
  both syscall tables; filter still deterministic.
- `SandboxConfigTest`: the project file accepts `tty` and converts it to the
  env-shaped value.

Manual:

- Run `opencode-sandbox` in a `tmux` pane; resize the window and split/resize
  panes; with `OPENCODE_SANDBOX_RUNTIME_TTY=shared` the TUI reflows each time, with
  `isolated` it does not.

---

## 8. Files touched

- `opencode-sandbox`: `TTY_MODES`/`DEFAULT_TTY_MODE`, `CONFIG_KEY_ENV["tty"]`,
  `_config_file_value` string key, `selected_tty_mode()`, parse in `main()`,
  conditional `--new-session`, fail-closed guard, `ioctl`/`TIOCSTI` seccomp,
  docstring env/config lists and security note.
- `tests/test_opencode_sandbox.py`: classes/methods above.
- `README.md`: config-table row and security-model bullet.
- `opencode-sandbox-sample.yaml`: `tty` key with comments.
- `AGENTS.md`: test baseline.

---

## 9. Open runtime gates

1. Confirm the resize behaviour on a real terminal (tmux and a GUI terminal)
   under `tty=shared`; the kernel/pty reasoning is sound but the fix is verified
   manually, not by the automated suite.
2. Consider `TIOCLINUX` (§4.3) hardening if a future review wants the other
   console-injection ioctl covered.
