# Interactive terminal resize (TTY session handling)

Status: **not implemented — design only** (this document is the spec; no launcher
change has landed yet).
Audience: coding agents implementing the change, and reviewers checking terminal
behaviour and the `TIOCSTI` security boundary.
Scope: `opencode-sandbox` (the single-file launcher), the seccomp filter, tests,
README and the module docstring/comments. No config keys or CLI changes.

---

## 1. Summary

Running `opencode-sandbox` inside `tmux` (or any terminal multiplexer / GUI
terminal) produces a corrupted TUI after the window is resized or a pane is
split/closed. The opencode TUI keeps painting at its previous dimensions and
only recovers on restart.

The cause is the `--new-session` flag the launcher passes to `bwrap`
(`opencode-sandbox` bwrap argv, currently around line 4425). It is the only
terminal-relevant difference between a sandboxed run and a plain `opencode` run,
and it is what breaks resize.

This feature removes `--new-session` so the opencode TUI tracks window size,
while preserving the anti-injection property that flag was providing by blocking
`ioctl(fd, TIOCSTI, …)` in the existing seccomp filter instead.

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
`--new-session` is the sole cause.

### 2.3 Why `--new-session` was there

It is the standard bubblewrap mitigation against `ioctl(fd, TIOCSTI, …)`: with
no controlling terminal, the sandboxed process cannot push characters into the
host terminal's input queue (which could otherwise make the *host* shell, outside
the sandbox, run commands). The launcher's seccomp filter
(`build_seccomp_filter`) is a syscall deny-list that does **not** touch `ioctl`,
so currently `--new-session` is the only thing providing that guarantee.

---

## 3. Goals and non-goals

### Goals

1. The sandboxed TUI receives `SIGWINCH` and reflows on resize / pane changes in
   `tmux` and other terminals — matching a plain `opencode` run.
2. The `TIOCSTI` terminal-injection vector stays blocked.
3. No weakening of the other isolation properties (namespaces, capabilities,
   `--die-with-parent`, the rest of the seccomp filter).
4. No new config keys, CLI flags, state files or dependencies.

### Non-goals

- Job-control changes beyond what sharing the session implies (Ctrl-Z suspend,
  Ctrl-C as a signal) — these are side effects, not objectives.
- Redesigning the seccomp filter's structure or its other rules.
- Supporting terminals/backends other than the existing `bwrap` invocation.

---

## 4. Verified platform facts

Verified against `bubblewrap 0.13.1` and Linux ptys; these are requirements, not
assumptions.

- `bwrap --new-session` calls `setsid()` for the sandboxed command, which then
  has no controlling terminal. The kernel only sends `SIGWINCH` to the
  foreground process group of the pty's session, so the sandboxed command never
  sees it.
- `seccomp_data` layout: `nr` at offset 0, `arch` at 4, `instruction_pointer`
  at 8, then `args[0..5]` as `u64` at offsets 16, 24, 32, … The existing filter
  already uses offset 16 for `clone`'s flags (`args[0]`) and offset 24 for
  `socket`'s type (`args[1]`).
- `ioctl` syscall number: `16` on `x86_64`, `29` on the asm-generic table
  (`aarch64`, `riscv64`) — same tables the launcher already keys on.
- `ioctl` request is `args[1]` (offset 24): `TIOCSTI = 0x5412`,
  `TIOCGWINSZ = 0x5413`.
- Without `--new-session`, the `bwrap` child stays in the launcher's session and
  process group, i.e. the pty's foreground group, and therefore receives
  `SIGWINCH`.
- A same-uid process can already signal the whole session (`kill(-1)`), so
  sharing a process group does not add a meaningful escape beyond `TIOCSTI`.

---

## 5. Design

### 5.1 Remove `--new-session`

Delete the single `--new-session` entry from the bwrap argv in `main()`. The
flags around it (`--unshare-ipc`, `--unshare-uts`, `--unshare-pid`,
`--die-with-parent`) are unrelated and stay. No other argv changes: `stdin`,
`stdout` and `stderr` are already inherited from the launcher, so the TUI now
shares the terminal's foreground process group.

### 5.2 Block `TIOCSTI` in seccomp

Replace the protection `--new-session` provided with a targeted rule in
`build_seccomp_filter`:

1. Add `"ioctl": 16` to `SYSCALLS_X86_64` and `"ioctl": 29` to
   `SYSCALLS_GENERIC`.
2. Add a `TIOCSTI = 0x5412` constant next to `CLONE_NAMESPACE_FLAGS` /
   `SOCK_DOMAIN_ALLOWLIST`.
3. Exclude `ioctl` from the generic per-syscall loop (like `clone`, `clone3`
   and `socket`) and give it its own arm:

   ```
   asm.jeq(table["ioctl"], "ioctl")
   ...
   asm.label("ioctl")
   asm.ld(24)                 # args[1] low 32 bits: the ioctl request
   asm.jeq(TIOCSTI, "deny")   # -> SECCOMP_RET_ERRNO_EPERM
   asm.ja("allow")
   ```

Return `EPERM` (not a kill) so callers see a normal failure. Every other ioctl
request (`TIOCGWINSZ`, `TCGETS`, `TIOCSWINSZ`, `TIOCGPGRP`, …) is allowed, so
the TUI and the terminal layer keep working. The `x32` arch check and the
existing `deny`/`allow`/`enosys`/`kill` labels are reused unchanged.

### 5.3 Optional hardening

`TIOCLINUX = 0x541C` is the other console-injection ioctl. Most of its
subcommands already require `CAP_SYS_ADMIN` (dropped) and it is meaningless on a
pty, so it is optional. If added, handle it the same way (allow by default, deny
its known-injection subcommands) — do **not** blanket-deny `TIOCLINUX`, as some
of its subcommands are harmless and used by terminals.

### 5.4 Seccomp-disabled configuration

`open_seccomp_filter` returns `None` when `OPENCODE_SANDBOX_SECCOMP=0`, which
would now also remove the `TIOCSTI` guard. This is an explicit, documented
opt-out of the whole extra filter; disabling seccomp already weakens isolation
substantially. Recommendation: document that `seccomp: false` also unblocks
`TIOCSTI`, and leave `--new-session` out unconditionally (no per-config special
case) to keep behaviour uniform. Flagged as a review point in §9.

---

## 6. Security model

Trust boundaries are unchanged from the current launcher; this feature only
trades one mechanism for another:

- **Before**: the sandbox was in its own session (no controlling terminal), so
  `TIOCSTI` required `CAP_SYS_ADMIN` (dropped) → blocked.
- **After**: the sandbox shares the terminal's session/foreground process group
  (so `SIGWINCH` is delivered), and `TIOCSTI` is denied by the seccomp filter
  → blocked.

Residual differences, all acceptable / already true today:

- Sharing a process group lets the sandbox signal the launcher and the shell —
  but a same-uid process can already `kill(-1)`, and this is explicitly not a
  confidentiality boundary.
- `TIOCSTI` is the only tty-injection primitive that mattered here; it stays
  blocked as long as the seccomp filter is enabled (§5.4).
- Sharing the controlling terminal also restores normal job control (`Ctrl-Z`,
  `Ctrl-C` as a signal). This is the behaviour a user expects from an
  interactive TUI.

---

## 7. Alternatives considered

1. **Keep `--new-session` and have the launcher forward `SIGWINCH`** by
   installing a handler and signalling the sandbox process group. Rejected: the
   launcher only reads the sandbox pid from `--json-status-fd` in proxy mode, so
   it would have to read the status fd in every mode and track the child group;
   it stays racy (the pgroup exists only after `bwrap` execs the command) and
   does not fix child processes that create their own groups.
2. **Re-parent/move the sandbox pgroup into the foreground with `tcsetpgrp`.**
   Rejected: `tcsetpgrp` cannot cross sessions, and the sandbox is in its own
   session under `--new-session`.
3. **Do nothing; document a terminal workaround** (e.g. resize the pane before
   starting). Rejected: the broken rendering is a real usability defect and the
   seccomp replacement is small and self-contained.

---

## 8. Test plan

### 8.1 Unit / behavioural

- `test_isolation_flags_and_binds` and the host-mode equivalent: drop
  `"--new-session"` from the asserted flag tuples.
- Add an assertion that `--new-session` is **not** present in any bwrap argv.
- `SeccompFilterTest`, new semantic case:
  - `ioctl(nr, args=(0, 0x5412)) == SECCOMP_RET_ERRNO_EPERM` (TIOCSTI);
  - `ioctl(nr, args=(0, 0x5413)) == SECCOMP_RET_ALLOW` (TIOCGWINSZ);
  - `ioctl(nr)` with default args `== SECCOMP_RET_ALLOW`.
- Keep `test_filter_is_deterministic` and the action-set check green.
- Confirm `ioctl` appears in both `SYSCALLS_X86_64` and `SYSCALLS_GENERIC`.

### 8.2 E2E (opt-in, `OPENCODE_SANDBOX_E2E=1`)

- Extend the `seccomp` probe command to call `ioctl(fd, TIOCSTI, …)` on the
  controlling pty (or `/dev/tty`) and assert it fails with `EPERM`, while a
  benign `ioctl` such as `TIOCGWINSZ` still succeeds.

### 8.3 Manual

- Run `opencode-sandbox` in a `tmux` pane; resize the window and split/resize
  panes; the TUI reflows each time.
- Run in a second terminal (GUI terminal resize) to confirm it is not
  tmux-specific.

---

## 9. Open questions / review points

1. Should `OPENCODE_SANDBOX_SECCOMP=0` keep the `TIOCSTI` guard by another
   mechanism (e.g. re-adding `--new-session` only when seccomp is off, accepting
   broken resize there), or is "seccomp off ⇒ `TIOCSTI` unblocked, documented"
   acceptable? Recommendation: document and leave uniform.
2. Add `TIOCLINUX` (§5.3) now or keep the change to `TIOCSTI` only?
3. Exact `die`/warning wording, if any, for the seccomp-off case.

---

## 10. Files to touch on implementation

- `opencode-sandbox`: remove `--new-session`; add `ioctl` to both syscall
  tables; add `TIOCSTI`; special-case `ioctl` in `build_seccomp_filter`.
- `tests/test_opencode_sandbox.py`: flag-tuple updates, new seccomp cases, E2E
  probe.
- `README.md` → Security model: note that the sandbox intentionally shares the
  terminal's foreground process group so the TUI tracks window size, and that
  `TIOCSTI` is blocked by the seccomp filter instead of `--new-session`.
- `AGENTS.md`: refresh the seccomp/architecture-map note and the test baseline
  after the new tests land.
