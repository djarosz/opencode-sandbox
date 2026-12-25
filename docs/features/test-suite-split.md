# Test suite split into domain modules

Status: **implemented** (2026-12-25)
Audience: autonomous coding agents implementing the split, and reviewers checking
that no test behaviour changed.
Scope: `tests/`, `AGENTS.md`, `README.md`. No changes to `opencode-sandbox`.

---

## 1. Summary

`tests/test_opencode_sandbox.py` is one 7,676-line file with ~60 classes and
422 test methods. It is the main executable specification agents read while
implementing features. Reading it wholesale costs ~80–100k tokens (and cannot
be done in one `read` call), and even locating a relevant class requires broad
greps with large context output.

Split it by domain into focused test modules plus one shared `tests/_support.py`
harness. Tests are moved mechanically and unchanged; only their file location changes.

Primary goal: **reduce tokens an agent must read to find and change the tests for
one feature**, not to change coverage, runtime, or product behaviour.

Non-goals:

- Do not change any assertion, test name, class name, stub behaviour, or fixture.
- Do not refactor product code in `opencode-sandbox`.
- Do not add CI, packaging, pytest, or new dependencies.
- Do not create `tests/__init__.py` (see Discovery).
- Do not split one-file-per-test-class; group by domain.

---

## 2. Invariants

1. `python3 -m unittest discover -s tests` remains the single documented test
   command and must discover the same tests as before.
2. The total test count and skip counts are unchanged before/after. Expected
   baseline from `AGENTS.md`: 434 tests, 25 E2E skipped (26 when run as root),
   ~32s. Record the actual local baseline before editing; do not assume numbers
   if the environment differs.
3. Test class names and method names are unchanged, so filtering with `-k`
   behaves identically.
4. The script is loaded exactly once at import time through `load_sandbox_module()`;
   all test modules use the same `sandbox` module object from `_support.py`.
5. Tests still never write into the repository; temporary HOME/stub directories
   stay under system temp as today.
6. `E2E_ENABLED` must still be evaluated at import time from
   `OPENCODE_SANDBOX_E2E`; module-level imports of `_support` preserve that.
7. Test modules import only stdlib + `_support`; no test module imports another
   test module.
8. `_support.py` contains no `TestCase` classes and no test logic. It must not
   match discovery's `test*.py` pattern.
9. No wildcard imports. Each test module imports the stdlib names and support
   symbols it actually uses.

---

## 3. Target layout

```
tests/
├── _support.py                 shared loader, sandbox singleton, helpers, shared stubs (~300–400 lines)
├── test_allowlist_seccomp.py   host/IP/authority matching + BPF/seccomp (~500)
├── test_process_files.py       small process/file/permission helpers (~350)
├── test_config.py              config/YAML/env/readonly paths/TTY (~960)
├── test_bwrap_main.py          bwrap argv + main() mode wiring (~650)
├── test_proxy_network.py       proxy, tunnels, backend helpers, slirp/pasta (~950)
├── test_pairing_lan.py         pairing config, LAN relay, LAN run wiring (~1070)
├── test_lan_tls.py             LAN TLS + LAN address/CORS validation (~1040)
├── test_identity_state.py      project key, identity store, routes, persistent runs (~850)
├── test_cli.py                 black-box CLI behaviour (~600)
└── test_e2e.py                 opt-in real bwrap/pasta E2E tests (~320)
```

Line counts are approximate targets. Keep `_support.py` under ~400 lines and no
test module above ~1,200 lines; do not split further unless a module exceeds
that and has a clear sub-domain boundary.

---

## 4. Class-to-module mapping

Move each class verbatim (including its comments, helpers defined inline, and
class-level stub use) into exactly one module:

### `test_allowlist_seccomp.py`
- `ModuleImportTest`
- `MatchesHostTest`
- `SplitPatternsTest`
- `IsPublicIpTest`
- `SplitAuthorityTest`
- `BpfAssemblerTest`
- `SeccompFilterTest`

### `test_process_files.py`
- `PickPortTest`
- `LogTailTest`
- `WriteSdkShimTest`
- `WriteSandboxServiceConfigTest`
- `ProcessHelpersTest`
- `WritePrivateTextTest`
- `EnsurePrivateDirTest`
- `RotateProxyLogTest`
- `SweepStaleFilesTest`
- `ReadStatusLineTest`
- `WaitBwrapSupervisedTest`

### `test_config.py`
- `PassthroughEnvArgsTest`
- `SandboxConfigTest`
- `ReadonlyPathsTest`
- `TtyConfigTest`

### `test_bwrap_main.py`
- `BwrapArgvTest`
- `MainModeWiringTest`
- Local stubs: `SECCOMP_FD_STUB`, `BWRAP_STATUS_STUB` (currently module-level
  constants used only by `BwrapArgvTest`)

### `test_proxy_network.py`
- `TunnelIdleTimeoutTest`
- `MaxTunnelsTest`
- `SelectNetBackendTest`
- `NetHelperCommandTest`
- `EgressFilterTest`
- `RunBwrapProxySlirpTest`
- `WaitPastaReadyTest`
- `PastaStartTest`
- `StartSlirpTest`
- `PipeIdleTest`
- `ProxyLogFallbackTest`
- `SandboxProxyTest`
- `ProxyConnectSuccessTest`
- Local stub constants: `SLIRP_READY_STUB`, `SLIRP_READY_THEN_EXIT_STUB`
- Local fake classes (move from the current file): `_BlockingReader`,
  `_OneShotReader`, `_RecordingWriter`, `_StalledWriter`, `_HandshakeReader`,
  `_FakeLoop`

### `test_pairing_lan.py`
- `PairingModeTest`
- `LanRunWiringTest`
- `PastaLanArgsTest`
- `LanRelayTest`
- Local stub constant: `LAN_BWRAP_STUB`

### `test_lan_tls.py`
- `LanTlsTest`
- `LanAddrTest`
- `LanCorsTest`
- `LanAddressTest`

### `test_identity_state.py`
- `ProjectKeyTest`
- `IdentityConfigTest`
- `IdentityStoreTest`
- `RemoteRouteTest`
- `PortClaimTest`
- `PersistentServiceConfigTest`
- `PersistentRunTest`
- Local stub constant: `REMOTE_INSPECT_STUB`

### `test_cli.py`
- `CliBehaviourTest`

### `test_e2e.py`
- `SandboxE2ETest`
- Local stub constant: `E2E_STUB`

### `_support.py`
Move these module-level definitions verbatim from the top of the current test
file, in dependency order:

- `SCRIPT`, `E2E_ENABLED`
- `load_sandbox_module()`
- `sandbox = load_sandbox_module()`
- `seccomp_instructions()`, `run_seccomp_filter()`
- `exchange()`, `deeply_nested_json()`
- `openssl_path()`, `run_openssl()`, `make_openssl_cert()`, `make_cert_chain()`
- `env_pairs()`
- Shared stub constants used by more than one target module:
  - `BWRAP_STUB` (used by `test_bwrap_main.py` and `test_cli.py`)
  - `PASTA_STUB` (used by `test_bwrap_main.py` and `test_pairing_lan.py`)

Move the existing harness docstring (usage, in-process vs black-box description)
to `_support.py`; give each test module a one-line docstring naming its domain.

Verify stub/fake placement with grep before moving; the rule is: cross-module
symbols go to `_support.py`, single-module symbols stay with that module.

---

## 5. Discovery and imports

Keep the repository layout package-free:

- Do **not** add `tests/__init__.py`. With `__init__.py`, the existing
  `python3 -m unittest discover -s tests` command imports top-level modules and
  relative imports break unless `-t .` is added, which would change documented
  usage.
- Under `discover -s tests`, `tests/` is added to `sys.path`, so test modules use
  absolute imports:
  ```python
  from _support import SCRIPT, BWRAP_STUB, sandbox
  ```
- `_support.py` is intentionally not named `test_*.py`, so discovery imports it
  only when a test module imports it.
- Running a subset by file uses discovery's pattern option:
  ```sh
  python3 -m unittest discover -s tests -p 'test_pairing_lan.py' -v
  ```
  `-k` continues to work as before.
- No string-form `mock.patch("...")` targets may retain the old module name;
  the current file uses `mock.patch.object(...)` / `sandbox`, so keep that
  pattern and import the shared `sandbox` object.

---

## 6. Step-by-step implementation

1. **Capture baseline.**
   - Use `.venv/bin/python` if `.venv/` exists, otherwise `python3`.
   - Run the fast suite with verbose output:
     ```sh
     .venv/bin/python -m unittest discover -s tests -v
     ```
   - Save the output under gitignored `tmp/` (not in the repo root) and note:
     total tests, failures/errors, skipped count, E2E skipped count, and runtime.
   - If bwrap/pasta are available, also run the E2E suite once:
     ```sh
     OPENCODE_SANDBOX_E2E=1 .venv/bin/python -m unittest discover -s tests -v
     ```

2. **Create `tests/_support.py`.**
   - Move shared helpers/constants from the top of the existing test file
     without rewriting their logic.
   - Keep imports needed by the helpers (`importlib.*`, `os`, `socket`,
     `struct`, `subprocess`, `sys`, `types`, `Path`, etc.).
   - Keep `load_sandbox_module()` and `sandbox = load_sandbox_module()`
     unchanged so the module is loaded once.
   - Add the cross-module stubs `BWRAP_STUB` and `PASTA_STUB` and the harness
     docstring.

3. **Create the ten test modules.**
   - Move each mapped class verbatim into its file.
   - Move class-local stub constants/fake helper classes to their module as
     listed in section 4.
   - Add explicit stdlib imports needed by the moved classes (`asyncio`,
     `hashlib`, `io`, `json`, `os`, `shutil`, `signal`, `socket`, `ssl`,
     `subprocess`, `sys`, `tempfile`, `threading`, `time`, `unittest`,
     `mock`, `Path`, `redirect_stderr`, etc. as actually referenced) and
     `from _support import ...` for support symbols.
   - Do not rename classes/methods or add/remove tests.
   - Remove the original `tests/test_opencode_sandbox.py` after all classes are
     moved.

4. **Update documentation references.**
   - `AGENTS.md` → Layout: replace "`tests/test_opencode_sandbox.py` — the only
     test file" with the `tests/` module tree and `_support.py` note.
   - `AGENTS.md` → Change checklist: point at the relevant domain module under
     `tests/` instead of the old filename.
   - `README.md` → Testing: keep the existing commands and add the per-file
     pattern example (and a short note that `_support.py` is shared harness, not
     a test module).
   - Leave `opencode-sandbox` module docstring and sample YAML untouched.

5. **Verify.**
   - Run the full fast suite with the same interpreter as baseline and compare:
     - same total tests;
     - same skipped count and E2E skip count;
     - zero failures/errors;
     - same runtime ballpark (~32s baseline).
   - Verify class/method coverage did not change, e.g. compare AST counts:
     ```sh
     python3 - <<'PY'
     import ast, glob
     for path in ["tests/*.py"]:
         names = []
         for f in glob.glob(path):
             tree = ast.parse(open(f).read())
             for n in ast.walk(tree):
                 if isinstance(n, ast.ClassDef):
                     names.append(n.name)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_"):
                     names.append(n.name)
         print(len(names))
     PY
     ```
     Use `tests/test_*.py` only for tests (exclude `_support.py`), and confirm
     each original test class/method name appears exactly once across the new
     files.
   - Confirm `_support.py` defines no subclass of `unittest.TestCase` and no
     test module imports another test module:
     ```sh
     grep -R "unittest.TestCase" tests/_support.py
     grep -R "^from test_\|^import test_" tests
     ```
   - Run `-k` and `-p` filters:
     ```sh
     .venv/bin/python -m unittest discover -s tests -v -k Proxy
     .venv/bin/python -m unittest discover -s tests -v -p 'test_pairing_lan.py'
     ```
   - Verify `python3 -m unittest discover -s tests` (without `.venv`) behaves the
     same if that is the interpreter available.
   - Inspect `git status`/`git diff --stat`: only `tests/`, `AGENTS.md`,
     `README.md`, and this spec should change; no `tmp/` artifacts in the repo.

---

## 7. Edge cases and failure modes

- **Missing symbol after move:** fix the module's import from stdlib or
  `_support`; never duplicate a helper in two test modules. If two modules need
  it, promote it once to `_support.py`.
- **Shared `sandbox` identity:** never call `load_sandbox_module()` in a test
  module; always import `sandbox` from `_support`. Reloading would break
  `mock.patch.object` expectations and module-global mutations.
- **`E2E_ENABLED`:** lives in `_support.py`; `test_e2e.py` imports it (or relies
  on decorators from it) so `OPENCODE_SANDBOX_E2E=1` semantics stay identical.
- **OpenSSL-dependent tests:** `openssl_path`, `run_openssl`, `make_openssl_cert`,
  `make_cert_chain` stay shared; do not change skip conditions.
- **Module-name collisions:** `_support.py` is imported as top-level `_support`
  under `discover -s tests`; use a leading underscore to avoid clashing with
  third-party test support modules and to keep discovery from treating it as a
  test file.
- **Working directory assumptions:** helpers use `Path(__file__).resolve().parent.parent / "opencode-sandbox"` in `_support.py`; after moving, `__file__` is still in `tests/`, so `SCRIPT` resolves identically. Verify on first test run.
- **No behavioural drive-by cleanups:** do not reorder assertions, rename
  classes, deduplicate stubs, or change formatting of moved test bodies.

---

## 8. Acceptance criteria

- [ ] `tests/test_opencode_sandbox.py` no longer exists; the target module tree
      exists as in section 3.
- [ ] `tests/_support.py` holds the single sandbox loader/instance, shared
      helpers, shared stubs, and harness docstring; contains no tests.
- [ ] Every class from section 4 is in exactly one mapped module; no test class
      or test method was renamed.
- [ ] `python3 -m unittest discover -s tests` runs the same test count,
      skip count, and passes with zero failures/errors as the recorded baseline.
- [ ] `OPENCODE_SANDBOX_E2E=1` run behaves as before (or is unchanged when
      bwrap/pasta are unavailable).
- [ ] `-k` filtering and `-p 'test_<module>.py'` filtering work.
- [ ] `AGENTS.md` and `README.md` describe the new layout and commands; no
      stale reference to `tests/test_opencode_sandbox.py` remains.
- [ ] `opencode-sandbox` and `opencode-sandbox-sample.yaml` are untouched.
