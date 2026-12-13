# Audit must-fix hardening and bug fixes (backlog items 3–7, 9, 12)

Dec 13, 2026 · Implemented on `fix/audit-must-fix` (items 9 and 12 bundled)

## Overview

This specification covers the five must-fix findings (items 3–7) and the two overlapping bootstrap/CLI findings (items 9 and 12) recorded in `.specs/openstack-spire-backlog.md` following the 2026-12-13 repository audit:

| Backlog item | Component | Summary | Threat ID |
| :-- | :-- | :-- | :-- |
| 3 | `internal/issuer/config` | Multi-block PEM certificate decoding in `checkKeyPair` | — |
| 4 | `internal/plugin/server/openstackiid` | Decouple unknown-`kid` JWKS refetch from caller request context | D-6 |
| 5 | `pkg/iid` | Enforce valid UTF-8 and no Unicode format (`Cf`) characters in `ValidateHostname` | T-4 |
| 6 | `cmd/openstack-server-plugin`, `internal/plugin/server/openstackiid` | Export `Plugin.Close()` and drain the syslog audit sink on exit | R-2 |
| 7 | `internal/command/bootstrap`, `cmd/*` | Guard `pprof.StartCPUProfile` on open failure; enforce `0600` on agent plugin files | I-5 |
| 9 | `cmd/openstack-{agent,server}-plugin`, `internal/command/bootstrap` | Fix `--help` exit code, `LOG_LEVEL=off` early return, and `defer cleanup()` placement | — |
| 12 | `internal/command/bootstrap`, `cmd/*` | Consolidate duplicated `cmd/*/init.go` startup code and fix `.env` load error logging | I-5 |

## Requirements and design

### Item 3: Multi-block PEM certificate decoding

**Location:** `internal/issuer/config/files.go` (`checkKeyPair`).

**Current defect:** `checkKeyPair` discards the remaining bytes returned by `pem.Decode(certPEM)` and calls `pem.Decode(nil)` inside the loop:

```go
block, _ := pem.Decode(certPEM)
for block != nil && block.Type != "CERTIFICATE" {
    block, _ = pem.Decode(nil)
}
```

Whenever a PEM file contains any non-`CERTIFICATE` block before the leaf certificate (such as a combined key+cert PEM or DH/EC parameters), the loop terminates on the first iteration and fails `config check` and service startup with `"no PEM certificate found"`, even though `tls.X509KeyPair` accepts the file.

**Behaviour required:**

1. Iterate through the remaining bytes (`block, rest := pem.Decode(certPEM)` and `block, rest = pem.Decode(rest)`), stopping at the first `CERTIFICATE` block or when `block == nil`.
2. Preserve existing behaviour for single-block certificates, certificate chains (first `CERTIFICATE` block is the leaf), and files containing no `CERTIFICATE` block (still a `KindFile` error).

**Acceptance criteria:**

- `CheckSigner` / `CheckAggregator` succeed with no file findings when `tls_cert_path` contains a non-`CERTIFICATE` PEM block (e.g. `PRIVATE KEY` or `PARAMETERS`) preceding a valid `CERTIFICATE` block.
- A PEM file containing only a non-`CERTIFICATE` block still reports a `KindFile` error on `tls_cert_path`.

---

### Item 4: Decouple server plugin unknown-`kid` refetch from caller context

**Location:** `internal/plugin/server/openstackiid/keys.go` (`keySource`).

**Current defect:** `keySource.refetch(ctx)` stamps `lastRefetch = now` and calls `k.agg.Refresh(ctx)` using the calling attestation stream's context while holding `k.mu`. If the first caller disconnects or times out while the fetch is in flight, `aggregator.fetch` aborts with `context.Canceled`, no keys are loaded, and `lastRefetch` remains stamped—blocking all concurrent waiters and all subsequent callers from refetching for `jwks_min_refetch_interval` (5s default).

**Behaviour required:**

1. Bind the fetch to the lifecycle context created in `newKeySource` (`ctx, cancel := context.WithCancel(context.Background())`) through a `k.refresh` closure (`func() { agg.Refresh(ctx) }`), and keep `ctx.Done()` as `k.stopped`. The context itself is not stored on the struct (SonarCloud go:S8242).
2. In `refetch(ctx)`:
   - Return `false` immediately if `ctx.Err() != nil` before acquiring the lock or updating `lastRefetch`, so an already-cancelled request never triggers a fetch or consumes the cooldown.
   - Under `k.mu`, after checking `minRefetch` and updating `lastRefetch`, call `k.refresh()` instead of `k.agg.Refresh(ctx)`; return `false` without fetching once `k.stopped` is closed.
   - `aggregator.fetch` already bounds the HTTP request with `jwks_fetch_timeout`, and `k.close()` cancels the lifecycle context so shutdown never blocks indefinitely.

**Acceptance criteria:**

- When Caller 1 triggers `refetch(callerCtx)` against a slow JWKS server and cancels `callerCtx` mid-fetch, the fetch still completes, loads the newly published key, and Caller 2 (waiting concurrently or calling immediately after) sees the new key.
- Calling `refetch` with an already-cancelled context returns `false`, makes zero HTTP requests, and does not advance `lastRefetch`.
- Calling `ks.close()` cancels an in-flight `refetch` promptly without deadlocking.

---

### Item 5: Reject invalid UTF-8 and Unicode format (`Cf`) characters in `ValidateHostname`

**Location:** `pkg/iid/iid.go` (`ValidateHostname`).

**Current defect:** `ValidateTagKey`, `ValidateTagValue`, and `ValidateEnrichmentValue` all enforce `checkCharacters` (valid UTF-8, no `Cc` control characters, no `Cf` format characters such as bidirectional overrides `\u202e` or zero-width spaces `\u200b`). `ValidateHostname` only checks `unicode.IsControl`, allowing invalid UTF-8 and `Cf` format characters in tenant-controlled hostnames to enter tokens and become `openstack_iid:hostname:<name>` selectors.

**Behaviour required:**

1. Replace the `unicode.IsControl` check in `ValidateHostname` with `checkCharacters(hostname)`, returning `fmt.Errorf("%w: %w", ErrInvalidClaim, err)` (preserving the existing `"contains control characters"` message for control characters and adding `"contains format characters"` and `"is not valid UTF-8"`).
2. Both the issuer (`claims.NovaRequest.Validate` -> `400 Bad Request`) and the server plugin (`Verify` -> `PermissionDenied`) enforce the stricter rule automatically via `pkg/iid`.

**Upgrade order:** Matches the existing rule (upgrade issuer replicas before the server plugin) because a newer server plugin rejects tokens with format characters in `hostname` that an older issuer could have minted.

**Acceptance criteria:**

- `iid.ValidateHostname` rejects `\u202e`, `\u200b`, `\ufeff`, and invalid UTF-8 (`\xff`), wrapping `ErrInvalidClaim`.
- `iid.ValidateHostname` continues to accept valid hostnames (ASCII and valid printable UTF-8 up to 255 bytes) and reject empty, >255-byte, and control-character hostnames.
- Server plugin `Verify` rejects a signed token whose `hostname` contains a `Cf` character.
- Add a fuzz test `FuzzValidateHostname` in `pkg/iid` verifying that every accepted hostname is non-empty, `<= 255` bytes, valid UTF-8, and free of `Cc` and `Cf` runes (AGENTS.md rule 9).

---

### Item 6: Drain server plugin syslog audit sink on exit

**Location:** `internal/plugin/server/openstackiid/plugin.go`, `cmd/openstack-server-plugin/main.go`.

**Current defect:** `Plugin.close()` stops the background JWKS polling goroutine and drains queued audit records (`agent_attested`, `reattest_alert`, `reattest_refused`) to the syslog socket (up to `auditDrainTimeout` = 5s). It is unexported and only called in tests; `cmd/openstack-server-plugin/main.go` returns from `pluginmain.Serve` without calling it.

Note: `spire-plugin-sdk/pluginmain.Serve` delegates to `hashicorp/go-plugin.Serve`, which returns cleanly when SPIRE Server shuts down the plugin over the gRPC Controller service.

**Behaviour required:**

1. Export `Close()` on `*openstackiid.Plugin` (replacing `close()`).
2. Ensure `Close()` is safe on an unconfigured plugin (`p.settings == nil`, `p.sink == nil`) and idempotent when called multiple times.
3. In `cmd/openstack-server-plugin/main.go`, register `defer plugin.Close()` immediately after `plugin := openstackiid.New()` before calling `pluginmain.Serve(...)`.

**Acceptance criteria:**

- Calling `plugin.Close()` on an unconfigured plugin or calling it twice does not panic or block.
- Calling `plugin.Close()` after logging audit records with `audit_syslog.enabled = true` flushes queued datagrams to the Unix datagram socket before returning and stops JWKS polling.
- `Close()` bounds the drain with `shutdownDrainTimeout` (1.5 s), not `auditDrainTimeout` (5 s): SPIRE stops plugins through go-plugin, whose `Client.Kill()` sends SIGKILL 2 s after the graceful shutdown request. A drain that times out, here or when a reconfiguration replaces the sink, is logged as a warning, never discarded.

---

### Items 7, 9, and 12: Shared process bootstrap, private profiling, and plugin CLI fixes

**Location:** `internal/command/bootstrap` (new), `cmd/openstack-spire-issuer`, `cmd/openstack-agent-plugin`, `cmd/openstack-server-plugin`, `cmd/openstack-spire-issuer/command/service/start.go`.

**Current defects:**

1. In all three `cmd/*/init.go` files, when opening the CPU profile file fails (`err != nil`, `f == nil`), execution continues and calls `pprof.StartCPUProfile(f)` with a typed-nil `*os.File` while `cpuprof` remains `nil`, leaving the 100 Hz CPU profiler running for the process lifetime.
2. In `cmd/openstack-agent-plugin/init.go`, file log streams (`*_LOG_STREAM=file`) and CPU/memory profile files are created with `os.Create` (mode `0666` minus umask, typically `0644`) instead of `0600` (`createPrivate`), exposing heap profiles or logs containing the VM's attestation JWT to other local users on the guest.
3. In both `cmd/openstack-{agent,server}-plugin/init.go`, setting `*_LOG_LEVEL=off` returns early before `slog.SetDefault`, leaving Go's default `INFO` logger active and skipping profile setup.
4. In all three `init.go` files, failing to load `OPENSTACK_SPIFFE_DOTENV` still logs `"successfully loaded .env file"` right after the error.
5. In both `cmd/openstack-{agent,server}-plugin/main.go`, `flags.Parse()` returns `*flags.Error`, never `flags.ErrorType`, so `--help` exits with code `1` instead of `0`; and `defer cleanup()` sits after the `len(os.Args) == 1` SPIRE branch so profiles never flush in production runs.
6. The three `init.go` files duplicate 549 lines of startup logic and repeat `<BINARY>_*` env-var formatting 13 times across the repository.

**Behaviour required:**

1. Create `internal/command/bootstrap` providing:
   - `EnvVar(binary, suffix string) string`: builds `<UPPER_UNDERSCORE_BASE>_<SUFFIX>` consistently (also reused by `cmd/openstack-spire-issuer/command/service/start.go`).
   - `Init(opts Options) func()`:
     - Loads `metadata.DotEnvVarName` if set, logging `"successfully loaded .env file"` only when `godotenv.Load` succeeds.
     - Configures `slog.Default()` using `opts.DefaultLevel` (`slog.LevelInfo` for the issuer, `LevelNone` for the plugins) — under SPIRE the plugin default has no effect, because SPIRE installs its own logger through `SetLogger`; it only applies when a plugin binary runs outside SPIRE (e.g. `--help`, `version`), `opts.KeepAudit` (`true` for the issuer so `syslog.KeepAudit` wraps the handler; `false` for plugins), `<BIN>_LOG_LEVEL` (never returning early before `slog.SetDefault`), and `<BIN>_LOG_STREAM` (`stderr`, `stdout`, or `file` opened with mode `0o600`; if the file cannot be created, `Init` falls back to stderr and logs a warning once the handler is installed).
     - Opens `<BIN>_CPU_PROFILE` and `<BIN>_MEM_PROFILE` via `createPrivate` (`0o600` + `Chmod(0o600)`). Only calls `pprof.StartCPUProfile(f)` when `createPrivate` succeeds; if `StartCPUProfile` fails, closes `f` and leaves `cpuprof = nil`.
     - Returns a `cleanup()` closure that stops CPU profiling, writes the heap profile, and closes any open profile files.
   - `LoadDotEnv()`: loads an optional `.env` file from the working directory, ignoring `fs.ErrNotExist`.
   - `ExitCode(err error, stdout, stderr io.Writer) int`: handles `ExitCode() int`, `*flags.Error` (`ErrHelp` -> exit `0`, other flag errors -> exit `2`), and general errors (exit `1`).
2. Delete `cmd/openstack-spire-issuer/init.go`, `cmd/openstack-agent-plugin/init.go`, and `cmd/openstack-server-plugin/init.go`.
3. Call `cleanup := bootstrap.Init(...)` and `defer cleanup()` at the top of `main()` in all three binaries (before the `len(os.Args) == 1` SPIRE branch in both plugins, and before `os.Exit` calls via a `run() int` helper so `defer cleanup()` always runs on CLI exits too).

**Acceptance criteria:**

- Attempting CPU profiling on an unwritable path logs an error and does not start Go's CPU profiler (verified by starting and stopping a real CPU profile afterwards without `"cpu profiling already in use"`).
- `createPrivate` creates new files with `0600` and tightens an existing `0644` file to `0600`.
- `*_LOG_LEVEL=off` installs a handler whose level disables info/warn/error logs (while still keeping audit records when `KeepAudit: true`).
- Failing to load `OPENSTACK_SPIFFE_DOTENV` does not log `"successfully loaded .env file"`.
- `ExitCode` returns `0` for `flags.ErrHelp`, `2` for other `*flags.Error`, custom `ExitCode()` when implemented, and `1` for other errors.
- Running `openstack-agent-plugin --help`, `openstack-server-plugin --help`, and `openstack-spire-issuer --help` all exit with code `0`.

## Threat model updates

Update `.specs/openstack-spire-threat-model.md`:

- **T-4 (Tampering):** Extend the threat and control description to cover `hostname` alongside tag keys, tag values, and enrichment claims (shared `checkCharacters` rule in `pkg/iid`).
- **D-6 (Denial of service):** Note that unknown-`kid` refetches run under the key source's lifecycle context rather than an individual caller's context, so a cancelled or hostile request cannot poison the `jwks_min_refetch_interval` cooldown.
- **R-2 (Repudiation):** Note that the server plugin calls `Close()` on shutdown so buffered syslog audit records drain before exit.
- **I-5 (Information disclosure):** Note that `0600` file creation (`createPrivate`) applies to all three binaries, including `openstack-agent-plugin` on guest VMs (where memory profiles may hold an instance identity JWT).

## Documentation updates

Keep documentation aligned (AGENTS.md rule 11):

- `.specs/openstack-spire-threat-model.md`: T-4, D-6, R-2, I-5 updates above.
- `.specs/openstack-spire-issuer.md` and `.specs/openstack-spire-plugins.md`: update `hostname` validation rules to state valid UTF-8 with no control or format characters.
- `README.md`: mention `hostname` in the upgrade-order note alongside tags and enrichment claims.
- `docs/architecture/04-the-token.adoc`, `docs/architecture/05-caller-authentication-and-instance-verification.adoc`, `docs/architecture/10-threat-model.adoc`, and `docs/setup-guide/11-upgrades-and-removal.adoc`: reflect hostname character validation under T-4.
- `.specs/openstack-spire-backlog.md`: mark items 3–7 in progress when starting and done upon completion.

## Implementation plan (separate branch)

Branch name: `fix/audit-must-fix` (branched from `main`).

Follow TDD (AGENTS.md rule 4): write failing tests for each item before implementing its fix.

1. **Create branch:** `git checkout -b fix/audit-must-fix`.
2. **Item 3 (`internal/issuer/config`):**
   - Add multi-block PEM tests to `internal/issuer/config/files_test.go` (confirm failure).
   - Fix the `pem.Decode` loop in `internal/issuer/config/files.go` (confirm pass).
3. **Item 4 (`internal/plugin/server/openstackiid`):**
   - Add cancelled-caller refetch, already-cancelled context, and close-during-refetch tests to `internal/plugin/server/openstackiid/keys_test.go` (confirm failure).
   - Update `keySource` in `internal/plugin/server/openstackiid/keys.go` to store `ctx` and decouple `refetch` (confirm pass).
4. **Item 5 (`pkg/iid` + `internal/plugin/server/openstackiid`):**
   - Add format-character / invalid-UTF-8 hostname tests to `pkg/iid/iid_test.go` and `internal/plugin/server/openstackiid/verify_test.go`, plus `FuzzValidateHostname` (confirm failure).
   - Update `ValidateHostname` in `pkg/iid/iid.go` to call `checkCharacters` (confirm pass; run short fuzz pass).
5. **Item 6 (`internal/plugin/server/openstackiid` + `cmd/openstack-server-plugin`):**
   - Add `Close()` idempotency and syslog-drain test to `internal/plugin/server/openstackiid/plugin_test.go`.
   - Export `Close()` in `internal/plugin/server/openstackiid/plugin.go`, update test callers, and add `defer plugin.Close()` in `cmd/openstack-server-plugin/main.go`.
6. **Items 7, 9, and 12 (`internal/command/bootstrap` + `cmd/*`):**
   - Write unit tests in `internal/command/bootstrap/bootstrap_test.go` covering `EnvVar`, `createPrivate`, unwritable CPU profile path, `LOG_LEVEL=off`, `KeepAudit`, `.env` error logging, and `ExitCode`.
   - Implement `internal/command/bootstrap/bootstrap.go`, wire all three `cmd/*/main.go` files (and `cmd/openstack-spire-issuer/command/service/start.go`), and delete the three duplicated `cmd/*/init.go` files.
7. **Docs & specs:**
   - Apply the threat model, spec, README, AsciiDoc, and backlog status updates listed above.
8. **Compliance audit & pre-commit checks (AGENTS.md rules 5, 6, 7, 13):**
   - Run `go test -v ./...` (including `docs/docs_test.go`), `go test -race ./pkg/... ./internal/... ./cmd/...`, and `go vet ./...`.
   - Run `govulncheck ./...` and available secret scanners (`gitleaks` / `trufflehog`) before committing.
   - Verify no new undocumented error strings broke `docs/docs_test.go`.
