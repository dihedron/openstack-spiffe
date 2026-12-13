# Audit remaining fixes: should-fix and nice-to-have (backlog items 8, 10, 11, 13, 14)

Dec 13, 2026 · Branch `fix/audit-remaining`

## Overview

This specification covers the five remaining findings from the 2026-12-13 repository audit (backlog items 8, 10, 11, 13, and 14):

| Backlog item | Component | Summary | Threat / Impact |
| :-- | :-- | :-- | :-- |
| 8 | `internal/issuer/keystore` | Use a `crypto/rand` positive integer suffix for ephemeral `kid`s | Availability / key conflict on fast restart or NTP step |
| 10 | `internal/plugin/server/openstackiid` | Eliminate `time.Duration` and signed integer overflow in token lifetime check | Defense-in-depth (E-5: compromised signing key) |
| 11 | `internal/issuer/config` | Validate `tags.allowlist` entries with `iid.ValidateTagKey` in `config check` | Configuration drift / silent tag drop (T-4 parity) |
| 13 | `pkg/metadata` | Make `PrintFull` write to its `io.Writer` and remove duplicate `Git Time` | CLI correctness / testability |
| 14 | `internal/issuer/config` | Remove unimplemented `vault_transit` / `vault_proxy_endpoint` config stub | Lean schema surface |

## Requirements and design

### Item 8: Random `crypto/rand` suffix for ephemeral `kid`s

**Location:** `internal/issuer/keystore/ephemeral.go` (`Ephemeral.newKeyID`, `Ephemeral.generate`).

**Current defect:** `newKeyID` sets `<n>` in `<YYYY-MM-DD>-<replica-id>-key-<n>` to the number of seconds since UTC midnight and tracks `lastN` only in memory. Restarting a replica twice within the same UTC second (trivial with ES256) or after a backward NTP step generates a different key pair under the same `kid`, causing peer/aggregator conflict exclusion and `ErrInvalidToken` rejections on SPIRE Server until the next scheduled poll.

**Behaviour required:**

1. Generate `<n>` as a non-zero `uint64` from `crypto/rand` (`binary.BigEndian.Uint64`), keeping the `<YYYY-MM-DD>-<replica-id>-key-<n>` format valid under `iid.ValidateKeyID` (max length for a 63-byte replica ID is `10 + 1 + 63 + 5 + 20 = 99 <= 128` bytes).
2. Retry if `n == 0` or if the generated `kid` already exists in `e.keys` (guaranteeing in-process uniqueness as well).
3. Remove the now-unused `lastDate` and `lastN` fields from `Ephemeral`.

**Acceptance criteria:**

- Two `NewEphemeral` instances with the same `replicaID` started at the exact same timestamp (or after a backward clock step) produce distinct `kid`s that pass `iid.ValidateKeyID`.
- Multiple `newKeyID` calls at the same timestamp produce distinct, valid `kid`s carrying the UTC date prefix.
- All generated `kid`s for replica IDs up to 63 characters pass `iid.ValidateKeyID`.

---

### Item 10: Avoid integer overflow in server plugin token lifetime check

**Location:** `internal/plugin/server/openstackiid/verify.go` (`checkClaims`).

**Current defect:** `time.Duration(c.Expiry-c.IssuedAt) * time.Second` overflows signed 64-bit arithmetic to a negative `time.Duration` whenever `exp - iat > ~292` years (e.g. a token minted by a compromised signing key), bypassing the 5-minute `iid.TTL` ceiling. Additionally, `c.Expiry - c.IssuedAt` itself can overflow signed `int64` if `c.IssuedAt` is strongly negative and `c.Expiry` is positive.

**Behaviour required:**

1. Keep the existing consistency check (`c.NotBefore > c.IssuedAt || c.IssuedAt >= c.Expiry`).
2. Compare raw seconds without multiplication or overflowing subtraction:
   ```go
   const maxTTLSeconds = int64(iid.TTL / time.Second)
   if c.IssuedAt <= math.MaxInt64-maxTTLSeconds && c.Expiry > c.IssuedAt+maxTTLSeconds {
       return fmt.Errorf("%w: lifetime (%d to %d) exceeds %v", ErrInvalidToken, c.IssuedAt, c.Expiry, iid.TTL)
   }
   ```
3. Preserve the `"lifetime"` error prefix checked by `docs/docs_test.go` against `docs/operators-guide/05-error-reference.adoc`.

**Acceptance criteria:**

- `Verify` rejects a signed token whose `exp - iat` overflows `time.Duration` (e.g. `exp = iat + 300*365*86400` or `exp = iat + (1<<34)`) with `ErrInvalidToken`.
- `Verify` rejects a signed token whose `exp - iat` overflows `int64` (`iat = math.MinInt64`, `nbf = math.MinInt64`, `exp = now + 100`) with `ErrInvalidToken`.
- Existing valid lifetimes (`<= iid.TTL`) and `TTL + 1s` rejection continue to behave identically.

---

### Item 11: Validate `tags.allowlist` entries in `config check`

**Location:** `internal/issuer/config/signer.go` (`Signer.validate`).

**Current defect:** Unlike the server plugin's `allowed_tag_keys`, `Signer.validate` only runs `checkList` (empty/duplicate checks) on `tags.allowlist` and does not validate entries with `iid.ValidateTagKey`. Invalid keys (such as keys containing `:`, control characters, or Unicode format characters) pass `config check` and are silently dropped by `FilterTags` at runtime.

**Behaviour required:**

1. After `checkList(r, "tags.allowlist", s.Tags.Allowlist)`, validate each non-empty entry with `iid.ValidateTagKey`, reporting a `KindRuleViolation` error on `tags.allowlist[<i>]`.

**Acceptance criteria:**

- `CheckSigner` reports a `KindRuleViolation` error on `tags.allowlist[<i>]` when an entry contains `:`, a control character (`Cc`), or a format character (`Cf`, e.g. `\u202e`).
- Valid tag keys continue to pass with no errors.

---

### Item 13: Fix `metadata.PrintFull` writer and duplicate `Git Time`

**Location:** `pkg/metadata/metadata.go` (`PrintFull`).

**Current defect:** `PrintFull(writer io.Writer)` ignores `writer` (writing directly to stdout via `fmt.Printf`) and prints `Git Time` twice (lines 124 and 128).

**Behaviour required:**

1. Write every line to `writer` with `_, _ = fmt.Fprintf(writer, ...)`.
2. Remove the duplicate `Git Time` line.

**Acceptance criteria:**

- Calling `metadata.PrintFull(&buf)` writes the full metadata block into `buf` (nothing lost to stdout) and contains `"Git Time"` exactly once.
- Calling `metadata.Print(&buf)` writes the compact version line into `buf`.

---

### Item 14: Remove unimplemented `vault_transit` config stub

**Location:** `internal/issuer/config/signer.go`, `examples/signer.yaml`, `docs/setup-guide/12-configuration-reference.adoc`, `.specs/openstack-spire-issuer.md`.

**Current defect:** `BackendVaultTransit` (`"vault_transit"`), `KeyStore.VaultProxyEndpoint` (`vault_proxy_endpoint`), and their validation/warning branches expose dead configuration surface for an unimplemented backend (pre-v1.0.0; AGENTS.md rule 8 advises avoiding unneeded compatibility or stubs).

**Behaviour required:**

1. Remove `BackendVaultTransit` and `KeyStore.VaultProxyEndpoint` from `internal/issuer/config/signer.go`.
2. Accept only `BackendEphemeralMemory` in `Signer.validate` (reporting `KindRuleViolation` for any other value, including `"vault_transit"`).
3. Remove the `key_store.vault_proxy_endpoint` warning branch in `Signer.warn`.
4. Strict YAML decoding rejects `key_store.vault_proxy_endpoint` as an unknown field.
5. Update `examples/signer.yaml`, `docs/setup-guide/12-configuration-reference.adoc`, and `.specs/openstack-spire-issuer.md` accordingly.

**Acceptance criteria:**

- `key_store.backend: vault_transit` fails validation with `KindRuleViolation` on `key_store.backend`.
- `key_store.vault_proxy_endpoint` fails decoding as an unknown YAML key.
- `docs/docs_test.go` (`TestConfigurationReferenceIsComplete`, `TestErrorReferenceIsComplete`) passes.

## Threat model and documentation impact

- **Threat model:** No new trust boundaries or assets. Item 10 hardens defense-in-depth under E-5 (compromised signing key cannot mint tokens outliving `iid.TTL` via integer overflow); item 11 closes a configuration validation gap for T-4. No threat table rows require structural changes.
- **Documentation updates:**
  - `docs/architecture/04-the-token.adoc`: describe `<n>` as a random integer rather than seconds since midnight.
  - `docs/architecture/06-signing-keys.adoc`: describe `<n>` as a random integer from a CSPRNG rather than seconds since midnight.
  - `docs/setup-guide/12-configuration-reference.adoc`: remove `key_store.vault_proxy_endpoint` and update `key_store.backend` text.
  - `examples/signer.yaml`: remove `"vault_transit" is not supported yet` comment.
  - `.specs/openstack-spire-issuer.md`: align `kid` generation and `key_store` YAML example with the code.
