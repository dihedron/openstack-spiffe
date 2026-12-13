# openstack-spiffe: backlog

Work agreed for later, with what is known so far. An item here is not a specification: each needs its own spec, approved, before any code (AGENTS.md rule 1), and a threat model update (rule 3). Update this file when an item is added, started or done.

| No. | Item | Recorded | Status |
| :-- | :------------------------------------ | :--------- | :---------------- |
| 1 | More control-plane attributes as selectors, from Nova, Glance, Cinder, Keystone and Neutron, each with its trust class | 2026-12-12 | Not started; see §1 |
| 2 | A project theme for the documents, designed with the impeccable skill, as an aldvs theme pack | 2026-12-12 | Not started; the documents use aldvs's default theme until then (`.specs/openstack-spire-docs.md`, open items) |
| 3 | Fix multi-block PEM certificate decoding in `checkKeyPair` (`internal/issuer/config/files.go`) | 2026-12-13 | Done in PR #19 (`.specs/openstack-spire-audit-must-fix.md`) |
| 4 | Decouple server plugin unknown-`kid` JWKS refetch from the first caller's request context (`internal/plugin/server/openstackiid/keys.go`) | 2026-12-13 | Done in PR #19 (`.specs/openstack-spire-audit-must-fix.md`) |
| 5 | Reject invalid UTF-8 and Unicode format (`Cf`) characters in `iid.ValidateHostname` (`pkg/iid/iid.go`) | 2026-12-13 | Done in PR #19 (`.specs/openstack-spire-audit-must-fix.md`) |
| 6 | Export `Plugin.Close()` and call it on shutdown in `cmd/openstack-server-plugin/main.go` so queued syslog audit records drain | 2026-12-13 | Done in PR #19 (`.specs/openstack-spire-audit-must-fix.md`) |
| 7 | Guard `pprof.StartCPUProfile` when profile file creation fails, and create agent plugin log/profile files with mode `0600` (`cmd/*/init.go`) | 2026-12-13 | Done in PR #19 (`.specs/openstack-spire-audit-must-fix.md`) |
| 8 | Use random `crypto/rand` suffix for ephemeral `kid`s so fast restarts or backward clock steps cannot collide (`internal/issuer/keystore/ephemeral.go`) | 2026-12-13 | Implemented on `fix/audit-remaining`, pending review (`.specs/openstack-spire-audit-remaining.md`) |
| 9 | Fix `--help` exit code, `LOG_LEVEL=off` early return, and `defer cleanup()` placement in both SPIRE plugin binaries (`cmd/openstack-{agent,server}-plugin`) | 2026-12-13 | Done in PR #19 (`.specs/openstack-spire-audit-must-fix.md`) |
| 10 | Avoid `time.Duration` integer overflow in server plugin token lifetime check (`internal/plugin/server/openstackiid/verify.go`) | 2026-12-13 | Implemented on `fix/audit-remaining`, pending review (`.specs/openstack-spire-audit-remaining.md`) |
| 11 | Validate `tags.allowlist` entries with `iid.ValidateTagKey` in `config check` (`internal/issuer/config/signer.go`) | 2026-12-13 | Implemented on `fix/audit-remaining`, pending review (`.specs/openstack-spire-audit-remaining.md`) |
| 12 | Consolidate the three copy-pasted `cmd/*/init.go` files into one shared tested bootstrap helper (and fix `.env` error logging) | 2026-12-13 | Done in PR #19 (`.specs/openstack-spire-audit-must-fix.md`) |
| 13 | Make `metadata.PrintFull` write to its `io.Writer` parameter and remove the duplicate `Git Time` line (`pkg/metadata/metadata.go`) | 2026-12-13 | Implemented on `fix/audit-remaining`, pending review (`.specs/openstack-spire-audit-remaining.md`) |
| 14 | Remove the unimplemented `vault_transit` / `vault_proxy_endpoint` config stub until a Vault keystore is implemented (`internal/issuer/config/signer.go`) | 2026-12-13 | Implemented on `fix/audit-remaining`, pending review (`.specs/openstack-spire-audit-remaining.md`) |

## 1. More control-plane attributes as selectors

### Today

The token carries:

- `project_id`, `instance_id` and `hostname` from the Nova vendordata request;
- `tags` from the instance metadata;
- the optional enrichment claims, which the issuer looks up with its own credentials: `availability_zone`, `flavor` (the flavor's `original_name`) and `user_id` from Nova; `project_name` and `domain_id` from Keystone.

Each becomes an `openstack_iid:` selector. The request also carries `image-id`, which is validated and then dropped.

### Aim

Registration entries should be able to select on what an instance *is*, as the control plane knows it: the image it booted from, its flavor, where its project sits in the hierarchy, and the networks it is attached to. Every candidate below is mapped to a trust class. Only classes C and O become selectors on their own. Class D becomes a selector, but is meaningful only together with an owner selector. Class T is left out.

### Trust classes

| Class | Who sets the value | Trustworthy | Rule for registration entries |
| :-- | :-- | :-- | :-- |
| **C**, computed | An OpenStack service assigns it; nobody chooses it (UUIDs, hashes, allocations) | Yes | Usable alone |
| **O**, operator | Only an operator can set it under the default policy (admin, or a system or domain role) | Yes, as long as the cloud's policy keeps that default | Usable alone; the security assumptions record the policy it relies on |
| **D**, owner | The owner of the resource, which may be a tenant | Only when the owner is trusted | Use only together with the matching owner selector naming an operator project, such as `image_owner` or `network_owner` |
| **T**, tenant | Any member of the instance's project | No more than `tag` and `hostname` today (T-3) | Not added |

Classes depend on the OpenStack policy in force. The spec names the OpenStack releases it targets, checks their default policies, and lists, for each attribute, the policy rule that keeps its class. The Setup Guide tells operators to check those rules before relying on the selector.

### General rules

1. **The issuer reads every value from the OpenStack APIs, with its own credentials**: never from the guest, and never from the vendordata request alone. A value that the request also carries, such as `image-id`, is checked against the API's record. If they differ, issuance is refused as an instance mismatch (403).
2. **Every attribute is opt-in.** The issuer's `enrichment` list turns each one on. Allowlists of keys, like `allowed_tag_keys`, apply where an attribute is a map: image properties, flavor extra specs and project tags. Without an allowlist entry, no key becomes a selector.
3. **Validation and fail closed.** Every value passes `iid.ValidateEnrichmentValue` (T-4). An attribute that is enabled but missing or invalid fails issuance with 503, as the enrichment claims do today. The exception is an attribute that does not exist for this instance, such as `image_id` for an instance booted from volume: it is left out. The spec lists, for each attribute, whether it may be absent.
4. **Values reflect attestation time.** Rebuild changes the image, resize changes the flavor, migration changes `host_id`, and interfaces can be attached and detached. Selectors show the instance as it was when it attested (see the questions below).
5. **Names and caching.** Claim names live in `pkg/iid`, beside `ClaimFlavor` and the others, and selector names match the claim names. Each new API (Glance, Cinder, Neutron) gets the same TTL cache, metrics and lookup timeout as Nova and Keystone today.

### Nova: the server record

| Selector | Source | Class | Decision and notes |
| :-- | :-- | :-- | :-- |
| `flavor` | `flavor.original_name` (microversion 2.47 or later) | O | **Exists.** Flavors are created by admins (`os_compute_api:os-flavor-manage:create`), and names are unique |
| `flavor_spec:<key>:<value>` | `flavor.extra_specs`, embedded in the server record | O | **Add, with a key allowlist.** Useful keys: `hw:mem_encryption` and `trait:HW_CPU_X86_AMD_SEV` (confidential computing); `hw:cpu_policy` (dedicated CPUs); `aggregate_instance_extra_specs:*` (pinned to host aggregates); and other `trait:*` keys. Extra specs are set by admins (`os-flavor-extra-specs:create`). Reading them may need `os-flavor-extra-specs:index` for the service user |
| `host_id` | `hostId`: a hash of the project and the compute host | C | **Add, opt-in.** Selects co-located instances of one project without revealing the host. Migration changes it, so it is documented as unstable: never the only selector of an entry |
| `server_group`, `key_name`, `security_group`, `locked`, `description`, `config_drive` | Nova | T | **Leave out**: set by the tenant |
| Compute host, hypervisor (`OS-EXT-SRV-ATTR:*`) | Nova, admin-only fields | O | **Leave out**: it would reveal the infrastructure in tokens and logs, and migration changes it. `host_id` covers the useful case |

### Glance and Cinder: the image

| Selector | Source | Class | Decision and notes |
| :-- | :-- | :-- | :-- |
| `image_id` | Vendordata `image-id`, checked against the server record's `image.id` | C | **Add.** It identifies the image, not what is in it: a tenant can upload any image. Absent when the instance boots from volume |
| `image_owner` | Glance `owner` | C | **Add.** The project that owns the image. It is the selector that makes class D image attributes meaningful: "booted from an image the platform project published" |
| `image_hash` | Glance `os_hash_algo` and `os_hash_value`, as `<algo>:<hex>` | C | **Add.** Glance computes the hash on upload and never changes it, so it pins the exact bytes. 128 hex digits for sha512: count it in the token size budget |
| `image_visibility` | Glance `visibility` | D | **Add.** Making an image `public` needs `publicize_image` (admin by default). `community` and `shared` can be set by the owner. Meaningful with `image_owner` |
| `image_prop:<key>:<value>` | Glance image properties, such as `os_distro`, `os_version` or a site-defined `hardened` | D | **Add, with a key allowlist.** Set by the image owner, so meaningful only with `image_owner`. Never the image's `name`: names are chosen by the owner and are not unique |
| `image_signature_verified` | Glance `img_signature*` properties, with Nova's `[glance] verify_glance_signatures` on | D, O with operator-set trusted certificates | **Add, opt-in.** Means that Nova checked the image's signature at boot. It is worth more when the operator sets `default_trusted_certificate_ids` and enforces certificate validation, because users can otherwise pass their own `trusted_image_certificates` |
| Boot from volume: `image_id`, `image_owner`, `image_hash` | Cinder `volume_image_metadata` of the boot volume | C if the keys are protected, else T | **Check first.** Cinder protects some keys (`image_id`, `checksum` and others) from user changes, but this must be checked on the target releases. Until it is, instances booted from volume get no image selectors, rather than a value of lower assurance under the same name |

### Keystone: the project

| Selector | Source | Class | Decision and notes |
| :-- | :-- | :-- | :-- |
| `project_parent_id` | Project `parent_id` | O | **Add.** With hierarchical projects, an entry can match every project under one parent (for example "production") without listing project IDs. Moving a project needs `identity:update_project` (admin) |
| `domain_name` | Domain `name` | O | **Add.** Easier to read than `domain_id`, and unique. Needs one more cached lookup |
| `project_tag:<tag>` | Project tags | O or D | **Add, with a tag allowlist, after a policy check.** `identity:update_project_tags` is admin under the defaults, but some deployments grant it to project managers. The spec decides the class from the policy, and the guide tells operators which rule to check |

### Neutron: the networks

Network attributes say where an instance is plugged in. This matters for entries such as "only workloads on the PCI network". It also brings a hazard that images and flavors do not have: ports can be attached and detached while the instance runs.

**How the ports are found.** The issuer takes the instance's interfaces from Nova (`os-interface`, the ports Nova itself bound), then reads each port from Neutron. It does not search Neutron for ports by `device_id`: the owner of a port can write any `device_id` into it, and so claim to be attached to someone else's instance.

| Selector | Source | Class | Decision and notes |
| :-- | :-- | :-- | :-- |
| `network_id` | The port's `network_id` | C | **Add.** It identifies the network, not who controls it: tenants create their own networks. Use it with `network_owner` |
| `network_owner` | The network's `project_id` | C | **Add.** The owner selector for the network attributes, as `image_owner` is for the image. With an operator project, it says the instance is on a network the operator controls |
| `network_shared` | The network's `shared`, or an RBAC `access_as_shared` entry for the instance's project | O | **Add.** Sharing a network with every project needs admin. RBAC sharing to one project can be done by the network owner, which is class D, meaningful with `network_owner` |
| `network_external` | The network's `router:external` | O | **Maybe.** Admin-only; marks external or provider networks. Low value as identity |
| `physical_network`, `network_type`, `segmentation_id` | The network's `provider:*` attributes | O | **Add, opt-in.** Admin-only to set and to read (the service user needs read access). They say "on VLAN 412 of `physnet-pci`". They also reveal the infrastructure, so the opt-in comes with a warning in the guide |
| `subnet_id` | The port's `fixed_ips[].subnet_id` | C | **Add.** Meaningful with `network_owner`. Steadier than an IP address |
| `subnetpool_id`, `address_scope_id` | The subnet's pool and the pool's address scope | D, O for pools the admin shares | **Maybe.** An operator-shared pool says "addressed from the corporate pool". Use with `network_owner` |
| `ip_address` | The port's `fixed_ips[].ip_address` | C on networks the tenant does not own; T on its own | **Leave out.** Addresses are reused after an instance is deleted, so a selector would match the next holder. On its own network, the tenant picks the address. The network owner or an admin can choose a fixed IP (`create_port:fixed_ips:ip_address`) |
| `security_group`, `port_security_enabled`, `qos_policy_id`, floating IPs, `binding:vnic_type`, network and port tags | Neutron | T | **Leave out**: set by the tenant on its own ports and networks |
| `binding:host_id`, `binding:profile` | Neutron, admin-only | O | **Leave out**: they reveal the infrastructure, and migration changes them |

**Mutability.** An interface attached after attestation is not in the selectors, and one detached after attestation still is, until the next attestation. The guide must state this in the rule for entries: a network selector shows where the instance was attached when it attested.

**One instance, many ports.** Each network attribute becomes one selector per distinct value: an instance on two networks gets two `network_id` selectors. SPIRE's selector matching is a subset match, so an entry that names one network matches an instance attached to that network and others. The guide must say so.

### Threat model changes

- **Assets:** the new claims.
- **T-3:** extended with class D (meaningful only next to an owner selector), and with the Neutron `device_id` attack that the lookup through Nova avoids.
- **T-4:** the new inputs (image properties, extra specs, tags of projects, network attributes), all under the shared validation.
- **Security assumptions:** the default policy rules that each class O attribute relies on.
- **Information disclosure:** `physical_network`, `segmentation_id` and `host_id` put infrastructure facts in tokens and logs, so they are opt-in and the guide says so.
- **Denial of service:** more API calls per attestation in a boot storm, against Glance, Cinder and Neutron. They are capped by the caches and the lookup timeout, and fail closed.

### Questions for the spec

1. **Re-attestation.** Should the spec say when a change takes effect (at the next attestation, which depends on `reattest` and `agent_ttl`; never with `reattest = false`)? Should the issuer refuse to sign during `REBUILD` and `RESIZE`? Both are allowed statuses by default.
2. **Token size.** What limits on the count and length of the new claims keep tokens under the 16 KiB cap? When a token would exceed the cap, is it refused, or are selectors left out? Refusal (503) is how a missing enrichment attribute works today.
3. **The shared contract.** The token format is shared by the issuer and the server plugin. The plugin must accept the new claims before the issuer emits them, or both must ship in one release.
4. **Neutron access.** What role does the issuer's service user need to read the provider attributes and other projects' ports, and is that acceptable to operators? A reader role for the whole system may be too broad for some clouds.

### Documentation and tests

- **Documentation:** the token chapter's table of claims, sources and trust classes; the server plugin guide's rule for entries, with class D and the network caveats; example entries, such as "image owned by the platform project, an SEV flavor, on the PCI network"; the configuration reference, for the new `enrichment` names and allowlists.
- **Tests:** fuzz the validation of the new claims (AGENTS.md rule 9). Add lab scenarios for boot from image, boot from volume, rebuild, resize, interface attach and detach, and a port whose owner forged its `device_id` (rule 10).

## 3–14. Codebase audit findings (2026-12-13)

Findings from a full repository audit of `cmd/`, `internal/`, `pkg/`, `packaging/`, and `examples/`. Grouped by priority; items 7, 9, and 12 overlap and are best landed together.

### Must fix

- **3. Multi-block PEM certificate decoding (`internal/issuer/config/files.go:L44-47`).** `checkKeyPair` discards `rest` from `pem.Decode(certPEM)` and calls `pem.Decode(nil)` in the loop, so any PEM file with a non-`CERTIFICATE` block before the certificate (such as a combined key+cert PEM or DH parameters) fails `config check` and startup.
  - **Solution (`fix/audit-must-fix`, commit `8ed1467`, merged in PR #19):** Preserved `rest` across `pem.Decode` iterations in `internal/issuer/config/files.go:L44-47` (`block, rest := pem.Decode(certPEM)` / `block, rest = pem.Decode(rest)`). Added `TestFileChecksMultiBlockPEM` in `internal/issuer/config/files_test.go` covering both a leading non-`CERTIFICATE` block and a file with only non-`CERTIFICATE` blocks.
- **4. Cancelled caller poisons unknown-`kid` refetch cooldown (`internal/plugin/server/openstackiid/keys.go:L98-108`).** `keySource.refetch` stamps `lastRefetch = now` and calls `k.agg.Refresh(ctx)` with the first caller's gRPC context while holding `k.mu`. If that caller disconnects or times out mid-fetch, the fetch aborts without loading keys and blocks all other agents from refetching for `jwks_min_refetch_interval` (5s default); an attacker can also trigger this deliberately.
  - **Solution (`fix/audit-must-fix`, commit `8ed1467`, merged in PR #19):** Bound the fetch to the key source's lifecycle context through a `refresh` closure on `keySource` (`internal/plugin/server/openstackiid/keys.go`; the context is not stored as a field, per SonarCloud go:S8242), returned `false` before acquiring cooldown when the caller's `ctx` is already cancelled, and ran the fetch through `k.refresh()` so mid-flight caller disconnects cannot abort the shared fetch while `keySource.close()` still cancels it cleanly. Added `TestKeySourceRefetchSurvivesCallerCancel`, `TestKeySourceRefetchIgnoresAlreadyCancelledCaller`, and `TestKeySourceCloseCancelsInFlightRefetch` in `internal/plugin/server/openstackiid/keys_test.go`. Updated threat D-6 in `.specs/openstack-spire-threat-model.md` and `docs/architecture/10-threat-model.adoc`.
- **5. `ValidateHostname` skips invalid UTF-8 and Unicode format characters (`pkg/iid/iid.go:L160-170`).** Unlike `ValidateTagKey`, `ValidateTagValue`, and `ValidateEnrichmentValue`, `ValidateHostname` only checks `unicode.IsControl` and does not call `checkCharacters`. A tenant-controlled hostname containing bidirectional overrides (`\u202e`), zero-width spaces (`\u200b`), or invalid UTF-8 passes both issuer and server plugin and becomes a selector.
  - **Solution (`fix/audit-must-fix`, commit `8ed1467`, merged in PR #19):** Replaced the `unicode.IsControl` check in `iid.ValidateHostname` (`pkg/iid/iid.go`) with `checkCharacters(hostname)`. Extended `TestValidateHostname`, added `FuzzValidateHostname` (863,321 execs in 3s, 0 failures) in `pkg/iid/iid_test.go`, and added a format-character hostname rejection case to `TestVerifyRejects` in `internal/plugin/server/openstackiid/verify_test.go`. Updated T-4 and upgrade-order docs in `.specs/openstack-spire-threat-model.md`, `.specs/openstack-spire-issuer.md`, `.specs/openstack-spire-plugins.md`, `README.md`, and `docs/`.
- **6. Server plugin never drains its syslog audit sink on exit (`cmd/openstack-server-plugin/main.go:L18-25`, `internal/plugin/server/openstackiid/plugin.go:L412-427`).** `Plugin.close()` stops background JWKS polling and drains queued `agent_attested` / `reattest_alert` / `reattest_refused` records to syslog, but it is unexported and only called in tests.
  - **Solution (`fix/audit-must-fix`, commit `8ed1467`, merged in PR #19):** Exported `Plugin.Close()` in `internal/plugin/server/openstackiid/plugin.go` and registered `defer plugin.Close()` before `pluginmain.Serve(...)` in `cmd/openstack-server-plugin/main.go` (`hashicorp/go-plugin.Serve` returns cleanly on gRPC Controller shutdown, so the defer executes and drains queued records). Added `TestPluginCloseIdempotentAndDrainsAudit` in `internal/plugin/server/openstackiid/plugin_test.go`. Updated R-2 in `.specs/openstack-spire-threat-model.md` and `docs/architecture/10-threat-model.adoc`.
- **7. Failed CPU profile creation starts profiling on `nil`; agent plugin creates world-readable files (`cmd/openstack-spire-issuer/init.go:L126-135`, `cmd/openstack-agent-plugin/init.go:L93-147`, `cmd/openstack-server-plugin/init.go:L117-126`).** When opening the CPU profile fails, all three binaries still call `pprof.StartCPUProfile(nil)` while leaving `cpuprof == nil`, so 100 Hz profiling runs forever and `cleanup()` never stops it. In addition, the agent plugin uses `os.Create` (default umask, typically `0644`) instead of `0600` (`createPrivate`), exposing heap profiles or debug logs containing the instance identity JWT to other local users on a guest VM.
  - **Solution (`fix/audit-must-fix`, commit `8ed1467`, merged in PR #19 — resolved together with #9 and #12):** Implemented in `internal/command/bootstrap/bootstrap.go`: `pprof.StartCPUProfile` is called only when `createPrivate` succeeds (and closes the file if `StartCPUProfile` fails), and all three binaries—including `openstack-agent-plugin`—create profile and log files via `createPrivate` (`0600` + `Chmod(0o600)`). Verified by `TestCreatePrivatePermissions`, `TestInitUnwritableCPUProfileDoesNotStartProfiler`, and `TestInitProfileFilesWrittenWithPrivateMode` in `internal/command/bootstrap/bootstrap_test.go`. Updated I-5 in `.specs/openstack-spire-threat-model.md` and `docs/architecture/10-threat-model.adoc`.

### Should fix

- **8. Fast replica restart can collide ephemeral `kid`s (`internal/issuer/keystore/ephemeral.go:L435-444`).** `newKeyID` uses seconds since UTC midnight and tracks `lastN` only in memory. Two starts within one UTC second (easy with ES256) or a restart after a backward NTP step generates a different key pair under the same `kid`, causing peer/aggregator conflict exclusion and `ErrInvalidToken` rejections on SPIRE Server until the next scheduled poll. Fix: use a random positive integer from `crypto/rand` for `<n>` (keeps `keyIDPattern` compatibility).
  - **Solution (`fix/audit-remaining`, pending review):** `newKeyID` (`internal/issuer/keystore/ephemeral.go`) draws `<n>` as a non-zero `uint64` from `crypto/rand`, retrying on a kid already held, and the `lastDate`/`lastN` fields are gone. Tests cover same-second restarts, a backward clock step and `iid.ValidateKeyID` on every generated kid.
- **9. Plugin CLI `--help` exit code, `LOG_LEVEL=off`, and `defer cleanup()` (`cmd/openstack-{agent,server}-plugin/{main,init}.go`).** In both plugin binaries: `flags.Parse()` returns `*flags.Error`, never `flags.ErrorType`, so `--help` exits with `1` instead of `0`; `*_LOG_LEVEL=off` returns early before `slog.SetDefault`, leaving Go's default `INFO` logger active; and `defer cleanup()` sits after the `len(os.Args) == 1` SPIRE branch, so profiles never flush in production runs.
  - **Solution (`fix/audit-must-fix`, commit `8ed1467`, merged in PR #19 — resolved together with #7 and #12):** Moved `defer bootstrap.Init(...)()` to the top of a `run() int` helper in all three `cmd/*/main.go` files (so defers run before `os.Exit` on both SPIRE and CLI paths), unified flag error handling via `bootstrap.ExitCode` (`--help` exits `0`, flag errors exit `2`), and removed the early `return` on `LOG_LEVEL=off`. Verified by `TestInitLogLevelOffInstallsHandler`, `TestInitLogLevelOffWithKeepAuditKeepsAuditOnly`, `TestExitCode`, and live `--help` runs on all three binaries.
- **10. Potential `time.Duration` overflow in token lifetime check (`internal/plugin/server/openstackiid/verify.go:L169-174`).** `time.Duration(c.Expiry-c.IssuedAt) * time.Second` overflows `int64` to a negative duration if `exp - iat > 292` years (e.g., from a compromised signing key), bypassing the 5-minute lifetime ceiling. Fix: compare raw seconds (`c.Expiry-c.IssuedAt > int64(iid.TTL/time.Second)`).
  - **Solution (`fix/audit-remaining`, pending review):** `checkClaims` (`internal/plugin/server/openstackiid/verify.go`) compares raw seconds (`exp > iat + TTL`, guarded against `iat + TTL` overflowing) instead of building a `time.Duration`. Tests sign tokens whose `exp - iat` overflows `time.Duration` and `int64`.
- **11. `config check` does not validate `tags.allowlist` entries (`internal/issuer/config/signer.go:L379`).** Unlike the server plugin's `allowed_tag_keys`, `Signer.validate` does not run `iid.ValidateTagKey` on `tags.allowlist` entries, so keys containing `:` pass `config check` and are silently dropped by `FilterTags` at runtime. Fix: validate each non-empty entry with `iid.ValidateTagKey`.
  - **Solution (`fix/audit-remaining`, pending review):** `Signer.validate` (`internal/issuer/config/signer.go`) runs `iid.ValidateTagKey` on every non-empty `tags.allowlist` entry, reporting `KindRuleViolation` on `tags.allowlist[<i>]`.
- **12. Consolidate duplicated `cmd/*/init.go` bootstrap code (`cmd/openstack-{spire-issuer,agent-plugin,server-plugin}/init.go`).** The three files duplicate ~549 lines of logging, `.env` loading, and profiling setup (including logging `"successfully loaded .env file"` even after `godotenv.Load` fails), which caused fixes in the issuer to drift from both plugins.
  - **Solution (`fix/audit-must-fix`, commit `8ed1467`, merged in PR #19 — resolved together with #7 and #9):** Added `internal/command/bootstrap` (`EnvVar`, `Init`, `LoadDotEnv`, `ExitCode`) with unit tests (`internal/command/bootstrap/bootstrap_test.go`, including `TestInitDotEnvFailureDoesNotLogSuccess`), wired all three `cmd/*/main.go` files and `cmd/openstack-spire-issuer/command/service/start.go`, and deleted `cmd/openstack-spire-issuer/init.go`, `cmd/openstack-agent-plugin/init.go`, and `cmd/openstack-server-plugin/init.go` (-549 lines removed).

### Verification on `fix/audit-must-fix` (2026-12-13)

- `go test -count=1 ./...` (including `docs/docs_test.go` and `internal/issuer/integration`): PASS.
- `go test -race` on `internal/command/bootstrap`, `internal/issuer/config`, `internal/plugin/server/openstackiid`, `pkg/iid`, and `docs`: PASS.
- `go test -fuzz=FuzzValidateHostname -fuzztime=3s ./pkg/iid`: 863,321 execs, PASS.
- `go vet ./...` and `golangci-lint run`: 0 issues.
- `govulncheck ./...`: no vulnerabilities found.
- `gitleaks git --staged` and `trufflehog git --since-commit main`: 0 leaks.

### Nice to have

- **13. `metadata.PrintFull` ignores `writer` and prints `Git Time` twice (`pkg/metadata/metadata.go:L107-131`).** Replace `fmt.Printf` with `fmt.Fprintf(writer, ...)` and remove the duplicate `Git Time` line at L128.
  - **Solution (`fix/audit-remaining`, pending review):** `PrintFull` writes every line to its `writer`, and prints `Git Time` once; `pkg/metadata/metadata_test.go` checks both.
- **14. Remove unimplemented `vault_transit` config stub (`internal/issuer/config/signer.go:L21-24,L151-152,L341-342,L483-485`).** Drop `BackendVaultTransit`, `VaultProxyEndpoint`, and their validation/warning branches until a Vault transit keystore is designed and implemented.
  - **Solution (`fix/audit-remaining`, pending review):** Removed `BackendVaultTransit`, `KeyStore.VaultProxyEndpoint` and their branches; `vault_transit` is now an unknown backend and `vault_proxy_endpoint` an unknown YAML key. Example, configuration reference and issuer spec updated.
