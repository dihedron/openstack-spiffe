# openstack-spiffe: backlog

Work agreed for later, with what is known so far. An item here is not a specification: each needs its own spec, approved, before any code (AGENTS.md rule 1), and a threat model update (rule 3). Update this file when an item is added, started or done.

| No. | Item | Recorded | Status |
| :-- | :------------------------------------ | :--------- | :---------------- |
| 1 | More control-plane attributes as selectors, from Nova, Glance, Cinder, Keystone and Neutron, each with its trust class | 2026-12-12 | Not started; see §1 |
| 2 | A project theme for the documents, designed with the impeccable skill, as an aldvs theme pack | 2026-12-12 | Not started; the documents use aldvs's default theme until then (`.specs/openstack-spire-docs.md`, open items) |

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
