# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Cloud operators who run OpenStack and SPIRE. They read the openstack-spiffe manuals as PDFs on screen while they install, configure, operate and troubleshoot the components, jumping between sections rather than reading cover to cover.

## Product Purpose

openstack-spiffe is a complete solution for SPIFFE on OpenStack. Its issuer (`openstack-spire-issuer`) hands every instance a short-lived signed JWT proving its project and instance; the SPIRE server and agent plugins (`openstack_iid`) verify that token, making it the trust root of every SPIFFE ID issued to OpenStack workloads.

The project ships three manuals with every release, in PDF:

- the Setup Guide (installation and configuration reference);
- the Operator's Guide (monitoring, incident procedures, error and log references);
- the Architecture and Design Guide (design, token format, signing keys, threat model).

Success for the manuals: an operator finds the right procedure, setting or error quickly and can trust and copy what is printed.

## Operating Context

- The manuals are written in AsciiDoc under `docs/` and typeset to PDF by aldvs (pinned version in `docs/build.sh`); diagrams are Mermaid sources in `docs/common/diagrams/`.
- Page size is A4; a page whose table or diagram does not fit portrait is set landscape.
- The manuals carry wide reference tables (configuration keys, log messages, metrics, threats), code listings (YAML, HCL, shell), and admonitions.

## Capabilities and Constraints

- The look is delivered as an aldvs theme pack (backlog item 2).
- The theme pack, including its fonts, will eventually live in a separate `aldvs-themes` repository, fetched by aldvs remotely. Until aldvs can fetch remote themes, the theme is implemented and committed locally in this repository.
- Fonts must be licensed for embedding in PDFs.

## Brand Commitments

- The project logo (`docs/common/artwork/logo.png`) appears on each manual's title page and, as a small replica, centred in the running page header.
- Colours are free: they need not echo the logo.

## Evidence on Hand

- Logo artwork: `docs/common/artwork/` (`logo.png`, transparent and white variants).
- The three manuals' sources: `docs/setup-guide/`, `docs/operators-guide/`, `docs/architecture/`; shared colophon and diagrams in `docs/common/`.

## Product Principles

- Reference first: tables, listings and error messages must be easy to find, scan and copy.
- Trustworthy and exact: what is printed is what the software does; no decoration that blurs a value.
- One family: the three manuals look like one set.
