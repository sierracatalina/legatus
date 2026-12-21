# Licensing

Legatus (`legatus`) preserves its existing MIT license across the repository and additionally offers Apache License 2.0 (`MIT OR Apache-2.0`) for applicable software, schemas, and tests.

## Dual-licensed software and schemas (`MIT OR Apache-2.0`)

At your option, the following files may be used under either the [MIT License](LICENSE) or the [Apache License, Version 2.0](LICENSE-APACHE):

- `conformance/`
- `schemas/` (including `schemas/pcp-source.json` and the pinned `schemas/pcp*.schema.json` files)
- `scripts/`
- `tests/` (including `tests/fixtures/pcp-ed25519.json`)
- `requirements.txt` and `.github/workflows/ci.yml`

Copyright (c) 2026 Sierra Catalina. If you elect Apache License 2.0 for these files, the controlling text is in [LICENSE-APACHE](LICENSE-APACHE). If you elect MIT, the controlling text is in [LICENSE](LICENSE).

Any repository file not explicitly listed in this section remains licensed under the [MIT License](LICENSE) only.

## Specifications and prose (`MIT`)

The following non-code material remains licensed under the [MIT License](LICENSE) only (Copyright (c) 2026 Sierra Catalina):

- `spec/`
- `docs/`
- `README.md`, `CHANGELOG.md`, and `LICENSING.md`

## Upstream schema pins, prior grants, and IETF boundary

- **Pinned PCP schemas:** `schemas/pcp*.schema.json` are byte-exact copies pinned in `schemas/pcp-source.json` to `sierracatalina/PCP` commit `1655898fbf0f64a8754b3856f462ebef743611f6` (authored by Sierra Catalina and originally published under the MIT License). Their byte hashes and prior MIT grant are preserved unchanged; their dual-licensing here aligns with `PCP` software and schemas.
- **Prior MIT grants preserved:** All commits and tags (including `v0.1`) published under the MIT License retain their irrevocable MIT grant. Nothing in this file revokes prior MIT permissions or alters existing copyright and permission notices.
- **Third-party dependencies and notices:** External Python dependencies declared in `requirements.txt` (such as `cryptography`, `rfc8785`, and `jsonschema`), quoted standards, and linked external material remain governed by their own licenses and notices.
- **IETF submission boundary:** Repository licenses do not establish, replace, or modify IETF Internet-Draft contribution terms (including IETF Note Well, BCP 78 / RFC 5378, and BCP 79 / RFC 8179). Any future standards-track submission is governed separately.

No license grants trademark rights or implies endorsement, protocol adoption, production readiness, security certification, or warranty.
