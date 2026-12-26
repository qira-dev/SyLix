# Security Policy

## Reporting a Vulnerability
Please **do NOT** open a public GitHub issue or post exploit details publicly for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Security Advisories**:
- Go to **https://github.com/qira-dev/SyLix/security/advisories/new**

Please include:
1. Affected crate/spec (`sylix-hal`, `sylix-dbt`, `sylix-loader`, `sylix-os-*`, `sylix-vhw`, `sylix-vnet`, `sylix-gpu-vk`, etc.)
2. Minimal reproducible steps or synthetic fixture (no proprietary/copyrighted binaries)
3. Expected vs actual behavior and impact assessment

## Scope Notes
- SyLix explicitly enforces **Zero-External-Binary**, **dual-mapped `W^X` (no `RWX`)**, **offline-default networking**, **`9` `#![forbid(unsafe_code)]` crates**, and **shared-nothing isolation** across parallel instances.
- Cryptographic walls (`FairPlay` `cryptid != 0`, `APNs`, `Apple Pay`, `iCloud`, `App Attest`, `DeviceCheck`, `Play Integrity`, `Widevine L1`) are intentionally non-bypassable and return exit code `40`.
- Remember: SyLix is currently in `Phase 0` (spec frozen, zero production Rust code committed yet).
