# ADR 0040: Upgrade Dalek while preserving existing age recipients

**Status** Proposed. Release requires maintainer review and the existing security gates.

[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) has
no fixed Dalek 4 release. Upgrade the vendored age 0.12.1 crate to Dalek 5.1
and X25519 Dalek 3, and use ssh-key 0.7 for OpenSSH key and signature
handling. Retaining the existing age recipient implementation limits the
compatibility review to the dependency changes.

Use the X25519 crate's operating-system randomness API for key generation.
Existing age stanza formats, SSH signature namespaces and RSA public key
bounds continue to apply. The independent legacy executable retains the
offline RSA boundary in [ADR 0031](0031-isolated-rsa-migration-build.md).
The normal, legacy and fuzz lockfiles all resolve Dalek 5.1.

Release evidence includes compatibility tests with age and OpenSSH and
approved cargo-vet records. Rolling back restores the advisory blocker.
