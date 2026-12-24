# Changelog

Notable changes, newest first. Versions follow [Semantic Versioning](https://semver.org/): before
1.0, a minor version may change commands, options or file formats, and says so here.

## Unreleased

The first version of the rewritten nix-seal. It shares the name and the purpose of the earlier
prototype, but no code, file format, option or command. See
[the migration guide](https://nix-forge.github.io/nix-seal/docs/guides/migrate/#from-the-first-nix-seal) if you used that one.

- Every secret is encrypted with ML-KEM-1024 around P-384, and the directory is signed with ML-DSA-87.
- `nix-seal fill` generates or asks for whatever a configuration needs.
- Messages have colours on a terminal, unless `NO_COLOR` is set.
- Several owners can share a repository without sharing secrets.
- Modules for NixOS, nix-darwin and Home Manager, with templates, passwords for accounts and restarts
  of units whose secrets changed.
- Tab completes commands, options and names in Bash, Zsh and Fish.
- A recovery code that restores everything, also with nothing but OpenSSL.
