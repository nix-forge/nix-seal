# Instructions for agents

Read [docs/design.md](docs/design.md) and [CONTRIBUTING.md](CONTRIBUTING.md) before changing code.

- Tests use temporary directories. Never touch the real `/run/nix-seal`,
  `/var/lib/nix-seal` or `~/.config/nix-seal`.
- Never print, log or commit a real secret or private key. Keys under `tests/` are test-only.
- Never run `cargo mutants` on `seal-fs`, `nix-seal-activate` or `nix-seal` outside a sandbox.
