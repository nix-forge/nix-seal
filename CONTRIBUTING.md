# Contributing

Thank you for helping. Bug reports, questions and small pull requests are all welcome. For a
larger change, open an issue first, so that no work is wasted.

Report vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability), and never post a real
secret or key.

## Set up

```console
$ git clone https://github.com/nix-forge/nix-seal && cd nix-seal
$ nix develop        # every tool that you need
$ prek install       # checks before each commit and push
$ cargo nextest run --workspace --locked
```

[docs/design.md](docs/design.md) explains how everything works. If a change alters behaviour,
change that document first.

## Checks

| When | Run |
| --- | --- |
| before a commit, by the hooks | formatting, spelling, workflows and leaked secrets: `prek run` |
| while you work | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked`, `cargo nextest run --workspace --locked` |
| before a push, by the hooks | `nix flake check -L`, and advisories for dependencies |
| after changing the documentation | the site build below, which also checks the links |
| for a pull request, in CI | the same on three platforms, without checks that are identical on `main` and passed there |
| weekly, in CI | advisories, fuzzing, mutation tests, reproducible build |

Mutation tests run changed code. Run them only where a stray delete does no harm, as CI does.

## Documentation

User documentation is in `site/content/docs` and is published at
<https://nix-forge.github.io/nix-seal/>. The options, commands, security, design, contributing and
changelog pages are generated, so change their sources instead. The recipes show the files in
`examples`, and a check evaluates each of them against NixOS.

```console
$ nix build .#docs-data -o site/data    # options and command help
$ cd site && bun install --frozen-lockfile
$ bun run dev                           # or: bun run build && bun run preview
```

## Rules that the checks enforce

- No `unsafe`, `unwrap`, indexing or unchecked arithmetic outside tests.
- Files, processes, the environment and plaintext are used only in the files listed in
  `crates/nix-seal/tests/policy.rs`. Adding one is a security decision.
- A new crate fails `cargo deny` until it is added to `deny.toml`.
- Formats are read strictly: parse, encode again, compare bytes.
- The size limits in `policy.rs` keep the project small enough to audit.

## Pull requests

- Sign off each commit with `git commit --signoff`. That certifies the
  [Developer Certificate of Origin](https://developercertificate.org/).
- Explain what changes for the user, and what changes for an attacker.
- Add a line to [CHANGELOG.md](CHANGELOG.md) if users will notice.

Dependency updates arrive as grouped pull requests one week after release, and security updates at once.

## Releases

1. Set the version in `Cargo.toml` and rename "Unreleased" in `CHANGELOG.md` to `X.Y.Z`.
2. Merge, then tag that commit `vX.Y.Z`. The release workflow builds, attests and publishes it.
