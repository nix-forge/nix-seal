<h1 align="center">nix-seal</h1>

<p align="center">
  <b>Post-quantum secrets for NixOS, nix-darwin and Home Manager.</b><br>
  Encrypted in Git, signed as a whole, decrypted only on the machines you choose.
</p>

<p align="center">
  <a href="https://github.com/nix-forge/nix-seal/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/nix-forge/nix-seal/actions/workflows/ci.yml/badge.svg?event=merge_group"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/nix-forge/nix-seal"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/nix-forge/nix-seal/badge"></a>
  <a href="#license"><img alt="License: MIT or Apache-2.0" src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue"></a>
</p>

<p align="center">
  <a href="https://nix-forge.github.io/nix-seal/getting-started.html">Get started</a> ·
  <a href="https://nix-forge.github.io/nix-seal/">Documentation</a> ·
  <a href="https://nix-forge.github.io/nix-seal/options.html">Options</a> ·
  <a href="docs/comparison.md">Comparison</a> ·
  <a href="SECURITY.md">Security</a>
</p>

![nix-seal asks for the secrets that a configuration needs](docs/assets/demo.gif)

You name a secret in your Nix configuration. `nix-seal fill` asks for its value,
encrypts it for the machines that need it, and stages it in Git. The next rebuild delivers it.

- **One command to fill in what is missing.** It generates passwords and asks only for the rest.
- **Safe to publish today, and later.** Every secret is encrypted with ML-KEM-1024 *and* P-384,
  so recordings of your repository stay useless to a future quantum computer.
- **Tampering is detected.** The list of secrets, readers and file hashes is signed. A
  machine refuses anything that you did not sign.
- **Never in the Nix store, never on disk.** On NixOS and nix-darwin, plaintext exists only in memory.
- **Made for forks and shared repositories.** Each person has their own directory, key and
  recovery code. Nobody can read another person's secrets, or sign for their machines.
- **Small enough to read.** About 9,000 lines of Rust, no `unsafe`, no daemon, no server, no plugins.

> [!WARNING]
> nix-seal is new and has not been independently audited. Keep a second copy of anything
> you cannot replace.

## Quick start

You need Nix with flakes. Go to the Git repository of your configuration, on the machine that will
use the secret:

```console
$ nix shell github:nix-forge/nix-seal
$ nix-seal init                         # creates your key and secrets/<you>, prints a recovery code
$ nix-seal target add desktop --local   # enrols this machine; use its host name
```

Write the recovery code down. Then add the module and name what you need:

```nix
# flake.nix: inputs.nix-seal.url = "github:nix-forge/nix-seal";
#            nixosSystem { specialArgs = { inherit inputs; }; ... }
{ config, inputs, ... }:
{
  imports = [ inputs.nix-seal.nixosModules.default ]; # or darwinModules, homeModules

  nixSeal.directory = ./secrets/alice;
  nixSeal.trustedSigners = [ "<printed by nix-seal init>" ];

  nixSeal.secrets.api-token = { };
  nixSeal.secrets.session-key.generate = true;

  # Use the path wherever a program expects a file.
  systemd.services.app.serviceConfig.LoadCredential =
    "token:${config.nixSeal.secrets.api-token.path}";
}
```

Fill in the values and rebuild as usual:

```console
$ nix-seal fill
$ sudo nixos-rebuild switch --flake .
```

Forgot one? The rebuild stops and tells you the exact command to run.

The [getting started guide](docs/getting-started.md) covers more machines, Home Manager and macOS.

## Everyday commands

| I want to | Command |
| --- | --- |
| fill in what my configuration needs | `nix-seal fill [HOST]` |
| add or replace one secret | `nix-seal set NAME` |
| store a file | `nix-seal set NAME --to HOST < file` |
| edit a secret in my editor | `nix-seal edit NAME` |
| read one | `nix-seal show NAME` |
| share one with another machine | `nix-seal grant NAME --to HOST` |
| add a machine | `nix-seal target add HOST --ssh root@HOST` |
| see readers, and what needs a new value | `nix-seal list` |
| verify everything | `nix-seal check` |

`nix-seal help COMMAND` explains each one with an example.

## How it compares

| | nix-seal | [agenix] | [sops-nix] |
| --- | --- | --- | --- |
| Post-quantum | always, with P-384 as a second layer | not with SSH keys | optional, with age `-pq` keys |
| Detects files changed by somebody else | yes, by signature | no | edits, but not a file replaced as a whole |
| Asks for or generates missing secrets | yes | no | no |
| Templates | yes | no | yes |
| Cloud KMS or GPG | no | no | yes |
| Maturity | new | established | established |

[docs/comparison.md](docs/comparison.md) has the details, and says when another tool fits better.
Switching? See [moving from another tool](docs/migrating.md).

[agenix]: https://github.com/ryantm/agenix
[sops-nix]: https://github.com/Mic92/sops-nix

## Documentation

| | |
| --- | --- |
| [Getting started](docs/getting-started.md) | first secret, more machines, Home Manager, macOS |
| [Using secrets](docs/using-secrets.md) | owners, templates, user passwords, restarts |
| [Several owners and forks](docs/owners.md) | sharing a repository without sharing secrets |
| [Recovery](docs/recovery.md) | lost keys, stolen machines, Git conflicts, reading files without nix-seal |
| [Options](https://nix-forge.github.io/nix-seal/options.html) and [commands](https://nix-forge.github.io/nix-seal/commands.html) | complete reference |
| [Security](SECURITY.md) and [design](docs/design.md) | what is protected, what is not, and why it is built this way |

## Contributing

Bug reports, questions and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the
checks and the rules. Report vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
