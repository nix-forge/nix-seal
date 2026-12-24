<div align="center">
  <h1><img src=".github/assets/banner.svg" alt="nix-seal. Go ahead, keep your passwords in Git. nix-seal locks each one, and only your own computers can open them." width="100%" /></h1>

  <p>
    <a href="https://nix-forge.github.io/nix-seal/docs/quick-start/"><strong>Quick start</strong></a> ·
    <a href="https://nix-forge.github.io/nix-seal/docs/">Documentation</a> ·
    <a href="https://nix-forge.github.io/nix-seal/docs/recipes/home-server/">Recipes</a> ·
    <a href="https://nix-forge.github.io/nix-seal/docs/concepts/comparison/">Comparison</a> ·
    <a href="SECURITY.md">Security</a>
  </p>

  <a href="https://github.com/nix-forge/nix-seal/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/nix-forge/nix-seal/actions/workflows/ci.yml/badge.svg?event=merge_group" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/nix-forge/nix-seal"><img alt="OpenSSF Scorecard" src="https://github.com/nix-forge/nix-seal/actions/workflows/scorecard.yml/badge.svg?branch=main" /></a>
  <a href="#license"><img alt="License: MIT or Apache-2.0" src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue" /></a>
</div>

<br />

nix-seal encrypts the passwords, tokens and keys that your configuration needs. It asks for each one
once, and your next rebuild puts it where it belongs. This home server
needs three secrets. nix-seal creates the two passwords, and you paste the Cloudflare token:

<img src="docs/assets/demo.svg" alt="A NixOS file asks for three secrets. nix-seal fill creates two passwords and asks for the Cloudflare token. After a rebuild, Paperless, the nightly backup and the HTTPS certificate have theirs. A stranger who cloned the repository cannot open any." width="100%" />

## Why use it

- **It knows what is missing.** nix-seal reads your configuration, creates passwords and asks only for
  the rest. Forget one, and the rebuild stops and names the command to run.
- **A leaked repository stays closed.** Every secret is encrypted twice, with ML-KEM-1024 against
  future quantum computers and with P-384.
- **Nobody can slip in a password of their own.** You sign every change. A machine refuses what you did
  not sign, and keeps what it has.
- **Not in the Nix store.** On NixOS and nix-darwin, your machine keeps the values only in memory.
- **You cannot lock yourself out.** A recovery code on paper and a copy of the repository bring
  everything back, even [without nix-seal](https://nix-forge.github.io/nix-seal/docs/guides/recovery/#without-nix-seal).
- **Share your configuration, not your passwords.** Whoever forks it gets a key of their own, and is
  asked for their own values.
- **Small enough to read.** About 9,000 lines of Rust. No `unsafe`, no daemon, no server.

<img src=".github/assets/who-opens.svg" alt="Your server asks, and the seal opens his letter and shows the backup password. A stranger asks, and the letter stays sealed: copying the repository does not get you the key." width="100%" />

> [!WARNING]
> nix-seal is new and has not been independently audited. Keep a second copy of anything
> you cannot replace.

## Quick start

You need a flake for NixOS or nix-darwin in a Git repository. Here, the machine is called `server`.

**1. Create your key and add your machine.** Write down the recovery code that `init` prints.

```console
$ nix shell github:nix-forge/nix-seal
$ nix-seal init
$ nix-seal target add server --local      # or --ssh root@server
```

**2. Add the module and say what you need.** This backs up your files every night, with a password that
you never have to think of, and joins your Tailscale network:

```nix
# flake.nix: inputs.nix-seal.url = "github:nix-forge/nix-seal";
#            modules = [ nix-seal.nixosModules.default ./configuration.nix ];
{ config, ... }:
{
  # Printed by nix-seal init
  nixSeal.directory = ./secrets/alice;
  nixSeal.trustedSigners = [ "..." ];

  nixSeal.secrets.backup-password.generate = true;
  nixSeal.secrets.tailscale-key.description = "Tailscale: Settings, Keys, Generate auth key";

  services.tailscale.enable = true;
  services.tailscale.authKeyFile = config.nixSeal.secrets.tailscale-key.path;

  services.restic.backups.home = {
    initialize = true;
    repository = "/mnt/backup/home";
    passwordFile = config.nixSeal.secrets.backup-password.path;
    paths = [ "/home" ];
  };
}
```

**3. Fill in the values and rebuild.**

```console
$ nix-seal fill server
$ sudo nixos-rebuild switch --flake .#server
```

The [full quick start](https://nix-forge.github.io/nix-seal/docs/quick-start/) explains each step, other machines and CI.

## Recipes

Complete configurations to copy, from [`examples/`](examples):

| Recipe | What you get |
| --- | --- |
| [Home server](https://nix-forge.github.io/nix-seal/docs/recipes/home-server/) | Paperless with HTTPS and a nightly backup |
| [Laptop](https://nix-forge.github.io/nix-seal/docs/recipes/laptop/) | your Wi-Fi and your login, from the first boot |
| [Vaultwarden](https://nix-forge.github.io/nix-seal/docs/recipes/self-hosted-apps/#vaultwarden) | a password manager that can send email |
| [Grafana](https://nix-forge.github.io/nix-seal/docs/recipes/self-hosted-apps/#grafana) | a real password instead of `admin`/`admin` |
| [Private flakes](https://nix-forge.github.io/nix-seal/docs/recipes/development/#private-flake-inputs) | a GitHub token that is not in `nix.conf` |
| [Your own program](https://nix-forge.github.io/nix-seal/docs/recipes/development/#a-program-of-your-own) | a Discord bot that reads its token safely |
| [Home Manager](https://nix-forge.github.io/nix-seal/docs/recipes/home-manager/) | mail in the terminal, and your SSH key |

Something else? [Use secrets](https://nix-forge.github.io/nix-seal/docs/guides/use-secrets/) shows how to give one to any service.

## Everyday commands

| I want to | Command |
| --- | --- |
| fill in what my configuration needs | `nix-seal fill server` |
| read a password | `nix-seal show backup-password` |
| change one | `nix-seal set smtp-password` |
| store a file | `nix-seal set ssh-key --to laptop < ~/.ssh/id_ed25519` |
| give one to another machine | `nix-seal grant wifi-password --to laptop` |
| add a machine | `nix-seal target add laptop --ssh root@laptop` |
| remove a stolen laptop | `nix-seal target remove laptop` |
| see who can read what, and what to replace | `nix-seal list` |

`nix-seal help COMMAND` explains each one with an example. In Bash, Zsh and Fish, <kbd>Tab</kbd> completes
commands, options and the names of your secrets and machines.

## How it compares

| | nix-seal | [agenix] | [sops-nix] |
| --- | --- | --- | --- |
| Asks for what is missing, and creates passwords | yes | no | no |
| Notices a secret changed by someone else | yes, by signature | no | edits, but not a file replaced as a whole |
| Withstands quantum computers | always, with P-384 as a second layer | not with SSH keys | optional, with age `-pq` keys |
| Secrets inside a configuration file | yes | no | yes |
| Cloud KMS or GPG | no | no | yes |
| Years of use | no, it is new | yes | yes |

The [full comparison](https://nix-forge.github.io/nix-seal/docs/concepts/comparison/) says when another tool fits better. If you switch, you
can [move one secret at a time](https://nix-forge.github.io/nix-seal/docs/guides/migrate/).

[agenix]: https://github.com/ryantm/agenix
[sops-nix]: https://github.com/Mic92/sops-nix

## Contributing

Bug reports, questions and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the
checks and the rules. Report vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability).

If nix-seal is useful to you, a star helps other Nix users find it.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
