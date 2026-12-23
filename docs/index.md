# nix-seal

nix-seal keeps the secrets of your NixOS, nix-darwin and Home Manager configurations
encrypted in Git. Each machine can read only what you grant to it, and decrypts it into
memory when it boots or switches. Nothing is decrypted during evaluation, and nothing
readable reaches the Nix store.

![nix-seal asks for the secrets that a configuration needs](assets/demo.gif)

## The five things to know

| Thing | What it is |
| --- | --- |
| **Owner** | A person, with one directory in `secrets/` for all their machines and homes |
| **Admin key** | Your key for that directory. It encrypts and signs, and stays on your computer |
| **Recovery code** | Printed once. Together with the repository, it restores everything |
| **Target** | A machine or a Home Manager user, with a key of its own that never leaves it |
| **Secret** | One encrypted file, readable by you and by the targets you grant it to |

## Where to go

- New here? [Get started](getting-started.md).
- Coming from agenix or sops-nix? [Compare](comparison.md), then [move](migrating.md).
- Lost a key, or a machine? [Recovery](recovery.md).
- Want to know what you are trusting? [Security](https://github.com/nix-forge/nix-seal/blob/main/SECURITY.md)
  and [design](design.md).
