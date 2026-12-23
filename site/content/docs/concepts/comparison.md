---
title: "Comparison"
description: "nix-seal next to agenix, sops-nix and agenix-rekey, and when to choose them."
---

As of December 2026, from each project's documentation. Corrections are welcome.

| | nix-seal | [agenix](https://github.com/ryantm/agenix) | [sops-nix](https://github.com/Mic92/sops-nix) | [agenix-rekey](https://github.com/oddlama/agenix-rekey) |
| --- | --- | --- | --- | --- |
| **Encryption** | ML-KEM-1024 around P-384 | age, to SSH keys | age or GPG, and cloud KMS through SOPS | age, to a master key and then to each host |
| **Post-quantum** | always | not with SSH keys, and [not documented](https://ryantm.github.io/agenix/threat-model-warnings/) | [optional](https://github.com/Mic92/sops-nix#post-quantum-cryptography-support), with age `-pq` keys | depends on the age keys |
| **Who can write a valid file** | only an admin that the machine trusts | anyone with the public keys | anyone with the public keys | anyone with the public keys |
| **Machine key** | its own, created on the machine | SSH host key | age, SSH host or GPG key | SSH host key |
| **Missing secret** | evaluation stops; `fill` asks for it | evaluation stops if the file is missing | build stops if the key is missing | generators can create it |
| **Generated secrets** | passwords and hex keys | no | no | yes, with scripts of your own |
| **Templates** | yes | no | yes | with [agenix-template](https://github.com/jhillyerd/agenix-template) |
| **Hardware keys** | no | not documented | YubiKey through GPG or age | yes |
| **Several owners in one repository** | separate directories, commands and keys | by hand, in the rules file | by hand, in `.sops.yaml` | by hand |
| **NixOS, nix-darwin, Home Manager** | all three | all three | all three | all three |

## Choose something else if

- you need a **long-proven tool**. nix-seal is new, while agenix and sops-nix have years of use.
- you keep your master key on a **YubiKey** or in a **cloud KMS**: sops-nix or agenix-rekey.
- you want **one YAML file with many values** that shows readable diffs: sops-nix.
- you generate **certificates or key pairs** from scripts: agenix-rekey.
- you must run a kernel older than Linux 6.4.

## Why another tool

**Repositories are copied and kept.** Whoever records an encrypted repository now can open it when its
algorithm falls. ML-KEM-1024 is the key exchange that NSA selected for this threat, and a second,
classical layer covers the case that ML-KEM itself turns out to be weak.

**Encryption does not say who wrote a file.** Public keys are public, so anyone who can write to the
repository can replace a password with one that they know. nix-seal signs the whole
directory, and machines verify the signature before they decrypt.

**Setup should not need a manual.** The configuration already says what is needed, so the tool
asks for exactly that.
