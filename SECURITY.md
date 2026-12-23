# Security

## Reporting a vulnerability

Use [GitHub's private vulnerability reporting](https://github.com/nix-forge/nix-seal/security/advisories/new),
not a public issue. Never include a real secret or key. The latest release and `main` receive fixes.

nix-seal has not been independently audited.

## What is protected

| Somebody who can | learns or can do |
| --- | --- |
| read the repository, now or with a future quantum computer | names, readers, sizes and dates, but no values |
| read the Nix store of a machine | the same for the files that this machine receives, and the list of all names |
| write to your directory in `secrets/` | no value, and nothing that you did not sign reaches a machine. They can still [offer an older signed state](#what-is-not-protected), or damage files so that builds and changes fail until you repair them |
| own another directory in `secrets/` | no more than anybody who can read, or write to, the repository |
| become root on a target, or steal its key | the secrets granted to it, including older versions in Git |
| steal an unencrypted admin key, or the recovery code together with the repository | everything, until you remove that admin or replace the code. The values from before must be replaced |

Before a change, the command asks if the state is not the one that this computer expects. If you
say yes to a wrong state, its readers get the secrets.

## What is not protected

**Configuration that you deploy**

- **Unreviewed Nix code.** Whoever can change the configuration that you deploy controls the machine and can
  replace `trustedSigners`. That includes other owners in the repository, and forks that you merge from.
- **What a configuration asks for.** `nix-seal fill` evaluates your configuration, as a rebuild does. It can
  create secrets for targets that you enrolled. It always asks before an existing secret
  gets a new reader or a new value, even with `--yes`. If the code is not yours, read the names, readers and
  descriptions: a description can ask for the wrong password.

**Machines**

- **Running programs.** A service that reads a secret can leak it.
- **A home against its machine.** Root on a machine can read the secrets of its homes, even
  when a home has another owner.
- **Keys at rest.** The key of a machine is a file protected by permissions. Use disk
  encryption. `nix-seal init --passphrase` encrypts your admin key.
- **Swap in user sessions.** System secrets are on a `noswap` tmpfs. Linux user
  secrets are on `$XDG_RUNTIME_DIR`, and macOS has no `noswap`, so use encrypted swap.
  Standalone Home Manager on macOS keeps secrets on disk, in the user's cache directory.
- **Users against each other on macOS.** Home Manager users share one RAM disk of 16 MiB.
  One can fill it, but cannot read another's files or affect the secrets of the system.
- **Files after removal.** Removing the module leaves decrypted files in memory until
  a reboot, and the key on the disk. Standalone Home Manager on macOS leaves both on the disk.

**Time**

- **Values that were readable once.** Revoking marks them for replacement. Only a new value helps.
- **An older signed state.** Restoring a complete older directory is accepted,
  because NixOS rollback depends on it. A machine may get back an old value, or a secret
  that it could read before. The command asks before it changes a state that does not follow the last
  one seen on this computer. It cannot know about states that this computer never saw, so
  run `nix-seal list` after `git pull`. If it says that the state was not recorded, compare the
  signer and add `--signer`.
- **A removed admin.** Machines accept that key until you change `trustedSigners` and rebuild
  them. Your other admin computers accept it until they have recorded the state without it.

**People and tools**

- **Other admins of the same directory** can read all its secrets and change their readers. An admin of
  one directory gets no rights in another, unless you use one `--identity` file for several.
- **Metadata.** Names, readers and dates are public. Use neutral names in a public repository.
- **A `.git` directory from somebody else.** Git runs programs that its `config` names, also
  when `nix-seal` calls Git. Use `git clone`, never a `.git` from an archive or a shared disk.
- **Git inside a damaged directory.** While `nix-seal check` reports files that belong to nothing,
  do not run Git, or a shell prompt that does, inside that directory. A planted `config` can make
  it run programs. The same goes for `secrets/` itself, which `check` does not look at. Git
  2.38 or later is safe with `safe.bareRepository=explicit`, which `nix-seal` always sets.

## Algorithms

| Use | Algorithm |
| --- | --- |
| Encryption, outer layer | ML-KEM-1024 with AES-256-GCM |
| Encryption, inner layer | ECDH on P-384 with AES-256-GCM |
| Signature | ML-DSA-87 |
| Fingerprints and file hashes | SHA-512 |

A file stays secret while one of the two layers holds. P-384 will not withstand a quantum
computer, so from then on ML-KEM alone protects old files. New files also depend on the signature: whoever
could forge it could add a reader.

ML-KEM-1024, AES-256 and ML-DSA-87 are the algorithms of NSA's CNSA 2.0 suite. The tool is not "CNSA
compliant", because that also requires validated modules. [docs/design.md](docs/design.md) has the reasons.

The primitives come from [aws-lc-rs](https://github.com/aws/aws-lc-rs). This
project implements file formats only.

## Reading the code

What runs as root on a target is `crates/seal-core`, `crates/seal-fs` and
`crates/nix-seal-activate`. Start with `seal-core/src/envelope.rs`, its three parts and `manifest.rs`,
then `nix-seal-activate/src/main.rs`. The workspace contains no `unsafe` code.
