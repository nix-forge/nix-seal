---
title: "Migrate from agenix or sops-nix"
description: "Move one secret at a time, or switch from the first nix-seal."
---

Both tools can run side by side, because nothing is shared: the paths, keys and
Nix options differ. Move one secret at a time and remove the old tool last.

1. Run `nix-seal init` and add your machines, as in [quick start](../quick-start.mdx).
2. Copy each value through a pipe, so that it never touches the disk:

    ```console
    $ agenix -d wifi-password.age | nix-seal set wifi-password --to desktop
    $ sops decrypt --extract '["wifi-password"]' secrets.yaml | nix-seal set wifi-password --to desktop
    $ OLD-nix-seal secret reveal ... | nix-seal set wifi-password --to desktop
    ```

3. Replace the old path in your configuration with `config.nixSeal.secrets.wifi-password.path`, and rebuild.
4. When nothing uses the old tool, remove it.

Old files in Git stay as weak as they were. If the repository is public, or was
encrypted to SSH, X25519 or RSA keys, replace the values themselves as well.

## From the first nix-seal

Both versions use the option set `nixSeal`, so one configuration cannot import
both modules. Switch each machine or Home Manager profile in one step. `nix-seal init` creates
`secrets/<your login name>`. If old files are in the way there, choose another name with `nix-seal init NAME`.
It makes a new admin key for each directory, in `~/.config/nix-seal/admin/`.

### Names

Secret names are now global. Before, each target had its own: `token` of
`desktop` and `token` of `laptop` could be two values. Now they are one secret that both
may read. Give different values different names, for example `desktop/token`, and
use that name in the configuration: `nixSeal.secrets."desktop/token"`.

### Secrets

| Before | Now |
| --- | --- |
| `secretDirectory`, `sharedSecretDirectory`, `repositoryRoot`, `source`, `shared` | one `nixSeal.directory`; grants replace directories |
| `secrets = [ "a" "b" ]` | `secrets.a = { }; secrets.b = { };` or nothing, if granted |
| `phase = "users"` | `neededForUsers = true` |
| `phase = "activation"`, `phase = "services"` | nothing; there is one phase |
| `phase = "partitioning"`, `installerMode` | removed; see `nix-seal help target add`, `--create` |
| `sourceExists` | `exists` |
| `serviceCredentials` | `LoadCredential` with `.path`, and `restartUnits` |
| `compatibilitySymlink` | removed; use `.path` |
| `identityFile` | `identity`, with a new key for every target |

### Templates

| Before | Now |
| --- | --- |
| `templates = [ "app.env" ]`, `templateDirectory`, `source`, a path | `content = builtins.readFile ./app.env.template` |
| `templates."app.env" = "text"` | `templates."app.env".content = "text"` |
| `placeholders.x = "other"` | write `{{nix-seal:other}}` in the text |
| `placeholders.x.encoding = "base64"` or `"hex"` | store the encoded value as a secret of its own |
| `publicValues.x` and `{{public:x}}` | `${x}` in the Nix string |

### Removed options

`enable`, `administrator`, `administrators`, `secretScope`, `targetId`, `publicKey`,
`identities`, `groups`, `approvalPolicies`, `planFile`, `activationSpecs`,
`deploymentTargets`, `cmsIdentityVolume`, `artifactCacheRoot`, `serviceActionTimeout`,
`runtimeDirectory`, `runtimeStorage`, `allowPersistentRuntime`,
`linux.volatileRuntime` and `darwin.volatileRuntime` have no replacement. The
storage is always in memory, except for standalone Home Manager on macOS.

### Flake outputs and commands

| Before | Now |
| --- | --- |
| `homeManagerModules.default` | `homeModules.default` |
| `packages.<system>.nix-seal` | `packages.<system>.default` |
| `packagesFor` | see [cross-compile](./machines.md#cross-compile-for-a-raspberry-pi) |
| `nix-seal-cms` | no replacement; `openssl cms` of nixpkgs' `openssl_4_1` opens the files, see [recovery](./recovery.md#without-nix-seal) |
| `nix-seal secret prepare`, `rekey` | removed; `set` and `edit` do everything |
| `nix-seal secret reveal` | `nix-seal show` |
| `nix-seal secret bootstrap complete` | `nix-seal set` |
| unit `nix-seal-activate.service` | `nix-seal.service` |
| `/run/nix-seal/system/current/secrets/...` | use `.path`; do not write the path down |

### A key on a volume that is unlocked by hand

`linux.cmsServicesMount = "/mnt/keys"` becomes:

```nix
nixSeal.deferred = true;
nixSeal.identity = "/mnt/keys/target.key"; # below the same noauto file system
```

Mount the volume and create the key with
`sudo nix-seal keygen --path /mnt/keys/target.key > NAME.pem`. Services that
need secrets are `wantedBy`, `requires` and `after` `nix-seal.service`, as in
[using secrets](./machines.md#a-key-that-you-unlock-by-hand).

### The switch

The old module mounted its own file system at the same place, and the new one refuses it.

- NixOS: `nixos-rebuild boot`, then reboot. Not `switch`.
- nix-darwin: `sudo umount /private/var/run/nix-seal`, then `darwin-rebuild switch`.
- Home Manager on Linux without NixOS: first delete `$XDG_RUNTIME_DIR/nix-seal`.
- Home Manager on macOS: first delete `~/Library/Caches/nix-seal`. Decrypted files
  of the old version may be there.

"cannot overwrite directory" means that a directory is where a link has to be. If
it belongs to the old version, delete it. Also delete `/var/lib/nix-seal/cache` and `~/.cache/nix-seal`.
