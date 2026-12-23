---
title: "Machines"
description: "Share a secret between machines, install a new one, and unlock a key by hand."
---

## One secret, several machines

Your laptop and your desktop use the same Wi-Fi password. When the second one needs a secret that
exists, `fill` notices it and asks before it shares it. You can also say so yourself:

```console
$ nix-seal grant wifi-password --to laptop
$ nix-seal revoke wifi-password --from laptop
```

A name means the same value everywhere. If two machines need different values, use different names,
such as `desktop/backup-password` and `laptop/backup-password`.

## A key that you unlock by hand

For a machine without disk encryption, such as a home server, you can keep the key on an
encrypted volume. The machine boots without its secrets, and they arrive when you mount it.

```nix
nixSeal.deferred = true;
fileSystems."/var/lib/nix-seal" = {
  device = "/dev/mapper/keys";
  fsType = "ext4";
  options = [ "noauto" ];
};

systemd.services.vaultwarden = {
  wantedBy = lib.mkForce [ "nix-seal.service" ]; # instead of multi-user.target
  requires = [ "nix-seal.service" ];
  after = [ "nix-seal.service" ];
};
```

The key is not created for you in this case. Before the first rebuild, mount the volume on the
server and run there:

```console
$ sudo nix run github:nix-forge/nix-seal -- keygen --path /var/lib/nix-seal/target.key > server.pem
```

Copy `server.pem`, a public key, to your computer and enrol it:

```console
$ nix-seal target add server --pem server.pem
```

## A new machine

`--create` makes the key before the machine exists, for example for
[nixos-anywhere](https://github.com/nix-community/nixos-anywhere):

```console
$ nix-seal target add server --create ~/server-files
$ nix-seal fill server
$ nixos-anywhere --extra-files ~/server-files --flake .#server root@server
```

That directory holds the private key of the machine. Keep it outside the repository, and delete it
afterwards.

## Cross-compile for a Raspberry Pi

To build the program on an x86_64 computer:

```nix
nixSeal.package =
  inputs.nixpkgs.legacyPackages.x86_64-linux.pkgsCross.aarch64-multiplatform.callPackage
    "${inputs.nix-seal}/nix/package.nix" { };
```

You do not need this if you cross-compile the whole system with `nixpkgs.buildPlatform`.

## Remove nix-seal

Remove the module and rebuild. Decrypted files stay in memory until the next reboot. Standalone
Home Manager on macOS keeps them on disk, in `~/Library/Caches/nix-seal`, so delete that directory. Delete
the keys by hand: `/var/lib/nix-seal` on each machine, and `~/.config/nix-seal` of each user. The
latter also holds your admin key, so keep it as long as you want to read the encrypted files.
