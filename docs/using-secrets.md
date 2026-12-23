# Using secrets

Every secret becomes a file. The file holds the value exactly as you entered it, and its path is
`config.nixSeal.secrets.NAME.path`.

Declare a secret before you use its `path` or `placeholder`. `nixSeal.secrets.NAME = { };` is
enough. One that is used only in a `specialisation` must also be declared outside of it, or
`fill` does not see it.

## In a systemd service

`LoadCredential` works for every service, whatever user it runs as. systemd reads the file as root
and gives the service a private copy:

```nix
systemd.services.app.serviceConfig.LoadCredential = "token:${config.nixSeal.secrets.token.path}";
# The program reads $CREDENTIALS_DIRECTORY/token.
```

For a program that opens the file itself, set the owner:

```nix
nixSeal.secrets.smtp = {
  owner = "postfix";
  mode = "0400"; # the default
  restartUnits = [ "postfix.service" ]; # restarted only when the value changes
};
```

## In a configuration file

Use a template when a program wants the secret in the middle of its configuration:

```nix
nixSeal.secrets.db.generate = true;
nixSeal.templates."app.env" = {
  content = "DATABASE_URL=postgres://app:${config.nixSeal.placeholder.db}@localhost/app";
  owner = "app";
};

systemd.services.app.serviceConfig.EnvironmentFile = config.nixSeal.templates."app.env".path;
```

The text is public and the values are filled in on the machine. A value is inserted as it is, so
make sure that it needs no escaping there.

## As a user's password

On NixOS:

```nix
nixSeal.secrets.alice-password.neededForUsers = true;
users.users.alice.hashedPasswordFile = config.nixSeal.secrets.alice-password.path;
```

The value is a hash, as `mkpasswd` prints it, not the password itself. The key is needed before
accounts are created, so if `/var/lib/nix-seal` is a file system of its own, give it
`neededForBoot = true`.

## Generated values

```nix
nixSeal.secrets.session-key.generate = true;  # 32 letters and digits
nixSeal.secrets.cookie-key.generate = "hex";  # 64 hexadecimal digits
```

`nix-seal fill` creates them. For a single one, use `nix-seal set NAME --to HOST --generate`.

## Several machines

One secret can have many readers. `fill` notices when another machine needs a secret that
exists, and asks before it shares it. You can also say so yourself:

```console
$ nix-seal grant wifi --to laptop
$ nix-seal revoke wifi --from laptop
```

Names are global: `token` is the same value everywhere. If two machines need different values,
use different names, such as `desktop/token` and `laptop/token`.

## Replace old values

Whoever could read a value may have kept it. So `revoke`, `target remove` and similar commands
mark what must be replaced, and `nix-seal list` shows the marks. Replace the values with:

```console
$ nix-seal fill desktop --rotate
```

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

systemd.services.app = {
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
