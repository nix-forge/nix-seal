---
title: "Home Manager and macOS"
description: "Secrets for a user's home, standalone or not, and on nix-darwin."
---

A home can have secrets that only its user needs, such as a mail password. It has a key of its own, in
`~/.config/nix-seal`. Add it as that user, on that machine:

```console
$ nix-seal target add alice@desktop --home
```

```nix
{ config, inputs, ... }:
{
  imports = [ inputs.nix-seal.homeModules.default ];

  nixSeal.directory = ./secrets/alice;
  nixSeal.trustedSigners = [ "..." ];
  nixSeal.target = "alice@desktop"; # only for standalone Home Manager

  nixSeal.secrets.mail-password.description = "Fastmail: Settings, App passwords";
  accounts.email.accounts.personal.passwordCommand =
    "cat ${config.nixSeal.secrets.mail-password.path}";
}
```

The [recipe](../recipes/home-manager.mdx) has a complete example. Then fill in the values and rebuild.
`nix-seal fill desktop` includes the homes in that machine. For standalone Home Manager:

```console
$ nix-seal fill alice@desktop
$ home-manager switch --flake .#alice@desktop
```

- Inside NixOS or nix-darwin, pass `inputs` with `home-manager.extraSpecialArgs = { inherit inputs; };`.
- If the user has no admin key, they run `nix-seal keygen --home > alice.pem`, and you run
  `nix-seal target add alice@desktop --pem alice.pem`.
- On Linux, the files exist while the user has a session.
- Standalone Home Manager reports missing secrets when it is built. `nix flake check` does not
  build it, so let CI build its `activationPackage`, at least with `--dry-run`.

## macOS

On Apple silicon, import `inputs.nix-seal.darwinModules.default`. Everything else is the same, except that launchd
has no ordering between services: a daemon can start before its secret is there. Let it wait:

```nix
nixSeal.secrets.backup-password.generate = true;
launchd.daemons.backup = {
  script = ''
    until [ -e ${config.nixSeal.secrets.backup-password.path} ]; do sleep 1; done
    exec ${pkgs.restic}/bin/restic backup /Users
  '';
  environment = {
    RESTIC_REPOSITORY = "/Volumes/Backup/mac";
    RESTIC_PASSWORD_FILE = config.nixSeal.secrets.backup-password.path;
  };
  serviceConfig.StartCalendarInterval = [ { Hour = 3; } ];
};
```

`/bin/wait4path` does not work here. It looks again only when something is mounted, and the
file appears after that.
