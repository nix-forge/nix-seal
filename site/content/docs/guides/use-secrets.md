---
title: "Use secrets"
description: "Give a secret to a service, a configuration file or a user account."
---

On the machine, every secret is a file. It holds the value exactly as you entered it, and its path is
`config.nixSeal.secrets.NAME.path`. How you use it depends on what your service wants:

| The service has | Do this |
| --- | --- |
| an option that ends in `File` | [give it the path](#an-option-wants-a-file) |
| no such option, and you write its unit | [`LoadCredential`](#a-program-of-your-own) |
| a configuration file with the secret in the middle | [a template](#a-program-wants-it-inside-a-configuration-file) |

Declare every secret that you use. `nixSeal.secrets.NAME = { };` is enough. One that is used only in a
`specialisation` must also be declared outside of it, or `fill` does not see it.

## An option wants a file

Most NixOS modules have an option such as `passwordFile`, `tokenFile` or `credentialsFile`. Give it the
path:

```nix
nixSeal.secrets.backup-password.generate = true;
services.restic.backups.home.passwordFile = config.nixSeal.secrets.backup-password.path;
```

By default only root can read the file. That is enough for most modules, because systemd reads it for
the service. If the service opens the file itself, you see "Permission denied" in its log. Then
say who owns it:

```nix
nixSeal.secrets.grafana-admin = {
  generate = true;
  owner = "grafana";
  mode = "0400"; # the default
  restartUnits = [ "grafana.service" ]; # restarted only when the value changes
};
```

## A program of your own

Let systemd hand it over. That works for every service, whatever user it runs as:

```nix
nixSeal.secrets.discord-token.description = "Discord: Developer Portal, Bot, Reset Token";
systemd.services.discord-bot.serviceConfig.LoadCredential =
  "token:${config.nixSeal.secrets.discord-token.path}";
# The program reads $CREDENTIALS_DIRECTORY/token.
```

There is a [complete example](../recipes/development.mdx#a-program-of-your-own).

## A program wants it inside a configuration file

Many applications read one file with lines such as `SMTP_PASSWORD=...`. Write that file as a template,
with a placeholder where the value goes:

```nix
nixSeal.secrets.smtp-password.description = "Fastmail: Settings, App passwords";
nixSeal.templates."vaultwarden.env" = {
  content = "SMTP_PASSWORD=${config.nixSeal.placeholder.smtp-password}";
  restartUnits = [ "vaultwarden.service" ];
};
services.vaultwarden.environmentFile = config.nixSeal.templates."vaultwarden.env".path;
```

The text of the template is public. The machine puts the values in, so they never reach the Nix store.
A value is inserted as it is, so make sure that it needs no escaping there.

## Your login password

On NixOS:

```nix
nixSeal.secrets.alice-login.neededForUsers = true;
users.users.alice.hashedPasswordFile = config.nixSeal.secrets.alice-login.path;
```

Enter the line that `mkpasswd` prints, not the password itself. The machine needs its key before it
creates accounts, so if `/var/lib/nix-seal` is a file system of its own, give it `neededForBoot = true`.

## Passwords that nobody has to type

```nix
nixSeal.secrets.backup-password.generate = true;   # 32 letters and digits
nixSeal.secrets.cookie-secret.generate = "hex";    # 64 hexadecimal digits
```

`nix-seal fill` creates them, and `nix-seal show NAME` prints one when you need it. For a secret
without `generate`, use `nix-seal set NAME --to HOST --generate`.

## Change a password

```console
$ nix-seal set smtp-password
$ sudo nixos-rebuild switch --flake .#server
```

Some values should change although they still work: a machine that you removed may have kept them. So
`revoke`, `target remove` and similar commands mark what it could read. `nix-seal list` shows the marks,
and this goes through them:

```console
$ nix-seal fill server --rotate
```

To give one secret to several machines, see [machines](./machines.md).
