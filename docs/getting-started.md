# Getting started

This guide takes you from nothing to a secret on a running machine.

You need Nix with `experimental-features = nix-command flakes`, a configuration in a Git
repository and, on NixOS, Linux 6.4 or later.

## 1. Create your key

In your configuration repository:

```console
$ nix shell github:nix-forge/nix-seal
$ nix-seal init
```

This creates `secrets/<your login name>/` and your admin key in `~/.config/nix-seal/admin/`.
It also prints two things:

- the **recovery code**. Write it down and keep it away from this computer. It is shown once.
- two **lines for your configuration**, `directory` and `trustedSigners`, used in step 3.

Add `--passphrase` to protect the admin key with a passphrase.

## 2. Enrol the machine

A target is a machine that may read secrets. Name it after its host name in lowercase:

```console
$ nix-seal target add desktop --local               # this machine
$ nix-seal target add laptop --ssh root@laptop      # another one
```

The machine creates its own private key, in `/var/lib/nix-seal`. Only the public half leaves it.

If the other machine does not have `nix-seal` yet, create the key there and copy the public
half over:

```console
$ sudo nix run github:nix-forge/nix-seal -- keygen > laptop.pem    # on the laptop
$ nix-seal target add laptop --pem laptop.pem                      # on your computer
```

## 3. Name your secrets

Add the flake input and pass `inputs` to your modules:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.nix-seal.url = "github:nix-forge/nix-seal";
  inputs.nix-seal.inputs.nixpkgs.follows = "nixpkgs";

  outputs = inputs: {
    nixosConfigurations.desktop = inputs.nixpkgs.lib.nixosSystem {
      specialArgs = { inherit inputs; };
      modules = [ ./configuration.nix ];
    };
  };
}
```

Then, in `configuration.nix`:

```nix
{ config, inputs, ... }:
{
  imports = [ inputs.nix-seal.nixosModules.default ]; # nix-darwin: darwinModules.default

  # The two lines that `nix-seal init` printed.
  nixSeal.directory = ./secrets/alice;
  nixSeal.trustedSigners = [ "..." ];

  nixSeal.secrets.api-token.description = "GitHub, Settings, Developer settings";
  nixSeal.secrets.session-key.generate = true;

  systemd.services.app.serviceConfig.LoadCredential =
    "token:${config.nixSeal.secrets.api-token.path}";
}
```

`nixSeal.secrets.NAME = { };` is enough to declare a secret. A `description` reminds you where the
value comes from, and `generate` means that nobody has to type it.

If you created a new file, run `git add` on it. Nix does not see files that Git does not know.

## 4. Fill them in

```console
$ nix-seal fill desktop
Generated: session-key

api-token for desktop (1 to go)
  GitHub, Settings, Developer settings
Value (hidden; Enter skips it):
```

`fill` reads your flake and covers the machine and the homes in it. Each value is saved as
soon as you enter it, so you can stop and continue later. Without a host, it takes the machine
you are on.

## 5. Rebuild

```console
$ sudo nixos-rebuild switch --flake .#desktop
$ git commit -a
```

The secret is now at `config.nixSeal.secrets.api-token.path`, readable by root. If something is
missing, evaluation stops and names the command that fixes it.

Next: [using secrets](using-secrets.md) in services, templates and user accounts.

## Home Manager

A Home Manager user is a target of its own, with a key in `~/.config/nix-seal`. Enrol it as that
user, on that machine:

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

  nixSeal.secrets.mail = { };
  home.sessionVariables.MAIL_PASSWORD_FILE = config.nixSeal.secrets.mail.path;
}
```

Then fill in the values and rebuild. `nix-seal fill desktop` includes the homes in that machine. For
standalone Home Manager:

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
launchd.daemons.app.script = ''
  until [ -e ${config.nixSeal.secrets.api-token.path} ]; do sleep 1; done
  exec app
'';
```

`/bin/wait4path` does not work here. It looks again only when something is mounted, and the
file appears after that.

## Check it in CI

`check` verifies every file against your signature and needs no private key:

```console
$ nix run github:nix-forge/nix-seal -- check --dir secrets/alice --signer FINGERPRINT
```

`FINGERPRINT` is the value in `trustedSigners`.
