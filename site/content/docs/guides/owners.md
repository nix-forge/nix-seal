---
title: "Several owners and forks"
description: "Share a repository without sharing secrets."
---

People often share a configuration, as a fork or in one repository. Their passwords stay apart, because
each person has a directory with separate keys, a separate signature and a separate recovery code:

```text
secrets/alice/    for Alice's machines and homes
secrets/sam/      for Sam's
```

Sam can neither read `secrets/alice` nor change it in a way that Alice's machines accept.

## Use somebody's configuration

1. Fork the repository and run `nix-seal init`. It creates `secrets/<you>` and leaves the
    other directory alone.
2. Add your own hosts, with your `nixSeal.directory` and `nixSeal.trustedSigners`.
3. Enrol each host with `nix-seal target add HOST --local`, or `--ssh root@HOST`.
4. Run `nix-seal fill HOST`. Shared modules only name their secrets, so you are asked for your
    own values.

Commands use the directory that your key belongs to. You can keep pulling from the original:
its owner never touches your directory, so there are no conflicts in it.

## Write modules that others can use

Name the secret in the shared module, and leave `directory` and `trustedSigners` to each host:

```nix
# modules/wifi.nix, used by everybody
nixSeal.secrets.wifi-password.description = "On the back of your router";
```

A fork copies more than secrets. Keep SSH keys, `trusted-users` and other personal
settings with your hosts, not in shared modules.

## Share one machine

Every machine and every home sets its own owner, so Sam can own a home on Alice's machine.
Two things remain true whatever tool you use:

- Root on a machine can read the secrets of every home on it.
- Nix code runs as root when you rebuild. Review what you take from others.

## Run the same machines together

People who administer the same machines share one directory. Each of them runs this once, with the
recovery code:

```console
$ nix-seal recover --name sam
```

If you also have a directory of your own in that repository, add `--dir secrets/alice` to this and to
later commands about it.

Add the printed line to `trustedSigners` and rebuild. Every admin can read and change everything
in that directory.
