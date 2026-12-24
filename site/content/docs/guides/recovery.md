---
title: "Recovery"
description: "Lost keys, stolen machines, Git conflicts, and reading files without nix-seal."
---

| What happened | What to do |
| --- | --- |
| You want a second admin computer | `nix-seal recover`, then add the printed `trustedSigners` line |
| Your admin key is lost | The same, then `nix-seal admin remove OLD` and replace the values |
| A machine was reinstalled | `nix-seal target add NAME --ssh root@NAME --replace` |
| A machine was stolen | `nix-seal target remove NAME`, then `nix-seal fill HOST --rotate` for the others |
| The recovery code is lost | `nix-seal recovery replace` |
| Somebody may have seen the recovery code | `nix-seal recovery replace --leaked`, then `nix-seal fill HOST --rotate` for each machine |
| An admin computer was stolen | See [below](#a-stolen-admin-computer) |
| Git reports a conflict in your directory | See [below](#a-conflict-in-git) |
| nix-seal itself is gone | See [below](#without-nix-seal) |

Git never forgets. A new key does not hide old values from whoever could read them, so
replace the values too.

## A stolen admin computer

1. On another admin computer, run `nix-seal admin remove NAME`. It prints a new recovery code.
2. Remove the old fingerprint from `trustedSigners`.
3. Run `nix-seal fill HOST --rotate` for each machine, and rebuild them.
4. On your other admin computers, run `git pull` and then the `nix-seal list --signer ...` command
    that step 1 printed.

## When nix-seal asks who signed

A change asks first if something is new to this computer: the directory, the signer, an admin, or
a state that does not follow the last one, as after `git restore`. Say yes only if you know why.
Compare a new signer with `trustedSigners` as it was before the change, or with
`nix-seal list` on another admin computer.

After `git pull`, run `nix-seal list` once, so that this computer knows the newest state. If it says that
the state was not recorded, compare the signer with `trustedSigners` and run
`nix-seal list --signer FINGERPRINT`.

## A conflict in Git

Two branches changed the same directory. The signature covers the directory as a whole, so keep
one side whole:

```console
$ git restore --staged --worktree --source=HEAD -- secrets/alice        # this branch
$ git restore --staged --worktree --source=MERGE_HEAD -- secrets/alice  # or the other one
```

This undoes every change of the other side, including what it removed: a machine, an admin or a
grant can come back. Finish the merge, then repeat those changes with `nix-seal`.

In a rebase, `HEAD` is the branch you rebase onto, and the other side is `REBASE_HEAD`.

## Without nix-seal

The files are standard CMS. OpenSSL 3.6 or later opens them with your recovery code:

```console
$ key=secrets/alice/keys/recovery.key.pem inner=$(mktemp)   # each step asks for the recovery code
$ openssl cms -decrypt -binary -inform DER -in secrets/alice/files/backup-password.cms -inkey $key -out $inner
$ openssl cms -decrypt -binary -inform DER -in $inner -inkey <(sed '1,/-END/d' $key)
$ rm $inner                                           # no longer safe from quantum computers
```

Every file has two layers, and the key file has one key for each. The default `openssl` in nixpkgs may
be too old. `nix shell nixpkgs#openssl_4_1` has a recent one.
