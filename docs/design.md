# nix-seal design

Status: implementation contract. Change this file before changing behaviour.

## Goal

Keep secrets for NixOS, nix-darwin and Home Manager encrypted in Git, and make
them readable only on the machines that need them. One person must be able to
run it without thinking about it, and one person must be able to audit it.

Priorities, in order: safe by default, small, easy to use, low upkeep.

## The whole model

There are five things to know.

| Thing | What it is |
| --- | --- |
| **owner** | A person, with one directory in `secrets/` for all their machines and homes. Owners share nothing. |
| **admin** | Your key for one directory. It edits and signs. Lives in `~/.config/nix-seal/admin/<repository ID>.pem`. |
| **recovery code** | Printed once by `init`. With the directory, it restores everything. |
| **target** | A machine or a Home Manager user. Each has its own key that never leaves it. |
| **secret** | One encrypted file, readable by the admins, the recovery key and the targets it is granted to. |

There is no plan, cache, artifact, rekey step, daemon or server. The Nix configuration
says what is needed, `nix-seal fill` asks for what is missing, and a normal rebuild
delivers it.

```text
secrets/<owner>/
  seal.json            signed list of targets, secrets, grants and hashes
  seal.json.sig        ML-DSA-87 signature of seal.json
  keys/<party>.pem     public keys (admins: encryption and signing key)
  keys/recovery.key.pem  recovery private key, encrypted with the recovery code
  files/<name>.cms     one envelope per secret; names may contain "/"
```

In this document, "repository" means one such directory, except where it says Git. Only the CLI
writes it. The policy itself is signed, so nobody can
add a recipient and wait for the next edit to encrypt to it.

## Commands

| Command | Effect |
| --- | --- |
| `nix-seal init [OWNER] [--name N] [--passphrase]` | Create admin key, recovery key, `secrets/OWNER`; print the recovery code on stdout, and the Nix snippet |
| `nix-seal target add NAME (--local \| --home \| --ssh DEST \| --pem FILE \| --create DIR) [--replace]` | Enrol a target, or replace its key and re-encrypt what it may read |
| `nix-seal target remove NAME` | Re-encrypt without it; mark what it could read for rotation |
| `nix-seal fill [HOST] [--rotate]` | Create what the configuration of HOST and its homes needs, see below |
| `nix-seal set NAME [--to T]... [--generate]` | Create or replace a value from a hidden prompt, a pipe or the generator. For a new secret without `--to`, ask who needs it |
| `nix-seal edit NAME [--to T]...` | The same through `$EDITOR` |
| `nix-seal show NAME` | Write the value to stdout |
| `nix-seal grant NAME... --to T`, `revoke NAME... --from T` | Change who can read; revoke marks for rotation |
| `nix-seal remove NAME` | Delete a secret |
| `nix-seal list` | Secrets, readers, last change, rotation marks |
| `nix-seal check` | Verify everything that is possible without a private key, including the encrypted recovery key; name the signer; note what is not staged. For CI and hooks. The inner layer is visible only to a reader |
| `nix-seal recover [--name N] [--passphrase]` | Use the recovery code to add an admin on this machine: lost key or second computer |
| `nix-seal admin remove NAME` | Remove another admin; new recovery key and code; mark everything for rotation |
| `nix-seal recovery replace [--leaked]` | New recovery key and code, for a lost code. `--leaked` marks everything for rotation |
| `nix-seal keygen [--home \| --path FILE]` | Create this machine's target key if absent; print the public key |

Global options: `--dir DIR` (default: see "Which directory"), `--identity FILE` (or `NIX_SEAL_IDENTITY`), `--signer SHA512`
(who must have signed the present state, see Trust) and `--yes`.

Messages go to stderr, results to stdout. On a terminal, labels at the start of a line, such as
`Error:` and `Next:`, have a colour of its theme. Nothing else has: names and paths can come from
somebody else, and their control characters are shown as escapes first. `NO_COLOR` and `TERM=dumb`
turn it off.

Every mutation: take a lock; verify the current state with the admin key; build
all new files; refuse if Git or another clone changed the state meanwhile; write
each atomically, manifest last; `git add` exactly the changed paths. A failed
command leaves the previous state usable.

`completions/` has a file each for Bash, Zsh and Fish, which the package installs. They take names
from `seal.json` with `sed`, and never run `nix-seal`, Nix or a key: Tab must not record a state as
known, ask anything or be slow. That `seal.json` is not verified, so only names with the allowed
characters are offered, and no shell expands them. A check asks each shell and compares the answers with
the help.

### Which directory

Without `--dir`, search upward from the working directory for a `secrets/` with at least one
`*/seal.json`. After `cd` through a link both ways up are searched, and two different finds are
an error. Of the directories in it, take the one that this computer has an admin key for. If
there is none, take the only one there is, for `check` and `recover`. Otherwise it is an error
that names them. The choice reads the ID from a `seal.json` that is not verified yet; it is only
a path, and everything under "Trust" follows. With `--identity` nothing can be concluded from the
key, so `--dir` is necessary if there are several.

`init` uses the same `secrets/`, unless it is outside the Git work tree that the user is in, and refuses if this computer has a key for a directory in it or
if OWNER exists. OWNER is the login name in lowercase by default.

### `fill`

1. Verify the directory and load the admin key, as for every change. So Nix runs only for
   somebody who can use the answer.
2. Apply `commands/wanted.nix` to the outputs of a flake with `nix eval`: the nearest one above
   `secrets/` in the same Git work tree, or else above the working directory below that, or
   else outside the work tree, for secrets in a submodule. A
   `flake.nix` inside `secrets/` is never used, because nobody looks for Nix code there.
   It gives the option `nixSeal.wanted` of the configuration HOST and of the homes in
   it: target, ID of the directory, and for each secret `description`, `generate`, `optional`.
   HOST is the name of a configuration, or else of its target; by default this host name and
   `user@host`.
3. Leave out targets of other directories, compared by ID, and report targets without a key.
4. Check that the missing secrets can be added, before anybody types a value.
5. Generate what is missing and says `generate`, in one change.
6. Show the secrets that exist but that a target cannot read, and ask whether to grant them:
   all, or one by one.
7. Ask for each other missing value. Enter skips it; each one is saved at once.
8. With `--rotate`, go through the marked secrets of these targets. A generated one is replaced
   only after a question. The new value goes to everyone who can read the present one, so these
   are named, and to nobody else.
9. Name the targets that were checked, and what is marked. Fail if something that is not
   optional is still missing, or, with `--rotate`, still marked.

The configuration is evaluated as in a rebuild, but its answer is data: names must be valid,
targets enrolled, descriptions are cut to one line of 75 columns without control characters, and only HOST
enters the Nix expression, from a small set of characters. A new secret gets only the readers
that want it. `--yes` answers none of the questions of steps 6 to 8. There are no scripts for
generating: they would run code of the repository with secrets on the computer of an admin.

A value typed at the prompt has no final newline. Several pasted lines are refused, because the
first one alone would be half a value. The terminal is asked to mark a paste; without marks, keys
that follow a line end within 20 ms count as one. Keys that would move a cursor are refused too,
because the user would not see that they did nothing. In every case the line is read up to
Enter, so that the rest does not answer the next question or reach the shell. A question that is not about a value
discards what was typed before it appeared. Piped input is stored unchanged.
`edit` keeps the final newline of a text of several lines, which private keys
need. It drops the one that editors add to a single line, such as a password,
unless the old value ended with one.
Values never appear in arguments, environment variables, logs or errors.

## Cryptography

One suite, no negotiation: `cms-mlkem1024-p384-aes256gcm/mldsa87/v1`.
Every value is encrypted twice, and a reader needs both of its private keys. The
outer layer and the signature use the CNSA 2.0 algorithms. Do not call it "CNSA
compliant": that also requires validated modules and approved systems.

| Use | Algorithm |
| --- | --- |
| Outer layer | CMS `AuthEnvelopedData`, RFC 9936/9629: ML-KEM-1024, HKDF-SHA-384, AES-256 key wrap, AES-256-GCM |
| Inner layer | CMS `AuthEnvelopedData`, entries as in RFC 5753 section 3.1: ephemeral-static ECDH on P-384, X9.63 KDF with SHA-384, AES-256 key wrap, AES-256-GCM |
| Signature | ML-DSA-87, pure mode, empty context |
| Fingerprints and file hashes | SHA-512 (Nix can check it during evaluation) |
| Encrypted private keys | PKCS#8 PBES2: PBKDF2-HMAC-SHA-512, 600,000 rounds, AES-256-CBC |

All primitives come from `aws-lc-rs` (stable API, `aws-lc-sys`, no `fips`
feature). We write no primitive, only fixed-layout DER.

### Envelope

```text
file  = AuthEnvelopedData for the ML-KEM-1024 keys of all readers; its content is
inner = AuthEnvelopedData for the P-384 keys of the same readers; its content is the value
```

- Each layer has a fresh 32-byte content key and a random 12-byte nonce, so a
  nonce is never used twice with one key. The layers share no key material.
- Both layers identify a reader by the first 20 bytes of its fingerprint, as a
  `subjectKeyIdentifier`.
- `ukm` = `"nix-seal/envelope/v1" || 0x00 || secret name`. It enters the KDF of both
  layers, so a file moved to another name does not decrypt.
- Outer: a restricted profile of RFC 9936. HKDF-SHA-384 is optional there: only
  HKDF-SHA-256 is mandatory, so a minimal reader may not open these files. OpenSSL
  does. Empty salt, `info` = DER `CMSORIforKEMOtherInfo` (RFC 9629), 32 bytes.
- Inner: a new ephemeral key for every reader and file. The KDF input is DER
  `ECC-CMS-SharedInfo` (RFC 5753), and the key is the first 32 bytes of one SHA-384.
  RFC 5753 defines ephemeral-static ECDH only for `EnvelopedData`, which does not
  authenticate. We use the same entries in `AuthEnvelopedData`; so does OpenSSL.
- `open` requires the inner layer to have exactly the readers and the name of the
  outer one. So a signed file with one layer, or with another reader inside, is refused.
- Recipients are sorted and unique, at most 32. Plaintext at most 64 KiB.
- **Strict reader**: extract the variable fields, encode again, and require
  byte equality with the input. Any other encoding is rejected.
- Two runs of `openssl cms -decrypt` 3.6 or later must open every file.

### Fingerprint

Written as 128 lowercase hex characters.

- Encryption keys: SHA-512 over the raw ML-KEM-1024 key (1568 bytes) followed by the
  uncompressed P-384 point (97 bytes). One fingerprint covers the pair, so neither
  key can be exchanged alone.
- Signing key: SHA-512 over the raw ML-DSA-87 key (2592 bytes).

### Manifest

```json
{
  "admins": { "laptop": { "encryption": "<sha512>", "signing": "<sha512>" } },
  "format": "nix-seal/manifest/v1",
  "recovery": { "encryption": "<sha512>", "file": "<sha512 of keys/recovery.key.pem>" },
  "repository": "<32 lowercase hex>",
  "secrets": {
    "wifi": { "rotate": null, "sha512": "<sha512 of the .cms file>",
              "targets": ["desktop"], "updated": "2026-12-21" }
  },
  "serial": 1,
  "suite": "cms-mlkem1024-p384-aes256gcm/mldsa87/v1",
  "targets": { "desktop": "<sha512>" }
}
```

- The exact file bytes are signed: `"nix-seal/manifest/v1\n" || bytes`.
- The signature is verified **before** parsing. The parser then requires the
  canonical form: parse, encode, compare bytes. Encoding is two-space pretty
  JSON with sorted keys and a final newline, which is what `jq --sort-keys .` prints.
- `repository` is 128 random bits, chosen by `init` and never changed. It shows
  when the directory was replaced by another directory that the same admin signed.
- `serial` starts at 1 and grows by one with each signed change, so the CLI can
  notice an old signed state. It never wraps. Hosts ignore it, because NixOS
  rollback brings back older manifests.
- `recovery.file` covers the only backup, which daily use never opens. `check`
  and every change compare it, and `recover` does so before it asks for the code.
- An envelope's recipients must be exactly all admins + recovery + its targets.
- Every key in the manifest is different. There is at least one admin.
- `updated` is a real date. `rotate` is `null` or a reason of 1 to 200 printable
  ASCII characters.
- Names: 1 to 128 bytes. A segment is `[a-z0-9][a-z0-9._-]*` and does not end in
  `.`. Lowercase avoids collisions on macOS.
  - A secret name is one or more segments joined by `/`. No segment ends in
    `.cms`, and no secret name may be a directory prefix of another.
  - An admin name is one segment. A target name is one segment, or two joined by
    `@`. Both share a namespace. `recovery` and `recovery.key` are reserved,
    because `keys/` holds files with those names.

### Private keys

- PEM PKCS#8 in the exact form we write. ML-KEM-1024 uses the RFC 9935
  `expandedKey` form because `aws-lc-rs` has no seed API. Expansion is one-way,
  so these files can never be converted to the seed form; changing the form means
  new keys. ML-DSA-87 uses the RFC 9881 `seed` form, which is what `to_pkcs8v1` writes.
- P-384 uses the RFC 5915 form with the public key, as OpenSSL writes it. The point is
  always uncompressed; the library would accept other encodings, we do not.
- A public or private key file holds the ML-KEM-1024 block, then the P-384 block, and
  for an admin the ML-DSA-87 block. Each private block is encrypted by itself when
  `--passphrase` was used, and always in `recovery.key.pem`.
- The recovery code is 32 random bytes in lowercase Crockford base32, in dash-separated
  groups of four. The canonical text is the PBES2 password, so OpenSSL accepts
  it. Its strength is the 256-bit randomness, not PBKDF2, so the encrypted key
  may live in Git.
- After decrypting, the key must match the fingerprint in the manifest. This is
  required, not a formality: AES-CBC does not authenticate, and a damaged ML-DSA
  seed is another valid key.

## Trust

Owners are separate repositories in this sense. What one signs counts only on machines whose Nix
configuration names that directory and that signer. So nobody has to check who may change
what: a host reads one directory, and its signature covers all of it. One directory with
rules for several owners was rejected. It needs a signature for each entry, and then a host, which keeps no
state, cannot notice when one old entry is put back, or an entry of a limited owner gets approved
by a grant of another one.

`nixSeal.trustedSigners` pins the SHA-512 of the admin signing key in the Nix
configuration. The activator accepts only a manifest signed by one of them.

What this gives: an encrypted file, grant or recipient cannot be swapped by
someone who can write to the repository but not change reviewed Nix code. What
it does not give: protection when unreviewed Nix code from that repository is
deployed. Such a writer already controls root.

No rollback state is kept on hosts. An old, complete, signed state is accepted,
because NixOS generation rollback depends on it. Git history is permanent:
revoking access never makes an old value secret again, hence rotation marks.

### Which state the CLI accepts

The CLI needs a rule of its own, because it does not read the Nix configuration.
A signature by an admin *listed in the same manifest* proves little: whoever can
write to the repository could add an own admin, sign, and wait for the next edit
to encrypt every secret to it. An older signed state, or another repository of
the same admin, is signed correctly too, and may have readers that were removed.

**One admin key for each repository.** `init` and `recover` always make a new
key, `~/.config/nix-seal/admin/<repository ID>.pem`. With a shared key, what an
admin signs in repository B would count on the machines of A: another admin of B
only has to add the public key of such a machine. `recover` never uses a key that
is there already, because the ID in B can be forged. `--identity` names another
file; do not use one file for two repositories.

**A record.** `~/.config/nix-seal/known.json` holds, for each repository ID, the
highest serial number, the hash, admins, targets, grants and recovery key of the
last state, and the accepted signers; and which repository each directory held,
under the path that was given and under the real one. So a change asks first if a
link that a pull put above the directory leads to another repository. After `cd` through
such a link the program knows the given path only from `$PWD`, which shells set. A path with `..` after a link
is refused, because it can mean two directories. A change
starts with one question, whose default is no, if

1. the directory is new on this computer,
2. the signer was not accepted for this repository before,
3. the directory held another repository before,
4. the state is not the last one, and its serial number is not higher, or
5. it has an admin that this computer has not seen.

The question goes to the terminal, also when stdin is a file. It shows the
reasons, the signer, all admins and targets, who can read more than in the last
state, and for 1 to 3 where else a repository with this ID is: a co-admin of B can
put a copy of B in the place of A, and only a new clone would see it. `--yes` never
answers it. `--signer SHA512` answers 1, and 2 unless the ID is known here from
another directory; it is an error for another signer. The rest needs a terminal.
An answer is recorded at once, if the record still is what the question was about,
and a change when it is complete. From the last check of the directory and the record until
the new state is recorded, the record is locked, so of two clones on one computer the
second one is refused. Git knows no lock: a pull in the instant of writing leaves a
mixed state, which `check` reports.

`show`, `list` and `check` only warn. Without a warning they record the state, so
one `nix-seal list` after `git pull` is enough to stop accepting an admin who was
removed elsewhere. With a warning they record nothing and say so. That is the case
when the admin who removed the other one is new here too; `--signer` helps. `check` is a proof in CI only with `--signer`. A damaged
`known.json` is an error, because an empty one would accept too much.

### Merges

A signature covers the whole directory, so two branches cannot be joined. Git
must report a conflict: its `.gitattributes` forbids a merge, filters
and conversions, also those set for the whole repository. Changes and `check`
stop while there are unmerged files, and explain how to keep one side.

### Files that no admin signed

Git takes a directory with files such as `HEAD` and `config` for a repository,
and that `config` can name programs that every `git add` runs. A commit could
bring them. So a change also refuses while the directory holds anything but the
files of the manifest, and Git is called with `safe.bareRepository=explicit`, which
Git knows since 2.38. A `.git` at the top is accepted: no commit can contain one, and
the directory may be a Git repository of its own. An unpacked archive can bring one, like the
`.git` of the whole repository. Git trusts it and may run programs that it names, also
when `nix-seal` calls Git. The calls turn off `core.fsmonitor` and hook files, but that
is no protection: there are filters, hooks in the configuration and more.

## Crates

| Crate | Contents | May depend on |
| --- | --- | --- |
| `seal-core` | Secret type, names, keys, envelope, manifest, template. No I/O | `aws-lc-rs`, `zeroize`, `serde`, `serde_json` |
| `seal-fs` | Bounded no-follow reads, atomic private writes, checked directory handles, core dumps off | `rustix`, `seal-core` |
| `nix-seal` | The admin CLI. The only crate that starts processes | the two above, `lexopt`, `rustix`, `serde`, `serde_json` |
| `nix-seal-activate` | The program that runs as root on targets. No processes, no network | the first two, `rustix`, `nix` (user lookup), `serde` |

An auditor of what runs as root reads `seal-core`, `seal-fs` and
`nix-seal-activate` only.

Rules: no `unsafe`; files at most 400 lines and the workspace at most 9,100
without tests; no async, HTTP, logging, or plugin crates; the strict reader
pattern (parse, encode, compare) for every signed or encrypted format.

## Activation

Nix writes one JSON document per instance, containing only public data:

```json
{
  "version": 1,
  "target": "desktop",
  "manifest": "/nix/store/..-seal.json",
  "signature": "/nix/store/..-seal.json.sig",
  "signers": ["/nix/store/..-laptop.pem"],
  "trustedSigners": ["<sha512>"],
  "identity": "/var/lib/nix-seal/target.key",
  "root": "/run/nix-seal",
  "instance": "system",
  "secrets": [{ "name": "wifi", "file": "/nix/store/..-wifi.cms", "owner": "root",
                "group": "root", "mode": "0400", "restart": ["a.service"], "reload": [] }],
  "templates": [{ "name": "app.env", "file": "/nix/store/..-app.env", "owner": "app",
                  "group": "app", "mode": "0400", "restart": [], "reload": [] }]
}
```

`nix-seal-activate` commands:

- `apply CONFIG`: the steps below. Stdout: `restart UNIT` / `reload UNIT` lines,
  only for entries whose content, owner or mode changed. On the first
  generation (boot) it prints nothing.
- `check CONFIG`: steps 1 to 4, writes nothing. Used before a switch.
- `keygen PATH`: create PATH (0400) and the public key `<PATH>.pub` (0444), for example
  `target.key.pub`, if absent; print the public key. Never overwrites.
- `mount ROOT`: Linux only. Mount a `tmpfs` with
  `noswap,nosuid,nodev,noexec,mode=0751,size=16m` unless a valid one is there.
  Reject an existing mount with other flags.

Steps of `apply`:

1. Read everything, bounded, without following links in the final component.
2. Verify the signature with a trusted signer, then parse.
3. For every secret: granted to this target, hash equal, envelope recipients exact, owner exists.
4. Decrypt everything and render templates in memory: at most 5 MiB for one document,
   counted in whole pages. Then `system` and `users` fit on the 16 MiB RAM disk while
   one of them is replaced, and `check` refuses what `apply` could not write.
5. Compare with the current generation. If identical, stop.
6. Write a new private generation directory, then switch one symlink with `rename`.
7. Delete other generations of this instance, including leftovers of a crash.

All or nothing: any error leaves the current generation in place and names every
failing secret. Each error has a distinct message and never contains a value.

Paths: `ROOT/<instance>` is a symlink to `ROOT/.gen/<instance>-<n>`; inside are
`secrets/<name>` and `templates/<name>`.

Rules the Nix modules rely on:

- `apply CONFIG --root DIR` replaces `root`. Home Manager on Linux
  needs it: `$XDG_RUNTIME_DIR` is unknown during evaluation. `DIR` must exist.
- `owner` and `group` may be `null` (Home Manager): the file keeps the running
  user, without a lookup. `root` is always id 0 without a lookup, because `users`
  runs before `/etc/passwd` exists on a first boot.
- `check` does not test that owners exist; the switch may be about to create them.
- A document without secrets and templates is valid: it needs no enrolled target
  and no identity, and it empties the instance. A switch uses this for `users`
  when no secret is `neededForUsers` any more.
- `keygen` may fail without stopping a delivery, because `apply` itself reports a missing key.
- A second `apply` on the same root waits for the first. Login and activation
  can run at the same time.
- Directories below a system root are 0751, so an owner other than root reaches
  its own file but cannot list the others.
- `keygen` creates a missing parent directory (0755, whatever the umask). Directories
  above the key may be symbolic links, for example `~/.config`; the key may not.
  `mount` creates ROOT.
- `instance` is any lowercase word: `system`, `users`, or `current` (Home Manager).
- Template names follow the rules of secret names, because both are paths.
- Nobody but root and the running user may write to a directory of the root path,
  and none may be a symbolic link. A sticky directory such as `/tmp` may be above
  the root.
- On Linux the root must be on tmpfs or ramfs; `apply` refuses to write to a disk.
  On macOS it only warns, because a user cannot mount a RAM disk.
- The restart lines are printed once, after the switch. If `apply` or its caller
  is killed in between, the next run finds nothing changed, and the units keep the
  old value until they restart. A journal would close this gap, but it is state
  that can block a later update.

## Nix modules

One shared options file and three thin platform files.

```nix
nixSeal = {
  directory = ./secrets/alice;           # enables the module
  trustedSigners = [ "<sha512>" ];
  secrets.wifi.description = "...";      # shown by `fill`
  secrets.session.generate = true;       # or "hex"
  secrets.smtp = { owner = "mail"; restartUnits = [ "postfix.service" ]; };
  secrets.login.neededForUsers = true;
  templates."app.env" = { content = "TOKEN=${config.nixSeal.placeholder.token}"; owner = "app"; };
};
```

- Problems are assertions. Standalone Home Manager is different: it shows no part of a
  configuration with a failed assertion, so `fill` could not read what is missing. There the
  same messages appear when the documents are used, which every build does.
- `target` defaults to `networking.hostName` in lowercase, or `<user>@<host>` for
  embedded Home Manager. Without a host name, evaluation asks for it.
- Nix reads `seal.json` directly. No import from derivation, no sandbox paths,
  no decryption during evaluation.
- Evaluation fails with the exact command to run when secrets are missing or not granted
  (one `fill` for all, or without a flake one command each), or a hash differs from the manifest. This covers secrets that are
  declared or used in a template. The path of a secret that is neither granted nor
  declared is a plain Nix error, so declare what you use: `secrets.wifi = { };`.
- The directory is not trusted during evaluation, which can run outside a sandbox:
  names from `seal.json` are checked before they become paths, and only regular
  files in regular directories are read. Otherwise a link or a name like `../../x`
  could copy a private file into the store.
- Only files granted to this target enter its closure, each through `builtins.path`.
- `secrets.<n>.path` and `templates.<n>.path` are read-only strings. `exists`
  lets a service depend on a secret being present.
- Placeholders are `{{nix-seal:NAME}}`; unknown ones fail evaluation. Rendering
  is one pass, so a value containing a placeholder is inert.

NixOS runs `users` before accounts are created and `system` after. A target key
on a volume that is mounted later sets `deferred = true`: boot and switches
succeed without it, and `nix-seal.service` applies secrets when the mount appears.
During a switch, `nix-seal-update.service` delivers changes and runs
`systemctl try-restart` for running units only; NixOS's activation restart list
is deprecated and also starts stopped units. Nothing calls `systemctl` at boot.
`nix-seal.service` is never restarted, because that would restart its dependents.
The check before a switch is skipped where systemd is not running, as in
`nixos-install`: that machine has no key yet.

Evaluation also refuses what would fail only at boot: a password file outside the
`users` instance, `neededForUsers` with the key on a file system that is mounted
late, and a kernel before 6.4, which has no `noswap`.

Home Manager never shares a file system with the system's secrets, because a user
could fill it or mount something in it. On Linux it uses `$XDG_RUNTIME_DIR`, reached
through the link `$XDG_STATE_HOME/nix-seal`, so files exist while the user has a
session. In nix-darwin it uses a second RAM disk, `/private/var/run/nix-seal-home`, made by a
daemon of its own that system delivery does not wait for. Alone on macOS it
uses `~/Library/Caches/nix-seal` on disk, and warns.

## Decisions worth knowing

- **Direct encryption, not per-host copies.** It removes the cache, the prepare
  step and signed artifacts. A stolen host key exposes the same current secrets
  either way. It can also read older versions in Git, so rotate what it could read.
- **Two layers, not ML-KEM-1024 alone.** Git keeps old files forever, so a later
  break of ML-KEM or of its implementation would expose every secret ever pushed. P-384
  does not stop a quantum computer; it protects until there is one. NSA selects
  ML-KEM-1024 alone and does not ask for the second layer. BSI and ANSSI recommend one.
- **Two CMS layers, not a combined key.** The composite ML-KEM of the IETF was a draft
  in December 2026, needs seeds that `aws-lc-rs` cannot load, and OpenSSL does not
  read it. Two layers use finished standards, with the one step beyond RFC 5753 named
  above, and stock tools, and there is no combiner to analyse. The usual weakness of nested encryption is that somebody who breaks the
  outer layer can wrap the inner one again. The signed hash of the whole file prevents that.
- **ML-KEM outside.** A quantum computer then does not even see the ephemeral P-384 keys.
- **P-384, not X25519.** In December 2026 NSA told its users to look for elliptic
  curves other than P-384 and P-521, and ANSSI advises at least 384 bits.
- **One signature, not two.** A signature cannot be collected now and broken later. If
  ML-DSA breaks, replace the signing keys; old files stay secret.
- **No age.** Its post-quantum type is ML-KEM-768 with X25519 and a 128-bit file key.
- **No SSH host keys.** They are not post-quantum and their public half is served to anyone.
- **No plugins, daemons, cloud backends, secrets during evaluation or legacy readers.**
