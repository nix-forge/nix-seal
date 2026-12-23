# Evaluation tests of the three modules. ./secrets holds public dummy files.
{ pkgs }:
let
  inherit (pkgs) lib;
  inherit (import ./stubs.nix { inherit pkgs; })
    darwin
    home
    nixos
    ;

  # Messages of the failed assertions, without the common prefix.
  errors =
    config:
    map (a: lib.removePrefix "nix-seal: " a.message) (lib.filter (a: !a.assertion) config.assertions);
  # Without an assertion, the use of a document must fail.
  errorsAlone =
    config:
    assert errors config == [ ];
    assert !(builtins.tryEval config.nixSeal.documentFiles.current).success;
    config.nixSeal.problems;
  nixosErrors =
    nixSeal:
    errors (nixos {
      inherit nixSeal;
    });
  names = map (entry: entry.name);
  hostile = directory: nixos { nixSeal = { inherit directory; }; };
  # Whether the documents, and with them the files in the store, can be made.
  evaluates =
    config: (builtins.tryEval (builtins.deepSeq config.nixSeal.documents.system true)).success;
  # A file system for /var/lib/nix-seal.
  keyOn = settings: {
    fileSystems.key = {
      mountPoint = "/var/lib/nix-seal";
      options = [ ];
      neededForBoot = false;
    }
    // settings;
  };

  alice = {
    home.username = "alice";
    nixSeal.directory = ./secrets;
  };
  plain = nixos { };
  configured = nixos {
    home-manager.users.alice = alice;
    nixSeal = {
      secrets = {
        "mail/smtp" = {
          owner = "mail";
          restartUnits = [ "postfix.service" ];
        };
        future.optional = true;
      };
      templates = {
        env.content = "TOKEN={{nix-seal:token}}\n";
        later.content = "{{nix-seal:future}}";
      };
    };
  };
  # Nothing granted, so that only what is written here is wanted.
  wanting.nixSeal = {
    directory = ./wanting/secrets/me;
    trustedSigners = [ ];
    secrets = {
      dns.description = "Cloudflare, API Tokens, Edit DNS";
      later.optional = true;
      session.generate = true;
      hex.generate = "hex";
    };
  };
  homes = {
    alice = home { osConfig = plain; } {
      nixSeal = {
        inherit (wanting.nixSeal) directory;
        secrets.token = { };
        templates.t.content = "{{nix-seal:session}}";
      };
    };
    # Without this module, or without secrets.
    bob = { };
    carol = home { osConfig = plain; } { nixSeal.directory = null; };
  };
  login.nixSeal.secrets.login.neededForUsers = true;
  perl = nixos login;
  userborn = nixos (login // { services.userborn.enable = true; });
  deferredMount = keyOn { options = [ "noauto" ]; } // {
    nixSeal.deferred = true;
  };
  deferred = nixos deferredMount;
  mac = darwin { home-manager.users.alice = alice; };
  homeLinux = home { osConfig = plain; } { };
  homeMac = home {
    isDarwin = true;
    osConfig = mac;
  } { };
  homeAloneMac = home { isDarwin = true; } { nixSeal.target = "alice@desktop"; };

  tests = {
    # What a target receives.
    grantedAreDeclared = {
      expr = lib.attrNames plain.nixSeal.secrets;
      expected = [
        "login"
        "mail/smtp"
        "token"
      ];
    };
    pathsAreFixed = {
      expr = [
        configured.nixSeal.secrets."mail/smtp".path
        configured.nixSeal.templates.env.path
        perl.nixSeal.secrets.login.path
        mac.nixSeal.secrets.token.path
        homeLinux.nixSeal.secrets.token.path
        homeMac.nixSeal.secrets.token.path
        homeAloneMac.nixSeal.secrets.token.path
      ];
      expected = [
        "/run/nix-seal/system/secrets/mail/smtp"
        "/run/nix-seal/system/templates/env"
        "/run/nix-seal/users/secrets/login"
        "/private/var/run/nix-seal/system/secrets/token"
        "/home/alice/.local/state/nix-seal/current/secrets/token"
        "/private/var/run/nix-seal-home/alice/current/secrets/token"
        "/home/alice/Library/Caches/nix-seal/current/secrets/token"
      ];
    };
    absentOptionalCanBeGated = {
      expr = [
        (errors configured)
        configured.nixSeal.secrets.future.exists
        configured.nixSeal.secrets.future.path
        configured.nixSeal.templates.later.exists
        configured.nixSeal.templates.env.exists
        (names configured.nixSeal.documents.system.templates)
      ];
      expected = [
        [ ]
        false
        "/run/nix-seal/system/secrets/future"
        false
        true
        [ "env" ]
      ];
    };
    absentRequiredHasPath = {
      expr = (nixos { nixSeal.secrets.typo = { }; }).nixSeal.secrets.typo.path;
      expected = "/run/nix-seal/system/secrets/typo";
    };
    document = {
      expr = removeAttrs (lib.findFirst (
        s: s.name == "mail/smtp"
      ) { } configured.nixSeal.documents.system.secrets) [ "file" ];
      expected = {
        name = "mail/smtp";
        owner = "mail";
        group = "root";
        mode = "0400";
        restart = [ "postfix.service" ];
        reload = [ ];
      };
    };
    homeKeepsOwner = {
      expr = map (s: [
        s.name
        s.owner
        s.group
      ]) homeLinux.nixSeal.documents.current.secrets;
      expected = [
        [
          "token"
          null
          null
        ]
      ];
    };
    placeholder = {
      expr = [
        plain.nixSeal.placeholder.token
        plain.nixSeal.placeholder.server-only
      ];
      expected = [
        "{{nix-seal:token}}"
        "{{nix-seal:server-only}}"
      ];
    };
    onlyGrantedFilesInClosure = {
      expr = lib.sort lib.lessThan (
        map (path: lib.substring 44 (-1) path) (
          lib.attrNames (builtins.getContext (builtins.toJSON plain.nixSeal.documents))
        )
      );
      expected = [
        "nix-seal-files-login.cms"
        "nix-seal-files-mail-smtp.cms"
        "nix-seal-files-token.cms"
        "nix-seal-keys-laptop.pem"
        "nix-seal-seal.json"
        "nix-seal-seal.json.sig"
      ];
    };
    newHostBuilds = {
      expr =
        let
          new = nixos { networking.hostName = "new"; };
        in
        [
          (errors new)
          new.nixSeal.documents.system.secrets
        ];
      expected = [
        [ ]
        [ ]
      ];
    };
    disabledWithoutDirectory = {
      expr = (nixos { nixSeal.directory = null; }).environment;
      expected = { };
    };

    # Messages with the command that solves the problem.
    noManifest = {
      expr = nixosErrors { directory = ./.; };
      expected = [
        "there is no seal.json in nix/tests, or Git does not know it. Run: nix-seal --dir nix/tests init\nIf the file is there, run: git add --force -- nix/tests"
      ];
    };
    untrusted = {
      expr = nixosErrors { trustedSigners = [ ]; };
      expected = [
        "no admin in seal.json is listed in nixSeal.trustedSigners. Add the fingerprint that 'nix-seal --dir nix/tests/secrets init' or 'recover' printed, or that 'nix-seal --dir nix/tests/secrets check' prints on a computer of an admin"
      ];
    };
    notEnrolled = {
      expr = [
        (errors (nixos {
          networking.hostName = "new";
          nixSeal.secrets.token = { };
        }))
        (errors (darwin {
          networking.hostName = "new";
          nixSeal.secrets.token = { };
        }))
        (errorsAlone (
          home { } {
            nixSeal.target = "bob@new";
            nixSeal.secrets.token = { };
          }
        ))
      ];
      expected = [
        [
          "target 'new' has no key in seal.json. On that machine, run: nix-seal --dir nix/tests/secrets target add new --local\nOr from another one: nix-seal --dir nix/tests/secrets target add new --ssh root@new"
        ]
        [
          "target 'new' has no key in seal.json. On that machine, run: nix-seal --dir nix/tests/secrets target add new --local"
        ]
        [
          "target 'bob@new' has no key in seal.json. On that machine, as that user, run: nix-seal --dir nix/tests/secrets target add bob@new --home"
        ]
      ];
    };
    # The default commands would make a key at the default place.
    notEnrolledWithOwnKey = {
      expr = [
        (nixosErrors {
          target = "new";
          identity = "/persist/seal.key";
          secrets.token = { };
        })
        (errors (
          nixos (
            lib.recursiveUpdate deferredMount {
              networking.hostName = "new";
              nixSeal.secrets.token = { };
            }
          )
        ))
      ];
      expected = [
        [
          "target 'new' has no key in seal.json. On that machine, as root, run: nix-seal keygen --path /persist/seal.key > new.pem\nThen, with that file: nix-seal --dir nix/tests/secrets target add new --pem new.pem"
        ]
        [
          "target 'new' has no key in seal.json. On that machine, as root and with the key's volume mounted, run: nix-seal keygen --path /var/lib/nix-seal/target.key > new.pem\nThen, with that file: nix-seal --dir nix/tests/secrets target add new --pem new.pem"
        ]
      ];
    };
    noTarget = {
      expr = lib.unique (
        map errors [
          (nixos { networking.hostName = ""; })
          (darwin { networking.hostName = null; })
        ]
        ++ [ (errorsAlone (home { } { })) ]
      );
      expected = [
        [
          "this configuration has no host name to derive the target from. Set nixSeal.target to the name of this machine or user in seal.json"
        ]
      ];
    };
    oldKernel = {
      expr = errors (nixos {
        boot.kernelPackages.kernelAtLeast = lib.versionAtLeast "6.1.193";
      });
      expected = [
        "a tmpfs that is never swapped needs Linux 6.4 or later. Set a newer boot.kernelPackages"
      ];
    };
    missingAndNotGranted = {
      expr = nixosErrors {
        secrets.typo = { };
        secrets.server-only = { };
        templates.a.content = "{{nix-seal:unknown}} {{nix-seal:typo}}";
      };
      expected = [
        "'desktop' has no access to these secrets yet: server-only, typo, unknown. Run: nix-seal --dir nix/tests/secrets fill desktop"
      ];
    };
    # `fill` takes the configuration of the machine, which contains the home.
    missingInHome = {
      expr = [
        (errors (home { osConfig = plain; } { nixSeal.secrets.typo = { }; }))
        (errorsAlone (
          home { } {
            nixSeal.target = "alice@desktop";
            nixSeal.secrets.typo = { };
          }
        ))
        # Some flakes give the system to a standalone home.
        (errorsAlone (
          home {
            osConfig = plain;
            inSystem = false;
          } { nixSeal.secrets.typo = { }; }
        ))
      ];
      expected = [
        [
          "'alice@desktop' has no access to these secrets yet: typo. Run: nix-seal --dir nix/tests/secrets fill desktop"
        ]
        [
          "'alice@desktop' has no access to these secrets yet: typo. Run: nix-seal --dir nix/tests/secrets fill alice@desktop"
        ]
        [
          "'alice@desktop' has no access to these secrets yet: typo. Run: nix-seal --dir nix/tests/secrets fill alice@desktop"
        ]
      ];
    };
    # The same file is the input of the test of `nix-seal fill`.
    wantedByMachineAndHome = {
      expr = (nixos (wanting // { home-manager.users = homes; })).nixSeal.wanted;
      expected = lib.importJSON ../../crates/nix-seal/tests/wanted.json;
    };
    # `fill` finds a configuration by name, or by target if none has the name.
    configurationsAreFound =
      let
        find = import ../../crates/nix-seal/src/commands/wanted.nix;
        config = target: {
          config.nixSeal = {
            inherit target;
            wanted = [ target ];
          };
        };
        outputs = {
          nixosConfigurations = {
            attribute = config "desktop";
            plain.config = { };
            homes.config = {
              networking.hostName = "Shared";
              home-manager.users = {
                alice = (config "alice@homes").config;
                bob = { };
              };
            };
            nameless.config.networking.hostName = null;
          };
          homeConfigurations = {
            "alice@desktop" = config "alice@desktop";
          };
        };
      in
      {
        expr =
          map (names: find names outputs) [
            [ "attribute" ]
            [ "desktop" ]
            [ "plain" ]
            [ "homes" ]
            [ "shared" ]
            [ "none" ]
            [
              "alice@desktop"
              "attribute"
            ]
          ]
          ++ [ (find [ "x" ] { }) ];
        expected = [
          [ [ "desktop" ] ]
          [ [ "desktop" ] ]
          [ [ ] ]
          [ [ "alice@homes" ] ]
          [ [ "alice@homes" ] ]
          [ ]
          [
            [ "desktop" ]
            [ "alice@desktop" ]
          ]
          [ ]
        ];
      };
    badFiles = {
      expr =
        map
          (
            hostName:
            errors (nixos {
              networking.hostName = hostName;
            })
          )
          [
            "tampered-host"
            "untracked-host"
          ];
      expected = [
        [
          "the file of secret 'tampered' does not match seal.json. Run: git restore -- nix/tests/secrets"
        ]
        [
          "nix/tests/secrets/files/untracked.cms is missing or not known to Git. Run: git add nix/tests/secrets/files/untracked.cms"
        ]
      ];
    };
    # A writer to the directory cannot make evaluation read or copy other files.
    hostileNames = {
      expr = [
        (errors (hostile ./hostile/names))
        (lib.attrNames (hostile ./hostile/names).nixSeal.secrets)
        (hostile ./hostile/names).nixSeal.documents.system.signers
      ];
      expected = [
        [
          "seal.json contains the names [\"../../../home/alice/.config/nix-seal/admin\",\"a/b\",\"../token\"]. nix-seal never writes that, so find out who did: git log -- nix/tests/hostile/names"
        ]
        [ ]
        [ ]
      ];
    };
    hostileFiles = {
      expr =
        map
          (directory: [
            (errors (hostile directory))
            (evaluates (hostile directory))
          ])
          [
            ./hostile/manifest
            ./hostile/keys
            ./hostile/files
            ./secrets
          ];
      expected =
        let
          refused =
            directory:
            map (
              file:
              "nix/tests/hostile/${directory}/${file} is not a regular file in a regular directory. nix-seal never writes that, so find out who did: git log -- nix/tests/hostile/${directory}"
            );
        in
        [
          [
            (refused "manifest" [ "seal.json" ])
            false
          ]
          [
            (refused "keys" [
              "seal.json.sig"
              "keys/laptop.pem"
            ])
            false
          ]
          [
            (refused "files" [
              "files/directory.cms"
              "files/file.cms"
              "files/mail/smtp.cms"
            ])
            false
          ]
          [
            [ ]
            true
          ]
        ];
    };
    phases = {
      expr = nixosErrors {
        secrets.login.neededForUsers = true;
        templates.a.content = "{{nix-seal:login}}";
      };
      expected = [
        "template 'a' and secret 'login' run in different phases. Set: nixSeal.secrets.login.neededForUsers = false"
      ];
    };
    usersBelongToRoot = {
      expr = nixosErrors {
        secrets.login = {
          neededForUsers = true;
          owner = "mail";
        };
      };
      expected = [
        "'login' is neededForUsers, so it belongs to root:root and cannot restart units. Remove owner, group, restartUnits and reloadUnits"
      ];
    };
    passwordsNeedUsers = {
      expr = map errors [
        (nixos {
          users.users.alice = {
            name = "alice";
            hashedPasswordFile = plain.nixSeal.secrets.login.path;
          };
        })
        (nixos (
          login
          // {
            users.users.alice = {
              name = "alice";
              hashedPasswordFile = perl.nixSeal.secrets.login.path;
            };
          }
        ))
      ];
      expected = [
        [
          "the password file of user 'alice' is delivered after accounts are created. Set: nixSeal.secrets.login.neededForUsers = true"
        ]
        [ ]
      ];
    };
    usersNeedEarlyKey = {
      expr = map (settings: errors (nixos (login // keyOn settings))) [
        { }
        { neededForBoot = true; }
      ];
      expected = [
        [
          "neededForUsers needs the key before accounts are created. Set: fileSystems.\"/var/lib/nix-seal\".neededForBoot = true;"
        ]
        [ ]
      ];
    };
    launchdCannotReload = {
      expr = errors (darwin {
        nixSeal.secrets.token.reloadUnits = [ "org.example.app" ];
      });
      expected = [
        "launchd cannot reload a service. For 'token', move reloadUnits to restartUnits"
      ];
    };
    deferredNeedsMount = {
      expr = [
        (nixosErrors { deferred = true; })
        (errors (nixos (lib.recursiveUpdate deferredMount login)))
        (errors deferred)
      ];
      expected = [
        [
          "nixSeal.deferred needs a file system with the noauto option that contains /var/lib/nix-seal/target.key. Add it to fileSystems, or unset deferred"
        ]
        [
          "accounts are created before a deferred key is available. Unset nixSeal.deferred or neededForUsers"
        ]
        [ ]
      ];
    };

    # Where the steps run.
    accountsByScript = {
      expr = [
        perl.system.activationScripts.users.deps
        (perl.systemd.services ? nix-seal-users)
      ];
      expected = [
        [ "nixSealUsers" ]
        false
      ];
    };
    accountsByUnit = {
      expr = [
        userborn.system.activationScripts
        userborn.systemd.services.nix-seal-users.wantedBy
        userborn.systemd.services.userborn.restartTriggers
      ];
      expected = [
        { }
        [ "userborn.service" ]
        [ userborn.nixSeal.documentFiles.users ]
      ];
    };
    # A switch without neededForUsers empties the instance.
    usersAreEmptied = {
      expr = [
        (lib.hasSuffix ''"apply" "${plain.nixSeal.documentFiles.users}"'' (
          lib.last plain.systemd.services.nix-seal-update.serviceConfig.ExecStart
        ))
        plain.nixSeal.documents.users.secrets
        (lib.length userborn.systemd.services.nix-seal-update.serviceConfig.ExecStart)
      ];
      expected = [
        true
        [ ]
        1
      ];
    };
    macHomesAreSeparate = {
      expr = [
        (lib.attrNames mac.launchd.daemons)
        (lib.attrNames (darwin { }).launchd.daemons)
      ];
      expected = [
        [
          "nix-seal"
          "nix-seal-home"
        ]
        [ "nix-seal" ]
      ];
    };
    deferredStartsWithMount = {
      expr = [
        deferred.systemd.services.nix-seal.wantedBy
        (deferred.systemd.services.nix-seal ? requiredBy)
        (lib.any (lib.hasInfix "keygen") deferred.systemd.services.nix-seal-prepare.serviceConfig.ExecStart)
      ];
      expected = [
        [ "var-lib-nix\\x2dseal.mount" ]
        false
        false
      ];
    };
  };
  failures = lib.filterAttrs (_: test: test.expr != test.expected) tests;
in
if failures != { } then
  throw "module tests failed: ${lib.generators.toPretty { } failures}"
else
  # Building the scripts runs ShellCheck on them.
  pkgs.runCommand "nix-seal-module-tests" {
    scripts = [
      configured.systemd.services.nix-seal.serviceConfig.ExecStart
      mac.launchd.daemons.nix-seal.command
      mac.launchd.daemons.nix-seal-home.command
      homeLinux.systemd.user.services.nix-seal.Service.ExecStart
      homeMac.launchd.agents.nix-seal.config.ProgramArguments
      homeAloneMac.launchd.agents.nix-seal.config.ProgramArguments
    ];
  } "touch $out"
