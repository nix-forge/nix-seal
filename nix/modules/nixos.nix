{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.nixSeal;
  activate = lib.getExe' cfg.package "nix-seal-activate";
  systemctl = lib.getExe' config.systemd.package "systemctl";
  escape = utils.escapeSystemdExecArgs;
  # systemd-sysusers.service is also an alias of userborn.service.
  accounts = if config.services.userborn.enable then "userborn" else "systemd-sysusers";
  accountsAreUnit = config.services.userborn.enable || config.systemd.sysusers.enable;
  hasUsers = with cfg.documents.users; secrets ++ templates != [ ];

  # File systems other than "/" that contain the key.
  keyFileSystems = lib.filter (fs: lib.hasPrefix "${fs.mountPoint}/" cfg.identity) (
    lib.attrValues config.fileSystems
  );
  lateFileSystems = lib.filter (fs: !utils.fsNeededForBoot fs) keyFileSystems;
  # The deepest noauto one.
  keyMounts = lib.sortOn lib.stringLength (
    map (fs: fs.mountPoint) (lib.filter (fs: lib.elem "noauto" fs.options) keyFileSystems)
  );
  keyMount = lib.last ([ "/" ] ++ keyMounts); # "/" only until the assertion below fires
  keyMountUnit = "${utils.escapeSystemdPath keyMount}.mount";

  run =
    command: argument:
    escape [
      activate
      command
      argument
    ];
  # At boot nothing is restarted, because the first delivery reports no change.
  # try-restart leaves stopped units alone. Waiting for the jobs would deadlock,
  # because the units wait for this one.
  deliver = pkgs.callPackage ./apply.nix {
    nix-seal = cfg.package;
    document = cfg.documentFiles.system;
    restart = "${systemctl} --no-block try-restart -- \"$unit\"";
    reload = "${systemctl} --no-block try-reload-or-restart -- \"$unit\"";
  };

  # Assertions for passwords that would arrive after the accounts.
  latePasswords =
    kind:
    lib.concatLists (
      lib.mapAttrsToList (
        name: entry:
        map (user: {
          assertion = entry.neededForUsers;
          message = "nix-seal: the password file of user '${user.name}' is delivered after accounts are created. Set: nixSeal.${kind}.${lib.strings.escapeNixIdentifier name}.neededForUsers = true";
        }) (lib.filter (user: user.hashedPasswordFile == entry.path) (lib.attrValues config.users.users))
      ) cfg.${kind}
    );

  common = {
    after = [ "systemd-remount-fs.service" ] ++ lib.optional cfg.deferred keyMountUnit;
    before = [
      "shutdown.target"
      "sysinit-reactivation.target"
    ];
    conflicts = [ "shutdown.target" ];
    # Restarting would also restart every service that requires the unit.
    # A switch runs nix-seal-update.service instead.
    restartIfChanged = false;
    unitConfig = {
      DefaultDependencies = false;
      RequiresMountsFor = lib.mkIf (!cfg.deferred) cfg.identity;
    };
    serviceConfig = {
      Type = "oneshot";
      LimitCORE = 0;
      MemorySwapMax = 0;
    };
  };
  sandboxed = {
    requires = [ "nix-seal-prepare.service" ];
    after = [ "nix-seal-prepare.service" ];
    serviceConfig = {
      UMask = "0077";
      CapabilityBoundingSet = "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER";
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      NoNewPrivileges = true;
      PrivateDevices = true;
      PrivateNetwork = true;
      ProtectClock = true;
      ProtectControlGroups = true;
      ProtectHome = "read-only";
      ProtectHostname = true;
      ProtectKernelLogs = true;
      ProtectKernelModules = true;
      ProtectKernelTunables = true;
      ProtectProc = "invisible";
      ProtectSystem = "strict";
      ReadWritePaths = cfg.root;
      RestrictAddressFamilies = "AF_UNIX";
      RestrictNamespaces = true;
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      SystemCallArchitectures = "native";
      SystemCallFilter = "@system-service";
    };
  };
in
{
  imports = [
    (import ./options.nix {
      rootGroup = "root";
      users = true;
      target = if config.networking.hostName == "" then null else lib.toLower config.networking.hostName;
      identity = "/var/lib/nix-seal/target.key";
      enrol =
        target: add:
        "On that machine, run: ${add} --local\nOr from another one: ${add} --ssh ${lib.escapeShellArg "root@${target}"}";
    })
  ];

  options.nixSeal.deferred = lib.mkOption {
    type = lib.types.bool;
    default = false;
    description = ''
      The key is on a `noauto` file system that is mounted later, for example
      after a passphrase. Boot and switches succeed without it, and
      `nix-seal.service` starts with the mount. Let services that need secrets
      be `wantedBy` and `requires` `nix-seal.service`, and start `after` it.
    '';
  };

  config = lib.mkMerge [
    {
      nixSeal = {
        instance = "system";
        root = "/run/nix-seal";
      };
    }
    (lib.mkIf (cfg.directory != null) {
      environment.systemPackages = [ cfg.package ];

      assertions = [
        {
          assertion = cfg.deferred -> keyMounts != [ ];
          message = "nix-seal: nixSeal.deferred needs a file system with the noauto option that contains ${cfg.identity}. Add it to fileSystems, or unset deferred";
        }
        {
          assertion = !(cfg.deferred && hasUsers);
          message = "nix-seal: accounts are created before a deferred key is available. Unset nixSeal.deferred or neededForUsers";
        }
        {
          assertion = hasUsers && !cfg.deferred -> lateFileSystems == [ ];
          message = "nix-seal: neededForUsers needs the key before accounts are created. Set:${
            lib.concatMapStrings (
              fs: " fileSystems.${builtins.toJSON fs.mountPoint}.neededForBoot = true;"
            ) lateFileSystems
          }";
        }
        {
          assertion = config.boot.kernelPackages.kernelAtLeast "6.4";
          message = "nix-seal: a tmpfs that is never swapped needs Linux 6.4 or later. Set a newer boot.kernelPackages";
        }
      ]
      ++ latePasswords "secrets"
      ++ latePasswords "templates";

      # Runs before anything is stopped. Not in an installer or an image build,
      # where the machine has no key yet, and not while a deferred key is locked.
      system.preSwitchChecks.nix-seal = ''
        if [[ -d /run/systemd/system ]]${lib.optionalString cfg.deferred " && ${lib.getExe' pkgs.util-linux "mountpoint"} -q ${lib.escapeShellArg keyMount}"}; then
          ${lib.concatMapStringsSep "\n  " (file: "${activate} check ${file}") (
            lib.attrValues cfg.documentFiles
          )}
        fi
      '';

      systemd.services = {
        # A mount made inside a sandbox would be invisible to everything else.
        nix-seal-prepare = lib.mkMerge [
          common
          {
            description = "Prepare the nix-seal file system and key";
            serviceConfig = {
              # A problem with the public half must not stop a delivery, and a
              # missing key does so by itself. On a volume that is unlocked by
              # hand, no key is created by accident.
              ExecStart = [
                (run "mount" cfg.root)
              ]
              ++ lib.optional (!cfg.deferred) "-${run "keygen" cfg.identity}";
              # keygen prints the public key each time.
              StandardOutput = "null";
              StandardError = "journal";
            };
          }
        ];

        # Boot. Ordered before sysinit.target, so ordinary services find their
        # secrets without naming this unit; `requires` it to depend on success.
        nix-seal = lib.mkMerge [
          common
          sandboxed
          {
            description = "Deliver nix-seal secrets";
            after = [ "systemd-sysusers.service" ];
            before = [ "sysinit.target" ];
            wantedBy = [ (if cfg.deferred then keyMountUnit else "sysinit.target") ];
            # A switch starts it again after a failed boot.
            requiredBy = lib.mkIf (!cfg.deferred) [ "sysinit-reactivation.target" ];
            unitConfig.AssertPathIsMountPoint = lib.mkIf cfg.deferred keyMount;
            serviceConfig = {
              RemainAfterExit = true;
              ExecStart = deliver;
            };
          }
        ];

        # Switch. The target is restarted by switch-to-configuration after the
        # new accounts and units are in place and before services restart.
        # Nothing starts this at boot, except the mount of a deferred key.
        nix-seal-update = lib.mkMerge [
          common
          sandboxed
          {
            description = "Deliver changed nix-seal secrets and restart their users";
            after = [
              "systemd-sysusers.service"
              "nix-seal.service"
            ];
            wantedBy = lib.mkIf cfg.deferred [ keyMountUnit ];
            requiredBy = [ "sysinit-reactivation.target" ];
            unitConfig.ConditionPathIsMountPoint = lib.mkIf cfg.deferred keyMount;
            # Without neededForUsers, remove what an earlier configuration left.
            serviceConfig.ExecStart = [
              deliver
            ]
            ++ lib.optional (!hasUsers) (run "apply" cfg.documentFiles.users);
          }
        ];

        nix-seal-users = lib.mkIf (hasUsers && accountsAreUnit) (
          lib.mkMerge [
            common
            sandboxed
            {
              description = "Deliver nix-seal secrets for user accounts";
              before = [ "${accounts}.service" ];
              wantedBy = [ "${accounts}.service" ];
              requiredBy = [ "sysinit-reactivation.target" ];
              serviceConfig.ExecStart = run "apply" cfg.documentFiles.users;
            }
          ]
        );
        # The path of a password file never changes, only its content.
        ${accounts} = lib.mkIf (hasUsers && accountsAreUnit) {
          restartTriggers = [ cfg.documentFiles.users ];
        };
      };

      # Without userborn or sysusers, accounts are created by the activation
      # script, before systemd starts. It touches no unit.
      system.activationScripts = lib.mkIf (hasUsers && !accountsAreUnit) {
        users.deps = [ "nixSealUsers" ];
        nixSealUsers = {
          deps = [ "specialfs" ];
          text = ''
            {
              ${activate} mount ${cfg.root} &&
                ${activate} apply ${cfg.documentFiles.users}
            } || false
          '';
        };
      };
    })
  ];
}
