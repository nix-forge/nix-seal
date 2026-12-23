{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.nixSeal;
  activate = lib.getExe' cfg.package "nix-seal-activate";
  homeUsers = map (home: home.home.username) (
    lib.filter (home: home.nixSeal.directory or null != null) (
      lib.attrValues (config.home-manager.users or { })
    )
  );
  # Shell lines that mount a RAM disk unless there is one.
  ramDisk = path: ''
    if [[ $(/sbin/mount) != *" on ${path} (tmpfs, "* ]]; then
      mkdir -p -- ${path}
      /sbin/mount_tmpfs -o nosuid,nodev,noexec -s 16m ${path}
      chmod 0751 ${path}
    fi
  '';

  # The same steps at boot and in a switch. At boot nothing is restarted,
  # because the first delivery reports no change.
  deliver = pkgs.callPackage ./apply.nix {
    nix-seal = cfg.package;
    document = cfg.documentFiles.system;
    setup = ''
      ${ramDisk cfg.root}
      nix-seal-activate keygen ${lib.escapeShellArg cfg.identity} > /dev/null || true
    '';
    # Like try-restart: kickstart alone would also start a stopped job.
    restart = ''[[ $(/bin/launchctl print "system/$unit" 2>&1) != *"state = running"* ]] || /bin/launchctl kickstart -k "system/$unit"'';
  };

  # Home Manager users get a RAM disk of their own, so that they can neither fill
  # nor block the one of the system. For the same reason it has its own daemon,
  # and the users do not wait for each other.
  prepareHomes = lib.getExe (
    pkgs.writeShellApplication {
      name = "nix-seal-homes";
      runtimeInputs = [ pkgs.coreutils ];
      text = ''
        ${ramDisk "${cfg.root}-home"}
        ${lib.concatMapStrings (user: ''
          install -d -m 0700 -o ${lib.escapeShellArg user} ${cfg.root}-home/${lib.escapeShellArg user} &
        '') homeUsers}
        wait
      '';
    }
  );
  daemon = command: {
    # `command` waits for the Nix store to be mounted.
    inherit command;
    serviceConfig = {
      RunAtLoad = true;
      ProcessType = "Background";
      StandardErrorPath = "/var/log/nix-seal.log";
    };
  };
in
{
  imports = [
    (import ./options.nix {
      rootGroup = "wheel";
      target =
        if config.networking.hostName == null then null else lib.toLower config.networking.hostName;
      identity = "/var/lib/nix-seal/target.key";
      enrol = _: add: "On that machine, run: ${add} --local";
    })
  ];

  config = lib.mkMerge [
    {
      nixSeal = {
        instance = "system";
        # Not /var, a symbolic link that programs opening with O_NOFOLLOW reject.
        root = "/private/var/run/nix-seal";
      };
    }
    (lib.mkIf (cfg.directory != null) {
      environment.systemPackages = [ cfg.package ];

      # nix-darwin has no pre-switch check; this is its first step.
      system.activationScripts.preActivation.text = lib.mkBefore ''
        ${activate} check ${cfg.documentFiles.system}
      '';
      # After accounts exist, before launchd jobs and Home Manager are updated.
      system.activationScripts.users.text = lib.mkAfter ''
        echo "delivering nix-seal secrets..." >&2
        ${deliver}
      '';

      # The RAM disk is empty after a boot, when nix-darwin runs no activation.
      launchd.daemons = {
        nix-seal = daemon deliver;
        nix-seal-home = lib.mkIf (homeUsers != [ ]) (daemon prepareHomes);
      };
    })
  ];
}
