{
  config,
  lib,
  pkgs,
  osConfig ? null,
  ...
}:
let
  cfg = config.nixSeal;
  inherit (pkgs.stdenv.hostPlatform) isLinux isDarwin;
  activate = lib.getExe' cfg.package "nix-seal-activate";
  systemctl = lib.getExe' pkgs.systemd "systemctl";

  # Not `osConfig != null`: standalone configurations can pass one too.
  inSystem = config.submoduleSupport.enable;

  # - On Linux, $XDG_RUNTIME_DIR, reached through a link with a fixed path. Never
  #   the directory of the system, which a user could fill or block.
  # - On macOS inside a system configuration that uses nix-seal, its RAM disk for
  #   Home Manager users.
  # - On macOS alone, ~/Library/Caches, because a user cannot mount a RAM disk.
  embedded = isDarwin && inSystem && osConfig.nixSeal.directory or null != null;
  hostName = osConfig.networking.hostName or null;

  setup =
    if isLinux then
      ''
        if [[ ! -d $XDG_RUNTIME_DIR ]]; then
          echo "nix-seal: no user session; secrets are delivered at the next login" >&2
          exit 0
        fi
        mkdir -p -- "$XDG_RUNTIME_DIR/nix-seal"
        mkdir -p -- "$(dirname -- ${root})"
        ln -sfnT -- "$XDG_RUNTIME_DIR/nix-seal" ${root}
      ''
    else if embedded then
      ''
        # At login or in a switch the system may still be creating this directory.
        for _ in {1..60}; do
          [[ ! -d ${root} ]] || break
          sleep 1
        done
      ''
    else
      "mkdir -p -- ${root}";
  root = lib.escapeShellArg cfg.root;

  deliver = pkgs.callPackage ./apply.nix (
    {
      nix-seal = cfg.package;
      document = cfg.documentFiles.current;
      options = lib.optionalString isLinux ''--root "$XDG_RUNTIME_DIR/nix-seal"'';
      setup = ''
        ${lib.optionalString isLinux ''export XDG_RUNTIME_DIR="''${XDG_RUNTIME_DIR:-/run/user/$UID}"''}
        ${setup}
        nix-seal-activate keygen ${lib.escapeShellArg cfg.identity} > /dev/null || true
      '';
    }
    // (
      if isLinux then
        # Without a user manager there is no unit to restart.
        lib.mapAttrs
          (
            _: verb:
            ''[[ ! -S $XDG_RUNTIME_DIR/systemd/private ]] || ${systemctl} --user --no-block ${verb} -- "$unit"''
          )
          {
            restart = "try-restart";
            reload = "try-reload-or-restart";
          }
      else
        {
          restart = ''[[ $(/bin/launchctl print "gui/$UID/$unit" 2>&1) != *"state = running"* ]] || /bin/launchctl kickstart -k "gui/$UID/$unit"'';
        }
    )
  );
in
{
  imports = [
    (import ./options.nix {
      target =
        if
          lib.elem hostName [
            null
            ""
          ]
        then
          null
        else
          lib.toLower "${config.home.username}@${hostName}";
      identity = "${config.home.homeDirectory}/.config/nix-seal/target.key";
      enrol = _: add: "On that machine, as that user, run: ${add} --home";
      host = if inSystem then osConfig.nixSeal.target or hostName else null;
      throws = !inSystem;
    })
  ];

  config = lib.mkMerge [
    {
      nixSeal = {
        instance = "current";
        root =
          if isLinux then
            "${config.xdg.stateHome}/nix-seal"
          else if embedded then
            "${osConfig.nixSeal.root}-home/${config.home.username}"
          else
            "${config.home.homeDirectory}/Library/Caches/nix-seal";
      };
    }
    (lib.mkIf (cfg.directory != null) {
      home.packages = [ cfg.package ];

      warnings = lib.optional (isDarwin && !embedded) (
        "nix-seal: standalone Home Manager on macOS keeps decrypted secrets on disk, in ${cfg.root}. "
        + "Use the nix-darwin module too for a RAM-backed directory."
      );

      home.activation = {
        # Without a key, for example on a reinstalled machine, the rest of the
        # profile still arrives. The delivery then makes a key to enrol.
        nixSealCheck = lib.hm.dag.entryBefore [ "writeBoundary" ] ''
          nixSealKey=1
          if [[ -e ${lib.escapeShellArg cfg.identity} ]]; then
            ${activate} check ${cfg.documentFiles.current}
          elif ${lib.boolToString (cfg.documents.current.secrets != [ ])}; then
            nixSealKey=
            warnEcho ${lib.escapeShellArg "nix-seal: no key yet, so no secrets. This activation makes one. Enrol it: nix-seal target add ${cfg.target} --home --replace"}
          fi
        '';
        # Entries that read a secret go after "nixSeal".
        nixSeal = lib.hm.dag.entryBetween [ "reloadSystemd" "setupLaunchAgents" ] [ "writeBoundary" ] ''
          run ${deliver} || [[ -z $nixSealKey ]]
        '';
      };

      # Login. Ordered before basic.target, so ordinary user services find their
      # secrets without naming this unit.
      systemd.user.services.nix-seal = lib.mkIf isLinux {
        Unit = {
          Description = "Deliver nix-seal secrets";
          DefaultDependencies = false;
          Conflicts = [ "shutdown.target" ];
          Before = [
            "basic.target"
            "shutdown.target"
          ];
          # The activation entry has delivered already.
          X-SwitchMethod = "keep-old";
        };
        Service = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = deliver;
        };
        Install.WantedBy = [ "basic.target" ];
      };
      launchd.agents.nix-seal = lib.mkIf isDarwin {
        enable = true;
        config = {
          ProgramArguments = [ deliver ];
          RunAtLoad = true;
          ProcessType = "Background";
          StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/nix-seal.log";
        };
      };
    })
  ];
}
