# Evaluates each module against small stand-ins for the option sets of NixOS,
# nix-darwin and Home Manager.
{
  pkgs,
  systemd ? pkgs.emptyDirectory,
}:
let
  inherit (pkgs) lib;
  trusted = (lib.importJSON ./secrets/seal.json).admins.laptop.signing;

  # Real packages of the building system, whatever platform a module believes in,
  # so that ShellCheck runs on the scripts of all three.
  pkgsFor =
    isDarwin:
    pkgs
    // {
      inherit systemd;
      stdenv = pkgs.stdenv // {
        hostPlatform = pkgs.stdenv.hostPlatform // {
          inherit isDarwin;
          isLinux = !isDarwin;
        };
      };
    };
  evaluate =
    {
      isDarwin ? false,
      specialArgs ? { },
    }:
    modules: settings:
    (lib.evalModules {
      specialArgs = {
        pkgs = pkgsFor isDarwin;
      }
      // specialArgs;
      modules = modules ++ [
        {
          options =
            let
              inherit (lib) types;
              stub =
                type: default: _:
                lib.mkOption { inherit type default; };
              flat = types.lazyAttrsOf types.anything;
            in
            lib.genAttrs [
              "boot"
              "environment"
              "fileSystems"
              "home"
              "networking"
              "submoduleSupport"
              "users"
              "xdg"
            ] (stub flat { })
            // lib.genAttrs [ "launchd" "services" "system" "systemd" ] (
              stub (types.lazyAttrsOf (types.attrsOf types.anything)) { }
            )
            # Whole configurations, which must not be merged or forced.
            // {
              home-manager = stub (types.lazyAttrsOf types.raw) { } null;
            }
            // lib.genAttrs [ "assertions" "warnings" ] (stub (types.listOf types.raw) [ ]);
          config = {
            nixSeal = lib.mkMerge [
              {
                directory = lib.mkDefault ./secrets;
                trustedSigners = lib.mkDefault [ trusted ];
                package = lib.mkDefault pkgs.emptyDirectory;
              }
              (settings.nixSeal or { })
            ];
          };
        }
        (removeAttrs settings [ "nixSeal" ])
      ];
    }).config;

  nixos =
    evaluate
      {
        specialArgs.utils = import (pkgs.path + "/nixos/lib/utils.nix") {
          inherit lib pkgs;
          config = { };
        };
      }
      [
        ../modules/nixos.nix
        {
          boot.kernelPackages.kernelAtLeast = lib.mkDefault (lib.versionAtLeast "6.12");
          networking.hostName = lib.mkDefault "desktop";
          users.users = { };
          services.userborn.enable = lib.mkDefault false;
          systemd.sysusers.enable = lib.mkDefault false;
          systemd.package = pkgs.emptyDirectory;
        }
      ];
  darwin = evaluate { isDarwin = true; } [
    ../modules/darwin.nix
    { networking.hostName = lib.mkDefault "Desktop"; }
  ];
  home =
    {
      isDarwin ? false,
      osConfig ? null,
      inSystem ? osConfig != null,
    }:
    evaluate
      {
        inherit isDarwin;
        specialArgs = {
          inherit osConfig;
          lib = lib // {
            hm.dag = {
              entryBefore = before: data: { inherit before data; };
              entryBetween = before: after: data: { inherit before after data; };
            };
          };
        };
      }
      [
        ../modules/home-manager.nix
        {
          home.username = "alice";
          home.homeDirectory = "/home/alice";
          xdg.stateHome = "/home/alice/.local/state";
          submoduleSupport.enable = inSystem;
        }
      ];
in
{
  inherit
    darwin
    home
    nixos
    ;
}
