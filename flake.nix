{
  description = "Post-quantum secrets for NixOS, nix-darwin and Home Manager";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      each = f: lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      packages = each (
        system: pkgs: {
          default = pkgs.callPackage ./nix/package.nix { };
          nix-seal = self.packages.${system}.default;
          docs-data = import ./nix/docs-data.nix {
            inherit pkgs;
            package = self.packages.${system}.default;
          };
        }
      );

      nixosModules.default = ./nix/modules/nixos.nix;
      darwinModules.default = ./nix/modules/darwin.nix;
      homeModules.default = ./nix/modules/home-manager.nix;

      checks = each (
        system: pkgs:
        import ./nix/tests {
          inherit pkgs;
          package = self.packages.${system}.default;
        }
        // {
          inherit (self.packages.${system}) docs-data;
        }
      );

      formatter = each (_: pkgs: pkgs.nixfmt-tree);

      devShells = each (
        system: pkgs: {
          default = pkgs.mkShell {
            # See nix/package.nix. The fuzz targets link libstdc++.
            AWS_LC_SYS_USE_SYSTEM = 0;
            LD_LIBRARY_PATH = lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ];
            inputsFrom = [ self.packages.${system}.default ];
            packages = [
              pkgs.actionlint
              pkgs.cargo-deny
              pkgs.cargo-fuzz
              pkgs.cargo-mutants
              pkgs.cargo-nextest
              pkgs.clippy
              pkgs.deadnix
              pkgs.editorconfig-checker
              pkgs.gitleaks
              pkgs.nixfmt
              pkgs.openssl_4_1
              pkgs.pinact
              pkgs.prek
              pkgs.rustfmt
              pkgs.statix
              pkgs.typos
              pkgs.zizmor
            ];
          };
        }
      );
    };
}
