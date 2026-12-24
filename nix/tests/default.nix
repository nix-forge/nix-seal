# The checks of the flake.
{ pkgs, package }:
let
  inherit (pkgs) lib;

  # Same source, vendored crates and toolchain as the package; only the command differs.
  cargo =
    name: tools: command:
    package.overrideAttrs (old: {
      pname = "nix-seal-${name}";
      nativeBuildInputs = old.nativeBuildInputs ++ tools;
      buildPhase = "${old.preBuild}\n${command}";
      doCheck = false;
      installPhase = "touch $out";
      dontFixup = true;
    });

  wycheproof = pkgs.fetchFromGitHub {
    owner = "C2SP";
    repo = "wycheproof";
    rev = "cb2308fa39a7451e03405ef4796d62dc9924d82d";
    hash = "sha256-7YxURwKRpytkjcmRbFTT2Fxn9gwSb2BaLC3xtTlMXa0=";
  };
in
{
  inherit package;

  fmt = cargo "fmt" [ pkgs.rustfmt ] "cargo fmt --all --check";

  clippy = cargo "clippy" [ pkgs.clippy ] ''
    set -o pipefail
    cargo clippy --offline --workspace --all-targets --all-features --locked 2>&1 | tee clippy.log
    # Clippy only warns about a misspelt ban, and still exits 0.
    if grep "does not refer to" clippy.log; then exit 1; fi
  '';

  docs = cargo "docs" [ ] ''
    cargo doc --offline --workspace --no-deps --document-private-items --locked
    cargo test --offline --workspace --doc --locked
  '';

  deny = cargo "deny" [ pkgs.cargo-deny ] "cargo deny --offline --locked check bans licenses sources";

  # Published test vectors, and OpenSSL reading and writing our files.
  vectors = cargo "vectors" [ pkgs.cargo-nextest ] ''
    export SEAL_WYCHEPROOF=${wycheproof}/testvectors_v1
    export SEAL_OPENSSL=${lib.getExe' pkgs.openssl_4_1 "openssl"}
    cargo nextest run --offline --workspace --locked --run-ignored only
  '';

  nix-lint =
    pkgs.runCommand "nix-seal-nix-lint"
      {
        nativeBuildInputs = [
          pkgs.deadnix
          pkgs.nixfmt
          pkgs.statix
        ];
        src = lib.fileset.toSource {
          root = ../..;
          fileset = lib.fileset.fileFilter (file: file.hasExt "nix") ../..;
        };
      }
      ''
        find $src -name '*.nix' -exec nixfmt --check {} +
        statix check $src
        deadnix --fail $src
        touch $out
      '';

  # What each shell offers for Tab, compared with the help. ShellCheck reads no Fish or Zsh.
  completions =
    pkgs.runCommand "nix-seal-completions"
      {
        nativeBuildInputs = [
          package
          pkgs.bashInteractive
          pkgs.fish
          pkgs.shellcheck
          pkgs.zsh
        ];
      }
      ''
        shellcheck --shell=bash ${../../completions/nix-seal.bash}
        shellcheck --shell=bash --severity=warning ${./completions.sh}
        fish --no-execute ${../../completions/nix-seal.fish}
        zsh -n ${../../completions/nix-seal.zsh}
        # Where the shells look for them.
        test -s ${package}/share/bash-completion/completions/nix-seal.bash
        test -s ${package}/share/fish/vendor_completions.d/nix-seal.fish
        test -s ${package}/share/zsh/site-functions/_nix-seal
        bash ${./completions.sh} ${../../completions} ${./secrets}
        touch $out
      '';

  modules = import ./modules.nix { inherit pkgs; };

  # The documentation shows these files, so they must fit the NixOS of today. home.nix is not
  # here, because Home Manager is not an input of this flake.
  examples =
    let
      system =
        file:
        (pkgs.nixos {
          imports = [
            ../modules/nixos.nix
            (../../examples + "/${file}")
          ];
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          system.stateVersion = lib.trivial.release;
          users.users.alice.isNormalUser = true;
        }).config;
      evaluate =
        file: _:
        let
          config = system file;
        in
        lib.throwIf (config.warnings != [ ]) "${file}: ${toString config.warnings}"
          # Without its context, or the check would build the whole system.
          (builtins.unsafeDiscardStringContext config.system.build.toplevel.drvPath);
    in
    pkgs.writeText "nix-seal-examples" (
      lib.concatLines (
        lib.mapAttrsToList evaluate (
          lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
            removeAttrs (builtins.readDir ../../examples) [ "home.nix" ]
          )
        )
      )
    );

  # Links between files of the repository, as GitHub shows them. The build of the
  # documentation site checks its own pages.
  links =
    pkgs.runCommand "nix-seal-links"
      {
        nativeBuildInputs = [ pkgs.lychee ];
        # lychee does not start without certificates, although it stays offline here.
        SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
        src = lib.fileset.toSource {
          root = ../..;
          fileset = lib.fileset.unions [
            (lib.fileset.fileFilter (file: file.hasExt "md" || file.hasExt "svg" || file.hasExt "gif") ../..)
            ../../LICENSE-APACHE
            ../../LICENSE-MIT
            ../../examples
          ];
        };
      }
      ''
        cd $src
        lychee --offline --include-fragments --no-progress \
          README.md CONTRIBUTING.md SECURITY.md CHANGELOG.md docs
        touch $out
      '';
}
# Not on ARM, where hosted CI machines have no KVM.
// lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") (
  lib.mapAttrs (_: only: pkgs.testers.runNixOSTest (import ./vm.nix { inherit package only; })) {
    vm-script = "script";
    vm-userborn = "userborn";
    vm-deferred = "deferred";
  }
)
