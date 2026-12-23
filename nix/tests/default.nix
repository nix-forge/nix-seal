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

  modules = import ./modules.nix { inherit pkgs; };
}
# Not on ARM, where hosted CI machines have no KVM.
// lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") (
  lib.mapAttrs (_: only: pkgs.testers.runNixOSTest (import ./vm.nix { inherit package only; })) {
    vm-script = "script";
    vm-userborn = "userborn";
    vm-deferred = "deferred";
  }
)
