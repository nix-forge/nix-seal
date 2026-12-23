# Both programs. "Using secrets" in the documentation shows how to cross-build them.
{
  lib,
  rustPlatform,
  gitMinimal,
  stdenv,
  util-linux,
}:
rustPlatform.buildRustPackage {
  pname = "nix-seal";
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../.cargo
      ../.config
      ../Cargo.lock
      ../Cargo.toml
      ../clippy.toml
      ../crates
      ../deny.toml
      ../rustfmt.toml
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;
  # nixpkgs' cargo hook asks aws-lc-sys for a system library. Use the source that
  # Cargo.lock pins and that aws-lc-rs was tested with.
  preBuild = "export AWS_LC_SYS_USE_SYSTEM=0";
  nativeCheckInputs = [ gitMinimal ] ++ lib.optional stdenv.hostPlatform.isLinux util-linux;
  useNextest = true;
  cargoTestFlags = [ "--workspace" ];
  meta = {
    description = "Post-quantum secrets for NixOS, nix-darwin and Home Manager";
    license = [
      lib.licenses.asl20
      lib.licenses.mit
    ];
    mainProgram = "nix-seal";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
