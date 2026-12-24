# What the documentation site generates from the source: the module options and the
# text of `nix-seal help`. site/scripts/generate-content.ts turns both into pages.
{ pkgs, package }:
let
  inherit (pkgs) lib;

  evaluated = lib.evalModules {
    modules = [
      ./modules/nixos.nix
      { _module.check = false; }
    ];
    specialArgs = {
      inherit pkgs;
      utils = { };
    };
  };
  reference = pkgs.nixosOptionsDoc {
    options = { inherit (evaluated.options) nixSeal; };
    transformOptions = option: option // { declarations = [ ]; };
  };
in
pkgs.runCommand "nix-seal-docs-data" { nativeBuildInputs = [ package ]; } ''
  mkdir $out
  cp ${reference.optionsJSON}/share/doc/nixos/options.json $out/

  {
    echo '```text'
    nix-seal help
    echo '```'
    nix-seal help | sed -n '/^Commands:/,/^$/s/^  \(.*[^ ]\)  .*/\1/p' | sed 's/  .*//' | while read -r command; do
      echo
      echo "## $command"
      echo
      echo '```text'
      nix-seal help $command
      echo '```'
    done
  } > $out/commands.md
''
