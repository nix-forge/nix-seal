# The documentation website: docs/, and two pages made from the options and `nix-seal help`.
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
pkgs.runCommand "nix-seal-site"
  {
    nativeBuildInputs = [
      pkgs.lychee
      pkgs.mdbook
      package
    ];
    # lychee does not start without certificates, although it stays offline here.
    SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../docs
        (lib.fileset.fileFilter (file: file.hasExt "md") ../.)
        ../LICENSE-APACHE
        ../LICENSE-MIT
      ];
    };
  }
  ''
    cp -r $src source && chmod -R u+w source && cd source

    # Links between files of the repository, as GitHub shows them.
    lychee --offline --include-fragments --no-progress README.md CONTRIBUTING.md SECURITY.md CHANGELOG.md docs \
      --exclude-path docs/SUMMARY.md

    {
      echo "# Options"
      echo
      echo "NixOS, nix-darwin and Home Manager have the same options, with these exceptions:"
      echo '`neededForUsers` and `deferred` exist only on NixOS, and `owner` and `group` not in Home Manager.'
      echo
      cat ${reference.optionsCommonMark}
    } > docs/options.md

    {
      echo "# Commands"
      echo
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
    } > docs/commands.md

    mdbook build docs --dest-dir $out
    rm -f $out/book.toml
    # 404.html is written for the address of the published site.
    cd $out && lychee --offline --no-progress --root-dir $out --exclude-path 404.html .
  ''
