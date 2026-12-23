# Script that delivers the secrets of one document, then restarts what uses a
# changed file. The new files stay in place when a restart fails.
#
# setup:   shell lines that run before the delivery.
# options: more shell arguments of `nix-seal-activate apply`.
# restart: shell command for the running unit "$unit"; reload is the same.
{
  lib,
  writeShellApplication,
  coreutils,
  nix-seal,
  document,
  setup ? "",
  options ? "",
  restart,
  reload ? restart,
}:
lib.getExe (writeShellApplication {
  name = "nix-seal-apply";
  runtimeInputs = [
    coreutils
    nix-seal
  ];
  text = ''
    umask 077
    ${setup}
    changes=$(nix-seal-activate apply ${lib.escapeShellArg document} ${options})
    status=0
    while read -r action unit; do
      case $action in
        restart) ${restart} || status=1 ;;
        reload) ${reload} || status=1 ;;
      esac
    done <<< "$changes"
    exit "$status"
  '';
})
