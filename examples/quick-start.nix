# A machine that joins your Tailscale network by itself, and backs up your files every night.
{ config, ... }:
let
  inherit (config.nixSeal) secrets;
in
{
  nixSeal.secrets = {
    # nix-seal asks for this one, and shows the description as a reminder.
    tailscale-key.description = "Tailscale: Settings, Keys, Generate auth key";
    # Nobody has to think of this one. nix-seal makes it up.
    backup-password.generate = true;
  };

  services.tailscale = {
    enable = true;
    authKeyFile = secrets.tailscale-key.path;
  };

  services.restic.backups.home = {
    initialize = true;
    repository = "/mnt/backup/home"; # an external disk, for example
    passwordFile = secrets.backup-password.path;
    paths = [ "/home" ];
  };
}
