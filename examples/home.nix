# Home Manager: mail in the terminal, and an SSH key that follows you to every computer.
{ config, ... }:
let
  inherit (config.nixSeal) secrets;
in
{
  nixSeal.secrets = {
    mail-password.description = "Fastmail: Settings, Privacy & Security, App passwords";
    # nix-seal set github-ssh-key --to alice@laptop < ~/.ssh/id_ed25519
    github-ssh-key.description = "The private half of your SSH key";
  };

  accounts.email.accounts.personal = {
    primary = true;
    realName = "Alice";
    address = "alice@example.com";
    userName = "alice@example.com";
    imap.host = "imap.fastmail.com";
    smtp.host = "smtp.fastmail.com";
    passwordCommand = "cat ${secrets.mail-password.path}";
    aerc.enable = true;
  };
  programs.aerc = {
    enable = true;
    extraConfig.general.unsafe-accounts-conf = true; # the file has no password in it
  };

  programs.ssh = {
    enable = true;
    enableDefaultConfig = false;
    settings."github.com".IdentityFile = secrets.github-ssh-key.path;
  };
}
