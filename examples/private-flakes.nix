# Private GitHub repositories as flake inputs, without a token in nix.conf.
{ config, ... }:
{
  nixSeal.secrets.github-token.description = "GitHub: Settings, Developer settings, Fine-grained tokens";

  nixSeal.templates."nix-tokens.conf" = {
    content = "access-tokens = github.com=${config.nixSeal.placeholder.github-token}";
    owner = "alice"; # Nix reads it as the user who runs it
  };
  nix.extraOptions = "!include ${config.nixSeal.templates."nix-tokens.conf".path}";
}
