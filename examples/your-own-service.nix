# A Discord bot of your own, as an example for any program that you wrote.
{ config, pkgs, ... }:
let
  bot =
    pkgs.writers.writePython3Bin "discord-bot" { libraries = [ pkgs.python3Packages.discordpy ]; }
      ''
        import os
        from pathlib import Path

        import discord

        token = Path(os.environ["CREDENTIALS_DIRECTORY"], "token").read_text()
        discord.Client(intents=discord.Intents.default()).run(token)
      '';
in
{
  nixSeal.secrets.discord-token = {
    description = "Discord: Developer Portal, your application, Bot, Reset Token";
    restartUnits = [ "discord-bot.service" ];
  };

  systemd.services.discord-bot = {
    wantedBy = [ "multi-user.target" ];
    wants = [ "network-online.target" ];
    after = [ "network-online.target" ];
    serviceConfig = {
      ExecStart = "${bot}/bin/discord-bot";
      DynamicUser = true;
      # systemd hands the bot a private copy of the file.
      LoadCredential = "token:${config.nixSeal.secrets.discord-token.path}";
    };
  };
}
