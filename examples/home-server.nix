# Paperless, with an HTTPS certificate from Let's Encrypt and a nightly backup.
{ config, ... }:
let
  inherit (config.nixSeal) secrets;
in
{
  nixSeal.secrets = {
    cloudflare-token.description = "Cloudflare: My Profile, API Tokens, Edit zone DNS";
    paperless-admin.generate = true;
    backup-password.generate = true;
  };

  services = {
    paperless = {
      enable = true;
      domain = "docs.example.com";
      passwordFile = secrets.paperless-admin.path; # log in as "admin"
    };

    restic.backups.documents = {
      initialize = true;
      repository = "/mnt/backup/documents";
      passwordFile = secrets.backup-password.path;
      paths = [ "/var/lib/paperless" ];
    };

    nginx = {
      enable = true;
      recommendedProxySettings = true;
      virtualHosts."docs.example.com" = {
        enableACME = true;
        acmeRoot = null; # use DNS, as set below
        forceSSL = true;
        locations."/" = {
          proxyPass = "http://127.0.0.1:28981";
          proxyWebsockets = true;
        };
      };
    };
  };

  # Cloudflare proves that the domain is yours, so the Internet needs no access to this server.
  security.acme = {
    acceptTerms = true;
    defaults = {
      email = "alice@example.com";
      dnsProvider = "cloudflare";
      credentialFiles.CLOUDFLARE_DNS_API_TOKEN_FILE = secrets.cloudflare-token.path;
    };
  };
  networking.firewall.allowedTCPPorts = [ 443 ];
}
