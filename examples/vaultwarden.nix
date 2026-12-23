# Vaultwarden, a password manager that sends its invitations by email.
{ config, ... }:
{
  nixSeal.secrets = {
    vaultwarden-admin.generate = true; # opens https://vault.example.com/admin
    smtp-password.description = "Fastmail: Settings, Privacy & Security, App passwords";
  };

  # Vaultwarden reads its passwords from one file of NAME=value lines.
  nixSeal.templates."vaultwarden.env" = {
    content = ''
      ADMIN_TOKEN=${config.nixSeal.placeholder.vaultwarden-admin}
      SMTP_PASSWORD=${config.nixSeal.placeholder.smtp-password}
    '';
    restartUnits = [ "vaultwarden.service" ]; # when a value changes
  };

  services.vaultwarden = {
    enable = true;
    environmentFile = config.nixSeal.templates."vaultwarden.env".path;
    domain = "vault.example.com";
    configureNginx = true;
    config = {
      SIGNUPS_ALLOWED = false;
      SMTP_HOST = "smtp.fastmail.com";
      SMTP_FROM = "alice@example.com";
      SMTP_USERNAME = "alice@example.com";
    };
  };

  # HTTPS, with a certificate from Let's Encrypt.
  services.nginx.virtualHosts."vault.example.com".enableACME = true;
  security.acme = {
    acceptTerms = true;
    defaults.email = "alice@example.com";
  };
  networking.firewall.allowedTCPPorts = [
    80
    443
  ];
}
