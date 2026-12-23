# Grafana with a password of your own instead of admin/admin.
{ config, ... }:
let
  inherit (config.nixSeal) secrets;
  # Grafana opens the files itself, so they belong to its user.
  forGrafana = {
    generate = true;
    owner = "grafana";
    restartUnits = [ "grafana.service" ];
  };
in
{
  nixSeal.secrets.grafana-admin = forGrafana;
  nixSeal.secrets.grafana-key = forGrafana;

  services.grafana = {
    enable = true;
    settings.security = {
      admin_password = "$__file{${secrets.grafana-admin.path}}";
      secret_key = "$__file{${secrets.grafana-key.path}}";
    };
  };
}
