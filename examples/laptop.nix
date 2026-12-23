# A laptop that joins your Wi-Fi and accepts your password from the first boot.
{ config, ... }:
{
  nixSeal.secrets = {
    wifi-password.description = "On the back of the router";
    alice-login = {
      description = "Run mkpasswd and paste the line that it prints";
      neededForUsers = true; # deliver it before accounts are created
    };
  };

  users.users.alice = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
    hashedPasswordFile = config.nixSeal.secrets.alice-login.path;
  };

  nixSeal.templates."wifi.env".content = "WIFI_PASSWORD=${config.nixSeal.placeholder.wifi-password}";
  networking.networkmanager = {
    enable = true;
    ensureProfiles = {
      environmentFiles = [ config.nixSeal.templates."wifi.env".path ];
      profiles.home = {
        connection = {
          id = "Home";
          type = "wifi";
        };
        wifi.ssid = "Home";
        wifi-security = {
          key-mgmt = "wpa-psk";
          psk = "$WIFI_PASSWORD";
        };
      };
    };
  };
}
