# The real programs on real systems: accounts made by the activation script
# (`script`) or by userborn (`userborn`), and a key that is mounted by hand
# (`deferred`).
#
# Secrets cannot exist before the machine has a key, so evaluation uses the dummy
# files in ./secrets and the test replaces the document of nix-seal-activate:
# same entries, but files that the CLI wrote inside the machine.
# `only` picks one machine, so that the three tests run side by side.
{ package, only }:
{ lib, ... }:
let
  base =
    { config, pkgs, ... }:
    {
      imports = [ ../modules/nixos.nix ];
      system.switch.enable = true;
      environment.systemPackages = [
        pkgs.git
        pkgs.mkpasswd
      ];

      nixSeal = {
        inherit package;
        directory = ./secrets;
        trustedSigners = [ (lib.importJSON ./secrets/seal.json).admins.laptop.signing ];
        target = "desktop";
        documentFiles = lib.mapAttrs (
          name: _: lib.mkForce "/var/lib/test/${name}.json"
        ) config.nixSeal.documents;
        secrets = {
          token = {
            restartUnits = [
              "consumer.service"
              "stopped.service"
            ];
            reloadUnits = [ "reloader.service" ];
          };
          "mail/smtp" = {
            owner = "mailer";
            group = "mailer";
            mode = "0440";
          };
        };
        templates.env = {
          content = "TOKEN=${config.nixSeal.placeholder.token}\n";
          owner = "mailer";
        };
      };
      users.users.mailer = {
        isSystemUser = true;
        group = "mailer";
      };
      users.groups.mailer = { };

      systemd.services =
        let
          service = {
            requires = [ "nix-seal.service" ];
            after = [ "nix-seal.service" ];
            serviceConfig = {
              ExecStart = "${lib.getExe' pkgs.coreutils "sleep"} infinity";
              LoadCredential = "token:${config.nixSeal.secrets.token.path}";
            };
          };
        in
        {
          consumer = service // {
            wantedBy = [ "nix-seal.service" ];
          };
          reloader = lib.recursiveUpdate service {
            wantedBy = [ "nix-seal.service" ];
            serviceConfig.ExecReload = "${lib.getExe' pkgs.coreutils "cp"} ${config.nixSeal.secrets.token.path} /run/reloaded";
          };
          # Requires the secrets, but does not ask for restarts.
          bystander = service // {
            wantedBy = [ "nix-seal.service" ];
          };
          # Asks for restarts, but is not running.
          stopped = service;
        };
    };
  # Home Manager is not an input, so its script is run by hand.
  homeFor =
    config: pkgs:
    (import ./stubs.nix {
      inherit pkgs;
      inherit (pkgs) systemd;
    }).home
      { osConfig = config; }
      {
        nixSeal = {
          inherit package;
          target = "alice@desktop";
          documentFiles.current = lib.mkForce "/var/lib/test/current.json";
        };
      };
  accounts =
    { config, pkgs, ... }:
    {
      imports = [ base ];
      options.home-manager.users = lib.mkOption { type = lib.types.raw; };
      config = {
        home-manager.users.alice = homeFor config pkgs;
        environment.etc."deliver-home".source =
          config.home-manager.users.alice.systemd.user.services.nix-seal.Service.ExecStart;
        nixSeal.secrets.login.neededForUsers = true;
        users.mutableUsers = false;
        users.users.alice = {
          isNormalUser = true;
          hashedPasswordFile = lib.mkDefault config.nixSeal.secrets.login.path;
        };
        # The next configuration of someone who stops using neededForUsers.
        specialisation.plain.configuration = {
          nixSeal.secrets.login.neededForUsers = lib.mkForce false;
          users.users.alice = {
            hashedPasswordFile = null;
            hashedPassword = "!";
          };
        };
      };
    };
in
{
  name = "nix-seal-${only}";

  nodes = lib.getAttrs [ only ] {
    script = accounts;
    userborn = {
      imports = [ accounts ];
      services.userborn.enable = true;
    };
    deferred = {
      imports = [ base ];
      nixSeal.deferred = true;
      virtualisation.emptyDiskImages = [ 64 ];
      virtualisation.fileSystems."/var/lib/nix-seal" = {
        device = "/dev/vdb";
        fsType = "ext4";
        options = [ "noauto" ];
      };
    };
  };

  testScript =
    { nodes, ... }:
    ''
      import json

      documents = json.loads(${
        builtins.toJSON (
          builtins.toJSON (
            lib.mapAttrs (
              _: node: node.nixSeal.documents // node.home-manager.users.alice.nixSeal.documents or { }
            ) nodes
          )
        )
      })
      repo = "/root/repo"
      system = "/run/nix-seal/system"
      switch = "/run/current-system/bin/switch-to-configuration"


      def seal(machine, command):
          return machine.succeed(f"cd {repo} && {command}")


      def enrol(machine, public_key):
          machine.succeed(f"mkdir -p {repo} && git init --quiet {repo}")
          seal(machine, "nix-seal init me --name laptop")
          seal(machine, f"nix-seal target add desktop --pem {public_key}")
          seal(machine, "printf %s first | nix-seal set token --to desktop")
          seal(machine, "printf %s smtp-value | nix-seal set mail/smtp --to desktop")
          seal(machine, "mkpasswd -m yescrypt pass-one | tr -d '\\n' | nix-seal set login --to desktop")
          seal(machine, "nix-seal check")
          assert seal(machine, "nix-seal show token") == "first"


      def write_documents(machine):
          """What evaluation would produce for the files in the repository."""
          admin = json.loads(machine.succeed(f"cat {repo}/secrets/me/seal.json"))["admins"]["laptop"]
          for name, document in documents[machine.name].items():
              document = dict(
                  document,
                  manifest=f"{repo}/secrets/me/seal.json",
                  signature=f"{repo}/secrets/me/seal.json.sig",
                  signers=[f"{repo}/secrets/me/keys/laptop.pem"],
                  trustedSigners=[admin["signing"]],
                  secrets=[
                      dict(entry, file=f"{repo}/secrets/me/files/{entry['name']}.cms")
                      for entry in document["secrets"]
                  ],
              )
              machine.succeed(
                  f"mkdir -p /var/lib/test && cat > /var/lib/test/{name}.json <<'EOF'\n{json.dumps(document)}\nEOF"
              )


      def invocation(machine, unit):
          return machine.succeed(f"systemctl show -P InvocationID {unit}").strip()


      def token(machine):
          return machine.succeed(f"cat {system}/secrets/token")


      def credential(machine, unit):
          return machine.succeed(f"cat /run/credentials/{unit}.service/token")


      def empty_users(machine):
          path = "/var/lib/test/users.json"
          document = json.loads(machine.succeed(f"cat {path}"))
          document["secrets"] = []
          machine.succeed("test -e /run/nix-seal/users/secrets/login")
          machine.succeed(f"cat > {path} <<'EOF'\n{json.dumps(document)}\nEOF")
          machine.succeed("/run/current-system/specialisation/plain/bin/switch-to-configuration test")
          assert machine.succeed("find /run/nix-seal/ -name login") == ""
          assert token(machine) == "second"


      def failed_units(machine):
          return machine.succeed("systemctl list-units --failed --plain --no-legend").split()
    ''
    + lib.optionalString (only != "deferred") ''
      for machine in [${only}]:
          with subtest(f"{machine.name}: a boot without secrets makes a key and shows the failure"):
              machine.start()
              machine.wait_for_unit("multi-user.target")
              assert "nix-seal.service" in failed_units(machine)
              machine.fail("systemctl is-active bystander.service")
              assert machine.succeed("stat -c '%a %U' /var/lib/nix-seal/target.key") == "400 root\n"

          with subtest(f"{machine.name}: the first switch delivers"):
              enrol(machine, "/var/lib/nix-seal/target.key.pub")
              write_documents(machine)
              machine.succeed(f"{switch} test")
              assert failed_units(machine) == []
              assert token(machine) == "first"

          with subtest(f"{machine.name}: a reboot delivers before services and logins"):
              machine.shutdown()
              machine.start()
              machine.wait_for_unit("multi-user.target")
              machine.wait_for_unit("consumer.service")
              assert failed_units(machine) == []
              assert credential(machine, "consumer") == "first"
              machine.succeed("test -z \"$(journalctl -b -q -u nix-seal-update.service)\"")
              machine.wait_until_tty_matches("1", "login: ")
              machine.send_chars("alice\n")
              machine.wait_until_tty_matches("1", "Password: ")
              machine.send_chars("pass-one\n")
              machine.wait_until_succeeds("pgrep -u alice bash")

          with subtest(f"{machine.name}: files have the declared owner, mode and content"):
              stat = f"stat -L -c '%a %U %G' {system}"
              assert machine.succeed(f"{stat}/secrets/token") == "400 root root\n"
              assert machine.succeed(f"{stat}/secrets/mail/smtp") == "440 mailer mailer\n"
              assert machine.succeed(f"{stat}/templates/env") == "400 mailer root\n"
              assert machine.succeed(f"cat {system}/templates/env") == "TOKEN=first\n"
              machine.succeed(f"su -s /bin/sh mailer -c 'cat {system}/secrets/mail/smtp'")
              machine.fail(f"su alice -c 'cat {system}/secrets/token'")
              options = machine.succeed("findmnt -n -o FSTYPE,OPTIONS /run/nix-seal")
              for option in ["tmpfs", "nosuid", "nodev", "noexec", "noswap", "mode=751"]:
                  assert option in options, options

          with subtest(f"{machine.name}: a Home Manager user has a key and files of its own"):
              # The login on tty1 above still runs, and with it the user's RAM disk.
              deliver = "su alice -c /etc/deliver-home"
              machine.fail(deliver)
              seal(machine, "nix-seal target add alice@desktop --pem /home/alice/.config/nix-seal/target.key.pub")
              seal(machine, "nix-seal grant token --to alice@desktop")
              write_documents(machine)
              # The user reads the public files itself; in reality they are in the store.
              machine.succeed(f"mkdir -p /srv && cp -r {repo}/secrets/me /srv/home && chmod -R a+rX /srv/home")
              machine.succeed(f"sed -i s,{repo}/secrets/me,/srv/home,g /var/lib/test/current.json")
              machine.succeed(deliver)
              home = "/home/alice/.local/state/nix-seal"
              assert machine.succeed(f"readlink {home}") == "/run/user/1000/nix-seal\n"
              assert machine.succeed(f"stat -L -c '%a %U' {home}") == "700 alice\n"
              assert machine.succeed(f"stat -c '%a %U' {home}/current/secrets/token") == "400 alice\n"
              machine.succeed(f"{switch} test")

          consumer, bystander = invocation(machine, "consumer"), invocation(machine, "bystander")

          with subtest(f"{machine.name}: a switch without a change restarts nothing"):
              machine.succeed(f"{switch} test")
              assert invocation(machine, "consumer") == consumer

          with subtest(f"{machine.name}: a damaged public key stops no delivery and no key is logged"):
              public_key = "/var/lib/nix-seal/target.key.pub"
              machine.succeed(f"rm {public_key} && echo damaged > {public_key} && {switch} test")
              machine.succeed("journalctl -u nix-seal-prepare.service | grep 'target.key.pub'")
              machine.fail("journalctl -u nix-seal-prepare.service | grep 'PUBLIC KEY'")
              machine.succeed(f"rm {public_key}")

          with subtest(f"{machine.name}: dry activation changes nothing"):
              seal(machine, "printf %s second | nix-seal set token --to desktop")
              seal(machine, "mkpasswd -m yescrypt pass-two | tr -d '\\n' | nix-seal set login --to desktop")
              shadow = machine.succeed("getent shadow alice")
              machine.succeed(f"{switch} dry-activate")
              assert token(machine) == "first"
              assert machine.succeed("getent shadow alice") == shadow
              assert invocation(machine, "consumer") == consumer

          with subtest(f"{machine.name}: a changed secret restarts or reloads only its running users"):
              reloader = invocation(machine, "reloader")
              machine.fail("test -e /run/reloaded")
              machine.succeed(f"{switch} test")
              assert token(machine) == "second"
              assert machine.succeed(f"cat {system}/templates/env") == "TOKEN=second\n"
              machine.wait_until_succeeds("test \"$(cat /run/credentials/consumer.service/token)\" = second")
              assert invocation(machine, "consumer") != consumer
              assert invocation(machine, "bystander") == bystander
              machine.fail("systemctl is-active stopped.service")
              machine.wait_until_succeeds("test \"$(cat /run/reloaded)\" = second")
              assert invocation(machine, "reloader") == reloader

          with subtest(f"{machine.name}: a failed update keeps the old files and services"):
              consumer = invocation(machine, "consumer")
              seal(machine, "git add secrets && git -c user.name=t -c user.email=t@example.org commit -qm good")
              seal(machine, "printf %s third | nix-seal set token --to desktop")
              seal(machine, "echo damaged > secrets/me/files/mail/smtp.cms")
              machine.fail(f"{switch} test")
              assert "nix-seal-update.service" not in failed_units(machine)
              machine.fail(f"NIXOS_NO_CHECK=1 {switch} test")
              assert "nix-seal-update.service" in failed_units(machine)
              machine.succeed("systemctl is-active nix-seal.service")
              assert token(machine) == "second"
              assert invocation(machine, "consumer") == consumer
              seal(machine, "git checkout HEAD -- secrets")
              machine.succeed(f"{switch} test")
              assert failed_units(machine) == []
    ''
    + lib.optionalString (only == "userborn") ''
      with subtest("userborn: without neededForUsers, a switch removes the files"):
          empty_users(userborn)
    ''
    + lib.optionalString (only == "script") ''
      # The document of `userborn` keeps its path here, so its unit would not notice
      # a new password. With evaluated documents it does: see modules.nix.
      with subtest("script: a changed password hash reaches the account"):
          script.shutdown()
          script.start()
          script.wait_for_unit("multi-user.target")
          hash = script.succeed("cat /run/nix-seal/users/secrets/login")
          assert hash in script.succeed("getent shadow alice")

      with subtest("script: without neededForUsers, a switch removes the files"):
          empty_users(script)
    ''
    + lib.optionalString (only == "deferred") ''
      with subtest("deferred: boot and switch succeed while the key is locked"):
          deferred.start()
          deferred.wait_for_unit("multi-user.target")
          deferred.succeed(f"{switch} test")
          assert failed_units(deferred) == []
          deferred.fail(f"test -e {system}")
          deferred.fail("test -e /var/lib/nix-seal/target.key")

      with subtest("deferred: secrets and their services follow the mount"):
          deferred.succeed("mkfs.ext4 -q /dev/vdb && mkdir -p /mnt && mount /dev/vdb /mnt")
          deferred.succeed("nix-seal-activate keygen /mnt/target.key")
          enrol(deferred, "/mnt/target.key.pub")
          write_documents(deferred)
          deferred.succeed("umount /mnt")
          deferred.succeed(f"{switch} test")
          deferred.succeed("systemctl start /var/lib/nix-seal")
          deferred.wait_for_unit("consumer.service")
          assert credential(deferred, "consumer") == "first"

      with subtest("deferred: a later switch updates"):
          seal(deferred, "printf %s second | nix-seal set token --to desktop")
          deferred.succeed(f"{switch} test")
          deferred.wait_until_succeeds("test \"$(cat /run/credentials/consumer.service/token)\" = second")
          assert failed_units(deferred) == []
    '';
}
