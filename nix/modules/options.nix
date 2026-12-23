# Options, checks and documents shared by the three platforms. The platform file
# only decides when and as whom `nix-seal-activate` runs on the documents.
#
# rootGroup: default group of files, or null where files keep the running user.
# users:     whether a `users` instance can run before accounts exist.
# target:    default of nixSeal.target, or null if the platform knows no name.
# identity:  default of nixSeal.identity.
# enrol:     how to run `nix-seal target add NAME` for a key at that default place,
#            given NAME and this command. Text after a command would be copied too.
# host:      name of the system configuration that contains this one, or null.
# throws:    whether to report problems not as assertions, but when the documents
#            are used. Standalone Home Manager shows nothing of a configuration
#            with a failed assertion, so `nix-seal fill` could not read it.
{
  rootGroup ? null,
  users ? false,
  target,
  identity,
  enrol,
  host ? null,
  throws ? false,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.nixSeal;
  enabled = cfg.directory != null;

  # Whoever can write to the directory must not make evaluation copy another
  # file of this computer into the store. So names from seal.json are checked
  # before they become paths, and nothing is read through a symbolic link.
  segment = "[a-z0-9]([a-z0-9._-]*[a-z0-9_-])?";
  isName = pattern: name: builtins.match pattern name != null;
  isSecret = isName "${segment}(/${segment})*";
  typeOf =
    file:
    let
      parent = dirOf file;
    in
    if file == "." then
      if builtins.pathExists cfg.directory then "directory" else null
    else if typeOf parent == "directory" then
      (builtins.readDir (cfg.directory + "/${parent}")).${baseNameOf file} or null
    else if typeOf parent == null then
      null
    else
      "unknown";
  # One file at a time, so that nothing else in the directory enters the closure.
  storeFile =
    file:
    if typeOf file == "regular" then
      builtins.path {
        path = cfg.directory + "/${file}";
        name = lib.strings.sanitizeDerivationName "nix-seal-${file}";
      }
    else
      throw "nix-seal: ${inRepository file} is not a regular file";

  nothing = {
    admins = { };
    targets = { };
    secrets = { };
  };
  unchecked =
    if enabled && typeOf "seal.json" == "regular" then
      builtins.fromJSON (builtins.readFile (cfg.directory + "/seal.json"))
    else
      nothing;
  badNames =
    lib.filter (name: !isName segment name) (lib.attrNames unchecked.admins)
    ++ lib.filter (name: !isName "${segment}(@${segment})?" name) (lib.attrNames unchecked.targets)
    ++ lib.filter (name: !isSecret name) (lib.attrNames unchecked.secrets);
  manifest = if badNames == [ ] then unchecked else nothing;
  granted = lib.filterAttrs (_: secret: lib.elem cfg.target secret.targets) manifest.secrets;
  signers = lib.filterAttrs (_: admin: lib.elem admin.signing cfg.trustedSigners) manifest.admins;

  instanceOf = entry: if entry.neededForUsers or false then "users" else cfg.instance;
  placeholderFor = name: "{{nix-seal:${name}}}";
  # Text between each opening marker and the next closing one.
  placeholdersIn =
    content:
    map (rest: lib.head (lib.splitString "}}" rest)) (lib.tail (lib.splitString "{{nix-seal:" content));

  quote = lib.escapeShellArg;
  # The directory as seen from the flake that contains it, if there is one.
  inFlake = builtins.match "${builtins.storeDir}/[^/]+/(.+)" (toString cfg.directory);
  shown = if inFlake == null then toString cfg.directory else lib.head inFlake;
  inRepository = file: quote "${shown}/${file}";
  # The command looks for the user's own directory in `secrets` by itself.
  seal =
    "nix-seal"
    + lib.optionalString (builtins.match "secrets/[^/]+" shown == null) " --dir ${quote shown}";
  enrolment =
    let
      add = "${seal} target add ${quote cfg.target}";
      pem = quote "${cfg.target}.pem";
      user = if rootGroup == null then "that user" else "root";
      mounted = lib.optionalString (cfg.deferred or false) " and with the key's volume mounted";
    in
    if cfg.identity == identity && mounted == "" then
      enrol cfg.target add
    else
      "On that machine, as ${user}${mounted}, run: nix-seal keygen --path ${quote cfg.identity} > ${pem}\nThen, with that file: ${add} --pem ${pem}";

  # Why a file cannot be used, or null.
  fileProblem =
    file:
    let
      type = typeOf file;
      path = inRepository file;
    in
    if type == null then
      "${path} is missing or not known to Git. Run: git add ${path}"
    else if type != "regular" then
      "${path} is not a regular file in a regular directory. nix-seal never writes that, so find out who did: git log -- ${quote shown}"
    else
      null;
  # Why a secret that this configuration needs cannot be delivered, or null.
  problem =
    name:
    let
      file = "files/${name}.cms";
    in
    if !manifest.secrets ? ${name} then
      "secret '${name}' does not exist. Run: ${seal} set ${quote name} --to ${quote cfg.target}"
    else if !granted ? ${name} then
      "secret '${name}' is not granted to '${cfg.target}'. Run: ${seal} grant ${quote name} --to ${quote cfg.target}"
    else if fileProblem file != null then
      fileProblem file
    else if builtins.hashFile "sha512" (cfg.directory + "/${file}") != granted.${name}.sha512 then
      "the file of secret '${name}' does not match seal.json. Run: git restore -- ${quote shown}"
    else
      null;

  isAbsentOptional = name: cfg.secrets.${name}.optional or false && !granted ? ${name};
  required = lib.filter (name: !isAbsentOptional name) (
    lib.unique (
      lib.attrNames cfg.secrets
      ++ lib.concatMap (template: placeholdersIn template.content) (lib.attrValues cfg.templates)
    )
  );
  notGranted = lib.filter (name: !granted ? ${name}) required;
  # `fill` reads a flake, so without one each secret needs a command of its own.
  secretProblems =
    if inFlake == null || notGranted == [ ] then
      map problem required
    else
      [
        "'${cfg.target}' has no access to these secrets yet: ${lib.concatStringsSep ", " notGranted}. Run: ${seal} fill ${
          quote (if host == null then cfg.target else host)
        }"
      ]
      ++ map problem (lib.subtractLists notGranted required);
  # Public data about every secret that is named here, for `nix-seal fill`.
  wanted = lib.optional (enabled && cfg.target != null) {
    inherit (cfg) target;
    repository = unchecked.repository or null;
    secrets = lib.genAttrs (required ++ lib.attrNames cfg.secrets) (
      name:
      let
        entry = cfg.secrets.${name} or { };
        generate = entry.generate or false;
      in
      {
        description = entry.description or "";
        generate =
          if generate == true then
            "password"
          else if generate == false then
            null
          else
            generate;
        optional = entry.optional or false;
      }
    );
  };
  entryProblems =
    name: entry:
    let
      # A template is rendered from the secrets of its own instance only.
      isElsewhere = secret: instanceOf (cfg.secrets.${secret} or entry) != instanceOf entry;
      units = entry.restartUnits ++ entry.reloadUnits;
    in
    map (
      secret:
      "template '${name}' and secret '${secret}' run in different phases. Set: nixSeal.secrets.${lib.strings.escapeNixIdentifier secret}.neededForUsers = ${lib.boolToString entry.neededForUsers}"
    ) (lib.filter isElsewhere (placeholdersIn (entry.content or "")))
    ++
      lib.optional
        (instanceOf entry == "users" && (entry.owner != "root" || entry.group != "root" || units != [ ]))
        "'${name}' is neededForUsers, so it belongs to root:root and cannot restart units. Remove owner, group, restartUnits and reloadUnits"
    ++ lib.optional (
      pkgs.stdenv.hostPlatform.isDarwin && entry.reloadUnits != [ ]
    ) "launchd cannot reload a service. For '${name}', move reloadUnits to restartUnits"
    ++
      lib.optional (!isSecret name)
        "'${name}' is not a valid name. Use lowercase letters, digits, '.', '_' and '-', with '/' between parts";
  present = lib.filter (text: text != null);
  signerFiles = present (
    map fileProblem (
      [
        "seal.json"
        "seal.json.sig"
      ]
      ++ map (name: "keys/${name}.pem") (lib.attrNames signers)
    )
  );
  problems =
    if cfg.target == null then
      [
        "this configuration has no host name to derive the target from. Set nixSeal.target to the name of this machine or user in seal.json"
      ]
    else if typeOf "seal.json" == null then
      [
        "there is no seal.json in ${shown}, or Git does not know it. Run: ${seal} init\nIf the file is there, run: git add --force -- ${quote shown}"
      ]
    else if badNames != [ ] then
      [
        "seal.json contains the names ${builtins.toJSON badNames}. nix-seal never writes that, so find out who did: git log -- ${quote shown}"
      ]
    else if signerFiles != [ ] then
      signerFiles
    else if signers == { } then
      [
        # Not the fingerprints: whoever changed seal.json would choose them.
        "no admin in seal.json is listed in nixSeal.trustedSigners. Add the fingerprint that '${seal} init' or 'recover' printed, or that '${seal} check' prints on a computer of an admin"
      ]
    else if !manifest.targets ? ${cfg.target} && required != [ ] then
      [ "target '${cfg.target}' has no key in seal.json. ${enrolment}" ]
    else
      present secretProblems
      ++ lib.concatLists (
        lib.mapAttrsToList entryProblems cfg.secrets ++ lib.mapAttrsToList entryProblems cfg.templates
      );

  units = mkOption {
    type = types.listOf (types.strMatching "[^[:space:]]+");
    default = [ ];
  };
  entryOptions =
    kind: name:
    {
      path = mkOption {
        type = types.str;
        readOnly = true;
        default = "${cfg.root}/${instanceOf cfg.${kind}.${name}}/${kind}/${name}";
        defaultText = lib.literalMD "a path on a RAM-backed file system";
        description = "Where the decrypted file is at run time.";
      };
      exists = mkOption {
        type = types.bool;
        readOnly = true;
        description = "Whether this target will receive the file. Use it to enable a service only when its secret is there.";
      };
      mode = mkOption {
        type = types.strMatching "0[0-7]{3}";
        default = "0400";
        description = "Permissions of the file.";
      };
      restartUnits = units // {
        description = "Running units to restart when the file changes: systemd units, or launchd labels on macOS.";
      };
      reloadUnits = units // {
        description = "Running systemd units to reload when the file changes. launchd cannot reload.";
      };
    }
    // lib.optionalAttrs (rootGroup != null) {
      owner = mkOption {
        type = types.str;
        default = "root";
        description = "User that owns the file.";
      };
      group = mkOption {
        type = types.str;
        default = rootGroup;
        description = "Group of the file.";
      };
    }
    // lib.optionalAttrs users {
      neededForUsers = mkOption {
        type = types.bool;
        default = false;
        description = "Deliver the file before accounts are created, for `hashedPasswordFile`. That needs a hash as value, as `mkpasswd` prints it, not the password.";
      };
    };

  documentEntry = name: entry: file: {
    inherit name file;
    inherit (entry) mode;
    owner = entry.owner or null;
    group = entry.group or null;
    restart = entry.restartUnits;
    reload = entry.reloadUnits;
  };
  entriesOf = instance: lib.filterAttrs (_: entry: entry.exists && instanceOf entry == instance);
  documentFor = instance: {
    version = 1;
    inherit instance;
    inherit (cfg)
      target
      trustedSigners
      identity
      root
      ;
    manifest = storeFile "seal.json";
    signature = storeFile "seal.json.sig";
    signers = map (name: storeFile "keys/${name}.pem") (lib.attrNames signers);
    secrets = lib.mapAttrsToList (
      name: entry: documentEntry name entry (storeFile "files/${name}.cms")
    ) (entriesOf instance cfg.secrets);
    templates = lib.mapAttrsToList (
      name: entry: documentEntry name entry (pkgs.writeText "nix-seal-template" entry.content)
    ) (entriesOf instance cfg.templates);
  };
in
{
  options.nixSeal = {
    directory = mkOption {
      type = types.nullOr types.path;
      default = null;
      example = lib.literalExpression "./secrets";
      description = "Directory written by the `nix-seal` command. Setting it enables this module.";
    };
    trustedSigners = mkOption {
      type = types.listOf (types.strMatching "[0-9a-f]{128}");
      default = [ ];
      description = "SHA-512 fingerprints of the admin signing keys whose `seal.json` is accepted. Printed by `nix-seal init`.";
    };
    target = mkOption {
      type = types.nullOr (types.strMatching "${segment}(@${segment})?");
      default = target;
      defaultText = lib.literalMD "the host name, or `<user>@<host>` for Home Manager inside a system configuration";
      description = "Name of this machine or user in `seal.json`. Standalone Home Manager must set it.";
    };
    identity = mkOption {
      type = types.strMatching "/.+";
      default = identity;
      defaultText = lib.literalMD "`/var/lib/nix-seal/target.key`, or `~/.config/nix-seal/target.key` for Home Manager";
      description = "Private key of this target. It is created on the target and must not be in the Nix store.";
    };
    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./nix/package.nix { }";
      description = "Package with the `nix-seal` and `nix-seal-activate` programs.";
    };
    secrets = mkOption {
      default = { };
      description = "Secrets of this target. Every secret granted to it is declared already; add an entry only to change a setting.";
      type = types.attrsOf (
        types.submodule (
          { name, ... }:
          {
            options = entryOptions "secrets" name // {
              optional = mkOption {
                type = types.bool;
                default = false;
                description = "Evaluate without an error while the secret does not exist or is not granted.";
              };
              description = mkOption {
                type = types.singleLineStr;
                default = "";
                example = "Cloudflare, API Tokens, Edit DNS";
                description = "Public note for the person who enters the value. `nix-seal fill` shows about 75 characters of it.";
              };
              generate = mkOption {
                type = types.enum [
                  false
                  true
                  "hex"
                ];
                default = false;
                description = "Let `nix-seal fill` make a random value: 32 letters and digits, or 64 digits for `\"hex\"`.";
              };
            };
            config.exists = granted ? ${name};
          }
        )
      );
    };
    templates = mkOption {
      default = { };
      description = "Files made from text with placeholders. The text is public; the values are filled in on the target.";
      type = types.attrsOf (
        types.submodule (
          { name, config, ... }:
          {
            options = entryOptions "templates" name // {
              content = mkOption {
                type = types.str;
                example = lib.literalExpression ''"TOKEN=''${config.nixSeal.placeholder.token}"'';
                description = "Text of the file. `{{nix-seal:NAME}}` stands for the value of a secret.";
              };
            };
            config.exists = lib.all (secret: granted ? ${secret}) (placeholdersIn config.content);
          }
        )
      );
    };
    placeholder = mkOption {
      type = types.attrsOf types.str;
      readOnly = true;
      default = lib.mapAttrs (name: _: placeholderFor name) (manifest.secrets // cfg.secrets);
      defaultText = lib.literalMD "`{{nix-seal:NAME}}` for each secret";
      description = "Placeholders for use in templates.";
    };

    wanted = mkOption {
      type = types.raw;
      readOnly = true;
      internal = true;
      default =
        wanted
        ++ lib.concatMap (home: home.nixSeal.wanted or [ ]) (
          lib.attrValues (config.home-manager.users or { })
        );
      description = "Input of `nix-seal fill`: what this configuration and the homes in it need.";
    };
    problems = mkOption {
      type = types.listOf types.str;
      readOnly = true;
      internal = true;
      default = lib.optionals enabled problems;
      description = "Why this configuration cannot be used.";
    };
    instance = mkOption {
      type = types.str;
      internal = true;
    };
    root = mkOption {
      type = types.str;
      internal = true;
    };
    documents = mkOption {
      type = types.raw; # lazy, so that an unusable file is reported as an assertion
      internal = true;
      readOnly = true;
      description = "Input of `nix-seal-activate`, one per instance.";
    };
    documentFiles = mkOption {
      type = types.attrsOf types.str;
      internal = true;
    };
  };

  config = lib.mkIf enabled {
    assertions = lib.optionals (!throws) (
      map (text: {
        assertion = false;
        message = "nix-seal: ${text}";
      }) problems
    );
    nixSeal = {
      secrets = lib.mapAttrs (_: _: { }) granted;
      documents = {
        ${cfg.instance} = documentFor cfg.instance;
      }
      // lib.optionalAttrs users {
        # Also without entries: applying it removes files of an earlier configuration.
        users = documentFor "users";
      };
      documentFiles = lib.mapAttrs (
        name: document:
        lib.mkDefault (
          if throws && problems != [ ] then
            throw (lib.concatMapStrings (text: "\n- nix-seal: ${text}") problems)
          else
            toString (pkgs.writeText "nix-seal-${name}.json" (builtins.toJSON document))
        )
      ) cfg.documents;
    };
  };
}
