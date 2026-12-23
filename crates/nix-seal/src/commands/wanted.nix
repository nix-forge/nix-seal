# `nix-seal fill` applies this to the outputs of a flake. Gives, for each
# configuration with one of `names`, what it and the homes in it need, or nothing
# if they do not import the module. The name of a configuration can differ from that of its target; it
# is searched by target only if there is none with the name, because that
# evaluates every configuration.
names: outputs:
let
  sets = map (kind: outputs.${kind} or { }) [
    "nixosConfigurations"
    "darwinConfigurations"
    "homeConfigurations"
  ];
  named = builtins.concatMap (
    set: builtins.concatMap (name: if set ? ${name} then [ set.${name} ] else [ ]) names
  ) sets;
  # Without the module, a machine has the name that the module would give it.
  upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  letters = builtins.genList (i: builtins.substring i 1 upper) 26;
  small = builtins.genList (i: builtins.substring i 1 "abcdefghijklmnopqrstuvwxyz") 26;
  hostName =
    config: builtins.replaceStrings letters small (toString (config.networking.hostName or ""));
  isWanted =
    {
      config ? { },
      ...
    }:
    builtins.elem (config.nixSeal.target or (hostName config)) names;
  found =
    if named != [ ] then
      named
    else
      builtins.filter isWanted (builtins.concatMap builtins.attrValues sets);
  # The option contains the homes, but only the homes may use the module.
  homes = configuration: builtins.attrValues (configuration.config.home-manager.users or { });
  wantedOf =
    configuration:
    configuration.config.nixSeal.wanted
      or (builtins.concatMap (home: home.nixSeal.wanted or [ ]) (homes configuration));
in
map wantedOf found
