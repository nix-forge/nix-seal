#compdef nix-seal
# Completion of nix-seal for Zsh.
#
# Somebody else may have written seal.json. Its names are data here: only names with the
# characters that nix-seal allows are read, and none is ever expanded by the shell.

# The names in one section of seal.json: secrets, targets or admins. Reads no key.
_nix-seal-names() {
  local section=$1 above=$PWD directory file id
  local -a files names
  integer at=${typed[(I)--dir]}
  if ((at)); then
    directory=${(Q)typed[at + 1]}
  else
    directory=${(Q)${typed[(r)--dir=*]}#*=}
  fi
  if [[ -n $directory ]]; then
    files=(${directory/#\~\//$HOME/}/seal.json(N-.))
  else
    while files=($above/secrets/*/seal.json(N-.)) && ((!$#files)) && [[ -n $above ]]; do
      above=${above%/*}
    done
  fi
  # Of several directories, only the one that this computer has the admin key for.
  for file in $files; do
    id=$(sed -n 's/^  "repository": "\([0-9a-f]*\)",$/\1/p' $file)
    if [[ -f $HOME/.config/nix-seal/admin/$id.pem ]]; then
      files=($file)
      break
    fi
  done
  if (($#files)); then
    names=(${(f)"$(sed -n '/^  "'$section'": {$/,/^  }/s/^    "\([a-z0-9][a-z0-9._@/-]*\)": .*/\1/p' $files)"})
  fi
  # Not those that are already on the command line.
  names=(${names:|words})
  _wanted $section expl ${section%s} compadd -a names
}

_nix-seal-destination() {
  compset -P '*@'
  _ssh_hosts
}

_nix-seal() {
  local curcontext=$curcontext command state state_descr expl
  local -a line typed=("${words[@]}") commands global options
  local -A opt_args
  commands=(
    'init:Create your admin key, the recovery code and secrets/OWNER'
    'target:Add or remove a machine or Home Manager user'
    'fill:Create every secret that a machine and its homes need'
    'set:Create or replace a secret'
    'edit:Create or change a secret in $EDITOR'
    'show:Print the value of a secret'
    'grant:Let a target read secrets'
    'revoke:Stop a target from reading secrets and mark them for rotation'
    'remove:Delete a secret'
    'list:Show secrets, readers, dates and rotation marks'
    'check:Verify everything without a private key, for CI and hooks'
    'recover:Make this computer an admin with the recovery code'
    'admin:Remove another admin'
    'recovery:Replace the recovery code'
    'keygen:Create the key of this machine if absent; print the public key'
  )
  global=(
    '--dir=[the secrets directory]:directory:_directories'
    '--identity=[your admin key]:file:_files'
    '--signer=[who must have signed the present state]:SHA-512 fingerprint: '
    '(-y --yes)'{-y,--yes}'[do not ask for confirmation]'
    '(- *)'{-h,--help}'[show help]'
  )

  _arguments -C -s $global '(- *)'{-V,--version}'[print the version]' \
    '1: :->command' '*:: :->arguments' && return
  if [[ $state == command ]]; then
    commands+=('help:Show help and an example for one command')
    _describe -t commands command commands
    return
  fi

  if [[ $words[1] == help ]]; then
    if ((CURRENT == 2)); then
      _describe -t commands command commands
      return
    fi
    shift words
    ((CURRENT--))
    global=()
  fi
  command=$words[1]
  case $command in
    target) commands=(
      'add:Add a machine or Home Manager user, or replace its key'
      'remove:Remove a target and mark what it could read for rotation'
    ) ;;
    admin) commands=('remove:Remove another admin and mark everything for rotation') ;;
    recovery) commands=('replace:Make a new recovery code, for a lost or leaked one') ;;
    *) commands=() ;;
  esac
  if (($#commands)); then
    if ((CURRENT == 2)); then
      _describe -t commands command commands
      return
    fi
    command+=" $words[2]"
    shift words
    ((CURRENT--))
  fi
  (($#global)) || return 1

  curcontext=${curcontext%:*:*}:nix-seal-${command/ /-}:
  case $command in
    init) options=(
      '--name=[name of the key on this computer]:name: '
      '--passphrase[protect the admin key file with a passphrase]'
      '1::owner: '
    ) ;;
    recover) options=(
      '--name=[name of the key on this computer]:name: '
      '--passphrase[protect the admin key file with a passphrase]'
    ) ;;
    'target add') options=(
      '(--home --ssh --pem --create)--local[this machine]'
      '(--local --ssh --pem --create)--home[your Home Manager on this machine]'
      '(--local --home --pem --create)--ssh=[another machine]:destination:_nix-seal-destination'
      '(--local --home --ssh --create)--pem=[a public key printed by nix-seal keygen]:file:_files'
      '(--local --home --ssh --pem)--create=[a new key in DIR]:directory:_directories'
      '--replace[the target has a new key]'
      '1:name: '
    ) ;;
    'target remove') options=('1: : _nix-seal-names targets') ;;
    fill) options=(
      '--rotate[also replace the secrets that are marked for it]'
      '1:: : _nix-seal-names targets'
    ) ;;
    set) options=(
      '*--to=[add a reader]: : _nix-seal-names targets'
      '--generate[make a random value]'
      '1: : _nix-seal-names secrets'
    ) ;;
    edit) options=(
      '*--to=[add a reader]: : _nix-seal-names targets'
      '1: : _nix-seal-names secrets'
    ) ;;
    show | remove) options=('1: : _nix-seal-names secrets') ;;
    grant) options=(
      '*--to=[who may read them]: : _nix-seal-names targets'
      '*: : _nix-seal-names secrets'
    ) ;;
    revoke) options=(
      '*--from=[who may no longer read them]: : _nix-seal-names targets'
      '*: : _nix-seal-names secrets'
    ) ;;
    'admin remove') options=('1: : _nix-seal-names admins') ;;
    'recovery replace') options=('--leaked[also mark every secret for rotation]') ;;
    keygen) options=(
      '(--path)--home[for Home Manager]'
      '(--home)--path=[where the key is]:file:_files'
    ) ;;
  esac
  _arguments -s $global $options
}

_nix-seal "$@"
