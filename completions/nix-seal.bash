# Completion of nix-seal for Bash.
#
# Somebody else may have written seal.json. Its names are data here: only names with the
# characters that nix-seal allows are read, and none is ever expanded by the shell.

# The names in one section of seal.json: secrets, targets or admins. Reads no key.
_nix_seal_names() {
  local section=$1 directory=$2 above=$PWD file id files=()
  if [[ $directory ]]; then
    files=("${directory/#\~\//$HOME/}/seal.json")
  else
    while files=("$above"/secrets/*/seal.json) && [[ ! -f ${files[0]} && $above ]]; do
      above=${above%/*}
    done
  fi
  # Of several directories, only the one that this computer has the admin key for.
  for file in "${files[@]}"; do
    [[ -f $file ]] || return
    id=$(sed -n 's/^  "repository": "\([0-9a-f]*\)",$/\1/p' "$file")
    if [[ -f $HOME/.config/nix-seal/admin/$id.pem ]]; then
      files=("$file")
      break
    fi
  done
  sed -n '/^  "'"$section"'": {$/,/^  }/s/^    "\([a-z0-9][a-z0-9._@/-]*\)": .*/\1/p' "${files[@]}"
}

_nix_seal() {
  local words=() word index cur command='' help='' takes='' directory='' names=0
  local options='' candidates='' separators prefix=''

  # Bash splits words at these characters too. `alice@desktop` and `--to=desktop` are one.
  for ((index = 1; index <= COMP_CWORD; index++)); do
    word=${COMP_WORDS[index]}
    if ((${#words[@]})) && [[ $word == [@=:]* || ${words[${#words[@]} - 1]} == *[@=:] ]]; then
      words[${#words[@]} - 1]+=$word
    else
      words+=("$word")
    fi
  done
  cur=${words[${#words[@]} - 1]}

  for word in "${words[@]:0:${#words[@]} - 1}"; do
    if [[ $takes ]]; then
      [[ $takes == --dir ]] && directory=$word
      takes=''
      continue
    fi
    case $word in
      --dir=*) directory=${word#*=} ;;
      --dir | --identity | --signer | --name | --ssh | --pem | --create | --path | --to | --from)
        takes=$word
        ;;
      -*) ;;
      *)
        case $command in
          '' | target | admin | recovery)
            if [[ $word == help && ! $command ]]; then
              help=1
            else
              command+="${command:+ }$word"
            fi
            ;;
          *) names=$((names + 1)) ;;
        esac
        ;;
    esac
  done
  if [[ ! $takes && $cur == --*=* ]]; then
    takes=${cur%%=*}
    prefix=$takes=
    cur=${cur#*=}
  fi

  case $command in
    '') options='--version' ;;
    init | recover) options='--name --passphrase' ;;
    'target add') options='--local --home --ssh --pem --create --replace' ;;
    fill) options='--rotate' ;;
    set) options='--to --generate' ;;
    edit | grant) options='--to' ;;
    revoke) options='--from' ;;
    'recovery replace') options='--leaked' ;;
    keygen) options='--home --path' ;;
  esac
  options+=' --dir --identity --signer --yes --help'

  COMPREPLY=()
  case $takes in
    --to | --from) candidates=$(_nix_seal_names targets "$directory") ;;
    --dir | --create)
      compopt -o filenames 2>/dev/null
      while IFS= read -r word; do COMPREPLY+=("$word"); done < <(compgen -d -- "$cur")
      ;;
    --identity | --pem | --path)
      compopt -o filenames 2>/dev/null
      while IFS= read -r word; do COMPREPLY+=("$word"); done < <(compgen -f -- "$cur")
      ;;
    --ssh)
      # From the package bash-completion.
      if declare -F _comp_compgen_known_hosts >/dev/null; then
        _comp_compgen_known_hosts -a -- "$cur"
      elif declare -F _known_hosts_real >/dev/null; then
        _known_hosts_real -a -- "$cur"
      fi
      ;;
    --*) ;;
    *)
      case $command in
        '')
          candidates='init target fill set edit show grant revoke remove list check recover admin
            recovery keygen'
          [[ $help ]] || candidates+=' help'
          ;;
        target) candidates='add remove' ;;
        admin) candidates='remove' ;;
        recovery) candidates='replace' ;;
        *)
          if [[ ! $help && $cur != -* ]]; then
            case $command:$names in
              grant:* | revoke:* | set:0 | edit:0 | show:0 | remove:0)
                candidates=$(_nix_seal_names secrets "$directory")
                ;;
              'target remove:0' | fill:0) candidates=$(_nix_seal_names targets "$directory") ;;
              'admin remove:0') candidates=$(_nix_seal_names admins "$directory") ;;
            esac
          fi
          ;;
      esac
      # Options when asked for, and where nothing else can follow.
      if [[ ! $help && ($cur == -* || ! $candidates) ]]; then
        candidates=''
        for word in $options; do
          case $word: in
            --to: | --from:) ;;
            *) [[ " ${words[*]} " == *" $word "* && $word != "$cur" ]] && continue ;;
          esac
          candidates+=" $word"
        done
      fi
      ;;
  esac
  while read -r word; do
    [[ $word && $word == "$cur"* ]] && COMPREPLY+=("$word")
  done <<<"${candidates//[[:space:]]/$'\n'}"

  # Bash replaces only what follows the last separator.
  separators=${COMP_WORDBREAKS//[!@=:]/}
  prefix+=$cur
  if [[ $separators && $prefix == *[$separators]* ]]; then
    prefix=${cur%"${cur##*["$separators"]}"}
    COMPREPLY=("${COMPREPLY[@]#"$prefix"}")
  elif [[ $prefix != "$cur" ]]; then
    COMPREPLY=("${COMPREPLY[@]/#/"${prefix%"$cur"}"}")
  fi
}

complete -F _nix_seal nix-seal
