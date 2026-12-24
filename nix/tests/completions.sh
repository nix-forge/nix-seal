# Asks Bash, Fish and Zsh what they offer when somebody presses Tab. What they offer must be
# what `nix-seal help` says, and names must come from the right directory only.
# Usage: completions.sh COMPLETIONS SECRETS
set -euo pipefail
completions=$1 secrets=$2
failed=0

# The answers of a shell to a command line, one per line and sorted.
ask() {
  local shell=$1
  shift
  "ask_$shell" "$1" | sort -u
}

ask_bash() {
  bash --norc -c '
    source "$1"
    # Readline splits a line at these characters, and makes words of them.
    line=$2 COMP_WORDS=()
    [[ $line == *" " ]] && end=1 || end=
    for word in $line; do
      while [[ $word =~ ^([^@=:]*)([@=:])(.*)$ ]]; do
        [[ ${BASH_REMATCH[1]} ]] && COMP_WORDS+=("${BASH_REMATCH[1]}")
        COMP_WORDS+=("${BASH_REMATCH[2]}")
        word=${BASH_REMATCH[3]}
        [[ $word ]] || last=1
      done
      [[ $word ]] && COMP_WORDS+=("$word")
    done
    [[ $end || $line == *[@=:] ]] && COMP_WORDS+=("")
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    COMP_WORDBREAKS=$'"' \\t\\n\\\"\\'@><=;|&(:'"'
    _nix_seal
    # What Bash keeps of the word, and what it adds.
    kept=${line##* }
    if [[ $kept == *[@=:]* ]]; then kept=${kept%"${kept##*[@=:]}"}; else kept=; fi
    for word in "${COMPREPLY[@]}"; do echo "$kept$word"; done
  ' bash "$completions/nix-seal.bash" "$1"
}

ask_fish() {
  fish --no-config -c 'source $argv[1]; complete -C $argv[2]' \
    "$completions/nix-seal.fish" "$1" | cut -f1
}

# Zsh completes only in a terminal, so it gets one, and shows each answer that it adds.
ask_zsh() {
  zsh -f -c '
    zmodload zsh/zpty
    zpty shell zsh -f -i
    zpty -w shell "PS1= PS2= RPS1=; stty -echo; fpath=($1 \$fpath)"
    zpty -w shell "autoload -Uz compinit && compinit -u -D"
    zpty -w shell "source $2"
    zpty -w shell "print READY"
    zpty -r shell output "*READY*"
    zpty -w -n shell "$3"$'"'\\t'"'
    zpty -r shell output "*<END>*"
    print -r -- "$output"
  ' zsh "$TMPDIR/functions" "$TMPDIR/capture.zsh" "$1" |
    tr -d '\r' | sed -n 's/^.*<ANSWER>\(.*\)<\/ANSWER>.*$/\1/p'
}
mkdir -p "$TMPDIR/functions"
cp "$completions/nix-seal.zsh" "$TMPDIR/functions/_nix-seal"
cat >"$TMPDIR/capture.zsh" <<'ZSH'
bindkey '^I' complete-word
zstyle ':completion:*' list-grouped false
zstyle ':completion:*' insert-tab false
compadd() {
  # Calls that only ask or store answers for a later call.
  if [[ ${@[1,(i)(-|--)]} == *-(O|A|D)\ * ]]; then
    builtin compadd "$@"
    return
  fi
  local -a __found __arguments
  __arguments=("$@")
  builtin compadd -A __found "$@"
  local __word
  for __word in $__found; do print -r -- "<ANSWER>$IPREFIX$__word</ANSWER>"; done
  builtin compadd "$@"
}
finish() { print -r -- "<END>"; compstate[insert]=; compstate[list]=; }
comppostfuncs=(finish)
ZSH

# expect LINE ANSWER...: every shell offers exactly these.
expect() {
  local line=$1 shell wanted got
  shift
  wanted=$(printf '%s\n' "$@" | sed '/^$/d' | sort -u)
  for shell in bash fish zsh; do
    got=$(ask "$shell" "$line" | sed -e "s/=\$//" -e "/^-.\$/d")
    if [[ $got != "$wanted" ]]; then
      echo "FAILED: $shell, '$line'"
      diff <(echo "$wanted") <(echo "$got") | sed 's/^/    /' || true
      failed=1
    fi
  done
}

export HOME=$TMPDIR/home
mkdir -p "$HOME" "$TMPDIR/flake/secrets/me" "$TMPDIR/flake/hosts/server"
cat "$secrets/seal.json" >"$TMPDIR/flake/secrets/me/seal.json"
cd "$TMPDIR/flake/hosts/server"

# Commands and options are those of the help.
commands=$(nix-seal help | sed -n '/^Commands:/,/^$/s/^  \([a-z]*\( [a-z][a-z]*\)\{0,1\}\)  .*/\1/p')
[[ $(wc -l <<<"$commands") -gt 10 ]]
mapfile -t first < <(cut -d' ' -f1 <<<"$commands" | sort -u)
expect 'nix-seal ' "${first[@]}" help
expect 'nix-seal help ' "${first[@]}"
for group in $(sed -n 's/ .*//p' <<<"$commands" | sort -u); do
  mapfile -t second < <(sed -n "s/^$group //p" <<<"$commands")
  expect "nix-seal $group " "${second[@]}"
  expect "nix-seal help $group " "${second[@]}"
done
while read -r command; do
  # shellcheck disable=SC2086 # A command can have two words.
  help=$(nix-seal help $command)
  mapfile -t options < <(sed -n '/^Usage:/{n;p}' <<<"$help" | grep -o -e '--[a-z]*' | sort -u)
  expect "nix-seal $command --" "${options[@]}" --dir --identity --signer --yes --help
  summary=${help%%.$'\n'*}
  for shell in fish zsh; do
    if ! grep -qF "$summary" "$completions/nix-seal.$shell"; then
      echo "FAILED: $shell describes '$command' in other words than the help"
      failed=1
    fi
  done
done <<<"$commands"

# Names come from seal.json, each kind where it belongs.
names() { sed -n "/^  \"$1\"/,/^  }/s/^    \"\([^\"]*\)\": .*/\1/p" "$secrets/seal.json"; }
mapfile -t all < <(names secrets)
mapfile -t targets < <(names targets)
expect 'nix-seal show ' "${all[@]}"
expect 'nix-seal show mail/' mail/smtp
expect 'nix-seal grant login mail/' mail/smtp
expect 'nix-seal set new --to ' "${targets[@]}"
expect 'nix-seal set new --to alice@' alice@desktop
expect 'nix-seal set new --to=alice@d' --to=alice@desktop
expect 'nix-seal revoke login --from serv' server
expect 'nix-seal target remove desk' desktop
expect 'nix-seal admin remove ' laptop
expect 'nix-seal --dir ../../secrets/me show logi' login
expect 'nix-seal --dir=../../secrets/me show logi' login

# With several owners, only the directory of this computer.
mkdir "$TMPDIR/flake/secrets/other"
sed -e 's/"login"/"theirs"/' -e 's/00112233445566778899aabbccddeeff/ffffffffffffffffffffffffffffffff/' \
  "$secrets/seal.json" >"$TMPDIR/flake/secrets/other/seal.json"
mkdir -p "$HOME/.config/nix-seal/admin"
touch "$HOME/.config/nix-seal/admin/ffffffffffffffffffffffffffffffff.pem"
expect 'nix-seal show logi' ''
expect 'nix-seal show their' theirs

# Somebody else's directory cannot run anything or write to the terminal.
rm -r "$TMPDIR/flake/secrets/other"
cat >"$TMPDIR/flake/secrets/me/seal.json" <<'JSON'
{
  "secrets": {
    "$(touch pwned)": {
    "`touch pwned`": {
    "a;touch pwned": {
    "*": {
    "\u001b[31mred": {
    "good": {
  },
JSON
expect 'nix-seal show ' good
[[ ! -e pwned ]] || { echo "FAILED: a name ran a command"; failed=1; }

exit "$failed"
