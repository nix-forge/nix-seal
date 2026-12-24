# Completion of nix-seal for Fish.
#
# Somebody else may have written seal.json. Its names are data here: only names with the
# characters that nix-seal allows are read, and none is ever expanded by the shell.

# The command, the directory and the number of names on the command line so far.
function __nix_seal_read --no-scope-shadowing
    set command ''
    set directory ''
    set names 0
    set help 0
    set -l takes ''
    for word in (commandline -opc)[2..]
        if test -n "$takes"
            test $takes = --dir; and set directory $word
            set takes ''
            continue
        end
        switch $word
            case '--dir=*'
                set directory (string replace -- --dir= '' $word)
            case --dir --identity --signer --name --ssh --pem --create --path --to --from
                set takes $word
            case '-*'
            case '*'
                switch $command
                    case ''
                        if test $word = help
                            set help 1
                        else
                            set command $word
                        end
                    case target admin recovery
                        set command "$command $word"
                    case '*'
                        set names (math $names + 1)
                end
        end
    end
end

# Whether the command is one of these, and has at most --names names so far.
function __nix_seal_is
    argparse 'names=' help -- $argv; or return
    set -l command
    set -l directory
    set -l names
    set -l help
    __nix_seal_read
    contains -- $command $argv; or return
    test $help = 0; or set -q _flag_help; or return
    not set -q _flag_names; or test $names -le $_flag_names
end

# The names in one section of seal.json: secrets, targets or admins. Reads no key.
function __nix_seal_names --argument-names section
    set -l command
    set -l directory
    set -l names
    set -l help
    __nix_seal_read
    set -l above $PWD
    set -l files
    if test -n "$directory"
        set files (string replace -r '^~/' "$HOME/" -- $directory)/seal.json
    else
        while true
            set files $above/secrets/*/seal.json
            test (count $files) -gt 0 -o -z "$above"; and break
            set above (string replace -r '/[^/]*$' '' -- $above)
        end
    end
    # Of several directories, only the one that this computer has the admin key for.
    for file in $files
        test -f $file; or return
        set -l id (sed -n 's/^  "repository": "\([0-9a-f]*\)",$/\1/p' $file)
        if test -f "$HOME/.config/nix-seal/admin/$id.pem"
            set files $file
            break
        end
    end
    test (count $files) -gt 0; or return
    sed -n '/^  "'$section'": {$/,/^  }/s/^    "\([a-z0-9][a-z0-9._@/-]*\)": .*/\1/p' $files
end

complete -c nix-seal -f

complete -c nix-seal -l dir -xa '(__fish_complete_directories)' -d 'The secrets directory'
complete -c nix-seal -l identity -rF -d 'Your admin key'
complete -c nix-seal -l signer -x -d 'Who must have signed the present state'
complete -c nix-seal -s y -l yes -d 'Do not ask for confirmation'
complete -c nix-seal -s h -l help -d 'Show help'
complete -c nix-seal -n '__nix_seal_is ""' -s V -l version -d 'Print the version'

complete -c nix-seal -n '__nix_seal_is --help ""' -a init -d 'Create your admin key, the recovery code and secrets/OWNER'
complete -c nix-seal -n '__nix_seal_is --help ""' -a target -d 'Add or remove a machine or Home Manager user'
complete -c nix-seal -n '__nix_seal_is --help ""' -a fill -d 'Create every secret that a machine and its homes need'
complete -c nix-seal -n '__nix_seal_is --help ""' -a set -d 'Create or replace a secret'
complete -c nix-seal -n '__nix_seal_is --help ""' -a edit -d 'Create or change a secret in $EDITOR'
complete -c nix-seal -n '__nix_seal_is --help ""' -a show -d 'Print the value of a secret'
complete -c nix-seal -n '__nix_seal_is --help ""' -a grant -d 'Let a target read secrets'
complete -c nix-seal -n '__nix_seal_is --help ""' -a revoke -d 'Stop a target from reading secrets and mark them for rotation'
complete -c nix-seal -n '__nix_seal_is --help ""' -a remove -d 'Delete a secret'
complete -c nix-seal -n '__nix_seal_is --help ""' -a list -d 'Show secrets, readers, dates and rotation marks'
complete -c nix-seal -n '__nix_seal_is --help ""' -a check -d 'Verify everything without a private key, for CI and hooks'
complete -c nix-seal -n '__nix_seal_is --help ""' -a recover -d 'Make this computer an admin with the recovery code'
complete -c nix-seal -n '__nix_seal_is --help ""' -a admin -d 'Remove another admin'
complete -c nix-seal -n '__nix_seal_is --help ""' -a recovery -d 'Replace the recovery code'
complete -c nix-seal -n '__nix_seal_is --help ""' -a keygen -d 'Create the key of this machine if absent; print the public key'
complete -c nix-seal -n '__nix_seal_is ""' -a help -d 'Show help and an example for one command'
complete -c nix-seal -n '__nix_seal_is --help target' -a add -d 'Add a machine or Home Manager user, or replace its key'
complete -c nix-seal -n '__nix_seal_is --help target' -a remove -d 'Remove a target and mark what it could read for rotation'
complete -c nix-seal -n '__nix_seal_is --help admin' -a remove -d 'Remove another admin and mark everything for rotation'
complete -c nix-seal -n '__nix_seal_is --help recovery' -a replace -d 'Make a new recovery code, for a lost or leaked one'

complete -c nix-seal -n '__nix_seal_is --names 0 set edit show remove' -a '(__nix_seal_names secrets)' -d Secret
complete -c nix-seal -n '__nix_seal_is grant revoke' -a '(__nix_seal_names secrets)' -d Secret
complete -c nix-seal -n '__nix_seal_is --names 0 fill "target remove"' -a '(__nix_seal_names targets)' -d Target
complete -c nix-seal -n '__nix_seal_is --names 0 "admin remove"' -a '(__nix_seal_names admins)' -d Admin

complete -c nix-seal -n '__nix_seal_is init recover' -l name -x -d 'Name of the key on this computer'
complete -c nix-seal -n '__nix_seal_is init recover' -l passphrase -d 'Protect the admin key file with a passphrase'
complete -c nix-seal -n '__nix_seal_is "target add"' -l local -d 'This machine'
complete -c nix-seal -n '__nix_seal_is "target add"' -l home -d 'Your Home Manager on this machine'
complete -c nix-seal -n '__nix_seal_is "target add"' -l ssh -xa '(__fish_complete_user_at_hosts)' -d 'Another machine'
complete -c nix-seal -n '__nix_seal_is "target add"' -l pem -rF -d 'A public key printed by nix-seal keygen'
complete -c nix-seal -n '__nix_seal_is "target add"' -l create -xa '(__fish_complete_directories)' -d 'A new key in DIR'
complete -c nix-seal -n '__nix_seal_is "target add"' -l replace -d 'The target has a new key'
complete -c nix-seal -n '__nix_seal_is fill' -l rotate -d 'Also replace the secrets that are marked for it'
complete -c nix-seal -n '__nix_seal_is set edit' -l to -xa '(__nix_seal_names targets)' -d 'Add a reader'
complete -c nix-seal -n '__nix_seal_is set' -l generate -d 'Make a random value'
complete -c nix-seal -n '__nix_seal_is grant' -l to -xa '(__nix_seal_names targets)' -d 'Who may read them'
complete -c nix-seal -n '__nix_seal_is revoke' -l from -xa '(__nix_seal_names targets)' -d 'Who may no longer read them'
complete -c nix-seal -n '__nix_seal_is "recovery replace"' -l leaked -d 'Also mark every secret for rotation'
complete -c nix-seal -n '__nix_seal_is keygen' -l home -d 'For Home Manager'
complete -c nix-seal -n '__nix_seal_is keygen' -l path -rF -d 'Where the key is'
