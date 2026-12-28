# ksv completions for fish — put this in ~/.config/fish/completions/ksv.fish
complete -c ksv -f
for cmd in seal open verify inspect repair shred self-update completion export-icon
    complete -c ksv -n "__fish_use_subcommand" -a $cmd
end
complete -c ksv -n "__fish_seen_subcommand_from seal open verify inspect repair shred" -a "(__fish_complete_path)"
complete -c ksv -s o -l out -d 'output file' -r -F
complete -c ksv -s p -l password -d 'password, or - for stdin' -r
complete -c ksv -l password-file -d 'read the password from a file' -r -F
complete -c ksv -l k -d 'data shards' -r
complete -c ksv -l parity -d 'parity shards' -r
complete -c ksv -l fast-kdf -d 'cheap Argon2id, tests only'
complete -c ksv -l force -d 'overwrite an existing output file'
complete -c ksv -l armor -d 'write paste-safe text'
complete -c ksv -l json -d 'machine-readable output'
complete -c ksv -l stdout -d 'write the plaintext to stdout'
complete -c ksv -l quiet -d 'no summary'
complete -c ksv -n "__fish_seen_subcommand_from completion" -a "bash zsh fish powershell"
