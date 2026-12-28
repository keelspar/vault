# ksv completions for bash — put this in /etc/bash_completion.d/ksv or source it
_ksv() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    local commands="seal open verify inspect repair shred self-update completion export-icon help"
    case "$prev" in
        -o|--out|--password-file|--to|--count|--seed|--k|--parity)
            _filedir 2>/dev/null || COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        -p|--password) return ;;
        completion) COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") ); return ;;
        seal|open|verify|inspect|repair|shred)
            COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
    esac
    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "--out --password --password-file --k --parity --fast-kdf --force --armor --json --stdout --quiet --check --yes --to --count --seed --version --help" -- "$cur") ); return
    fi
    COMPREPLY=( $(compgen -W "$commands" -- "$cur") )
}
complete -F _ksv ksv
