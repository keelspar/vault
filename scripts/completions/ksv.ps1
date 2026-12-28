# ksv completions for PowerShell — dot-source this file from your $PROFILE
Register-ArgumentCompleter -Native -CommandName ksv -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = 'seal','open','verify','inspect','repair','shred','self-update','completion','export-icon','help'
    $options  = '--out','--password','--password-file','--k','--parity','--fast-kdf','--force',
                '--armor','--json','--stdout','--quiet','--check','--yes','--to','--count','--seed',
                '--version','--help'
    $words = $commandAst.CommandElements | ForEach-Object { $_.ToString() }
    $pool = if ($words.Count -le 2) { $commands } else { $options }
    $pool | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
