# Parse the embedded source. Never execute the optimizer, switcher or any hardware command.
param([string]$Source = (Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot '../skills/silicon-forge/scripts/windows_optimizer.ps1')))
$ErrorActionPreference = 'Stop'
function Parse-Text([string]$Text) {
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$parseErrors)
    if ($parseErrors.Count) { throw $parseErrors[0] }
    return $ast
}
$assignment = (Parse-Text $Source).Find({ param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$switcherSource'
}, $true)
if (-not $assignment) { throw 'Switcher source not found' }
$switcher = Parse-Text $assignment.Right.Expression.Value
$commands = $switcher.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]}, $true)
foreach ($cmd in $commands) {
    if ($cmd.GetCommandName() -in @('wsl', 'wsl.exe', 'Stop-Service', 'Set-Service', 'Stop-Process')) {
        throw "Unexpected workload mutation: $cmd"
    }
}
# Run only the mode expression against a simulated scheme and VM list.
$expr = $switcher.Find({param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$mode'
}, $true).Right
if (-not $expr -or $expr.Find({param($n) $n -is [System.Management.Automation.Language.CommandAst]}, $true)) {
    throw 'Expected a pure mode expression'
}
$infer = [scriptblock]::Create($expr.Extent.Text)
$BalancedGuid = 'balanced'
$vmmem = @('vm')
$pwr = 'balanced'
if ((& $infer) -ne 'Gaming') { throw 'Balanced with active VM must toggle away from Gaming' }
$pwr = 'high performance'
if ((& $infer) -ne 'Work') { throw 'Active VM on unparked plan must report Work' }
$vmmem = @()
if ((& $infer) -ne 'Trading') { throw 'No VM on unparked plan must report Trading' }
'PASS: switcher template and isolated mode selection'
