# Windows PowerShell 5.1: parse the optimizer, never run it or load the native API.
param([string]$Source = (Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot '../skills/silicon-forge/scripts/windows_optimizer.ps1')))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Check([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Parse-Text([string]$Text) {
    $errors = $null
    $tree = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    return $tree
}
$ast = Parse-Text $Source
$applyBody = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-ApplyOptimization'}, $true).Body.Extent.Text
Check ($applyBody.Contains('$targetScheme = $Plan.TargetPowerScheme') -and $applyBody -notmatch '-duplicatescheme') 'Apply must not create a scheme that was not in the plan'
Check ($applyBody.Contains('$Plan.NonSaverSchemes')) 'Use only the desktop schemes in the plan'
# Import only these definitions, not the native loader, entry point or optimizer modes.
foreach ($name in 'Get-PowerSettingIndices','Set-PowerValueIndex','Restore-PowerSettingIndices','Get-DesktopPowerSettings',
                  '$RecordSkippedOrProtected','$ReadPlannedPower','$SetPowerTrackedScheme') {
    $node = $ast.Find({ param($n)
        ($n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name) -or
        ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $name -and
         $n.Right.Expression -is [System.Management.Automation.Language.ScriptBlockExpressionAst])
    }, $true)
    if (-not $node) { throw "Missing definition: $name" }
    foreach ($cmd in $node.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]}, $true)) {
        if ($cmd.CommandElements[0].Extent.Text -notin @('Get-PowerProfileApi','Get-PowerSettingIndices','Set-PowerValueIndex',
                'powercfg.exe','Out-Null','Write-Verbose','Write-Warning','Write-Host','$RecordSkippedOrProtected')) {
            throw "Unexpected command in ${name}: $cmd"
        }
    }
    . ([scriptblock]::Create($node.Extent.Text))
}

class MockPowerProfile {
    static [hashtable] $State
    static [guid] ActiveScheme() {
        $m = [MockPowerProfile]::State
        $m.activeCalls++
        return $m.active
    }
    static [uint32] PowerReadACValueIndex([IntPtr]$root, [ref]$scheme, [ref]$sub, [ref]$setting, [ref]$index) {
        $m = [MockPowerProfile]::State
        $m.reads += "AC $root $($scheme.Value) $($sub.Value) $($setting.Value)"
        if ($m.throwAC) { throw 'Mock AC failure' }
        $index.Value = $m.AC
        return $m.acStatus
    }
    static [uint32] PowerReadDCValueIndex([IntPtr]$root, [ref]$scheme, [ref]$sub, [ref]$setting, [ref]$index) {
        $m = [MockPowerProfile]::State
        $m.reads += "DC $root $($scheme.Value) $($sub.Value) $($setting.Value)"
        $index.Value = $m.DC
        return $m.dcStatus
    }
}
function Get-PowerProfileApi {
    if ($mock.unavailable) { throw 'Mock API unavailable' }
    return [MockPowerProfile]
}
function powercfg.exe {
    if ($args[0] -eq '/qh') {
        $script:queries++
        # Truncated localized range and AC, without DC: the last two hex values are not a pair.
        return @('Minimum: 0x00000000', 'Maximum: 0x00000064', 'Pas: 0x00000001', 'Secteur: 0x00000032')
    }
    $mock.writes += ($args -join ' ')
    $script:LASTEXITCODE = if ($mock.fail -eq $args[0]) { 5 } else { 0 }
}
function Write-Warning([string]$Message) { $mock.warnings += $Message }

$scheme = '11111111-1111-1111-1111-111111111111'
$sub = '22222222-2222-2222-2222-222222222222'
$setting = '33333333-3333-3333-3333-333333333333'
$active = '44444444-4444-4444-4444-444444444444'
# The desktop plan and Apply must agree on exactly which settings require DC.
foreach ($stmt in $ast.EndBlock.Statements) {
    if ($stmt -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $stmt.Left.Extent.Text -match '^\$script:((?:Guid|Sub)[a-z0-9]+)$' -and
        $stmt.Right.Expression -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        Set-Variable -Name $Matches[1] -Value $stmt.Right.Expression.Value -Scope Script
    }
}
$desktop = @(Get-DesktopPowerSettings)
$paired = @($desktop | Where-Object { $null -ne $_.DC })
Check ($desktop.Count -eq 10 -and $paired.Count -eq 4) 'Expected six AC-only and four paired desktop settings'
foreach ($key in $GuidUsbSuspend,$GuidUsb3Lpm,$GuidHubTimeout,$GuidIdleDisable) {
    Check (@($paired | Where-Object { $_.Set -eq $key -and $_.DC -eq 0 }).Count -eq 1) 'Missing desktop DC guard'
}
$script:queries = 0
function Reset-Fixture {
    $script:mock = @{
        active = $active; activeCalls = 0; unavailable = $false; reads = @(); writes = @(); warnings = @(); fail = ''
        AC = [uint32]7; DC = [uint32]9; acStatus = 0; dcStatus = 0; throwAC = $false
    }
    [MockPowerProfile]::State = $mock
    $script:manifest = [ordered]@{ PowerSettings = @(); SkippedOrProtected = @() }
    $script:backedUpPower = @{}
    $script:skippedPower = @{}
    $script:Plan = [pscustomobject]@{ SkippedPower = $skippedPower }
    $script:skipped = New-Object 'System.Collections.Generic.List[object]'
}

Reset-Fixture
$mock.AC = [uint32]0
$mock.DC = [uint32]::MaxValue
$r = Get-PowerSettingIndices $sub $setting
Check ($r.AC -eq 0 -and $r.DC -eq [uint32]::MaxValue) 'Zero and the full unsigned DWORD must survive readback'
Check ($mock.activeCalls -eq 1 -and $r.SchemeGuid -eq $active -and
       ($mock.reads -join ';') -eq "AC 0 $active $sub $setting;DC 0 $active $sub $setting") 'Resolve SCHEME_CURRENT once for both reads'

Reset-Fixture
$mock.active = [guid]::Empty
foreach ($bad in 'SCHEME_CURRENT','invalid',[guid]::Empty) {
    $r = Get-PowerSettingIndices $sub $setting $bad
    Check ($null -eq $r.AC -and $null -eq $r.DC) 'Unresolved or malformed scheme must not yield indices'
}
Check ($mock.reads.Count -eq 0 -and $mock.activeCalls -eq 1) 'Invalid GUID must not fall back to the current scheme'
$mock.unavailable = $true
$r = Get-PowerSettingIndices $sub $setting $scheme
Check ($null -eq $r.AC -and $null -eq $r.DC) 'API failure must not fall back to incomplete /qh text'

foreach ($side in 'AC','DC') {
    Reset-Fixture
    $mock["${side}Status"] = 2  # Nonzero status with a plausible output value.
    $r = Get-PowerSettingIndices $sub $setting $scheme
    Check ($null -eq $r.$side -and $mock.activeCalls -eq 0) "Ignore failed $side output on explicit scheme"
    Check ($null -eq (& $ReadPlannedPower $scheme $sub $setting $true) -and $skipped.Count -eq 1) 'Do not plan an unreadable pair'
    $mock["${side}Status"] = 0
    Check ($null -eq (& $ReadPlannedPower $scheme $sub $setting $true)) 'A second planning pass cannot undo a skip'
    Check (-not (& $SetPowerTrackedScheme $scheme $sub $setting 0 0)) 'Apply must honor a skip even after readback recovers'
    Check ($mock.writes.Count -eq 0 -and $manifest.PowerSettings.Count -eq 0 -and $manifest.SkippedOrProtected.Count -eq 1) 'No write or rollback entry for a planned skip'

    Reset-Fixture
    $mock["${side}Status"] = 2
    Check (-not (& $SetPowerTrackedScheme $scheme $sub $setting 0 0)) 'Apply still requires a fresh, complete read'
    Check ($mock.writes.Count -eq 0 -and $manifest.PowerSettings.Count -eq 0) 'No write on partial read during Apply'
}

Reset-Fixture
$mock.acStatus = 2
Check ($null -eq (& $ReadPlannedPower SCHEME_CURRENT $sub $setting $false)) 'Skip AC-only when AC is unknown'
$mock.active = $scheme
$mock.acStatus = 0
$mock.dcStatus = 2
Check ((& $ReadPlannedPower SCHEME_CURRENT $sub $setting $false).AC -eq 7) 'The new scheme has its own AC-only decision'
Check (-not (& $SetPowerTrackedScheme $active $sub $setting 0 $null)) 'Keep the skip on the original concrete scheme'
Check (& $SetPowerTrackedScheme SCHEME_CURRENT $sub $setting 0 $null) 'Do not transfer the skip to the new scheme'
Check (($mock.writes -join ';') -eq "/setacvalueindex $scheme $sub $setting 0") 'Only the planned AC-only scheme can change'

Reset-Fixture
$mock.dcStatus = 2
Check ((& $ReadPlannedPower $scheme $sub $setting $false).AC -eq 7) 'AC-only plan does not require DC'
Check (& $SetPowerTrackedScheme $scheme $sub $setting 0 $null) 'AC-only write does not require DC'
Check (($mock.writes -join ';') -eq "/setacvalueindex $scheme $sub $setting 0") 'Only AC should change'
$mock.dcStatus = 0
$mock.AC = [uint32]0
Check (& $SetPowerTrackedScheme $scheme $sub $setting 0 $null) 'No-op should succeed'
Check ($mock.writes.Count -eq 1 -and $manifest.PowerSettings.Count -eq 1) 'No extra write or backup for no-op'

Reset-Fixture
$mock.AC = [uint32]0
Check (& $SetPowerTrackedScheme $scheme $sub $setting 2 $null) 'AC-only write with known DC'
$entry = $manifest.PowerSettings[0] | ConvertTo-Json | ConvertFrom-Json
Check ($entry.PriorAC -eq 0 -and $null -eq $entry.PriorDC) 'Do not back up a known but unrequested battery index'
$mock.AC = [uint32]2
$mock.DC = [uint32]8
Restore-PowerSettingIndices $entry
Check ($mock.writes.Count -eq 2 -and $mock.writes[1] -eq "/setacvalueindex $scheme $sub $setting 0") 'Only AC is owned by this backup'

Reset-Fixture
$mock.AC = [uint32]0
$mock.DC = [uint32]::MaxValue
Check (& $SetPowerTrackedScheme $scheme $sub $setting 0 0) 'DC-only change'
$entry = $manifest.PowerSettings[0] | ConvertTo-Json | ConvertFrom-Json
Check ($null -eq $entry.PriorAC -and ($mock.writes -join ';') -eq "/setdcvalueindex $scheme $sub $setting 0") 'Do not write or back up unchanged AC'
$mock.AC = [uint32]8
$mock.DC = [uint32]0
Restore-PowerSettingIndices $entry
Check ($mock.writes.Count -eq 2 -and $mock.writes[1] -eq "/setdcvalueindex $scheme $sub $setting 4294967295") 'Restore only DC after JSON round-trip'

Reset-Fixture
$mock.fail = '/setacvalueindex'
Check (-not (& $SetPowerTrackedScheme $scheme $sub $setting 0 0)) 'AC write failure must stop the pair'
Check ($manifest.PowerSettings.Count -eq 0 -and $mock.writes.Count -eq 1) 'Failed AC must not create backup or touch DC'
$mock.fail = '/setdcvalueindex'
Check (-not (& $SetPowerTrackedScheme $scheme $sub $setting 0 0)) 'Detect DC write failure'
$entry = $manifest.PowerSettings[0] | ConvertTo-Json | ConvertFrom-Json
Check ($entry.PriorAC -eq 7 -and $null -eq $entry.PriorDC) 'Keep successful AC only on partial failure'
$mock.fail = ''
$mock.AC = [uint32]5
Check (& $SetPowerTrackedScheme $scheme $sub $setting 0 0) 'Repeated setting should merge the first prior per side'
Check ($manifest.PowerSettings.Count -eq 1 -and $manifest.PowerSettings[0].PriorAC -eq 7 -and $manifest.PowerSettings[0].PriorDC -eq 9) 'Preserve both first prior values'

# Older backups included both sides even when only AC was changed.
$pair = $manifest.PowerSettings[0] | ConvertTo-Json | ConvertFrom-Json
foreach ($fault in 'unreadable','invalid') {
    Reset-Fixture
    $mock.AC = [uint32]0
    if ($fault -eq 'unreadable') { $mock.dcStatus = 2 } else { $pair.PriorDC = -1 }
    Restore-PowerSettingIndices $pair
    Check (($mock.writes -join ';') -eq "/setacvalueindex $scheme $sub $setting 7" -and $mock.warnings.Count -eq 1) "Restore available AC despite $fault DC"
}
Reset-Fixture
$pair.PriorDC = 0
$mock.throwAC = $true
Restore-PowerSettingIndices $pair
Check (($mock.writes -join ';') -eq "/setdcvalueindex $scheme $sub $setting 0") 'An AC read exception must not block DC rollback'

Reset-Fixture
$legacy = [pscustomobject]@{ SubGroupGuid = $sub; SettingGuid = $setting; PriorAC = $null }
foreach ($bad in $null,'', '0', $false, 0.5, -1, 4294967296L) {
    $legacy.PriorAC = $bad
    Restore-PowerSettingIndices $legacy
}
Check ($mock.writes.Count -eq 0) 'Missing, null and invalid saved indices must not become zero'
$legacy.PriorAC = 0
$mock.acStatus = 5
Restore-PowerSettingIndices $legacy
Check ($mock.writes.Count -eq 0) 'Do not restore over an unreadable current index'
$mock.acStatus = 0
Restore-PowerSettingIndices $legacy
Check (($mock.writes -join ';') -eq "/setacvalueindex $active $sub $setting 0") 'Restore known zero to the resolved legacy scheme'
# Expand the switcher template in memory. The native loader is only a definition in
# this child scope; the isolated guard below still resolves the mock API.
$switcher = & {
    $native = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-PowerProfileApi'}, $true)
    . ([scriptblock]::Create($native.Extent.Text))
    $generator = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Write-ModeSwitcherScript'}, $true)
    foreach ($stmt in $generator.Body.EndBlock.Statements) {
        if ($stmt -is [System.Management.Automation.Language.AssignmentStatementAst] -and $stmt.Left.Extent.Text -in '$switcherSource','$powerHelpers') {
            if ($stmt.Find({param($n) $n -is [System.Management.Automation.Language.CommandAst]}, $true)) { throw 'Expected template expressions only' }
            . ([scriptblock]::Create($stmt.Extent.Text))
        }
    }
    Parse-Text $switcherSource
}
Check ($switcher.Extent.Text.Contains('PowerGetActiveScheme') -and $switcher.Extent.Text.Contains('LocalFree(scheme)')) 'Missing native helpers in switcher'
$guard = $switcher.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Enable-ProcessorIdle'}, $true)
. ([scriptblock]::Create($guard.Extent.Text))
Reset-Fixture
$SubProcessor = $sub
$mock.acStatus = 2
$blocked = $false
try { Enable-ProcessorIdle $scheme } catch { $blocked = $true }
Check ($blocked -and $mock.writes.Count -eq 0) 'Unverified IDLEDISABLE must stop the switch'
$mock.acStatus = 0
Enable-ProcessorIdle $scheme
Check (($mock.writes -join ';') -eq "/setacvalueindex $scheme $sub $GuidIdleDisable 0") 'Only enable processor idle on known AC'
Check ($queries -eq 0) 'Never parse localized or truncated /qh listings'
'PASS: power index readback, plan, tracked writes, rollback and switcher guard (synthetic only)'
