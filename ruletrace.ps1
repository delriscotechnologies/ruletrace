[CmdletBinding(DefaultParameterSetName = 'Port')]
param(
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'Port')][ValidateRange(1, 65535)][int]$Port,
    [Parameter(Mandatory, ParameterSetName = 'All')][switch]$All,
    [Parameter(ParameterSetName = 'Port')][ValidateSet('TCP', 'UDP')][string]$Protocol = 'TCP'
)
Set-StrictMode -Version Latest; $ErrorActionPreference = 'Stop'
function Test-PortSpec {
    param([string[]]$Values, [int]$Target, [string]$Protocol = 'TCP')
    foreach ($value in $Values) { foreach ($part in ($value -split ',')) {
        $part = $part.Trim()
        if ($part -eq 'Any' -or ($part -match '^\d+$' -and [int]$part -eq $Target) -or
            ($part -match '^(\d+)-(\d+)$' -and $Target -ge [int]$Matches[1] -and $Target -le [int]$Matches[2]) -or
            ($part -eq 'RPCEPMAP' -and $Target -eq 135) -or
            ($part -eq 'RPC' -and $Protocol -eq 'TCP' -and $Target -ge 49152 -and $Target -le 65535) -or
            ($part -eq 'IPHTTPS' -and $Protocol -eq 'TCP' -and $Target -eq 443) -or
            ($part -eq 'Teredo' -and $Protocol -eq 'UDP' -and $Target -eq 3544) -or
            ($part -eq 'Ply2Disc' -and (($Protocol -eq 'UDP' -and $Target -eq 1900) -or ($Protocol -eq 'TCP' -and $Target -eq 2869)))) { return $true }
    }}
    $false
}
function Test-RuleProfile {
    param([string]$RuleProfile, [string[]]$ActiveProfiles)
    if ($ActiveProfiles.Count -eq 0) { return 'Unknown' }
    if ($RuleProfile -eq 'Any') { return 'Yes' }
    foreach ($name in ($RuleProfile -split ',')) { if ($ActiveProfiles -contains $name.Trim()) { return 'Yes' } }
    'No'
}
$processNames = @{}
function Convert-Socket {
    param($Items, [string]$Name)
    foreach ($item in $Items) {
        $processId = [int]$item.OwningProcess
        if (-not $processNames.ContainsKey($processId)) {
            $owner = Get-Process -Id $processId -ErrorAction SilentlyContinue; $processNames[$processId] = if ($owner) { $owner.ProcessName } else { 'Unavailable' }; if ($owner) { $owner.Dispose() }
        }
        [pscustomobject]@{ Protocol = $Name; Port = [int]$item.LocalPort; Address = [string]$item.LocalAddress; PID = $processId; Process = $processNames[$processId] }
    }
}
try {
    $queryErrors = @(); $socketErrors = @()
    $activeProfiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue -ErrorVariable +queryErrors |
        Where-Object { $_.IPv4Connectivity -ne 'Disconnected' -or $_.IPv6Connectivity -ne 'Disconnected' } |
        ForEach-Object { $name = [string]$_.NetworkCategory; if ($name -eq 'DomainAuthenticated') { 'Domain' } else { $name } } | Select-Object -Unique)
    $firewallArgs = @{ ErrorAction = 'SilentlyContinue'; ErrorVariable = '+queryErrors' }
    $profileDetails = @(Get-NetFirewallProfile -PolicyStore ActiveStore @firewallArgs | Where-Object { $activeProfiles -contains [string]$_.Name })
    $socketArgs = @{ ErrorAction = 'SilentlyContinue'; ErrorVariable = '+socketErrors' }; if (-not $All) { $socketArgs['LocalPort'] = $Port }
    $tcp = @(if ($All -or $Protocol -eq 'TCP') { Get-NetTCPConnection -State Listen @socketArgs })
    $udp = @(if ($All -or $Protocol -eq 'UDP') { Get-NetUDPEndpoint @socketArgs })
    $queryErrors += @($socketErrors | Where-Object { $_.CategoryInfo.Category -ne 'ObjectNotFound' })
    $socketRows = @(Convert-Socket $tcp 'TCP'; Convert-Socket $udp 'UDP')
    $targets = @(if ($All) { $socketRows | Select-Object Protocol, Port -Unique } else { [pscustomobject]@{ Protocol = $Protocol; Port = $Port } })
    $inboundRules = @{}
    foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -PolicyStore ActiveStore -TracePolicyStore @firewallArgs)) {
        $inboundRules[[string]$rule.Name] = $rule
    }
    $portFilters = @(Get-NetFirewallPortFilter -PolicyStore ActiveStore @firewallArgs)
    $protocolCodes = @{ TCP = '6'; UDP = '17' }
    $matchedEntries = @(
        foreach ($filter in $portFilters) {
            $key = [string]$filter.InstanceID
            if (-not $inboundRules.ContainsKey($key)) { continue }
            $filterProtocol = [string]$filter.Protocol
            $matchedTargets = @($targets | Where-Object {
                $filterProtocol -in @('Any', $_.Protocol, $protocolCodes[$_.Protocol]) -and
                (Test-PortSpec -Values @($filter.LocalPort) -Target $_.Port -Protocol $_.Protocol)
            })
            if ($matchedTargets.Count) { [pscustomobject]@{ Key = $key; Targets = $matchedTargets } }
        }
    )
    $appByRule = @{}; $addrByRule = @{}
    if ($matchedEntries.Count) {
        foreach ($app in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore @firewallArgs)) {
            $appByRule[[string]$app.InstanceID] = $app
        }
        foreach ($addr in @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore @firewallArgs)) {
            $addrByRule[[string]$addr.InstanceID] = $addr
        }
    }
    $ruleRows = @(
        foreach ($entry in $matchedEntries) {
            $key = $entry.Key; $rule = $inboundRules[$key]
            $app = $appByRule[$key]; $addr = $addrByRule[$key]
            $program = if ($app -and $app.Program) { $app.Program -join ', ' } else { 'Any' }
            $remote = if ($addr -and $addr.RemoteAddress) { $addr.RemoteAddress -join ', ' } else { 'Any' }
            $ruleProfile = [string]$rule.Profile
            foreach ($target in $entry.Targets) {
                [pscustomobject]@{ Id = $key; Port = $target.Port; Protocol = $target.Protocol
                    Rule = [string]$rule.DisplayName; Action = [string]$rule.Action
                    State = if ([string]$rule.Enabled -eq 'True') { 'Enabled' } else { 'Disabled' }
                    Profile = $ruleProfile; Applies = Test-RuleProfile $ruleProfile $activeProfiles
                    Program = $program; Remote = $remote; Source = [string]$rule.PolicyStoreSourceType }
            }
        }
    )
    $ruleRows = @($ruleRows | Sort-Object Protocol, Port, Id -Unique)
}
catch { throw "Ruletrace could not query Windows networking data: $($_.Exception.Message)" }
Write-Host ("`nRULETRACE | Target: {0} | Profiles: {1}" -f $(if ($All) { 'All TCP/UDP ports' } else { "$Port/$Protocol" }), $(if ($activeProfiles.Count) { $activeProfiles -join ', ' } else { 'Unknown' })) -ForegroundColor Cyan
foreach ($profile in $profileDetails) { Write-Host ("Firewall   : {0} = {1}" -f $profile.Name, $(if ([string]$profile.Enabled -eq 'True') { 'Enabled' } else { 'Disabled' })) }
if ($queryErrors.Count) { Write-Host 'Warning    : Some networking or firewall data was unavailable; results may be incomplete.' -ForegroundColor Yellow }
if ($All) {
    Write-Host "`nLOCAL PORTS" -ForegroundColor Cyan
    $summaryRows = @(
        foreach ($group in ($socketRows | Group-Object Protocol, Port, PID, Process)) {
            $socket = $group.Group[0]
            $matches = @($ruleRows | Where-Object { $_.Protocol -eq $socket.Protocol -and $_.Port -eq $socket.Port })
            $current = @($matches | Where-Object { $_.State -eq 'Enabled' -and $_.Applies -ne 'No' })
            $status = if (@($current | Where-Object Action -eq 'Block').Count) { 'Block candidate' }
                elseif (@($current | Where-Object Action -eq 'Allow').Count) { 'Allow candidate' }
                elseif (@($matches | Where-Object State -eq 'Enabled').Count) { 'Other-profile candidate' }
                elseif ($matches.Count) { 'Disabled candidate' } else { if ($queryErrors.Count) { 'No accessible rule' } else { 'No port candidate' } }
            [pscustomobject]@{ Protocol = $socket.Protocol; Port = $socket.Port
                Address = @($group.Group.Address | Select-Object -Unique) -join ','
                Process = $socket.Process; PID = $socket.PID; Firewall = $status }
        }
    )
    if ($summaryRows.Count) { $summaryRows | Sort-Object Protocol, Port | Format-Table Protocol, Port, Process, PID, Firewall, Address -AutoSize -Wrap }
    else { Write-Host 'No local TCP listeners or UDP endpoints were found.' -ForegroundColor Yellow }
    Write-Host ("{0} local socket group(s) found." -f $summaryRows.Count); return
}
Write-Host "`nLOCAL SOCKET" -ForegroundColor Cyan
if ($socketRows.Count) { $socketRows | Select-Object Address, PID, Process | Format-Table -AutoSize }
else { Write-Host "No local $Protocol endpoint was found on port $Port." -ForegroundColor Yellow }
Write-Host 'CANDIDATE INBOUND RULES' -ForegroundColor Cyan
if (-not $ruleRows.Count) { Write-Host $(if ($queryErrors.Count) { 'No candidate rule was found in the accessible policy data.' } else { 'No inbound rule has a port and protocol filter that includes this target.' }) }
foreach ($item in ($ruleRows | Sort-Object Action, Rule)) {
    Write-Host ("[{0}] {1}" -f $item.Action.ToUpperInvariant(), $item.Rule) -ForegroundColor $(if ($item.Action -eq 'Block') { 'Red' } else { 'Green' })
    Write-Host ("  State/Profile : {0} / {1} (current: {2})" -f $item.State, $item.Profile, $item.Applies)
    Write-Host ("  Program       : {0}`n  Remote scope  : {1}`n  Source        : {2}" -f $item.Program, $item.Remote, $item.Source)
}
