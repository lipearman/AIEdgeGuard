<#
EdgeGuard host isolation: Wazuh active response for Windows agents.

Install next to edgeguard-isolate.cmd in
  C:\Program Files (x86)\ossec-agent\active-response\bin\
The EdgeGuard API runs it through the Wazuh manager only after two different
named people approved (docs/containment.md). By hand (elevated):
  .\edgeguard-isolate.ps1 -Action isolate -Seconds 900 -DryRun
  .\edgeguard-isolate.ps1 -Action isolate -Seconds 900
  .\edgeguard-isolate.ps1 -Action release
  .\edgeguard-isolate.ps1 -Action status

Isolation = two Windows Firewall BLOCK rules (in + out) whose remote address
is every IPv4 address EXCEPT the Wazuh manager(s) from ossec.conf and the
optional peers in edgeguard-isolate.allow, plus all of IPv6. Block rules beat
allow rules, so existing exceptions (RDP, SMB, ...) cannot leak through.
Fail-safes:
  * no manager address found -> refuse
  * a one-shot scheduled task (SYSTEM) removes the rules after the TTL and
    runs when available if the host was off at that time
  * the TTL is clamped to 60..86400 s; a stale task cannot end a newer isolation
#>
[CmdletBinding()]
param(
  [string]$Action = "",
  [int]$Seconds = 900,
  [string]$Token = "",
  [switch]$DryRun
)
$ErrorActionPreference = "Stop"
$Group = "EdgeGuard isolate"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) # ...\ossec-agent
$Conf = Join-Path $Root "ossec.conf"
$AllowFile = Join-Path $Root "edgeguard-isolate.allow"
$Log = Join-Path $Root "active-response\active-responses.log"
$TokenFile = Join-Path $Root "edgeguard-isolate.token"
$TaskName = "EdgeGuardIsolateRelease"
if (Test-Path (Join-Path $Root "edgeguard-isolate.dryrun")) { $DryRun = $true }

function Write-Log([string]$m) {
  $line = "{0} edgeguard-isolate: {1}" -f (Get-Date).ToUniversalTime().ToString("yyyy/MM/dd HH:mm:ss"), $m
  try { Add-Content -Path $Log -Value $line -Encoding ascii } catch {}
  [Console]::Error.WriteLine($line)
}

# ---- arguments: parameters or one JSON line from Wazuh on stdin ------------
if (-not $Action) {
  $line = [Console]::In.ReadLine() # one line only; execd may keep stdin open
  try { $msg = $line | ConvertFrom-Json } catch { Write-Log "refused: stdin is not JSON"; exit 2 }
  $extra = @($msg.parameters.extra_args)
  $Action = [string]$extra[0]
  if ($extra.Count -gt 1) {
    if (-not ([string]$extra[1] -match '^\d{1,6}$')) { Write-Log "refused: bad duration"; exit 2 }
    $Seconds = [int]$extra[1]
  }
  if ($msg.command -eq "delete") { $Action = "release" }
}
if ($Action -notin @("isolate", "release", "status", "release-timer")) {
  Write-Log "refused: unknown action '$Action'"; exit 2
}
$Seconds = [Math]::Min([Math]::Max($Seconds, 60), 86400)

# ---- peers that stay reachable ----------------------------------------------
function Get-Managers {
  if (-not (Test-Path $Conf)) { return @() }
  $text = (Get-Content -Raw $Conf) -replace '<\?xml[^>]*\?>', ''
  [xml]$x = "<root>" + $text + "</root>"
  $hosts = $x.SelectNodes("//client/server/address") | ForEach-Object { $_.InnerText.Trim() }
  foreach ($h in $hosts) {
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($h, [ref]$ip)) { $ip }
    else { try { [System.Net.Dns]::GetHostAddresses($h) } catch {} }
  }
}
function Get-Extra {
  if (-not (Test-Path $AllowFile)) { return @() }
  foreach ($l in Get-Content $AllowFile) {
    $l = ($l -replace '#.*', '').Trim()
    $ip = $null
    if ($l -and [System.Net.IPAddress]::TryParse($l, [ref]$ip)) { $ip }
  }
}
function ConvertTo-UInt32([System.Net.IPAddress]$ip) {
  $b = $ip.GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0)
}
function ConvertTo-IPString([uint32]$n) {
  $b = [BitConverter]::GetBytes($n); [Array]::Reverse($b); ([System.Net.IPAddress]$b).ToString()
}
# Every IPv4 address except the given ones, as "a-b" ranges.
function Get-Complement([uint32[]]$keep) {
  $ranges = @(); [uint64]$start = 0
  foreach ($k in ($keep | Sort-Object -Unique)) {
    if ([uint64]$k -gt $start) { $ranges += "{0}-{1}" -f (ConvertTo-IPString ([uint32]$start)), (ConvertTo-IPString ([uint32]($k - 1))) }
    $start = [uint64]$k + 1
  }
  if ($start -le [uint32]::MaxValue) { $ranges += "{0}-255.255.255.255" -f (ConvertTo-IPString ([uint32]$start)) }
  $ranges
}

function Invoke-Release([string]$why) {
  $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
  if (-not $rules) { Write-Log "release: not isolated"; return }
  if ($DryRun) { Write-Log "dry-run: would remove $(@($rules).Count) rule(s)"; return }
  $rules | Remove-NetFirewallRule
  Remove-Item $TokenFile -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Write-Log "released ($why): network restored"
}

switch ($Action) {
  "status" {
    $r = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    if ($r) { "isolated"; $r | Select-Object DisplayName, Direction, Action } else { "not isolated" }
    exit 0
  }
  "release" { Invoke-Release "requested"; exit 0 }
  "release-timer" {
    $current = (Get-Content $TokenFile -ErrorAction SilentlyContinue) -join ""
    if ($current -ne $Token) { Write-Log "release timer $Token is stale; ignored"; exit 0 }
    Invoke-Release "TTL"; exit 0
  }
}

# ---- isolate -------------------------------------------------------------------
$managers = @(Get-Managers | Where-Object { $_.AddressFamily -eq "InterNetwork" })
if (-not $managers) {
  Write-Log "refused: no IPv4 Wazuh manager address in $Conf; isolating would cut the host off"
  exit 4
}
$keep = @($managers) + @(Get-Extra | Where-Object { $_.AddressFamily -eq "InterNetwork" }) |
  Where-Object { -not $_.ToString().StartsWith("127.") }
$block = @(Get-Complement ([uint32[]]@($keep | ForEach-Object { ConvertTo-UInt32 $_ }))) + @("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
$allowText = ($keep | ForEach-Object { $_.ToString() }) -join ", "

if ($DryRun) {
  Write-Log "dry-run: would isolate for ${Seconds}s, allowing: $allowText"
  "Block rule remote addresses:"; $block
  exit 0
}

# Replace an earlier isolation (the TTL restarts).
Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
foreach ($dir in "Inbound", "Outbound") {
  New-NetFirewallRule -DisplayName "EdgeGuard isolate ($dir)" -Group $Group -Direction $dir `
    -Action Block -RemoteAddress $block -Profile Any -Enabled True | Out-Null
}
# Block rules only bite when the firewall is on.
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
$Token = "{0}-{1}" -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $PID
Set-Content -Path $TokenFile -Value $Token -Encoding ascii
$ps = Join-Path $PSHOME "powershell.exe"
$arg = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action release-timer -Token $Token"
$task = New-ScheduledTaskAction -Execute $ps -Argument $arg
$when = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds($Seconds)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $task -Trigger $when -Settings $settings `
  -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Write-Log "isolated for ${Seconds}s (token $Token); allowed peers: $allowText"
exit 0
