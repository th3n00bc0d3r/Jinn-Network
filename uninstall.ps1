#Requires -RunAsAdministrator
# Removes Jinn Network. Rules and history stay unless -DeleteData is given.
param([switch]$DeleteData)
$ErrorActionPreference = 'Stop'
$to = Join-Path $env:ProgramFiles 'Jinn Network'
if (Get-Service JinnNetwork -ErrorAction SilentlyContinue) { Stop-Service JinnNetwork -Force; sc.exe delete JinnNetwork | Out-Null }
Get-Process JinnNetwork, JinnService -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$to\*" } | ForEach-Object { Stop-Process $_ -Force; $_.WaitForExit(5000) | Out-Null }
foreach ($s in 'JinnNetwork-Traffic', 'JinnNetwork-Names') { if (Get-EtwTraceSession -Name $s -ErrorAction SilentlyContinue) { Stop-EtwTraceSession -Name $s } }
if (Get-ScheduledTask -TaskName 'Jinn Network' -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName 'Jinn Network' -Confirm:$false }
foreach ($p in $to, "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Jinn Network.lnk") { if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
if ($DeleteData -and (Test-Path "$env:ProgramData\JinnNetwork")) { Remove-Item "$env:ProgramData\JinnNetwork" -Recurse -Force }
Write-Host 'Jinn Network is removed.'
