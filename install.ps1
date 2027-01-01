#Requires -RunAsAdministrator
# Builds Jinn Network (or uses the ready-made files in a release zip), installs it in Program Files with its service, and opens it.
param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$dist = Join-Path $PSScriptRoot 'dist'
$to = Join-Path $env:ProgramFiles 'Jinn Network'
if (-not $SkipBuild -and (Test-Path "$PSScriptRoot\src")) {
    foreach ($p in 'Jinn.App', 'Jinn.Service') {
        dotnet publish "$PSScriptRoot\src\$p" -c Release -r win-x64 --self-contained -o $dist -v q -nologo
        if ($LASTEXITCODE -ne 0) { throw "Building $p failed." }
    }
}
foreach ($f in 'JinnNetwork.exe', 'JinnService.exe') { if (-not (Test-Path "$dist\$f")) { throw "dist\$f is missing. Run without -SkipBuild." } }

# Update in place: stop the old version, replace its files, keep rules and history.
if (Get-Service JinnNetwork -ErrorAction SilentlyContinue) { Stop-Service JinnNetwork -Force }
Get-Process JinnNetwork, JinnService -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$to\*" } | ForEach-Object { Stop-Process $_ -Force; $_.WaitForExit(5000) | Out-Null }
if (Test-Path $to) { Remove-Item $to -Recurse -Force }
Copy-Item $dist $to -Recurse
Get-ChildItem $to -Recurse -File | Unblock-File # clears the "downloaded from the internet" mark, which would stop the service files from opening

if (-not (Get-Service JinnNetwork -ErrorAction SilentlyContinue)) {
    New-Service -Name JinnNetwork -DisplayName 'Jinn Network' -Description 'Watches network connections and applies your Jinn Network rules.' -BinaryPathName "`"$to\JinnService.exe`"" -StartupType Automatic -DependsOn BFE | Out-Null
}
sc.exe failure JinnNetwork reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
Start-Service JinnNetwork

$start = Start-Process "$to\JinnNetwork.exe" '--startup on' -Wait -PassThru
if ($start.ExitCode -ne 0) { Write-Warning 'The tray icon could not be set to open at sign-in. Try again in Settings.' }
$link = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Jinn Network.lnk")
$link.TargetPath = "$to\JinnNetwork.exe"; $link.WorkingDirectory = $to; $link.Save()
Start-Process "$to\JinnNetwork.exe"
Write-Host "Installed in $to. The service is $((Get-Service JinnNetwork).Status.ToString().ToLower())."
