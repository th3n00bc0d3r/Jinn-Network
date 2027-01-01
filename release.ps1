# Makes artifacts\JinnNetwork-<version>-win-x64.zip, ready to install without the .NET SDK.
$ErrorActionPreference = 'Stop'
$version = ([xml](Get-Content "$PSScriptRoot\Directory.Build.props")).Project.PropertyGroup.Version
$name = "JinnNetwork-$version-win-x64"; $art = Join-Path $PSScriptRoot 'artifacts'; $root = Join-Path $art $name
if (Test-Path $art) { Remove-Item $art -Recurse -Force }
foreach ($p in 'Jinn.App', 'Jinn.Service') {
    # No debug files, and no paths from the build PC inside the programs.
    dotnet publish "$PSScriptRoot\src\$p" -c Release -r win-x64 --self-contained -o "$root\dist" -v q -nologo -p:DebugType=none -p:DebugSymbols=false "-p:PathMap=$PSScriptRoot=/jinn"
    if ($LASTEXITCODE -ne 0) { throw "Building $p failed." }
}
Get-ChildItem "$root\dist" -Recurse -Filter *.pdb | Remove-Item
Copy-Item "$PSScriptRoot\Install.cmd", "$PSScriptRoot\install.ps1", "$PSScriptRoot\uninstall.ps1", "$PSScriptRoot\LICENSE" $root
$lic = New-Item -ItemType Directory "$root\licences"
$dotnet = Split-Path (Get-Command dotnet).Source; $nuget = "$env:USERPROFILE\.nuget\packages"
Copy-Item "$dotnet\LICENSE.txt" "$lic\dotnet-LICENSE.txt"; Copy-Item "$dotnet\ThirdPartyNotices.txt" "$lic\dotnet-ThirdPartyNotices.txt"
$web = (Get-ChildItem "$nuget\microsoft.web.webview2" -Recurse -Filter LICENSE.txt | Select-Object -Last 1).DirectoryName
Copy-Item "$web\LICENSE.txt" "$lic\WebView2-LICENSE.txt"; Copy-Item "$web\NOTICE.txt" "$lic\WebView2-NOTICE.txt"
Copy-Item "$PSScriptRoot\src\Jinn.App\Assets\map\LICENSE" "$lic\Leaflet-LICENSE.txt"
@'
Jinn Network includes these parts, each under its own licence:

.NET runtime, WPF, Microsoft.Data.Sqlite, TraceEvent   MIT, Microsoft / .NET Foundation (dotnet-LICENSE.txt, dotnet-ThirdPartyNotices.txt)
Microsoft Edge WebView2 SDK                            WebView2-LICENSE.txt, WebView2-NOTICE.txt
SQLitePCLRaw                                           Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0
SQLite                                                 Public domain
Leaflet 1.9.4                                          BSD 2-Clause (Leaflet-LICENSE.txt)
Natural Earth country shapes                           Public domain
IP Geolocation by DB-IP, https://db-ip.com             CC BY 4.0, https://creativecommons.org/licenses/by/4.0/ (converted to a compact format)
'@ | Set-Content "$lic\README.txt" -Encoding utf8
Compress-Archive $root "$root.zip"
# A plain line feed, because sha256sum does not accept Windows line endings.
[IO.File]::WriteAllText("$art\SHA256SUMS.txt", "$((Get-FileHash "$root.zip" -Algorithm SHA256).Hash.ToLower())  $name.zip`n")
Get-Content "$art\SHA256SUMS.txt"
