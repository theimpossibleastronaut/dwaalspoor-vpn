# Downloads the official, signed Wintun driver library and puts it next to
# dwaalspoor-vpn.exe. The SHA-256 checksum is the one published on wintun.net.
$ErrorActionPreference = 'Stop'
$url = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$sum = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$zip = Join-Path $env:TEMP 'wintun-0.14.1.zip'
$dir = Join-Path $env:TEMP 'wintun-0.14.1'
Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
if ((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() -ne $sum) { Remove-Item $zip; throw 'Wrong checksum, nothing installed.' }
Expand-Archive $zip -DestinationPath $dir -Force
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
Copy-Item (Join-Path $dir "wintun\bin\$arch\wintun.dll") $PSScriptRoot -Force
Remove-Item $zip, $dir -Recurse
Write-Host "wintun.dll ($arch) is ready in $PSScriptRoot"
