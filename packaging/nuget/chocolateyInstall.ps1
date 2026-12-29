# Runs when Chocolatey installs or updates this package. An update keeps all choices.
$ErrorActionPreference = 'Stop'
$arch = if ('ARM64' -in $env:PROCESSOR_ARCHITECTURE, $env:PROCESSOR_ARCHITEW6432) { 'arm64' } else { 'amd64' }
$there = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\dwaalspoor-vpn') -and (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\dwaalspoor-vpn')
$how = if ($there) { '-install -update -quiet' } else { '-install -auto -menu -relay -quiet' }
Install-ChocolateyInstallPackage -PackageName 'dwaalspoor-vpn' -FileType 'exe' -SilentArgs $how -File (Join-Path $PSScriptRoot "setup-$arch.exe")
