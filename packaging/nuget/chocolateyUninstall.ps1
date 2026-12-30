# Your keys and settings stay, in C:\ProgramData\dwaalspoor-vpn.
$ErrorActionPreference = 'Stop'
$entry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\dwaalspoor-vpn' -ErrorAction SilentlyContinue
if ($entry) {
  Uninstall-ChocolateyPackage -PackageName 'dwaalspoor-vpn' -FileType 'exe' -SilentArgs '-remove -quiet' -File (Join-Path $entry.InstallLocation 'Dwaalspoor.exe')
}
