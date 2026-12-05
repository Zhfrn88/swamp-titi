<#
.SYNOPSIS
  Helper opsional untuk memasang tooling Android tambahan di Windows (jadx, mitmproxy, frida-tools).
  Jalankan: powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-tools.ps1
#>
param(
    [switch]$WithFrida
)

$ErrorActionPreference = "Stop"

Write-Host "=== BB V13 Android — Windows Optional Tooling Installer ==="

if (Get-Command winget -ErrorAction SilentlyContinue) {
    Write-Host "[1/2] Memasang jadx via winget (Skylot.Jadx)..."
    winget install --id Skylot.Jadx -e --accept-package-agreements --accept-source-agreements
} else {
    Write-Warning "winget tidak ditemukan; unduh jadx manual dari https://github.com/skylot/jadx/releases"
}

Write-Host "[2/2] Memasang mitmproxy (mitmdump) via pip..."
python -m pip install --user mitmproxy

if ($WithFrida) {
    Write-Host "[+] Memasang frida-tools via pip..."
    python -m pip install --user frida-tools
}

Write-Host ""
Write-Host "Selesai. Jalankan `bb doctor` di terminal baru untuk verifikasi."
