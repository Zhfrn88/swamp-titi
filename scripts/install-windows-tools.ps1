<#
.SYNOPSIS
  Installer lengkap tooling Swamp Titi (BB V13 Android) di Windows.
  Memasang: Java 11 JRE (jika belum ada), JADX, Apktool, Android Platform Tools (ADB),
  mitmproxy (mitmdump), frida-tools, serta mendaftarkan CLI `bb` / `swamp-titi`.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-tools.ps1 -All
#>
param(
    [switch]$All,
    [switch]$WithFrida,
    [switch]$SkipEditableInstall,
    [string]$ToolsDir = "$env:USERPROFILE\dev\bbv13-tools"
)

$ErrorActionPreference = "Stop"
if ($All) { $WithFrida = $true }

Write-Host "=== Swamp Titi (BB V13 Android) — Full Windows Tooling Installer ==="
$repoRoot = Split-Path -Parent $PSScriptRoot

# 1. Winget packages (Java JRE, JADX, ADB Platform Tools)
if (Get-Command winget -ErrorAction SilentlyContinue) {
    if (-not (Get-Command java -ErrorAction SilentlyContinue)) {
        Write-Host "[1/5] Memasang Java 11 JRE (Azul Zulu) via winget..."
        winget install --id Azul.Zulu.11.JRE -e --accept-package-agreements --accept-source-agreements
    } else {
        Write-Host "[1/5] Java sudah terpasang: $((Get-Command java).Source)"
    }

    if (-not (Get-Command jadx -ErrorAction SilentlyContinue)) {
        Write-Host "[2/5] Memasang JADX via winget (Skylot.Jadx)..."
        winget install --id Skylot.Jadx -e --accept-package-agreements --accept-source-agreements
    } else {
        Write-Host "[2/5] JADX sudah terpasang: $((Get-Command jadx).Source)"
    }

    if (-not (Get-Command adb -ErrorAction SilentlyContinue)) {
        Write-Host "[3/5] Memasang Android Platform Tools (ADB) via winget..."
        winget install --id Google.PlatformTools -e --accept-package-agreements --accept-source-agreements
    } else {
        Write-Host "[3/5] ADB sudah terpasang: $((Get-Command adb).Source)"
    }
} else {
    Write-Warning "winget tidak ditemukan; pasang manual Java 11+, JADX (https://github.com/skylot/jadx/releases), dan ADB."
}

# 2. Apktool wrapper setup if missing
if (-not (Get-Command apktool -ErrorAction SilentlyContinue)) {
    Write-Host "[4/5] Menyiapkan Apktool ke $ToolsDir..."
    New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
    $apktoolJar = Join-Path $ToolsDir "apktool.jar"
    $apktoolBat = Join-Path $ToolsDir "apktool.bat"
    try {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/iBotPeaches/Apktool/releases/latest" -Headers @{ "User-Agent" = "swamp-titi-installer" }
        $jarAsset = $rel.assets | Where-Object { $_.name -like "apktool_*.jar" } | Select-Object -First 1
        if ($jarAsset) {
            Invoke-WebRequest -Uri $jarAsset.browser_download_url -OutFile $apktoolJar
            "@echo off`r`njava -jar `"%~dp0apktool.jar`" %*" | Set-Content -Path $apktoolBat -Encoding ASCII
            Write-Host "    Apktool terpasang di $apktoolBat (tambahkan $ToolsDir ke PATH jika belum)."
        }
    } catch {
        Write-Warning "Gagal mengunduh Apktool otomatis: $_ — unduh manual dari https://apktool.org/"
    }
} else {
    Write-Host "[4/5] Apktool sudah terpasang: $((Get-Command apktool).Source)"
}

# 3. Python optional dynamic tools + editable CLI (`bb`, `swamp-titi`)
Write-Host "[5/5] Memasang dependencies Python (mitmproxy, frida-tools) & CLI editable..."
python -m pip install --upgrade pip
python -m pip install mitmproxy
if ($WithFrida) {
    python -m pip install frida-tools
}
if (-not $SkipEditableInstall) {
    Push-Location $repoRoot
    try {
        python -m pip install --no-build-isolation --no-deps -e .
    } finally {
        Pop-Location
    }
}

Write-Host ""
Write-Host "=== Verifikasi via bb doctor ==="
python (Join-Path $repoRoot "bb") doctor --no-catalog
Write-Host ""
Write-Host "Catatan: Pastikan CLI 'omp' sudah terpasang dan punya model aktif (`omp models --json`)."
