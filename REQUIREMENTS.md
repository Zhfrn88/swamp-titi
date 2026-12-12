# Swamp Titi (`BB V13 Android`) — Full System & Tooling Requirements

Swamp Titi dibangun dengan **Python 3.11+ stdlib-only** untuk inti mesin HTTP/APK/Oracle, namun agar **seluruh kemampuan** (dekompilasi Java/Kotlin, ekstraksi resource/smali, kontrol emulator/ADB, capture HTTPS live, Frida observer, dan mode interaktif multi-model) aktif penuh (`READY`), siapkan komponen berikut.

---

## 1. Ringkasan Kebutuhan

| Komponen | Level | Fungsi di Swamp Titi |
| --- | --- | --- |
| **Python >= 3.11** | **Required** | Runtime utama (`bb` & `swamp-titi`) |
| **OMP CLI (`omp`)** | **Required** (untuk mode AI/OMP) | Control plane interaktif (`bb android -omp`) & headless JSON client (`--live`) |
| **Java JRE/JDK >= 11** | **Recommended** | Runtime untuk `jadx`, `apktool`, dan `apkanalyzer` |
| **JADX (`jadx`)** | **Recommended** | Dekompilasi Java/Kotlin untuk Retrofit routes, DeepLink -> WebView/API chains, dan client trust gates |
| **Android SDK (`adb`, `aapt2`, `apkanalyzer`, `emulator`)** | **Recommended** | Kontrol device/emulator, Pull Split-APK, decode manifest/resources, verifikasi PoC `adb shell` |
| **Apktool (`apktool`)** | **Optional** | Decode resource XML (`res/xml/`) dan smali penuh |
| **`mitmproxy` (`mitmdump`)** | **Optional** | Capture trafik HTTPS live (fallback offline tetap bisa lewat import `.har`) |
| **`frida-tools` (`frida`)** | **Optional** | Telemetry OkHttp header/URL runtime |

---

## 2. Instalasi Cepat (Windows)

Jalankan PowerShell di folder repo:

```powershell
# 1. Pasang paket Python opsional (mitmdump, frida-tools) & register perintah global `bb`
python -m pip install -r requirements.txt
python -m pip install --no-build-isolation -e .

# 2. Pasang tools Android eksternal lengkap (Java, jadx, apktool, adb, mitmproxy, frida)
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-tools.ps1 -All
```

> **Catatan `omp`:** Pastikan CLI **OMP** (`omp`) sudah terpasang dan model/gateway kamu dikonfigurasi (`omp models --json`).  
> **Catatan Android SDK (`aapt2`, `apkanalyzer`, `emulator`):** Jika belum punya Android SDK, pasang lewat Android Studio SDK Manager atau `sdkmanager` ke `%USERPROFILE%\dev\android-sdk` atau `%LOCALAPPDATA%\Android\Sdk` (terdeteksi otomatis oleh `bb doctor`).

---

## 3. Instalasi Cepat (Linux / Kali / Ubuntu)

```bash
# 1. Pasang paket sistem & Android tools (openjdk, jadx, apktool, adb, aapt) + pip tools
chmod +x ./scripts/install-linux-tools.sh
./scripts/install-linux-tools.sh --all

# 2. Pasang paket Python & register perintah global `bb`
python3 -m pip install -r requirements.txt
python3 -m pip install --no-build-isolation -e .
```

---

## 4. Verifikasi Kesiapan Mesin

Jalankan perintah diagnostik bawaan sebelum melakukan hunt:

```bash
bb doctor
```

Pastikan minimal bagian ini berstatus `OK` / `READY`:
- `python>=3.11`: `OK`
- `omp binary` & `omp catalog`: `OK`
- `jadx`, `java`, `aapt2`, `adb`, `apktool`: `OK`
- `Capabilities -> interactive_omp`, `static_apk_basic`, `static_apk_deep_java`, `har_import_and_api_verify`: **`READY`**
- Bila ingin uji langsung ke HP/emulator (untuk `runtime_adb`, `live_https_capture`, `frida_runtime_observer`), nyalakan emulator/AVD atau colokkan device USB debugging hingga `adb devices` terdeteksi.
