# Reproducible static linux/arm64 build + ELF header verification + offline staging bundle (§8, §10)
$ErrorActionPreference = "Stop"

$env:Path = "C:\Program Files\Go\bin;" + $env:Path
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root

$outDir = Join-Path $root "dist\staging-arm64"
if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }

$binDir = Join-Path $outDir "autoroute\usr\bin"
New-Item -ItemType Directory -Force -Path $binDir,
    (Join-Path $outDir "autoroute\etc\config"),
    (Join-Path $outDir "autoroute\etc\init.d"),
    (Join-Path $outDir "autoroute\usr\share\autoroute"),
    (Join-Path $outDir "luci-app-autoroute") | Out-Null

$env:CGO_ENABLED = "0"
$env:GOOS = "linux"
$env:GOARCH = "arm64"

$binPath = Join-Path $binDir "autoroute"
go build -trimpath -ldflags="-s -w" -o $binPath ./cmd/autoroute

# Verify ELF64 AArch64 header (Magic 7F 45 4C 46, Class 02, Little-Endian 01, Machine 0x00B7)
$hdr = [System.IO.File]::ReadAllBytes($binPath)[0..19]
$isELF = ($hdr[0] -eq 0x7F -and $hdr[1] -eq 0x45 -and $hdr[2] -eq 0x4C -and $hdr[3] -eq 0x46)
$is64  = ($hdr[4] -eq 0x02)
$isAArch64 = ($hdr[18] -eq 0xB7 -and $hdr[19] -eq 0x00)
if (-not ($isELF -and $is64 -and $isAArch64)) {
    throw "ELF header check failed! Not a valid 64-bit AArch64 ELF binary."
}

Copy-Item "files\etc\config\autoroute" (Join-Path $outDir "autoroute\etc\config\autoroute")
Copy-Item "files\etc\init.d\autoroute" (Join-Path $outDir "autoroute\etc\init.d\autoroute")
Copy-Item "files\etc\init.d\autoroute-watchdog" (Join-Path $outDir "autoroute\etc\init.d\autoroute-watchdog")
Copy-Item "scripts\rollback\rollback.sh" (Join-Path $outDir "autoroute\usr\share\autoroute\rollback.sh")
Copy-Item "scripts\rollback\watchdog-loop.sh" (Join-Path $outDir "autoroute\usr\share\autoroute\watchdog-loop.sh")
Copy-Item "scripts\doctor\collect-env.sh" (Join-Path $outDir "autoroute\usr\share\autoroute\collect-env.sh")
Copy-Item -Recurse "packages\luci-app-autoroute\htdocs" (Join-Path $outDir "luci-app-autoroute\htdocs")
Copy-Item -Recurse "packages\luci-app-autoroute\root" (Join-Path $outDir "luci-app-autoroute\root")

$hash = (Get-FileHash -Algorithm SHA256 $binPath).Hash.ToLower()
$size = (Get-Item $binPath).Length
$mib = [math]::Round($size / 1MB, 2)

"$hash  autoroute/usr/bin/autoroute" | Set-Content -Encoding ASCII (Join-Path $outDir "SHA256SUMS.txt")

$manifest = @{
    version = "0.1.0-alpha"
    artifact_type = "OFFLINE_STAGING_BUNDLE (NOT_AN_APK)"
    apk_status = "BLOCKED: OpenWrt/Kwrt 25.12 APK SDK not present on Windows host; use packages/*/Makefile inside Linux OpenWrt SDK"
    binary_arch = "linux/arm64 (ELF64 AArch64 static CGO_ENABLED=0)"
    binary_size_bytes = $size
    binary_size_mib = $mib
    binary_sha256 = $hash
    built_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
} | ConvertTo-Json -Depth 4
$manifest | Set-Content -Encoding UTF8 (Join-Path $outDir "MANIFEST.json")

Write-Output "OK: $binPath ($mib MiB, ELF64 AArch64 verified, SHA256=$hash)"
