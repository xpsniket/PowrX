# Builds PowrX release executable, portable folder/ZIP and Inno Setup installer.
# Usage: powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1

$ErrorActionPreference = 'Stop'
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location $root

$cargoToml = Get-Content -Raw (Join-Path $root 'Cargo.toml')
if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw 'Could not read package version from Cargo.toml'
}
$version = $Matches[1]
Write-Host "Building PowrX $version ..." -ForegroundColor Cyan

$cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
if (-not $cargo) {
    $candidate = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (Test-Path $candidate) { $cargo = $candidate }
}
if (-not $cargo) { throw 'cargo was not found. Install Rust from https://rustup.rs and retry.' }

& $cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed with exit code $LASTEXITCODE" }

$exe = Join-Path $root 'target\release\PowrX.exe'
if (-not (Test-Path $exe)) { throw "Release executable not found: $exe" }

$dist = Join-Path $root 'dist'
$appDir = Join-Path $dist 'PowrX'
if (Test-Path $appDir) { Remove-Item -Recurse -Force $appDir }
New-Item -ItemType Directory -Path $appDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $appDir 'assets\fonts') -Force | Out-Null

Copy-Item $exe (Join-Path $appDir 'PowrX.exe')
Copy-Item (Join-Path $root 'LICENSE') $appDir
Copy-Item (Join-Path $root 'README.md') $appDir
Copy-Item (Join-Path $root 'hashes.txt.example') $appDir
Copy-Item (Join-Path $root 'assets\powrx.ico') (Join-Path $appDir 'assets')
Copy-Item (Join-Path $root 'assets\powrx-banner.svg') (Join-Path $appDir 'assets')
Copy-Item (Join-Path $root 'assets\powrx.rc') (Join-Path $appDir 'assets')
Copy-Item (Join-Path $root 'assets\fonts\*') (Join-Path $appDir 'assets\fonts')

$zip = Join-Path $dist "PowrX-$version-portable.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $appDir -DestinationPath $zip -CompressionLevel Optimal
Write-Host "Portable package: $zip" -ForegroundColor Green

$iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
if (-not $iscc) {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
        'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
        'C:\Program Files\Inno Setup 6\ISCC.exe'
    )
    $iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if ($iscc) {
    & $iscc "/DMyAppVersion=$version" (Join-Path $root 'installer\PowrX.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with exit code $LASTEXITCODE" }
    Write-Host "Installer built." -ForegroundColor Green
} else {
    Write-Warning 'Inno Setup (ISCC.exe) was not found. Install Inno Setup 6 to build the setup executable.'
}

$checksumFiles = Get-ChildItem $dist -File | Where-Object { $_.Name -like 'PowrX-*' -and $_.Extension -in '.exe', '.zip' } | Sort-Object Name
$lines = foreach ($file in $checksumFiles) {
    $hash = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($file.Name)"
}
$sums = Join-Path $dist 'SHA256SUMS.txt'
[System.IO.File]::WriteAllLines($sums, [string[]]$lines, [System.Text.UTF8Encoding]::new($false))
Write-Host "Checksums: $sums" -ForegroundColor Green
Write-Host "Release artifacts are in $dist" -ForegroundColor Cyan
