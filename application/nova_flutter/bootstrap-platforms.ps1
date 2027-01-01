param(
    [switch]$SkipAnalyze
)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

Write-Host "NOVA Recon X - Flutter platform bootstrap" -ForegroundColor Cyan
Write-Host "Project: $ProjectRoot"

if (-not (Get-Command flutter -ErrorAction SilentlyContinue)) {
    throw "Flutter was not found on PATH. Install Flutter stable and reopen PowerShell."
}

Push-Location $ProjectRoot
try {
    $nativeFolders = @("windows", "android")
    $existing = @($nativeFolders | Where-Object { Test-Path (Join-Path $ProjectRoot $_) })
    if ($existing.Count -gt 0) {
        Write-Host "Existing platform folder(s) detected: $($existing -join ', ')." -ForegroundColor Yellow
        Write-Host "Skipping platform generation to avoid overwriting native configuration."
    }
    else {
        flutter create --platforms=windows,android --org com.novareconx --project-name nova_recon_x .
        if ($LASTEXITCODE -ne 0) { throw "flutter create failed with exit code $LASTEXITCODE." }
    }

    flutter pub get
    if ($LASTEXITCODE -ne 0) { throw "flutter pub get failed with exit code $LASTEXITCODE." }

    dart format lib
    if ($LASTEXITCODE -ne 0) { throw "dart format failed with exit code $LASTEXITCODE." }

    if (-not $SkipAnalyze) {
        flutter analyze
        if ($LASTEXITCODE -ne 0) { throw "flutter analyze failed with exit code $LASTEXITCODE." }
    }

    Write-Host ""
    Write-Host "Flutter platform bootstrap completed." -ForegroundColor Green
    Write-Host "Run desktop: flutter run -d windows"
    Write-Host "Build Android: flutter build apk --release"
}
finally {
    Pop-Location
}
