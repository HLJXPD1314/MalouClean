$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "Building PureClean.exe..."
& "$root\.venv\Scripts\pyinstaller.exe" `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name PureClean `
    --icon "$root\assets\app_icon.ico" `
    --add-data "$root\assets\app_icon.ico;assets" `
    --exclude-module PySide6.QtWebEngineCore `
    --exclude-module PySide6.QtWebEngineWidgets `
    --exclude-module PySide6.QtWebEngineQuick `
    --exclude-module PySide6.Qt3DCore `
    --exclude-module PySide6.Qt3DRender `
    --exclude-module PySide6.QtQml `
    --exclude-module PySide6.QtQuick `
    --exclude-module PySide6.QtMultimedia `
    --exclude-module PySide6.QtPdf `
    --exclude-module PySide6.QtSql `
    --exclude-module PySide6.QtCharts `
    --exclude-module PySide6.QtDesigner `
    --exclude-module PySide6.QtNetwork `
    "$root\main.py"

if (Test-Path "$root\dist\PureClean.exe") {
    $sizeMB = [math]::Round((Get-Item "$root\dist\PureClean.exe").Length / 1MB, 2)
    Write-Host "Build succeeded: $root\dist\PureClean.exe ($sizeMB MB)"
} else {
    Write-Error "Build failed: dist\PureClean.exe not found"
}
