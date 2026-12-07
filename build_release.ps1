$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$py = "$root\.venv\Scripts\python.exe"
$pyi = "$root\.venv\Scripts\pyinstaller.exe"

$relRoot = "$root\dist\release"
$pkgDir = "$relRoot\马喽净盘_安装包"
$pakDir = "$pkgDir\packages"

if (Test-Path $relRoot) { Remove-Item -Recurse -Force $relRoot }
New-Item -ItemType Directory -Force -Path $pakDir | Out-Null

Write-Host "1/4 Building MalouClean main app (--onedir real multi-file layout)..."
& $pyi `
    --noconfirm --clean --onedir --windowed `
    --name "马喽净盘" `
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

$onedirOut = "$root\dist\马喽净盘"
if (-not (Test-Path "$onedirOut\马喽净盘.exe")) {
    Write-Error "Build failed: $onedirOut\马喽净盘.exe not found"
}
if (Test-Path "$onedirOut\Data") {
    Remove-Item -Recurse -Force "$onedirOut\Data"
}

Write-Host "2/4 Packing app multi-file bundle into packages\malou_app.pak..."
$pakPath = "$pakDir\malou_app.pak"
& $py -c "
import os, zipfile
src = r'$onedirOut'
dst = r'$pakPath'
with zipfile.ZipFile(dst, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for r, dirs, files in os.walk(src):
        for fn in files:
            fp = os.path.join(r, fn)
            arc = os.path.relpath(fp, src)
            zf.write(fp, arc)
print('PAK_BYTES:', os.path.getsize(dst))
"

Write-Host "3/4 Building MalouSetup installer/uninstaller wizard..."
& $pyi `
    --noconfirm --clean --onefile --windowed `
    --name MalouSetup `
    --paths "$root" `
    --hidden-import ui.theme `
    --hidden-import ui.animations `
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
    "$root\installer\setup_wizard.py"

Copy-Item "$root\dist\MalouSetup.exe" "$pkgDir\马喽净盘_安装向导.exe" -Force

Write-Host "4/4 Copying editable TXT folders and creating UTF-8 ZIP archive..."
Copy-Item "$root\installer\templates\安装说明" "$pkgDir\安装说明" -Recurse -Force
Copy-Item "$root\installer\templates\用户协议" "$pkgDir\用户协议" -Recurse -Force

$zipPath = "$root\dist\马喽净盘_安装包.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
& $py -c "
import os, zipfile
pkg_dir = r'$pkgDir'
zip_path = r'$zipPath'
parent = os.path.dirname(pkg_dir)
with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for r, dirs, files in os.walk(pkg_dir):
        for fn in files:
            fp = os.path.join(r, fn)
            arc = os.path.relpath(fp, parent)
            zf.write(fp, arc)
print('ZIP_BYTES:', os.path.getsize(zip_path))
"
Write-Host "Release package ready: $zipPath"
