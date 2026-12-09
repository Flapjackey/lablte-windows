@echo off
setlocal
set "app=%~dp0dist\LabLTE-1.1.0-win64\LabLTE.exe"
if not exist "%app%" (
    echo Extract dist\LabLTE-1.1.0-win64.zip into dist. See BUILD.md.
    exit /b 1
)
start "" "%app%"
