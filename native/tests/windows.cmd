@echo off
setlocal
rem Run from the folder holding the Windows release ZIP.
set "VSROOT="
for /f "tokens=*" %%I in ('"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath') do set "VSROOT=%%I"
if not defined VSROOT exit /b 1
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" || exit /b 1
python -m zipfile -e talos-native-windows-x64.zip windows-sdk-check || exit /b 1
cd windows-sdk-check || exit /b 1
set "TALOS_LIBRARY=%CD%\talos_native.dll"
cl /nologo /W4 /WX /D_CRT_SECURE_NO_WARNINGS /std:c11 /utf-8 /Inative\include native\examples\client.c talos_native.dll.lib /Fe:client-c.exe || exit /b 1
cl /nologo /W4 /WX /D_CRT_SECURE_NO_WARNINGS /EHsc /std:c++17 /utf-8 /Inative\include native\examples\client.cpp talos_native.dll.lib /Fe:client-cpp.exe || exit /b 1
python native\tests\smoke.py .\client-c.exe .\client-cpp.exe
exit /b %ERRORLEVEL%
