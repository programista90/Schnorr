@echo off
rem Kompiluje schnorr_trzy_konsola.cpp kompilatorem Visual Studio (dowolna wersja od 2017)
setlocal
cd /d "%~dp0"
set "VW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%VW%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
if not exist "%VS%\VC\Auxiliary\Build\vcvars64.bat" ( echo Nie znaleziono Visual Studio z obsluga C++. & exit /b 1 )
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /utf-8 /std:c++14 /O2 /MT /EHsc /W3 schnorr_trzy_konsola.cpp /Fe:schnorr_trzy_konsola.exe
if exist schnorr_trzy_konsola.obj del schnorr_trzy_konsola.obj
