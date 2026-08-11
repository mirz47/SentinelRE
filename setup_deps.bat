@echo off
setlocal

where git >nul 2>&1
if errorlevel 1 (
    echo [SentinelRE] Git was not found in PATH.
    echo Install Git for Windows and run this script again.
    exit /b 1
)

if not exist "third_party" mkdir "third_party"

if not exist "third_party\imgui\imgui.cpp" (
    echo [SentinelRE] Downloading Dear ImGui v1.92.9b-docking...
    git clone --depth 1 --branch v1.92.9b-docking https://github.com/ocornut/imgui.git "third_party\imgui"
    if errorlevel 1 goto :failed
) else (
    echo [SentinelRE] Dear ImGui already exists.
)

if not exist "third_party\zydis\include\Zydis\Zydis.h" (
    echo [SentinelRE] Downloading Zydis v4.1.1 and Zycore...
    git clone --depth 1 --branch v4.1.1 --recurse-submodules --shallow-submodules https://github.com/zyantific/zydis.git "third_party\zydis"
    if errorlevel 1 goto :failed
) else (
    echo [SentinelRE] Zydis already exists. Checking submodules...
    git -C "third_party\zydis" submodule update --init --recursive
    if errorlevel 1 goto :failed
)

echo.
echo [SentinelRE] Dependencies are ready.
echo Open SentinelRE.sln in Visual Studio and build x64 Debug or Release.
exit /b 0

:failed
echo.
echo [SentinelRE] Dependency setup failed.
echo If a partial third_party folder was created, remove that dependency folder and run this script again.
exit /b 1
