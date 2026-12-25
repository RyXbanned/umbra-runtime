# Build script for the Umbra suite (w64devkit g++ x64 static, or any x86_64-w64-mingw32-g++)
param(
    [string]$Gcc = "$env:LOCALAPPDATA\Temp\opencode\w64devkit\w64devkit\bin\g++.exe"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $root "build"
$tout = Join-Path $root "test\out"
New-Item -ItemType Directory -Force -Path $out | Out-Null
New-Item -ItemType Directory -Force -Path $tout | Out-Null

$common = @("-std=c++17", "-O2", "-s", "-static", "-static-libgcc", "-static-libstdc++")

# guardian DLL (release + probe test build)
& $Gcc @common "-shared" "-Wall" "-Wextra" "-o" "$out\BstkRuntime.dll" "$root\src\bstk_runtime.cpp" -lpsapi
if ($LASTEXITCODE -ne 0) { throw "runtime build failed" }
& $Gcc @common "-DBSTK_TEST_PROBE" "-shared" "-o" "$out\BstkRuntime_probe.dll" "$root\src\bstk_runtime.cpp" -lpsapi
if ($LASTEXITCODE -ne 0) { throw "probe runtime build failed" }

# forensic audit tool
& $Gcc @common "-Wall" "-Wextra" "-o" "$out\BstkDiag.exe" "$root\src\bstk_diag.cpp" -ladvapi32 -lwevtapi -lshell32
if ($LASTEXITCODE -ne 0) { throw "diag build failed" }

# test harness artifacts
& $Gcc @common "-o" "$tout\mock_player.exe" "$root\test\mock_player.cpp" -luser32
if ($LASTEXITCODE -ne 0) { throw "mock_player build failed" }
& $Gcc @common "-o" "$tout\mock_phantom.exe" "$root\test\mock_phantom.cpp"
if ($LASTEXITCODE -ne 0) { throw "mock_phantom build failed" }
& $Gcc @common "-o" "$tout\mock_intruder.exe" "$root\test\mock_intruder.cpp" -luser32
if ($LASTEXITCODE -ne 0) { throw "mock_intruder build failed" }
& $Gcc @common "-shared" "-o" "$tout\BstkVMM.dll" "$root\test\mock_bstkvmm.cpp"
if ($LASTEXITCODE -ne 0) { throw "mock BstkVMM build failed" }
& $Gcc @common "-shared" "-o" "$tout\payload.dll" "$root\test\test_payload.cpp"
if ($LASTEXITCODE -ne 0) { throw "payload build failed" }

Get-ChildItem $out, $tout | Select-Object Directory, Name, Length | Format-Table -AutoSize | Out-String -Width 160
