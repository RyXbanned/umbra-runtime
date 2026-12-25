$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$tout = Join-Path $root "test\out"
$build = Join-Path $root "build"
if (-not (Test-Path "$build\BstkRuntime_probe.dll") -or -not (Test-Path "$tout\payload.dll")) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File "$root\build.ps1" | Out-Null
}

$tdir = Join-Path $env:LOCALAPPDATA "Temp\opencode\kg_test2"
Remove-Item -Recurse -Force $tdir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $tdir | Out-Null
Copy-Item "$tout\mock_player.exe"    "$tdir\HD-Player.exe"
Copy-Item "$tout\mock_phantom.exe"   "$tdir\KellerSS Phantom.exe"
Copy-Item "$tout\mock_intruder.exe"  "$tdir\svc_health.exe"
Copy-Item "$tout\BstkVMM.dll"        "$tdir\BstkVMM.dll"
Copy-Item "$tout\payload.dll"        "$tdir\payload.dll"
Copy-Item "$build\BstkRuntime_probe.dll" "$tdir\BstkRuntime.dll"

$probe = Join-Path $tdir "probe.txt"
$playerOut = Join-Path $tdir "player.txt"
$phantomOut = Join-Path $tdir "phantom.txt"
$intruderOut = Join-Path $tdir "intruder.txt"
$payloadOut = Join-Path $tdir "payload.txt"
$env:BSTK_PROBE_FILE = $probe
$env:BSTK_PAYLOAD_OUT = $payloadOut
$env:BSTK_API_FILE = Join-Path $tdir "api.bin"

$player = Start-Process -FilePath "$tdir\HD-Player.exe" -RedirectStandardOutput $playerOut -PassThru -WindowStyle Minimized
Start-Sleep -Milliseconds 600
$r = Start-Process -FilePath "rundll32.exe" -ArgumentList "`"$tdir\BstkRuntime.dll`",BstkInit `"$tdir\payload.dll`"" -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 4800

"=== state after attach + cheat hook + guest shadow (expect HOOK=ON, GUEST=PATCHED) ==="
Get-Content $playerOut | Where-Object { $_ -match 'MOCK_|OPengl|GATE|API|GUEST|CHEAT|HOOK=|HIDDEN|MEMGUARD|SHADOWRANGE|RAW|DR=|GUARDPAGE' }
"--- payload (manual-mapped) ---"
if (Test-Path $payloadOut) { Get-Content $payloadOut }

$phantom = Start-Process -FilePath "$tdir\KellerSS Phantom.exe" -ArgumentList "2800" -RedirectStandardOutput $phantomOut -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 1400
"=== during named scanner (expect GATE pause, HOOK=OFF, GUEST=CLEAN, payload scan=1) ==="
Get-Content $playerOut | Select-Object -Last 8
"--- payload tail ---"
if (Test-Path $payloadOut) { Get-Content $payloadOut | Select-Object -Last 4 }
Wait-Process -Id $phantom.Id -Timeout 15
Start-Sleep -Milliseconds 1800
"=== after named scanner exit (expect GATE resume, HOOK=ON, GUEST=PATCHED, payload scan=0) ==="
Get-Content $playerOut | Select-Object -Last 8

$intruder = Start-Process -FilePath "$tdir\svc_health.exe" -ArgumentList "2600" -RedirectStandardOutput $intruderOut -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 1400
"=== during renamed behavioral scanner (expect handle trigger, HOOK=OFF, GUEST=CLEAN) ==="
Get-Content $playerOut | Select-Object -Last 8
Wait-Process -Id $intruder.Id -Timeout 15
Start-Sleep -Milliseconds 1800
"=== after renamed scanner exit (expect resume, HOOK=ON, GUEST=PATCHED) ==="
Get-Content $playerOut | Select-Object -Last 8
"--- intruder stdout ---"
Get-Content $intruderOut

Stop-Process -Id $player.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
"=== probe transitions ==="
if (Test-Path $probe) { Get-Content $probe }
"--- payload full ---"
if (Test-Path $payloadOut) { Get-Content $payloadOut }

"=== watch phase: auto-attach, no manual BstkInit ==="
$apiFile = Join-Path $tdir "api.bin"
Remove-Item $apiFile -ErrorAction SilentlyContinue
$watcher = Start-Process -FilePath "rundll32.exe" -ArgumentList "`"$tdir\BstkRuntime.dll`",BstkWatch `"$tdir\payload.dll`"" -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 400
$playerOut2 = Join-Path $tdir "player_watch1.txt"
$p1 = Start-Process -FilePath "$tdir\HD-Player.exe" -RedirectStandardOutput $playerOut2 -PassThru -WindowStyle Minimized
Start-Sleep -Milliseconds 3600
"--- auto-attach player 1 ---"
Get-Content $playerOut2 | Where-Object { $_ -match 'MOCK_|OPengl|GATE|API|GUEST|CHEAT|HOOK=|HIDDEN|MEMGUARD|SHADOWRANGE|RAW|DR=|GUARDPAGE' }
"--- idempotent re-attach on armed player ---"
$before = (Get-Item $probe).Length
$re = Start-Process -FilePath "rundll32.exe" -ArgumentList "`"$tdir\BstkRuntime.dll`",BstkInit `"$tdir\payload.dll`"" -PassThru -WindowStyle Hidden
$reDone = $re.WaitForExit(3000)
"reattach exited fast=$reDone"
Stop-Process -Id $p1.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 700
Remove-Item $apiFile -ErrorAction SilentlyContinue
$playerOut3 = Join-Path $tdir "player_watch2.txt"
$p2 = Start-Process -FilePath "$tdir\HD-Player.exe" -RedirectStandardOutput $playerOut3 -PassThru -WindowStyle Minimized
Start-Sleep -Milliseconds 3600
"--- auto-attach player 2 (restart) ---"
Get-Content $playerOut3 | Where-Object { $_ -match 'MOCK_|OPengl|GATE|API|GUEST|CHEAT|HOOK=|HIDDEN|MEMGUARD|SHADOWRANGE|RAW|DR=|GUARDPAGE' }
"--- watch probe lines ---"
Get-Content $probe | Select-String -Pattern 'WATCH|INIT re-ack' | ForEach-Object { $_.Line }
Stop-Process -Id $p2.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $watcher.Id -Force -ErrorAction SilentlyContinue
