# Umbra v3.1

**Scan-window protection runtime for BlueStacks HD-Player instrumentation.**

Umbra is a Windows x64 runtime that keeps in-process hooks, detours, and guest-memory patches hidden while an external anti-cheat scanner is inspecting `HD-Player.exe`. It attaches through a `WH_GETMESSAGE` hook, watches for scan activity from several independent sources, and flips every registered surface to its clean state for the duration of the scan window. When the scanner leaves, the live state is restored.

The primary target analysed for this release is `KellerSS Phantom v2.9.0` (VMProtect 3.x, x64).

---

## Contents

- [Highlights](#highlights)
- [Repository layout](#repository-layout)
- [How it works](#how-it-works)
- [Integration](#integration)
- [Build](#build)
- [Test](#test)
- [Deployment](#deployment)
- [Verification](#verification)
- [Known limitations](#known-limitations)
- [License](#license)

---

## Highlights

- **Zero-touch delivery** - `WH_GETMESSAGE` injection from `rundll32.exe`; no `OpenProcess`, no `CreateRemoteThread`, no Sysmon 8/10 events, no extra executable or Prefetch name.
- **Always-on watcher** - `BstkWatch` attaches automatically when HD-Player starts and re-attaches after every emulator restart. No manual bypass button.
- **No new threads** - all polling runs on a 60 ms `SetTimer` callback on HD-Player's existing UI thread.
- **Three independent scan triggers** - scanner process/window names, foreign process handles with dangerous access masks, and kernel drivers loaded after baseline.
- **Complete in-scan cleanup** - executable sections and IAT restored, arbitrary memory ranges guarded, debug registers hidden, `PAGE_GUARD` bits stripped, guest RAM shadow-flipped.
- **Writer-agnostic guest shadow** - patches made through the guardian API, raw `BstkVMM` calls, guest code, or DMA are all hidden during a scan window.
- **Self-concealing runtime** - guardian module pinned, unlinked from all PEB loader lists, and name buffers zeroed after init.
- **Read-only host audit** - `BstkDiag.exe` mirrors the scanner's static forensic checks without modifying the host.

---

## Repository layout

```text
include/bstk_guard.h        ABI v4 contract for in-process payloads
src/bstk_runtime.cpp        BstkRuntime.dll - guardian, guards, guest shadow, stealth loader
src/bstk_diag.cpp           BstkDiag.exe - read-only forensic exposure audit
test/mock_player.cpp        HD-Player test harness (UI window, hooks, guest, payload ack)
test/mock_bstkvmm.cpp       Mock BstkVMM.dll (8 MB synthetic guest RAM, PGMPhys* exports)
test/mock_phantom.cpp       Stand-in scanner process for the named trigger test
test/mock_intruder.cpp      Renamed scanner process for the handle trigger test
test/test_payload.cpp       Minimal manual-mapped stealth payload
test/run_test.ps1           End-to-end scan-window verification harness
build.ps1                   Build script (w64devkit / MinGW-w64 g++ x64)
LICENSE                     MIT
```

Build outputs go to `build/` and `test/out/` and are not tracked.

---

## How it works

### 1. Delivery

`BstkInit` finds HD-Player's UI thread and sets a `WH_GETMESSAGE` hook. USER32 maps `BstkRuntime.dll` into HD-Player and invokes the hook procedure, which runs `init_guardian()` once.

`BstkWatch` is the resident form. Started once, it polls for HD-Player's UI window every 150 ms, delivers the same configuration on first sight, tracks the process ID, and re-delivers after every emulator restart. Re-delivery to an already-armed HD-Player receives an immediate idempotent ack (`INIT re-ack`) instead of timing out.

Configured payloads are passed as command-line tokens:

- bare module names (for example `d3d11.dll`) are added to the module guard list;
- tokens containing a path separator are manual-mapped as stealth payloads after guardian init.

### 2. Scan detection

| Trigger | Mechanism | Timing |
|---|---|---|
| Named scanner | Polls process names and window titles for `*keller*` / `*phantom*` | Every tick (60 ms) |
| Behavioral | `NtQuerySystemInformation(SystemExtendedHandleInformation)` flags interactive-session processes holding a handle to HD-Player with dangerous access (`VM_READ`, `VM_WRITE`, `VM_OPERATION`, `CREATE_THREAD`, `SET_INFORMATION`, ...) | Every tick; 1 s hold after last hit |
| Driver | Snapshots loaded kernel drivers at arm time (`EnumDeviceDrivers`); any driver loaded afterwards opens the scan window while present | Every 4th tick (240 ms); 1.5 s hold |

Handle-trigger exclusions are exact OS/AV process names, images genuinely located under `\Windows\System32` or `\Windows\SysWOW64`, and the BlueStacks process family.

### 3. In-scan state flip

On scan entry the guardian:

1. Sets scan mode and invokes registered pause callbacks on the UI thread.
2. Flips guest shadow ranges to their clean bytes and disarms the `PGMPhysRead` breakpoint.
3. Parks other threads and restores guarded module executable sections and IAT slots to their on-disk PE image, then applies their original page protections.
4. Restores registered memory ranges (`BstkGuardMemory`) to their clean snapshot.
5. Zeroes hardware debug registers DR0-DR7 across all threads and strips `PAGE_GUARD` bits.
6. Keeps the scan window open for the configured hold period after the last trigger disappears.

On scan exit every step is reversed using the live snapshots taken at entry, so changes made during the window are preserved.

### 4. Guest RAM shadow

A one-shot `0xCC` breakpoint on `BstkVMM!PGMPhysRead` captures `VmInstancePtr` from `RCX`, then removes itself and unregisters the VEH handler. `BstkGuestRead` and `BstkGuestWrite` proxy `PGMPhysRead` and `PGMPhysSimpleWriteGCPhys`.

Shadow state is writer-agnostic:

- `BstkGuestShadowWrite(gpa, data, len)` records the clean bytes and writes the patch.
- `BstkGuestShadowRange(gpa, len)` pre-registers a range without modifying it.

At scan entry each managed byte is read live from guest RAM into a `live` snapshot and replaced with the clean `orig` bytes. At scan exit the `live` bytes are restored, or the deferred patch image if the payload wrote to the range during the window. `BstkGuestShadowRestore` drops a range; `BstkGuestShadowApply` re-applies recorded patches.

### 5. Stealth payload loader

`BstkLoadStealth(path)` manual-maps a DLL with no PEB loader entry:

- header page is committed for CRT initialization, then zeroed and made read-only;
- sections are mapped W^X (RW during copy, RX afterwards);
- imports and relocations are resolved; TLS index, raw TLS data, and TLS callbacks are initialized;
- the entry point is called as `DllMain(base, DLL_PROCESS_ATTACH, BstkApi*)`.

The ABI v4 `BstkApi` table is delivered through `lpReserved`. The release build creates no named kernel object and no file; the manual-mapped payload is the only API carrier.

### 6. Runtime concealment

After initialization the guardian:

- pins itself with `GET_MODULE_HANDLE_EX_FLAG_PIN`;
- unlinks from `InLoadOrder`, `InMemoryOrder`, and `InInitializationOrder` PEB lists;
- zeroes its `BaseDllName` and `FullDllName` buffers;
- unhooks the `WH_GETMESSAGE` hook while the pinned code and timer remain active.

`GetModuleHandleW(L"BstkRuntime.dll")`, Toolhelp snapshots, `EnumProcessModules`, and PEB walks no longer see the module.

The scanner process is never opened, patched, or hooked, so its self-integrity checks on `ntdll`, AMSI, EventLog, and ETW pass by default.

### 7. Host audit

`BstkDiag.exe` mirrors the scanner's static checks without writing to the system:

- BAM, Prefetch attributes and keywords, USN journal state;
- EventLog markers (104, 1100, 6006, 7000, 7009, 1, 1102; Sysmon 4/16);
- MUICache, PCA/AppCompat stores and the AppCompatCache binary;
- WER LocalDumps, CrashDumps, IFEO, services and drivers, scheduled tasks, ADS;
- BlueStacks proxy artifacts, hosts/proxy/DNS settings, overlay windows, Sysmon service state.

It auto-elevates via UAC unless `--no-elevate` is passed.

---

## Integration

Include `bstk_guard.h` and register every surface the payload touches:

```cpp
#include "bstk_guard.h"

static void pause_all()  { /* hide overlay, stop rendering; guest patches flip automatically */ }
static void resume_all() { /* restore overlay, resume rendering */ }

// Once loaded inside HD-Player.exe (or via lpReserved in a manual-mapped payload):
BstkAddGate(pause_all, resume_all);
BstkGuardModule(L"d3d11.dll");                      // extra .text/IAT guards
BstkGuardMemory(my_vtable_slot, sizeof(void*));     // data/vtable/JIT hook site
BstkGuestShadowRange(libil2cpp_gpa, libil2cpp_size); // pre-seed range; any writer is covered
BstkGuestShadowWrite(0x7f000000ull, patch, len);    // reversible guest patch
BstkLoadStealth(L"C:\\Path\\To\\payload.dll");       // manual-mapped payload
```

`BstkGetApi()` returns the ABI v4 `BstkApi` table. A manual-mapped payload receives the same table as `lpReserved` in `DllMain`.

**Coverage contract**

- Every guest region the payload can modify is either patched via `BstkGuestShadowWrite` or pre-registered with `BstkGuestShadowRange`.
- Every in-process hook site outside executable module sections is registered with `BstkGuardMemory`.
- Every hooked module is registered with `BstkGuardModule`.
- Cleanup work runs in the pause callback and stays bounded; callbacks execute on the UI thread.

---

## Build

Requirements:

- Windows 10/11 x64;
- MinGW-w64 x64 `g++` (tested with [w64devkit](https://github.com/skeeto/w64devkit) 2.12.1);
- PowerShell 5.1 or later.

```powershell
.\build.ps1
```

The script defaults to g++ at
`%LOCALAPPDATA%\Temp\opencode\w64devkit\w64devkit\bin\g++.exe`.
Override with:

```powershell
.\build.ps1 -Gcc "C:\path\to\g++.exe"
```

Outputs:

| Artifact | Path | Purpose |
|---|---|---|
| `BstkRuntime.dll` | `build/` | Release guardian runtime |
| `BstkRuntime_probe.dll` | `build/` | Probe build that logs marker lines for tests |
| `BstkDiag.exe` | `build/` | Host forensic audit |
| Test mocks and payload | `test/out/` | `mock_player.exe`, `mock_phantom.exe`, `mock_intruder.exe`, `BstkVMM.dll`, `payload.dll` |

---

## Test

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\test\run_test.ps1
```

The harness runs `mock_player.exe` as `HD-Player.exe` with a mock `BstkVMM.dll` and exercises:

1. one-shot attach with a manual-mapped payload;
2. named scanner (`KellerSS Phantom.exe`) scan window;
3. renamed behavioral scanner (`svc_health.exe`) handle trigger;
4. raw guest writer coverage through `PGMPhysSimpleWriteGCPhys`;
5. auto-attach watcher, idempotent re-attach, and re-attach after HD-Player restart.

Expected key markers:

```text
HIDDEN gh=0 ldr=0
GATE registered=1
GUEST=PATCHED
RAW=PATCHED
HOOK=ON
GATE pause   -> HOOK=OFF, MEMGUARD=CLEAN, DR=HIDDEN, GUARDPAGE=STRIPPED, RAW=CLEAN, GUEST=CLEAN
GATE resume  -> HOOK=ON,  MEMGUARD=PATCHED, DR=VISIBLE, GUARDPAGE=PRESENT, RAW=PATCHED, GUEST=PATCHED
SCAN handle trigger
WATCH start -> WATCH attached -> WATCH player gone -> WATCH attached
```

Probe builds write marker lines to `%BSTK_PROBE_FILE%`. The mock player discovers the API table through `%BSTK_API_FILE%`; the release build does not write this file.

---

## Deployment

1. Exit BlueStacks. Copy `BstkRuntime.dll` and `BstkDiag.exe` into
   `C:\Program Files\BlueStacks_msi5\` (one elevated copy).
2. Start BlueStacks / HD-Player and load the game.
3. Attach in one of two ways:

   **One-shot:**

   ```powershell
   rundll32.exe "C:\Program Files\BlueStacks_msi5\BstkRuntime.dll",BstkInit "<payload.dll>" [extra-module.dll ...]
   ```

   **Always-on watcher (no manual step):**

   ```powershell
   rundll32.exe "C:\Program Files\BlueStacks_msi5\BstkRuntime.dll",BstkWatch "<payload.dll>" [extra-module.dll ...]
   ```

4. Load the payload, or let `BstkInit` / `BstkWatch` manual-map it from its path token.
5. Optional audit:

   ```powershell
   "C:\Program Files\BlueStacks_msi5\BstkDiag.exe"
   ```

The watcher can start before or after HD-Player. It attaches as soon as the UI window exists (emulator still booting, before the game loads) and re-attaches on every HD-Player restart.

---

## Verification

The test harness is green across all phases:

| Check | Result |
|---|---|
| Guardian hidden from `GetModuleHandleW` and PEB loader walk | `HIDDEN gh=0 ldr=0` |
| Gate, memory guard, guest shadow, raw guest writer | `GATE registered=1`, `MEMGUARD=PATCHED`, `SHADOWRANGE registered=1`, `RAW=PATCHED` |
| Named scanner entry | `GATE pause`, `HOOK=OFF`, `MEMGUARD=CLEAN`, `DR=HIDDEN`, `GUARDPAGE=STRIPPED`, `RAW=CLEAN`, `GUEST=CLEAN` |
| Named scanner exit | `GATE resume`, `HOOK=ON`, `MEMGUARD=PATCHED`, `DR=VISIBLE`, `GUARDPAGE=PRESENT`, `RAW=PATCHED`, `GUEST=PATCHED` |
| Renamed scanner | `SCAN handle hit ... access=00001438 session=1` -> `SCAN handle trigger` -> same flip and restore |
| Auto-attach watcher | `WATCH start` -> `WATCH attached`; restart -> `WATCH player gone` -> `WATCH attached` |
| Idempotent re-attach | armed player acked immediately (`INIT re-ack`, exit under 3 s) |
| Release binary strings | 0 plaintext sensitive tokens (ASCII + UTF-16) across 18 exports |

Not yet runtime-verified against the real `KellerSS Phantom.exe` with a live cheat on a clean profile/VM. The audit tool exists because pre-existing host traces from earlier tooling (Prefetch, MUICache, AppCompat, crash dumps) are flagged by the scanner regardless of the bypass and cannot be removed without tripping tamper checks.

---

## Known limitations

- **Unregistered guest pages** are not protected; ranges must be registered through `BstkGuestShadowWrite` or `BstkGuestShadowRange`.
- **First-poll race:** a scanner that opens and closes within one 60 ms timer tick can be missed on the first poll.
- **Unbacked executable memory:** the pinned guardian and manual-mapped payload have no module backing; a `VirtualQuery` / call-trace cross-check can still identify private executable pages.
- **Ordering:** the guardian must be armed before the scanner reads HD-Player. A scan that runs before attach sees the unguarded process.
- **Pre-existing host forensics** (Prefetch, BAM, MUICache, AppCompat, crash dumps) are outside the runtime's scope and cannot be cleaned without tripping tamper checks. Use a clean profile or VM for live testing.
- **Payload-owned surfaces:** overlay windows, `WDA_EXCLUDEFROMCAPTURE`, OpenGL hooks, and proxy DLLs must be torn down in the pause callback and rebuilt on resume.
- **Watcher hosting:** under `rundll32.exe` the watcher creates no new executable or Prefetch name, but the resident process and its command line remain visible to process enumeration. A pre-loaded kernel driver is also outside the guardian's scope.

---

## License

MIT. See [LICENSE](LICENSE).
