// language: C header, file: bstk_guard.h, target: Windows 11 x64
// Integration surface for in-process cheats loaded into HD-Player.exe.
// All functions except BstkInit must be called from inside HD-Player.exe.
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stddef.h>

#ifdef BSTK_BUILD
#define BSTK_API extern "C" __declspec(dllexport)
#else
#define BSTK_API extern "C" __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef void (CALLBACK* BstkCallback)(void);
typedef void (CALLBACK* BstkTickCallback)(void* user);

// rundll32 entry: injects the guardian into HD-Player.exe (no OpenProcess, message-hook delivery).
// Trailing tokens: bare module names ("d3d11.dll") join the full-.text guard;
// tokens with a path separator (quoted if they contain spaces) are manual-mapped as stealth payloads.
BSTK_API void CALLBACK BstkInit(HWND hwnd, HINSTANCE hinst, LPSTR cmdline, int show);

// resident auto-attach watcher: runs until the process is killed, polls for HD-Player's UI
// window and delivers BstkInit's config (same tokens) automatically on first sight and after
// every emulator restart. Repeat delivery to an already-initialized HD-Player acks immediately.
// run: rundll32.exe BstkRuntime.dll,BstkWatch "<payload.dll>" [extra.dll ...]
BSTK_API void CALLBACK BstkWatch(HWND hwnd, HINSTANCE hinst, LPSTR cmdline, int show);

// register pause/resume callbacks fired around every Phantom scan window.
// pause: disarm your overlay, unhook render code you own, restore guest patches.
// resume: re-arm everything. Runs on HD-Player's UI thread; keep both bounded.
BSTK_API BOOL BstkAddGate(BstkCallback pause_cb, BstkCallback resume_cb);

// run a callback on HD-Player's existing UI timer (no new threads created in the process).
// interval_ms is the minimum spacing between invocations (timer granularity ~60 ms).
BSTK_API BOOL BstkAddTick(BstkTickCallback cb, void* user, UINT interval_ms);

// add a loaded module whose executable sections and IAT are restored to the on-disk image
// for the duration of a scan, then re-applied after. opengl32.dll is always guarded.
BSTK_API BOOL BstkGuardModule(const wchar_t* module_name);

// register an arbitrary readable memory range (vtable slot, function-pointer variable,
// JIT/trampoline page, data hook site). The bytes live when this is called are the
// "clean" image; during a scan window the live bytes are restored to it, then the hook
// bytes are re-applied when the window closes. Range must lie inside one protection type.
BSTK_API BOOL BstkGuardMemory(const void* addr, size_t len);

// manual override (combined OR with automatic Phantom detection)
BSTK_API BOOL BstkSetScanMode(BOOL on);
BSTK_API BOOL BstkIsScanMode(void);

// --- guest (emulator physical) memory, via BstkVMM!PGMPhys* captured with a one-shot VEH breakpoint ---
BSTK_API BOOL BstkGuestReady(void);
BSTK_API BOOL BstkGuestRead(uint64_t gpa, void* buf, uint32_t len);
BSTK_API BOOL BstkGuestWrite(uint64_t gpa, const void* buf, uint32_t len);

// reversible guest patch: first write to an address range snapshots the original bytes.
// During a scan window the original bytes are live in guest RAM; after the window the
// bytes that were live at scan entry come back (or a patch deferred through this call).
// Reads/writes made while a scan window is active are deferred until the window closes.
BSTK_API BOOL BstkGuestShadowWrite(uint64_t gpa, const void* patch, uint32_t len);
// pre-register a guest range without modifying it: the clean baseline is captured and every
// byte in the range is managed from then on, so ANY writer — raw VMM write, guest-side code,
// DMA — is flipped clean during scans and restored to its live bytes afterwards.
BSTK_API BOOL BstkGuestShadowRange(uint64_t gpa, uint32_t len);
// restore original bytes immediately and drop shadow state for the range
BSTK_API BOOL BstkGuestShadowRestore(uint64_t gpa, uint32_t len);
// re-apply all current shadow patches (no-op while a scan window is active)
BSTK_API BOOL BstkGuestShadowApply(void);

// --- stealth module loader: manual-map into HD-Player (no PEB Ldr entry, header page wiped, W^X) ---
// The payload's DllMain receives the guardian's ABI-v4 BstkApi* as lpReserved on DLL_PROCESS_ATTACH.
// The guardian is unlinked from the PEB loader lists after init and publishes no named kernel
// object, so the manual-mapped payload is the single API carrier: late-loaded cheat modules get
// the pointer from the payload, never from a named section or module-name lookup.
BSTK_API HMODULE BstkLoadStealth(const wchar_t* dll_path);
BSTK_API FARPROC BstkStealthProc(HMODULE stealth_module, const char* export_name);

// --- published API table ---
#define BSTK_ABI_VERSION 4
typedef struct BstkApi {
    uint32_t version;
    uint32_t size;
    BOOL (*AddGate)(BstkCallback, BstkCallback);
    BOOL (*AddTick)(BstkTickCallback, void*, UINT);
    BOOL (*GuardModule)(const wchar_t*);
    BOOL (*GuardMemory)(const void*, size_t);
    BOOL (*SetScanMode)(BOOL);
    BOOL (*IsScanMode)(void);
    BOOL (*GuestReady)(void);
    BOOL (*GuestRead)(uint64_t, void*, uint32_t);
    BOOL (*GuestWrite)(uint64_t, const void*, uint32_t);
    BOOL (*GuestShadowWrite)(uint64_t, const void*, uint32_t);
    BOOL (*GuestShadowRange)(uint64_t, uint32_t);
    BOOL (*GuestShadowRestore)(uint64_t, uint32_t);
    BOOL (*GuestShadowApply)(void);
    HMODULE (*LoadStealth)(const wchar_t*);
    FARPROC (*StealthProc)(HMODULE, const char*);
    HMODULE (*SelfModule)(void);
    uint32_t reserved[6];
} BstkApi;

BSTK_API const BstkApi* BstkGetApi(void);

#ifdef __cplusplus
}
#endif
