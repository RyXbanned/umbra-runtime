// language: C++17, file: mock_player.cpp, target: Windows 11 x64 (test harness only)
// Simulates HD-Player.exe: UI window class "HD-Player", message pump, a loaded BstkVMM.dll
// with PGMPhys* entry points, openGL hook installation, guardian attach, guest shadow patch,
// plus tests for guardian module hiding, memory-range guard, DR hiding and PAGE_GUARD strip.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>
#include "../include/bstk_guard.h"

typedef int (*PgmReadFn)(void*, uint64_t, void*, size_t);
typedef int (*PgmSRFn)(void*, void*, uint64_t, size_t);
typedef int (*PgmSWFn)(void*, uint64_t, const void*, size_t);

static volatile LONG g_pause_calls = 0;
static volatile LONG g_resume_calls = 0;
static void CALLBACK on_pause() { InterlockedIncrement(&g_pause_calls); printf("GATE pause\n"); fflush(stdout); }
static void CALLBACK on_resume() { InterlockedIncrement(&g_resume_calls); printf("GATE resume\n"); fflush(stdout); }

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static void CALLBACK dummy_hook_target() {}

// guarded data cell: registered clean (=0), then patched by "cheat" to 0xDEAD
static volatile LONG g_cell = 0;

struct ApiSection { uint32_t abi; uint32_t size; uint64_t api_ptr; };

// test-only discovery: the probe guardian writes {abi, size, api_ptr} to BSTK_API_FILE.
// The release build publishes nothing; real payloads get the pointer via lpReserved.
static const BstkApi* discover_api() {
    static const BstkApi* api = nullptr;
    if (api) return api;
    wchar_t path[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"BSTK_API_FILE", path, MAX_PATH);
    if (!n || n >= MAX_PATH) return nullptr;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return nullptr;
    ApiSection s{};
    DWORD rd = 0;
    BOOL ok = ReadFile(f, &s, sizeof(s), &rd, nullptr);
    CloseHandle(f);
    if (ok && rd == sizeof(s) && s.abi == BSTK_ABI_VERSION && s.size == sizeof(BstkApi) && s.api_ptr)
        api = (const BstkApi*)(uintptr_t)s.api_ptr;
    return api;
}

static bool ldr_has_bstk() {
    uint8_t* peb = nullptr;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    if (!peb) return false;
    uint8_t* ldr = *(uint8_t**)(peb + 0x18);
    if (!ldr) return false;
    struct PtrList { PtrList* flink; PtrList* blink; };
    struct UStr16 { uint16_t len, maxlen; wchar_t* buf; };
    PtrList* head = (PtrList*)(ldr + 0x10);
    for (PtrList* cur = head->flink; cur != head; cur = cur->flink) {
        uint8_t* entry = (uint8_t*)cur;
        auto* base = (UStr16*)(entry + 0x58);
        if (!base->buf || !base->len) continue;
        std::wstring n(base->buf, base->len / 2);
        for (auto& c : n) if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
        if (n.find(L"bstkruntime") != std::wstring::npos) return true;
    }
    return false;
}

int main() {
    SetProcessDPIAware();
    WNDCLASSW wc{};
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"HD-Player";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"HD-Player", L"HD-Player", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                50, 50, 400, 200, nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) { printf("window failed\n"); return 1; }
    printf("MOCK_PLAYER pid=%lu\n", GetCurrentProcessId()); fflush(stdout);

    // load mock BstkVMM.dll from the exe directory (simulates the emulator loading its VM library)
    wchar_t exe[MAX_PATH], dir[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    wcscpy(dir, exe);
    wchar_t* slash = wcsrchr(dir, L'\\');
    if (slash) slash[1] = 0;
    wchar_t vmm_path[MAX_PATH];
    wcscpy(vmm_path, dir);
    wcscat(vmm_path, L"BstkVMM.dll");
    HMODULE vmm = LoadLibraryW(vmm_path);
    PgmReadFn pgm_read = vmm ? (PgmReadFn)(void*)GetProcAddress(vmm, "PGMPhysRead") : nullptr;
    PgmSRFn pgm_sr = vmm ? (PgmSRFn)(void*)GetProcAddress(vmm, "PGMPhysSimpleReadGCPhys") : nullptr;
    PgmSWFn pgm_sw = vmm ? (PgmSWFn)(void*)GetProcAddress(vmm, "PGMPhysSimpleWriteGCPhys") : nullptr;
    printf("MOCK_VMM loaded=%d read=%d sr=%d\n", vmm != nullptr, pgm_read != nullptr, pgm_sr != nullptr); fflush(stdout);

    uint8_t patch[32];
    for (size_t i = 0; i < sizeof(patch); ++i) patch[i] = (uint8_t)(0xA5 ^ i);
    uint8_t scratch[64];

    HMODULE gl = LoadLibraryW(L"opengl32.dll");
    uint8_t* fn = gl ? (uint8_t*)GetProcAddress(gl, "wglSwapBuffers") : nullptr;
    uint8_t orig[32];
    bool have_fn = fn != nullptr;
    if (have_fn) memcpy(orig, fn, sizeof(orig));
    printf("OPengl fn=%p\n", (void*)fn); fflush(stdout);

    bool gate_registered = false;
    bool cheat_hooked = false;
    bool shadow_done = false;
    bool api_checked = false;
    bool hidden_checked = false;
    bool aux_registered = false;
    bool aux_armed = false;
    bool last_hook = false;
    int last_guest = -1;
    int last_memg = -1;
    int last_dr = -1;
    int last_guard = -1;
    bool raw_registered = false;
    bool raw_written = false;
    int last_raw = -1;
    static uint8_t raw_patch[32];
    DWORD start = GetTickCount();
    uint8_t* gpage = nullptr;

    for (;;) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return 0;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // emulator guest activity: vCPU threads call PGMPhysRead continuously
        if (pgm_read) pgm_read((void*)0x0000000000010000ull, 0x1000 + (GetTickCount() & 0xFFF), scratch, sizeof(scratch));

        DWORD elapsed = GetTickCount() - start;
        const BstkApi* api = discover_api();

        if (api && !gate_registered) {
            if (api->AddGate) {
                BOOL ok = api->AddGate(on_pause, on_resume);
                printf("GATE registered=%d\n", ok ? 1 : 0); fflush(stdout);
                gate_registered = ok != 0;
            }
        }

        // once the guardian finished init and hid itself, verify it is absent from the loader list
        if (api && gate_registered && !hidden_checked) {
            if (api->GuestReady && api->IsScanMode) {
                HMODULE gh = GetModuleHandleW(L"BstkRuntime.dll");
                bool in_ldr = ldr_has_bstk();
                printf("HIDDEN gh=%d ldr=%d\n", gh != nullptr, in_ldr); fflush(stdout);
                hidden_checked = true;
            }
        }

        // auxiliary coverage tests: memory-range guard, DR0 hide, PAGE_GUARD strip
        if (gate_registered && !aux_registered) {
            if (api->GuardMemory) {
                BOOL gm = api->GuardMemory((const void*)&g_cell, sizeof(g_cell));
                printf("MEMGUARD registered=%d\n", gm ? 1 : 0); fflush(stdout);
            }
            gpage = (uint8_t*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (gpage) {
                DWORD old = 0;
                VirtualProtect(gpage, 4096, PAGE_READONLY | PAGE_GUARD, &old);
            }
            // install DR0 on the current thread (simulates cheat hardware breakpoint)
            CONTEXT c{}; c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(GetCurrentThread(), &c)) {
                c.Dr0 = (DWORD64)(uintptr_t)&dummy_hook_target;
                c.Dr7 = 0x1;
                SetThreadContext(GetCurrentThread(), &c);
            }
            aux_registered = true;
        }
        if (aux_registered && !aux_armed && gate_registered) {
            static DWORD reg_time = 0;
            if (!reg_time) reg_time = GetTickCount();
            if (GetTickCount() - reg_time > 300) {
                InterlockedExchange(&g_cell, 0xDEAD); // cheat patch on guarded data cell
                aux_armed = true;
            }
        }

        // guest shadow flip test: as soon as the guardian captured VmInstancePtr
        if (gate_registered && !shadow_done) {
            if (api->GuestReady && api->GuestReady()) {
                if (!api_checked && api->GuestRead && pgm_sr) {
                    uint8_t a[8] = {}, b[8] = {};
                    BOOL ok = api->GuestRead(0x2000, a, 8);
                    pgm_sr(nullptr, b, 0x2000, 8);
                    printf("API guest_read ok=%d match=%d\n", ok ? 1 : 0, memcmp(a, b, 8) == 0); fflush(stdout);
                    api_checked = true;
                }
                if (api->GuestShadowWrite) {
                    BOOL ok = api->GuestShadowWrite(0x1000, patch, (uint32_t)sizeof(patch));
                    printf("GUEST shadow write=%d\n", ok ? 1 : 0); fflush(stdout);
                    shadow_done = ok != 0;
                }
            }
        }

        // guest-side writer test: register a range through GuestShadowRange, then write it via
        // raw PGMPhysSimpleWriteGCPhys (bypassing every guardian API). Raw bytes must flip CLEAN
        // during a scan window and come back afterwards (live snapshot restore).
        if (gate_registered && api->GuestReady && api->GuestReady()) {
            if (!raw_registered && api->GuestShadowRange) {
                BOOL ok = api->GuestShadowRange(0x3000, (uint32_t)sizeof(raw_patch));
                printf("SHADOWRANGE registered=%d\n", ok ? 1 : 0); fflush(stdout);
                raw_registered = ok != 0;
            }
            if (raw_registered && !raw_written && pgm_sw) {
                for (size_t i = 0; i < sizeof(raw_patch); ++i) raw_patch[i] = (uint8_t)(0x77 + i);
                int wr = pgm_sw(nullptr, 0x3000, raw_patch, sizeof(raw_patch));
                printf("RAW write rc=%d\n", wr); fflush(stdout);
                raw_written = (wr == 0);
            }
            if (raw_written && pgm_sr) {
                uint8_t cur[32] = {};
                int st = -1;
                if (pgm_sr(nullptr, cur, 0x3000, sizeof(cur)) == 0) {
                    if (memcmp(cur, raw_patch, sizeof(cur)) == 0) st = 1; // raw "cheat" bytes live
                    else {
                        bool clean = true;
                        for (size_t i = 0; i < sizeof(cur); ++i) {
                            uint64_t g = 0x3000 + i;
                            uint8_t want = (uint8_t)(((g * 7) + 0x5A) ^ (g >> 8));
                            if (cur[i] != want) { clean = false; break; }
                        }
                        st = clean ? 0 : 2;
                    }
                }
                if (st != last_raw) {
                    printf("RAW=%s t=%lu\n", st == 1 ? "PATCHED" : (st == 0 ? "CLEAN" : "OTHER"),
                           (unsigned long)(GetTickCount() - start));
                    fflush(stdout);
                    last_raw = st;
                }
            }
        }

        // simulate cheat installing a 12-byte MOV RAX; JMP RAX hook at t=1.5s after gate reg
        if (gate_registered && !cheat_hooked && elapsed > 0) {
            static DWORD gate_time = 0;
            if (!gate_time) gate_time = GetTickCount();
            if (GetTickCount() - gate_time > 1500 && have_fn) {
                uint8_t hp[12];
                hp[0] = 0x48; hp[1] = 0xB8;
                uint64_t tgt = (uint64_t)dummy_hook_target;
                memcpy(hp + 2, &tgt, 8);
                hp[10] = 0xFF; hp[11] = 0xE0;
                DWORD old;
                VirtualProtect(fn, 12, PAGE_EXECUTE_READ, &old);
                VirtualProtect(fn, 12, PAGE_EXECUTE_READWRITE, &old);
                memcpy(fn, hp, 12);
                VirtualProtect(fn, 12, old, &old);
                FlushInstructionCache(GetCurrentProcess(), fn, 12);
                cheat_hooked = true;
                printf("CHEAT hook installed\n"); fflush(stdout);
            }
        }

        if (cheat_hooked && have_fn) {
            bool installed = memcmp(fn, orig, 12) != 0;
            if (installed != last_hook) {
                printf("HOOK=%s t=%lu\n", installed ? "ON" : "OFF", (unsigned long)(GetTickCount() - start));
                fflush(stdout);
                last_hook = installed;
            }
        }
        if (aux_armed) {
            int st = (g_cell == 0xDEAD) ? 1 : 0;
            if (st != last_memg) {
                printf("MEMGUARD=%s t=%lu\n", st ? "PATCHED" : "CLEAN", (unsigned long)(GetTickCount() - start));
                fflush(stdout);
                last_memg = st;
            }
            CONTEXT c{}; c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(GetCurrentThread(), &c)) {
                int on = (c.Dr0 != 0) ? 1 : 0;
                if (on != last_dr) {
                    printf("DR=%s t=%lu\n", on ? "VISIBLE" : "HIDDEN", (unsigned long)(GetTickCount() - start));
                    fflush(stdout);
                    last_dr = on;
                }
            }
            if (gpage) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQuery(gpage, &mbi, sizeof(mbi))) {
                    int guard = (mbi.Protect & PAGE_GUARD) ? 1 : 0;
                    if (guard != last_guard) {
                        printf("GUARDPAGE=%s t=%lu\n", guard ? "PRESENT" : "STRIPPED", (unsigned long)(GetTickCount() - start));
                        fflush(stdout);
                        last_guard = guard;
                    }
                }
            }
        }
        if (shadow_done && pgm_sr) {
            uint8_t cur[32];
            int st = -1;
            if (pgm_sr(nullptr, cur, 0x1000, sizeof(cur)) == 0) st = memcmp(cur, patch, sizeof(cur)) == 0 ? 1 : 0;
            if (st != last_guest) {
                printf("GUEST=%s t=%lu\n", st == 1 ? "PATCHED" : "CLEAN", (unsigned long)(GetTickCount() - start));
                fflush(stdout);
                last_guest = st;
            }
        }
        Sleep(20);
    }
}
