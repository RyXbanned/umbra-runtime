// language: C++17, file: mock_bstkvmm.cpp, target: Windows 11 x64 (test harness only)
// Mock BstkVMM.dll exporting the three PGMPhys* entry points the guardian resolves.
// Backed by an 8 MB synthetic guest RAM buffer with a deterministic clean pattern.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstring>

static uint8_t g_ram[8 * 1024 * 1024];
static bool g_init = false;

static void ensure_init() {
    if (g_init) return;
    for (size_t i = 0; i < sizeof(g_ram); ++i)
        g_ram[i] = (uint8_t)(((i * 7) + 0x5A) ^ (i >> 8));
    g_init = true;
}

extern "C" __declspec(dllexport) int PGMPhysRead(void* vm, uint64_t gpa, void* buf, size_t cb) {
    (void)vm;
    ensure_init();
    if (!buf || gpa + cb > sizeof(g_ram)) return -1;
    memcpy(buf, g_ram + gpa, cb);
    return 0;
}

extern "C" __declspec(dllexport) int PGMPhysSimpleReadGCPhys(void* vm, void* buf, uint64_t gpa, size_t cb) {
    (void)vm;
    ensure_init();
    if (!buf || gpa + cb > sizeof(g_ram)) return -1;
    memcpy(buf, g_ram + gpa, cb);
    return 0;
}

extern "C" __declspec(dllexport) int PGMPhysSimpleWriteGCPhys(void* vm, uint64_t gpa, const void* buf, size_t cb) {
    (void)vm;
    ensure_init();
    if (!buf || gpa + cb > sizeof(g_ram)) return -1;
    memcpy(g_ram + gpa, buf, cb);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
