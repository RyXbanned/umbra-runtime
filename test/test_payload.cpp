// language: C++17, file: test_payload.cpp, target: Windows 11 x64 (test harness only)
// Stealth payload DLL for the manual-mapper test. Uses only KERNEL32 imports.
// Resolves the guardian API from lpReserved (ABI-v4 BstkApi*). Writes lifecycle lines to
// BSTK_PAYLOAD_OUT.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "../include/bstk_guard.h"

static const BstkApi* g_api = nullptr;
static volatile LONG g_last_scan = -1;
static volatile LONG g_ticks = 0;

static int app(char* d, int p, const char* s) { while (*s) d[p++] = *s++; return p; }
static int app_int(char* d, int p, long v) {
    char t[16]; int n = 0;
    if (v < 0) { d[p++] = '-'; v = -v; }
    if (v == 0) t[n++] = '0';
    while (v > 0) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) d[p++] = t[--n];
    return p;
}
static void log_ascii(const char* s) {
    wchar_t path[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"BSTK_PAYLOAD_OUT", path, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    HANDLE f = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    WriteFile(f, s, (DWORD)lstrlenA(s), &w, nullptr);
    CloseHandle(f);
}

static void CALLBACK on_tick(void*) {
    LONG c = InterlockedIncrement(&g_ticks);
    int scan = (g_api && g_api->IsScanMode) ? (g_api->IsScanMode() ? 1 : 0) : -1;
    if (scan != g_last_scan || c <= 2) {
        InterlockedExchange(&g_last_scan, scan);
        char buf[96]; int p = 0;
        p = app(buf, p, "PAYLOAD tick scan=");
        p = app_int(buf, p, scan);
        p = app(buf, p, " n=");
        p = app_int(buf, p, c);
        buf[p++] = '\n';
        buf[p] = 0;
        log_ascii(buf);
    }
}
static void CALLBACK on_pause() { log_ascii("PAYLOAD gate pause\n"); }
static void CALLBACK on_resume() { log_ascii("PAYLOAD gate resume\n"); }

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        log_ascii("PAYLOAD dllmain\n");
        const BstkApi* api = (const BstkApi*)reserved;
        if (api && api->version == BSTK_ABI_VERSION && api->size == sizeof(BstkApi)) {
            g_api = api;
            if (api->AddGate) api->AddGate(on_pause, on_resume);
            if (api->AddTick) api->AddTick(on_tick, nullptr, 150);
            log_ascii("PAYLOAD attached\n");
        } else {
            log_ascii("PAYLOAD no-guardian\n");
        }
    }
    return TRUE;
}
