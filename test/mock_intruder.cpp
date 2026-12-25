// language: C++17, file: mock_intruder.cpp, target: Windows 11 x64 (test harness only)
// Renamed-scanner stand-in: opens HD-Player with VM read/write access and holds the handle.
// Compiled/copied as "svc_health.exe" so no name/title token matches; exercises the guardian's
// handle-table behavioral trigger.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>

struct Ctx { DWORD pid; };

int main(int argc, char** argv) {
    int ms = (argc > 1) ? atoi(argv[1]) : 2500;
    Ctx ctx{ 0 };
    EnumWindows([](HWND h, LPARAM lp) -> BOOL {
        wchar_t cls[64];
        if (GetClassNameW(h, cls, 64) && wcscmp(cls, L"HD-Player") == 0) {
            DWORD pid = 0;
            GetWindowThreadProcessId(h, &pid);
            if (pid) { ((Ctx*)lp)->pid = pid; return FALSE; }
        }
        return TRUE;
    }, (LPARAM)&ctx);
    if (!ctx.pid) { printf("INTRUDER no target\n"); return 1; }
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, ctx.pid);
    printf("INTRUDER open ok=%d pid=%lu\n", h != nullptr, (unsigned long)ctx.pid); fflush(stdout);
    Sleep((DWORD)ms);
    if (h) CloseHandle(h);
    printf("INTRUDER closed\n"); fflush(stdout);
    return 0;
}
