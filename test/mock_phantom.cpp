// language: C, file: mock_phantom.cpp, target: Windows 11 x64 (test harness only)
// Stand-in for the scanner process; compiled/copied as "KellerSS Phantom.exe".
#include <windows.h>
#include <stdio.h>
int main(int argc, char** argv) {
    int ms = (argc > 1) ? atoi(argv[1]) : 4000;
    printf("MOCK_PHANTOM running %d ms\n", ms); fflush(stdout);
    Sleep((DWORD)ms);
    return 0;
}
