// language: C++17, file: bstk_runtime.cpp, target: Windows 11 x64, MinGW-w64 g++ / MSVC
// Umbra v3.1 — BstkRuntime.dll, zero-trace scan-window state flipper for HD-Player.exe.
// Delivery: rundll32 BstkInit (one-shot) or BstkWatch (resident auto-attach) -> WH_GETMESSAGE
// hook proc -> DLL mapped into HD-Player by USER32 (no OpenProcess, no CreateRemoteThread).
// Runtime surface: zero files, zero registry writes, no new threads (60 ms SetTimer on the UI
// thread). Covers: named/handle/driver scan triggers, executable-section + IAT restore,
// BstkGuardMemory ranges, DR/PAGE_GUARD hiding, writer-agnostic guest shadow flip via BstkVMM
// PGMPhys* primitives, manual-map stealth payload loader, ABI-v4 API table, PEB self-unlink.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <vector>
#include <string>
#include <map>
#include <algorithm>
#include <cstdio>

#define BSTK_BUILD
#include "../include/bstk_guard.h"

// ---------------------------------------------------------------------------
// compile-time string encoding (no plaintext detection names in the PE)
// ---------------------------------------------------------------------------
template <size_t N, uint16_t K>
struct EncW {
    uint16_t c[N];
    constexpr EncW(const wchar_t (&s)[N]) : c{} {
        for (size_t i = 0; i < N; ++i) c[i] = (uint16_t)(s[i] ^ (uint16_t)(K + i * 7));
    }
};
// runtime-anchored decode: the volatile read blocks constant-folding of the
// decrypted literal into .rdata (keeps the naming strings out of the PE)
static volatile uint16_t g_k0 = 0;
template <size_t N, uint16_t K>
static std::wstring dec_ws(const EncW<N, K>& e) {
    const uint16_t base = (uint16_t)(g_k0 + K);
    std::wstring out(N - 1, L'\0');
    for (size_t i = 0; i + 1 < N; ++i) out[i] = (wchar_t)(e.c[i] ^ (uint16_t)(base + i * 7));
    return out;
}
template <size_t N, uint16_t K>
static std::string dec_ns(const EncW<N, K>& e) {
    std::wstring w = dec_ws(e);
    std::string s;
    s.reserve(w.size());
    for (wchar_t c : w) s.push_back((char)c);
    return s;
}
template <uint16_t K, size_t N>
constexpr EncW<N, K> enc(const wchar_t (&s)[N]) { return EncW<N, K>(s); }

static constexpr auto kPhantomToken   = enc<0x3B17>(L"phantom");
static constexpr auto kKellerToken    = enc<0x4D21>(L"kellerss");
static constexpr auto kPlayerExe      = enc<0x2F55>(L"HD-Player.exe");
static constexpr auto kPlayerClass    = enc<0x6C19>(L"hd-player");
static constexpr auto kCfgMapName     = enc<0x1E63>(L"Local\\BstkRuntimeCfg");
static constexpr auto kAckEventName   = enc<0x7A05>(L"Local\\BstkRuntimeAck");
static constexpr auto kGlModule       = enc<0x5511>(L"opengl32.dll");
static constexpr auto kBstkVmm        = enc<0x6A2B>(L"BstkVMM.dll");
static constexpr auto kPgmRead        = enc<0x4C31>(L"PGMPhysRead");
static constexpr auto kPgmSimpleRead  = enc<0x5D27>(L"PGMPhysSimpleReadGCPhys");
static constexpr auto kPgmSimpleWrite = enc<0x2E49>(L"PGMPhysSimpleWriteGCPhys");
static constexpr auto kSelfDll        = enc<0x364F>(L"BstkRuntime.dll");

// ---------------------------------------------------------------------------
// state
// ---------------------------------------------------------------------------
static HINSTANCE g_hinst = nullptr;
static HWND g_hwnd = nullptr;
static UINT_PTR g_timer = 0;
static volatile LONG g_inited = 0;
static volatile LONG g_init_lock = 0;
static volatile LONG g_scan_mode = 0;
static volatile LONG g_force_scan = 0;
static CRITICAL_SECTION g_cs;
static CRITICAL_SECTION g_guest_cs;
static CRITICAL_SECTION g_stealth_cs;

struct Gate { BstkCallback pause_cb; BstkCallback resume_cb; };
static constexpr int kMaxGates = 32;
static Gate g_gates[kMaxGates] = {};
static volatile LONG g_gate_count = 0;

struct Tick { BstkTickCallback cb; void* user; UINT interval_ms; ULONGLONG last_ms; };
static Tick g_ticks[kMaxGates] = {};
static volatile LONG g_tick_count = 0;

#ifdef BSTK_TEST_PROBE
// test build only: transition trace to file named by BSTK_PROBE_FILE
static void probe_log(const char* line) {
    wchar_t path[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"BSTK_PROBE_FILE", path, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    HANDLE f = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    WriteFile(f, line, (DWORD)strlen(line), &w, nullptr);
    CloseHandle(f);
}
#define PROBE(s) probe_log(s)
#else
#define PROBE(s) ((void)0)
#endif

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
static void lower_copy(const wchar_t* src, wchar_t* dst, size_t cap) {
    size_t i = 0;
    for (; src[i] && i + 1 < cap; ++i) {
        wchar_t c = src[i];
        if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
        dst[i] = c;
    }
    dst[i] = 0;
}

static bool read_whole_file(const std::wstring& path, std::vector<uint8_t>& out) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 256ll * 1024 * 1024) { CloseHandle(f); return false; }
    out.resize((size_t)sz.QuadPart);
    DWORD got = 0;
    bool ok = ReadFile(f, out.data(), (DWORD)out.size(), &got, nullptr) && got == out.size();
    CloseHandle(f);
    return ok;
}

static bool rva_to_offset(const uint8_t* img, size_t img_size, uint32_t rva, size_t* off) {
    auto* dos = (const IMAGE_DOS_HEADER*)img;
    if (img_size < sizeof(IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > img_size) return false;
    auto* nt = (const IMAGE_NT_HEADERS64*)(img + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        uint32_t vsz = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (rva >= sec->VirtualAddress && rva < sec->VirtualAddress + vsz) {
            uint32_t delta = rva - sec->VirtualAddress;
            if (delta >= sec->SizeOfRawData) return false;
            size_t file_off = (size_t)sec->PointerToRawData + delta;
            if (file_off >= img_size) return false;
            *off = file_off;
            return true;
        }
    }
    return false;
}

static bool ptr_readable(const void* p, size_t len) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    size_t avail = (const uint8_t*)mbi.BaseAddress + mbi.RegionSize - (const uint8_t*)p;
    return avail >= len;
}

// ---------------------------------------------------------------------------
// scan detection: process name / window title + behavioral handle-table watch
// ---------------------------------------------------------------------------
static bool process_has_any(const std::vector<std::wstring>& needles) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            wchar_t low[MAX_PATH];
            lower_copy(pe.szExeFile, low, MAX_PATH);
            for (const auto& n : needles) {
                if (wcsstr(low, n.c_str())) { found = true; break; }
            }
            if (found) break;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static bool window_title_has(const std::wstring& needle) {
    struct Ctx { const std::wstring* needle; bool hit; } ctx{ &needle, false };
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = (Ctx*)lp;
        if (!IsWindowVisible(hwnd)) return TRUE;
        wchar_t title[256];
        int n = GetWindowTextW(hwnd, title, 256);
        if (n <= 0) return TRUE;
        wchar_t low[256];
        lower_copy(title, low, 256);
        if (wcsstr(low, c->needle->c_str())) { c->hit = true; return FALSE; }
        return TRUE;
    }, (LPARAM)&ctx);
    return ctx.hit;
}

// --- behavioral trigger: any non-whitelisted process holding a read/write/execute-capable
// handle to this process (catches renamed scanner binaries that open HD-Player) ---
typedef struct _BSTK_HANDLE_ENTRY {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG Access;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} BSTK_HANDLE_ENTRY;
typedef struct _BSTK_HANDLE_INFO {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    BSTK_HANDLE_ENTRY Handles[1];
} BSTK_HANDLE_INFO;
typedef LONG (NTAPI* NtQuerySystemInformationFn)(ULONG, PVOID, ULONG, PULONG);

static std::vector<uint8_t> g_handle_buf;
static void* g_self_process_obj = nullptr;

static bool query_handles(NtQuerySystemInformationFn qsi) {
    ULONG size = (ULONG)g_handle_buf.size();
    if (size < (1u << 20)) size = 1u << 20;
    for (int tries = 0; tries < 8; ++tries) {
        if (g_handle_buf.size() < size) g_handle_buf.resize(size);
        ULONG ret = 0;
        LONG st = qsi(64, g_handle_buf.data(), (ULONG)g_handle_buf.size(), &ret);
        if (st == (LONG)0xC0000004 || (st < 0 && ret > g_handle_buf.size())) {
            size = (ret > g_handle_buf.size() ? ret : (ULONG)g_handle_buf.size() * 2) + 65536;
            continue;
        }
        if (st < 0) return false;
        return true;
    }
    return false;
}

static std::wstring process_name_cached(DWORD pid, std::vector<std::pair<DWORD, std::wstring>>& cache) {
    for (const auto& kv : cache) if (kv.first == pid) return kv.second;
    std::wstring name;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) { name = pe.szExeFile; break; }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    cache.emplace_back(pid, name);
    return name;
}

static bool image_under_windows_dir(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    wchar_t buf[MAX_PATH * 2];
    DWORD n = MAX_PATH * 2;
    bool ok = QueryFullProcessImageNameW(h, 0, buf, &n) != 0;
    CloseHandle(h);
    if (!ok) return false;
    wchar_t lowb[MAX_PATH * 2];
    lower_copy(buf, lowb, MAX_PATH * 2);
    return wcsstr(lowb, L"\\windows\\system32\\") != nullptr || wcsstr(lowb, L"\\windows\\syswow64\\") != nullptr;
}

static bool name_is_whitelisted(const std::wstring& low, DWORD pid) {
    // exact base names of OS / AV / crash-handler processes (session 0 is skipped separately)
    static const wchar_t* kExact[] = {
        L"system", L"system idle process", L"registry", L"memcompression",
        L"smss.exe", L"csrss.exe", L"wininit.exe", L"services.exe", L"lsass.exe", L"svchost.exe",
        L"msmpeng.exe", L"nissrv.exe", L"mpdefendercoreservice.exe",
        L"securityhealthservice.exe", L"securityhealthsystray.exe", L"securityhealthhost.exe",
        L"smartscreen.exe", L"werfault.exe", L"wermgr.exe", L"taskhostw.exe"
    };
    for (const wchar_t* w : kExact) if (low == w) return true;
    // any genuine Windows component (System32/SysWOW64) is trusted by path, never by name:
    // a renamed scanner dropped outside those folders still triggers
    if (image_under_windows_dir(pid)) return true;
    // emulator family
    if (low.find(L"bstk") != std::wstring::npos) return true;
    if (low.find(L"bluestacks") != std::wstring::npos) return true;
    return false;
}

static bool handle_poll_trigger() {
    static NtQuerySystemInformationFn qsi = nullptr;
    static bool qsi_tried = false;
    if (!qsi_tried) {
        qsi_tried = true;
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) qsi = (NtQuerySystemInformationFn)(void*)GetProcAddress(nt, "NtQuerySystemInformation");
    }
    if (!qsi) return false;
    const DWORD self_pid = GetCurrentProcessId();

    if (!g_self_process_obj) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self_pid);
        if (!h) return false;
        if (query_handles(qsi)) {
            auto* info = (BSTK_HANDLE_INFO*)g_handle_buf.data();
            for (size_t i = 0; i < info->NumberOfHandles; ++i) {
                const auto& e = info->Handles[i];
                if (e.UniqueProcessId == self_pid && e.HandleValue == (ULONG_PTR)h) {
                    g_self_process_obj = e.Object;
                    break;
                }
            }
        }
        CloseHandle(h);
        if (!g_self_process_obj) return false;
    }

    if (!query_handles(qsi)) return false;
    auto* info = (BSTK_HANDLE_INFO*)g_handle_buf.data();
    // PROCESS_CREATE_THREAD|VM_OPERATION|VM_READ|VM_WRITE|DUP_HANDLE|QUERY_INFORMATION
    const ULONG kDanger = 0x0002u | 0x0008u | 0x0010u | 0x0020u | 0x0040u | 0x0400u;
    std::vector<std::pair<DWORD, std::wstring>> name_cache;
    for (size_t i = 0; i < info->NumberOfHandles; ++i) {
        const auto& e = info->Handles[i];
        if (e.Object != g_self_process_obj) continue;
        if (e.UniqueProcessId == self_pid) continue;
        if ((e.Access & kDanger) == 0) continue;
        DWORD owner = (DWORD)e.UniqueProcessId;
        std::wstring pname = process_name_cached(owner, name_cache);
        wchar_t low[MAX_PATH];
        lower_copy(pname.c_str(), low, MAX_PATH);
        if (pname.empty()) continue;
        if (name_is_whitelisted(low, owner)) continue;
        // OS services (Defender broker, WMI, diagnostics) live in session 0; a user-launched
        // scanner — named or renamed — lives in the interactive session
        DWORD sid = 0;
        if (ProcessIdToSessionId(owner, &sid) && sid == 0) continue;
#ifdef BSTK_TEST_PROBE
        {
            char nb[256];
            snprintf(nb, sizeof(nb), "SCAN handle hit pid=%lu owner=%ls access=%08lx session=%lu\n",
                     (unsigned long)owner, pname.c_str(), (unsigned long)e.Access, (unsigned long)sid);
            probe_log(nb);
        }
#endif
        return true;
    }
    return false;
}

// kernel-mode scanner path: a driver loaded after the guardian armed is treated as a
// scan window even though no user-mode handle to HD-Player ever appears
static std::vector<uint64_t> g_driver_baseline;
static std::vector<uint64_t> g_driver_foreign;

static bool enum_drivers(std::vector<uint64_t>& out) {
    out.clear();
    DWORD needed = 0;
    EnumDeviceDrivers(nullptr, 0, &needed);
    if (!needed) return false;
    std::vector<LPVOID> bases(needed / sizeof(LPVOID) + 8);
    if (!EnumDeviceDrivers(bases.data(), (DWORD)(bases.size() * sizeof(LPVOID)), &needed)) return false;
    size_t n = needed / sizeof(LPVOID);
    if (n > bases.size()) n = bases.size();
    for (size_t i = 0; i < n; ++i) if (bases[i]) out.push_back((uint64_t)(uintptr_t)bases[i]);
    return true;
}

static void driver_baseline() {
    enum_drivers(g_driver_baseline);
    g_driver_foreign.clear();
}

static bool driver_poll_trigger() {
    std::vector<uint64_t> cur;
    if (!enum_drivers(cur)) return false;
    if (g_driver_baseline.empty()) { g_driver_baseline = cur; return false; }
    for (uint64_t b : g_driver_foreign) {
        if (std::find(cur.begin(), cur.end(), b) == cur.end()) g_driver_foreign.erase(
            std::remove(g_driver_foreign.begin(), g_driver_foreign.end(), b), g_driver_foreign.end());
    }
    for (uint64_t b : cur) {
        if (std::find(g_driver_baseline.begin(), g_driver_baseline.end(), b) != g_driver_baseline.end()) continue;
        if (std::find(g_driver_foreign.begin(), g_driver_foreign.end(), b) != g_driver_foreign.end()) continue;
        g_driver_foreign.push_back(b);
#ifdef BSTK_TEST_PROBE
        wchar_t nm[256] = L"";
        GetDeviceDriverBaseNameW((LPVOID)(uintptr_t)b, nm, 256);
        char nb[320];
        snprintf(nb, sizeof(nb), "SCAN driver loaded base=%llx name=%ls\n", (unsigned long long)b, nm);
        probe_log(nb);
#endif
    }
    return !g_driver_foreign.empty();
}

static bool poll_scan_state() {
    static const std::wstring v0 = dec_ws(kPhantomToken);
    static const std::wstring v1 = dec_ws(kKellerToken);
    std::vector<std::wstring> needles{ v0, v1 };
    if (process_has_any(needles)) return true;
    // fallback: renamed binary, same window title
    if (window_title_has(v1)) return true;
    return false;
}

// ---------------------------------------------------------------------------
// thread freeze (only around byte-level patch writes)
// ---------------------------------------------------------------------------
static void freeze_other_threads(std::vector<HANDLE>& held) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    const DWORD pid = GetCurrentProcessId();
    const DWORD self = GetCurrentThreadId();
    THREADENTRY32 te{}; te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid || te.th32ThreadID == self) continue;
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
            if (!h) continue;
            if (SuspendThread(h) == (DWORD)-1) { CloseHandle(h); continue; }
            held.push_back(h);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

static void thaw_threads(std::vector<HANDLE>& held) {
    for (auto it = held.rbegin(); it != held.rend(); ++it) {
        ResumeThread(*it);
        CloseHandle(*it);
    }
    held.clear();
}

static bool write_mem_bytes(void* dst, const void* src, size_t len) {
    DWORD oldp = 0;
    if (!VirtualProtect(dst, len, PAGE_READWRITE, &oldp)) return false;
    memcpy(dst, src, len);
    FlushInstructionCache(GetCurrentProcess(), dst, len);
    DWORD tmp = 0;
    VirtualProtect(dst, len, oldp, &tmp);
    return true;
}

// ---------------------------------------------------------------------------
// self-module hiding: unlink from PEB loader lists, clear names
// ---------------------------------------------------------------------------
struct PtrList { PtrList* flink; PtrList* blink; };
struct UStr16 { uint16_t len; uint16_t maxlen; wchar_t* buf; };

static void* read_peb_ptr() {
#if defined(__x86_64__) || defined(_M_X64)
    void* peb = nullptr;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    return peb;
#else
    return nullptr;
#endif
}

static void unlink_list(PtrList* n) {
    n->blink->flink = n->flink;
    n->flink->blink = n->blink;
    n->flink = n;
    n->blink = n;
}

// Windows 10/11 x64 layout: PEB+0x18 = PEB_LDR_DATA*, InLoadOrderModuleList at +0x10,
// LDR_DATA_TABLE_ENTRY: InLoadOrderLinks +0x00, InMemoryOrderLinks +0x10,
// InInitializationOrderLinks +0x20, DllBase +0x30, FullDllName +0x48, BaseDllName +0x58.
static void hide_self_module(HMODULE self) {
    uint8_t* peb = (uint8_t*)read_peb_ptr();
    if (!peb) return;
    uint8_t* ldr = *(uint8_t**)(peb + 0x18);
    if (!ldr) return;
    PtrList* head = (PtrList*)(ldr + 0x10);
    for (PtrList* cur = head->flink; cur != head; cur = cur->flink) {
        uint8_t* entry = (uint8_t*)cur;
        if (*(uint8_t**)(entry + 0x30) != (uint8_t*)self) continue;
        PtrList* mem_links = (PtrList*)(entry + 0x10);
        PtrList* init_links = (PtrList*)(entry + 0x20);
        unlink_list((PtrList*)entry);
        unlink_list(mem_links);
        unlink_list(init_links);
        // zero the name buffers so any retained loader hash lookup cannot match by name
        auto* full = (UStr16*)(entry + 0x48);
        auto* base = (UStr16*)(entry + 0x58);
        if (full->buf && full->len) memset(full->buf, 0, full->len);
        if (base->buf && base->len) memset(base->buf, 0, base->len);
        full->len = full->maxlen = 0;
        base->len = base->maxlen = 0;
        break;
    }
}

// ---------------------------------------------------------------------------
// generic memory-range guard (vtable slots, function pointers, trampolines)
// ---------------------------------------------------------------------------
struct MemGuard {
    uint8_t* addr = nullptr;
    size_t len = 0;
    DWORD prot = PAGE_READONLY;
    std::vector<uint8_t> orig;
    std::vector<uint8_t> saved;
    bool dirty = false;
};
static std::vector<MemGuard> g_mem_guards;

static void mem_guards_enter() {
    for (auto& m : g_mem_guards) {
        m.dirty = false;
        if (memcmp(m.addr, m.orig.data(), m.len) == 0) continue;
        m.saved.assign(m.addr, m.addr + m.len);
        DWORD oldp = 0;
        if (VirtualProtect(m.addr, m.len, PAGE_READWRITE, &oldp)) {
            memcpy(m.addr, m.orig.data(), m.len);
            FlushInstructionCache(GetCurrentProcess(), m.addr, m.len);
            DWORD tmp = 0;
            VirtualProtect(m.addr, m.len, m.prot, &tmp);
            m.dirty = true;
        }
    }
}

static void mem_guards_leave() {
    for (auto& m : g_mem_guards) {
        if (!m.dirty) continue;
        DWORD oldp = 0;
        if (VirtualProtect(m.addr, m.len, PAGE_READWRITE, &oldp)) {
            memcpy(m.addr, m.saved.data(), m.len);
            FlushInstructionCache(GetCurrentProcess(), m.addr, m.len);
            DWORD tmp = 0;
            VirtualProtect(m.addr, m.len, m.prot, &tmp);
        }
        m.saved.clear();
        m.dirty = false;
    }
}

// ---------------------------------------------------------------------------
// hardware breakpoint hiding (DR0-DR3/DR7) during scan windows
// ---------------------------------------------------------------------------
struct HwBpState { DWORD tid = 0; CONTEXT ctx{}; };
static std::vector<HwBpState> g_hw_bp_saved;

static bool dr_active(const CONTEXT& c) {
    return c.Dr0 || c.Dr1 || c.Dr2 || c.Dr3 || (c.Dr7 & 0xFF);
}

static void hide_hw_breakpoints() {
    g_hw_bp_saved.clear();
    // self thread first (pseudo handle, no suspend needed)
    {
        CONTEXT c{}; c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(GetCurrentThread(), &c) && dr_active(c)) {
            HwBpState s; s.tid = GetCurrentThreadId(); s.ctx = c;
            g_hw_bp_saved.push_back(s);
            c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = c.Dr6 = c.Dr7 = 0;
            SetThreadContext(GetCurrentThread(), &c);
        }
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    const DWORD pid = GetCurrentProcessId(), self = GetCurrentThreadId();
    THREADENTRY32 te{}; te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid || te.th32ThreadID == self) continue;
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                                  FALSE, te.th32ThreadID);
            if (!h) continue;
            if (SuspendThread(h) == (DWORD)-1) { CloseHandle(h); continue; }
            CONTEXT c{}; c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(h, &c) && dr_active(c)) {
                HwBpState s; s.tid = te.th32ThreadID; s.ctx = c;
                g_hw_bp_saved.push_back(s);
                c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = c.Dr6 = c.Dr7 = 0;
                SetThreadContext(h, &c);
            }
            ResumeThread(h);
            CloseHandle(h);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

static void restore_hw_breakpoints() {
    for (auto& s : g_hw_bp_saved) {
        if (s.tid == GetCurrentThreadId()) {
            CONTEXT cur{}; cur.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(GetCurrentThread(), &cur) && !dr_active(cur))
                SetThreadContext(GetCurrentThread(), &s.ctx);
            continue;
        }
        HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, s.tid);
        if (!h) continue;
        if (SuspendThread(h) != (DWORD)-1) {
            CONTEXT cur{}; cur.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(h, &cur) && !dr_active(cur)) SetThreadContext(h, &s.ctx);
            ResumeThread(h);
        }
        CloseHandle(h);
    }
    g_hw_bp_saved.clear();
}

// ---------------------------------------------------------------------------
// guard-page stripping during scan windows (PAGE_GUARD regions restored after)
// ---------------------------------------------------------------------------
struct GuardPage { void* base = nullptr; size_t size = 0; DWORD prot = 0; };
static std::vector<GuardPage> g_guard_pages;

static void strip_guard_pages() {
    g_guard_pages.clear();
    uint8_t* addr = nullptr;
    MEMORY_BASIC_INFORMATION mbi{};
    while (VirtualQuery(addr, &mbi, sizeof(mbi))) {
        uint8_t* next = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_GUARD)) {
            DWORD clean = mbi.Protect & ~(DWORD)PAGE_GUARD;
            DWORD oldp = 0;
            if (clean && VirtualProtect(mbi.BaseAddress, mbi.RegionSize, clean, &oldp))
                g_guard_pages.push_back({ mbi.BaseAddress, mbi.RegionSize, mbi.Protect });
        }
        if (!next || next <= addr) break;
        addr = next;
    }
}

static void restore_guard_pages() {
    for (auto it = g_guard_pages.rbegin(); it != g_guard_pages.rend(); ++it) {
        DWORD oldp = 0;
        VirtualProtect(it->base, it->size, it->prot, &oldp);
    }
    g_guard_pages.clear();
}

// ---------------------------------------------------------------------------
// TextGuard: full executable-section + IAT restore for guarded modules
// ---------------------------------------------------------------------------
struct TextSeg {
    uint32_t rva = 0;
    std::vector<uint8_t> disk;
};
struct TextPatch {
    uint8_t* addr = nullptr;
    std::vector<uint8_t> bytes;
};
struct IatSlot {
    uintptr_t* slot = nullptr;
    uintptr_t expected = 0;
};
struct ModuleGuard {
    std::wstring name;
    HMODULE mod = nullptr;
    std::vector<TextSeg> segs;
    std::vector<IatSlot> iat;
    std::vector<TextPatch> saved;
    std::vector<std::pair<uintptr_t*, uintptr_t>> iat_saved;
};
static std::vector<ModuleGuard> g_guards;

static void build_text_guard(ModuleGuard& g) {
    std::vector<uint8_t> disk;
    wchar_t path[MAX_PATH];
    DWORD n = GetModuleFileNameW(g.mod, path, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    if (!read_whole_file(path, disk)) return;

    auto* dos = (const IMAGE_DOS_HEADER*)disk.data();
    if (disk.size() < sizeof(IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > disk.size()) return;
    auto* nt = (const IMAGE_NT_HEADERS64*)(disk.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return;
    uint8_t* base = (uint8_t*)g.mod;

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (!(sec->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        if (!sec->SizeOfRawData || !sec->PointerToRawData) continue;
        size_t vsz = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        size_t raw = sec->SizeOfRawData;
        if ((size_t)sec->PointerToRawData + raw > disk.size()) continue;
        size_t take = std::min(vsz, raw);
        if (!take) continue;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(base + sec->VirtualAddress, &mbi, sizeof(mbi))) continue;
        if (mbi.State != MEM_COMMIT) continue;
        size_t avail = (uint8_t*)mbi.BaseAddress + mbi.RegionSize - (base + sec->VirtualAddress);
        if (avail < take) continue;
        TextSeg s;
        s.rva = sec->VirtualAddress;
        s.disk.assign(disk.data() + sec->PointerToRawData, disk.data() + sec->PointerToRawData + take);
        g.segs.push_back(std::move(s));
    }

    // IAT snapshot from the live module at attach time
    DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    size_t imp_off = 0;
    if (imp_rva && rva_to_offset(disk.data(), disk.size(), imp_rva, &imp_off)) {
        auto* desc = (const IMAGE_IMPORT_DESCRIPTOR*)(disk.data() + imp_off);
        for (; desc->Name; ++desc) {
            if ((const uint8_t*)(desc + 1) > disk.data() + disk.size()) break;
            if (!desc->FirstThunk) continue;
            uintptr_t* thunk = (uintptr_t*)(base + desc->FirstThunk);
            if (!ptr_readable(thunk, sizeof(uintptr_t))) continue;
            for (size_t idx = 0; idx < 2048; ++idx) {
                if (!ptr_readable(&thunk[idx], sizeof(uintptr_t))) break;
                uintptr_t val = thunk[idx];
                if (val == 0) break;
                if (val < 0x10000) break; // unresolved/bound RVA, not a live pointer
                g.iat.push_back({&thunk[idx], val});
            }
        }
    }
}

static bool guard_module_loaded(const std::wstring& name) {
    for (const auto& g : g_guards) if (_wcsicmp(g.name.c_str(), name.c_str()) == 0) return true;
    HMODULE mod = GetModuleHandleW(name.c_str());
    if (!mod) return false;
    ModuleGuard g;
    g.name = name;
    g.mod = mod;
    build_text_guard(g);
    if (g.segs.empty()) return false;
    g_guards.push_back(std::move(g));
    return true;
}

static void apply_guard_enter(ModuleGuard& g) {
    uint8_t* base = (uint8_t*)g.mod;
    g.saved.clear();
    g.iat_saved.clear();
    for (auto& seg : g.segs) {
        uint8_t* live = base + seg.rva;
        const size_t n = seg.disk.size();
        std::vector<std::pair<size_t, size_t>> runs;
        size_t i = 0;
        while (i < n) {
            if (live[i] == seg.disk[i]) { ++i; continue; }
            size_t j = i;
            while (j < n && live[j] != seg.disk[j]) ++j;
            TextPatch tp;
            tp.addr = live + i;
            tp.bytes.assign(live + i, live + j);
            g.saved.push_back(std::move(tp));
            runs.emplace_back(i, j);
            i = j;
        }
        if (runs.empty()) continue;
        DWORD oldp = 0;
        if (VirtualProtect(live, n, PAGE_READWRITE, &oldp)) {
            for (const auto& r : runs) memcpy(live + r.first, seg.disk.data() + r.first, r.second - r.first);
            FlushInstructionCache(GetCurrentProcess(), live, n);
            DWORD tmp = 0;
            VirtualProtect(live, n, oldp, &tmp);
        }
    }
    for (auto& it : g.iat) {
        if (*it.slot == it.expected) continue;
        g.iat_saved.emplace_back(it.slot, *it.slot);
        write_mem_bytes(it.slot, &it.expected, sizeof(it.expected));
    }
}

static void apply_guard_leave(ModuleGuard& g) {
    for (auto& tp : g.saved) write_mem_bytes(tp.addr, tp.bytes.data(), tp.bytes.size());
    g.saved.clear();
    for (auto& kv : g.iat_saved) write_mem_bytes(kv.first, &kv.second, sizeof(kv.second));
    g.iat_saved.clear();
}

// ---------------------------------------------------------------------------
// GuestGuard: one-shot VEH capture of VmInstancePtr + shadow-page flip
// ---------------------------------------------------------------------------
typedef int (*PgmReadFn)(void*, uint64_t, void*, size_t);
typedef int (*PgmSimpleReadFn)(void*, void*, uint64_t, size_t);
typedef int (*PgmSimpleWriteFn)(void*, uint64_t, const void*, size_t);

static void* g_vm = nullptr;
static PgmSimpleReadFn g_pgm_read = nullptr;
static PgmSimpleWriteFn g_pgm_write = nullptr;
static volatile LONG g_guest_ready = 0;
static uint8_t* g_cc_addr = nullptr;
static uint8_t g_cc_orig = 0;
static volatile LONG g_veh_stage = 0; // 0 idle, 1 capture in flight, 2 completed
static PVOID g_veh_handle = nullptr;
static DWORD g_rearm_after = 0;

static bool guest_read_raw(uint64_t gpa, void* buf, size_t len) {
    if (!g_pgm_read || !g_vm) return false;
    return g_pgm_read(g_vm, buf, gpa, len) == 0;
}
static bool guest_write_raw(uint64_t gpa, const void* buf, size_t len) {
    if (!g_pgm_write || !g_vm) return false;
    return g_pgm_write(g_vm, gpa, buf, len) == 0;
}

static LONG CALLBACK bstk_veh(PEXCEPTION_POINTERS ep) {
    auto* er = ep->ExceptionRecord;
    auto* ctx = ep->ContextRecord;
    if (g_cc_addr && er->ExceptionCode == EXCEPTION_BREAKPOINT && (uint8_t*)er->ExceptionAddress == g_cc_addr) {
        if (InterlockedCompareExchange(&g_veh_stage, 1, 0) == 0) {
            DWORD oldp = 0;
            if (VirtualProtect(g_cc_addr, 1, PAGE_EXECUTE_READWRITE, &oldp)) {
                *(volatile uint8_t*)g_cc_addr = g_cc_orig;
                FlushInstructionCache(GetCurrentProcess(), g_cc_addr, 1);
                DWORD tmp = 0;
                VirtualProtect(g_cc_addr, 1, oldp, &tmp);
            }
            ctx->Rip = (DWORD64)g_cc_addr;
            if (!g_vm) g_vm = (void*)ctx->Rcx;
            ctx->EFlags |= 0x100; // single-step once, then clear TF
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        // concurrent breakpoint hit: byte already restored, rewind and continue
        ctx->Rip = (DWORD64)g_cc_addr;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (er->ExceptionCode == EXCEPTION_SINGLE_STEP && g_veh_stage == 1) {
        if (ctx->Rip >= (DWORD64)g_cc_addr && ctx->Rip < (DWORD64)g_cc_addr + 16) {
            ctx->EFlags &= ~(DWORD64)0x100;
            InterlockedExchange(&g_veh_stage, 2);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void guest_disarm_if_armed() {
    if (!g_cc_addr) return;
    uint8_t* addr = g_cc_addr;
    g_cc_addr = nullptr;
    if (g_veh_stage == 0) {
        DWORD oldp = 0;
        if (VirtualProtect(addr, 1, PAGE_EXECUTE_READWRITE, &oldp)) {
            *(volatile uint8_t*)addr = g_cc_orig;
            FlushInstructionCache(GetCurrentProcess(), addr, 1);
            DWORD tmp = 0;
            VirtualProtect(addr, 1, oldp, &tmp);
        }
    }
}

static void guest_try_arm() {
    if (g_guest_ready) return;
    if (g_vm) {
        if (g_pgm_read && g_pgm_write) {
            InterlockedExchange(&g_guest_ready, 1);
            PROBE("GUEST ready\n");
        }
        if (g_veh_handle) { RemoveVectoredExceptionHandler(g_veh_handle); g_veh_handle = nullptr; }
        return;
    }
    if (g_cc_addr) return;
    if (g_rearm_after && GetTickCount() < g_rearm_after) return;

    std::wstring vmm = dec_ws(kBstkVmm);
    HMODULE m = GetModuleHandleW(vmm.c_str());
    if (!m) return;
    std::string nRead = dec_ns(kPgmRead), nSR = dec_ns(kPgmSimpleRead), nSW = dec_ns(kPgmSimpleWrite);
    FARPROC pRead = GetProcAddress(m, nRead.c_str());
    FARPROC pSR = GetProcAddress(m, nSR.c_str());
    FARPROC pSW = GetProcAddress(m, nSW.c_str());
    if (!pRead || !pSR || !pSW) return;
    g_pgm_read = (PgmSimpleReadFn)(void*)pSR;
    g_pgm_write = (PgmSimpleWriteFn)(void*)pSW;
    if (!g_veh_handle) g_veh_handle = AddVectoredExceptionHandler(1, bstk_veh);

    std::vector<HANDLE> held;
    freeze_other_threads(held);
    uint8_t* addr = (uint8_t*)pRead;
    g_cc_orig = *addr;
    g_cc_addr = addr;
    DWORD oldp = 0;
    if (VirtualProtect(addr, 1, PAGE_EXECUTE_READWRITE, &oldp)) {
        *(volatile uint8_t*)addr = 0xCC;
        FlushInstructionCache(GetCurrentProcess(), addr, 1);
        DWORD tmp = 0;
        VirtualProtect(addr, 1, oldp, &tmp);
    }
    thaw_threads(held);
    g_rearm_after = GetTickCount() + 1500;
    PROBE("GUEST arm\n");
}

struct ShadowPage {
    std::vector<uint8_t> orig;     // clean baseline captured on first touch
    std::vector<uint8_t> patched;  // desired cheat state (after last ShadowWrite)
    std::vector<uint8_t> mask;     // managed offsets
    std::vector<uint8_t> live;     // actual RAM bytes captured at scan entry (any writer)
    std::vector<uint8_t> deferred; // offsets written through ShadowWrite while a scan is active
};
static std::map<uint64_t, ShadowPage> g_shadow;

static ShadowPage make_shadow_page(uint64_t base, bool* ok) {
    ShadowPage sp;
    sp.orig.assign(4096, 0);
    sp.mask.assign(4096, 0);
    sp.deferred.assign(4096, 0);
    if (!guest_read_raw(base, sp.orig.data(), 4096)) { if (ok) *ok = false; }
    sp.patched = sp.orig;
    return sp;
}

static void shadow_write_locked(uint64_t gpa, const uint8_t* patch, size_t len, bool* ok) {
    bool all_ok = true;
    while (len) {
        uint64_t base = gpa & ~(uint64_t)0xFFF;
        size_t off = (size_t)(gpa - base);
        size_t n = std::min<size_t>(len, 4096 - off);
        auto it = g_shadow.find(base);
        if (it == g_shadow.end()) {
            bool rok = true;
            ShadowPage sp = make_shadow_page(base, &rok);
            if (!rok) { all_ok = false; break; }
            it = g_shadow.emplace(base, std::move(sp)).first;
        }
        auto& sp = it->second;
        for (size_t i = 0; i < n; ++i) {
            sp.mask[off + i] = 1; // orig already holds the clean byte
            sp.patched[off + i] = patch[i];
            if (g_scan_mode != 0) sp.deferred[off + i] = 1;
        }
        if (g_scan_mode == 0) {
            if (!guest_write_raw(gpa, patch, n)) all_ok = false;
        }
        gpa += n; patch += n; len -= n;
    }
    if (ok) *ok = all_ok;
}

// pre-register a range without writing it: any writer (ShadowWrite, direct VMM call,
// guest-side code, DMA) is then flipped clean during scans and restored afterwards
static void shadow_range_locked(uint64_t gpa, size_t len, bool* ok) {
    bool all_ok = true;
    while (len) {
        uint64_t base = gpa & ~(uint64_t)0xFFF;
        size_t off = (size_t)(gpa - base);
        size_t n = std::min<size_t>(len, 4096 - off);
        auto it = g_shadow.find(base);
        if (it == g_shadow.end()) {
            bool rok = true;
            ShadowPage sp = make_shadow_page(base, &rok);
            if (!rok) { all_ok = false; break; }
            it = g_shadow.emplace(base, std::move(sp)).first;
        }
        auto& sp = it->second;
        for (size_t i = 0; i < n; ++i) {
            if (!sp.mask[off + i]) {
                sp.mask[off + i] = 1;
                sp.patched[off + i] = sp.orig[off + i]; // no active patch for a fresh offset
            }
        }
        gpa += n; len -= n;
    }
    if (ok) *ok = all_ok;
}

// scan entry: remember whatever is actually in guest RAM right now (regardless of which
// route wrote it), then put the clean baseline in place
static void shadow_flip_locked(bool /*to_clean*/, bool* ok) {
    bool all_ok = true;
    for (auto& kv : g_shadow) {
        auto& sp = kv.second;
        const uint64_t base = kv.first;
        if (sp.live.size() != 4096) sp.live.assign(4096, 0);
        size_t i = 0;
        while (i < 4096) {
            if (!sp.mask[i]) { ++i; continue; }
            size_t j = i;
            while (j < 4096 && sp.mask[j]) ++j;
            if (!guest_read_raw(base + i, sp.live.data() + i, j - i)) all_ok = false;
            if (!guest_write_raw(base + i, sp.orig.data() + i, j - i)) all_ok = false;
            i = j;
        }
    }
    if (ok) *ok = all_ok;
}

// scan exit: restore per-offset — deferred ShadowWrite patch if the cheat wrote during the
// window, otherwise the live bytes captured at scan entry
static void shadow_restore_live_locked(bool* ok) {
    bool all_ok = true;
    for (auto& kv : g_shadow) {
        auto& sp = kv.second;
        const uint64_t base = kv.first;
        std::vector<uint8_t> want(4096, 0);
        for (size_t k = 0; k < 4096; ++k) {
            if (!sp.mask[k]) continue;
            if (k < sp.deferred.size() && sp.deferred[k]) want[k] = sp.patched[k];
            else if (sp.live.size() == 4096) want[k] = sp.live[k];
            else want[k] = sp.orig[k];
        }
        size_t i = 0;
        while (i < 4096) {
            if (!sp.mask[i]) { ++i; continue; }
            size_t j = i;
            while (j < 4096 && sp.mask[j]) ++j;
            if (!guest_write_raw(base + i, want.data() + i, j - i)) all_ok = false;
            i = j;
        }
        if (sp.deferred.size() == 4096) std::fill(sp.deferred.begin(), sp.deferred.end(), 0);
    }
    if (ok) *ok = all_ok;
}

// explicit re-apply of the recorded cheat patches (BstkGuestShadowApply)
static void shadow_apply_locked(bool* ok) {
    bool all_ok = true;
    for (auto& kv : g_shadow) {
        auto& sp = kv.second;
        const uint64_t base = kv.first;
        size_t i = 0;
        while (i < 4096) {
            if (!sp.mask[i]) { ++i; continue; }
            size_t j = i;
            while (j < 4096 && sp.mask[j]) ++j;
            if (!guest_write_raw(base + i, sp.patched.data() + i, j - i)) all_ok = false;
            i = j;
        }
        if (sp.deferred.size() == 4096) std::fill(sp.deferred.begin(), sp.deferred.end(), 0);
    }
    if (ok) *ok = all_ok;
}

static void shadow_restore_locked(uint64_t gpa, size_t len, bool* ok) {
    bool all_ok = true;
    while (len) {
        uint64_t base = gpa & ~(uint64_t)0xFFF;
        size_t off = (size_t)(gpa - base);
        size_t n = std::min<size_t>(len, 4096 - off);
        auto it = g_shadow.find(base);
        if (it == g_shadow.end()) { gpa += n; len -= n; continue; }
        auto& sp = it->second;
        size_t i = 0;
        while (i < n) {
            if (!sp.mask[off + i]) { ++i; continue; }
            size_t j = i;
            while (j < n && sp.mask[off + j]) ++j;
            if (!guest_write_raw(gpa + i, sp.orig.data() + off + i, j - i)) all_ok = false;
            for (size_t k = i; k < j; ++k) {
                sp.mask[off + k] = 0;
                if (sp.deferred.size() == 4096) sp.deferred[off + k] = 0;
                if (sp.live.size() == 4096) sp.live[off + k] = sp.orig[off + k];
            }
            i = j;
        }
        bool any = false;
        for (size_t k = 0; k < 4096; ++k) if (sp.mask[k]) { any = true; break; }
        if (!any) g_shadow.erase(it);
        gpa += n; len -= n;
    }
    if (ok) *ok = all_ok;
}

// ---------------------------------------------------------------------------
// stealth loader: manual map (PE64, relocs, imports, TLS, W^X, no header page)
// ---------------------------------------------------------------------------
struct StealthMod {
    HMODULE base = nullptr;
    std::vector<uint8_t> file;
};
static std::vector<StealthMod> g_stealth;

static FARPROC stealth_export(const std::vector<uint8_t>& f, uint8_t* base, const char* name, int depth) {
    if (depth > 4 || !name) return nullptr;
    auto* dos = (const IMAGE_DOS_HEADER*)f.data();
    if (f.size() < sizeof(IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > f.size()) return nullptr;
    auto* nt = (const IMAGE_NT_HEADERS64*)(f.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD exp_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!exp_rva || exp_size < sizeof(IMAGE_EXPORT_DIRECTORY)) return nullptr;
    size_t eoff = 0;
    if (!rva_to_offset(f.data(), f.size(), exp_rva, &eoff)) return nullptr;
    auto* exp = (const IMAGE_EXPORT_DIRECTORY*)(f.data() + eoff);
    size_t foff = 0, noff = 0, ooff = 0;
    if (!rva_to_offset(f.data(), f.size(), exp->AddressOfFunctions, &foff)) return nullptr;
    if (!rva_to_offset(f.data(), f.size(), exp->AddressOfNames, &noff)) return nullptr;
    if (!rva_to_offset(f.data(), f.size(), exp->AddressOfNameOrdinals, &ooff)) return nullptr;
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        size_t name_slot = noff + (size_t)i * 4;
        size_t ord_slot = ooff + (size_t)i * 2;
        if (name_slot + 4 > f.size() || ord_slot + 2 > f.size()) break;
        DWORD nrva = *(const DWORD*)(f.data() + name_slot);
        size_t nstr = 0;
        if (!rva_to_offset(f.data(), f.size(), nrva, &nstr)) continue;
        if (strcmp((const char*)f.data() + nstr, name) != 0) continue;
        WORD ord = *(const WORD*)(f.data() + ord_slot);
        if (ord >= exp->NumberOfFunctions) return nullptr;
        size_t fn_slot = foff + (size_t)ord * 4;
        if (fn_slot + 4 > f.size()) return nullptr;
        DWORD frva = *(const DWORD*)(f.data() + fn_slot);
        if (frva == 0) return nullptr;
        if (frva >= exp_rva && frva < exp_rva + exp_size) {
            // forwarded export "DLL.Func"
            const char* fwd = (const char*)(f.data() + nstr + strlen(name) + 1);
            (void)fwd;
            size_t fwd_off = 0;
            if (!rva_to_offset(f.data(), f.size(), frva, &fwd_off)) return nullptr;
            std::string fs((const char*)f.data() + fwd_off);
            size_t dot = fs.rfind('.');
            if (dot == std::string::npos) return nullptr;
            std::string dllname = fs.substr(0, dot) + ".dll";
            std::string func = fs.substr(dot + 1);
            std::string self = dec_ns(kSelfDll);
            HMODULE hm = nullptr;
            if (_stricmp(dllname.c_str(), self.c_str()) == 0) hm = g_hinst;
            else hm = LoadLibraryA(dllname.c_str());
            return hm ? GetProcAddress(hm, func.c_str()) : nullptr;
        }
        return (FARPROC)(base + frva);
    }
    return nullptr;
}

static void unmap_raw(void* base) {
    if (base) VirtualFree(base, 0, MEM_RELEASE);
}

extern "C" __declspec(dllexport) const BstkApi* BstkGetApi(void);

static HMODULE manual_map_file(const std::wstring& path) {
    std::vector<uint8_t> f;
    if (!read_whole_file(path, f)) return nullptr;
    if (f.size() < sizeof(IMAGE_DOS_HEADER)) return nullptr;
    auto* dos = (const IMAGE_DOS_HEADER*)f.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > f.size()) return nullptr;
    auto* nt = (const IMAGE_NT_HEADERS64*)(f.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return nullptr;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return nullptr;
    auto* opt = &nt->OptionalHeader;

    void* base = VirtualAlloc((void*)opt->ImageBase, opt->SizeOfImage, MEM_RESERVE, PAGE_NOACCESS);
    bool relocated = false;
    if (!base) {
        base = VirtualAlloc(nullptr, opt->SizeOfImage, MEM_RESERVE, PAGE_NOACCESS);
        relocated = true;
    }
    if (!base) return nullptr;

    auto* sec0 = IMAGE_FIRST_SECTION(nt);
    // commit + copy PE headers: MinGW CRT pseudo-reloc reads __ImageBase headers during
    // startup; header page is wiped right after DllMain returns (no MZ left in memory)
    const size_t hdr_len = (opt->SizeOfHeaders + 0xFFF) & ~(size_t)0xFFF;
    void* hdr = VirtualAlloc(base, hdr_len, MEM_COMMIT, PAGE_READWRITE);
    if (!hdr || opt->SizeOfHeaders > f.size()) { unmap_raw(base); return nullptr; }
    memset(hdr, 0, hdr_len);
    memcpy(hdr, f.data(), opt->SizeOfHeaders);
    // commit + copy sections
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        auto& s = sec0[i];
        size_t vsz = std::max<size_t>(s.Misc.VirtualSize, s.SizeOfRawData);
        if (!vsz) continue;
        vsz = (vsz + 0xFFF) & ~(size_t)0xFFF;
        if ((uint64_t)s.VirtualAddress + vsz > opt->SizeOfImage) { unmap_raw(base); return nullptr; }
        void* dst = VirtualAlloc((uint8_t*)base + s.VirtualAddress, vsz, MEM_COMMIT, PAGE_READWRITE);
        if (!dst) { unmap_raw(base); return nullptr; }
        if (s.SizeOfRawData) {
            if ((size_t)s.PointerToRawData + s.SizeOfRawData > f.size()) { unmap_raw(base); return nullptr; }
            size_t cp = std::min<size_t>(s.SizeOfRawData, vsz);
            memcpy(dst, f.data() + s.PointerToRawData, cp);
        }
    }

    // relocations
    if (relocated) {
        DWORD rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        DWORD rel_size = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        if (!rel_rva || !rel_size) { unmap_raw(base); return nullptr; }
        int64_t delta = (int64_t)((uintptr_t)base - (uintptr_t)opt->ImageBase);
        size_t off = 0;
        if (!rva_to_offset(f.data(), f.size(), rel_rva, &off)) { unmap_raw(base); return nullptr; }
        size_t end = std::min<size_t>(f.size(), off + rel_size);
        while (off + sizeof(IMAGE_BASE_RELOCATION) <= end) {
            auto* blk = (const IMAGE_BASE_RELOCATION*)(f.data() + off);
            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
            size_t count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
            auto* ent = (const WORD*)(f.data() + off + sizeof(IMAGE_BASE_RELOCATION));
            for (size_t k = 0; k < count; ++k) {
                WORD type = ent[k] >> 12;
                WORD ro = ent[k] & 0xFFF;
                uint32_t target_rva = blk->VirtualAddress + ro;
                if (target_rva + 8 > opt->SizeOfImage) continue;
                if (type == IMAGE_REL_BASED_DIR64) {
                    if (!ptr_readable((uint8_t*)base + target_rva, 8)) continue;
                    *(uint64_t*)((uint8_t*)base + target_rva) += (uint64_t)delta;
                } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                    if (!ptr_readable((uint8_t*)base + target_rva, 4)) continue;
                    *(uint32_t*)((uint8_t*)base + target_rva) += (uint32_t)delta;
                }
            }
            off += blk->SizeOfBlock;
        }
    }

    // imports
    DWORD imp_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    size_t imp_off = 0;
    if (imp_rva && rva_to_offset(f.data(), f.size(), imp_rva, &imp_off)) {
        auto* desc = (const IMAGE_IMPORT_DESCRIPTOR*)(f.data() + imp_off);
        for (; desc->Name; ++desc) {
            if ((const uint8_t*)(desc + 1) > f.data() + f.size()) { unmap_raw(base); return nullptr; }
            size_t nm_off = 0;
            if (!rva_to_offset(f.data(), f.size(), desc->Name, &nm_off)) { unmap_raw(base); return nullptr; }
            const char* dllname = (const char*)f.data() + nm_off;
            std::string self = dec_ns(kSelfDll);
            HMODULE hm = nullptr;
            if (_stricmp(dllname, self.c_str()) == 0) hm = g_hinst;
            else hm = LoadLibraryA(dllname);
            if (!hm) { unmap_raw(base); return nullptr; }
            if (!desc->FirstThunk) continue;
            uint64_t* oft = desc->OriginalFirstThunk ? (uint64_t*)((uint8_t*)base + desc->OriginalFirstThunk)
                                                     : (uint64_t*)((uint8_t*)base + desc->FirstThunk);
            uint64_t* ft = (uint64_t*)((uint8_t*)base + desc->FirstThunk);
            for (size_t idx = 0; idx < 65536; ++idx) {
                if (!ptr_readable(&oft[idx], 8) || !ptr_readable(&ft[idx], 8)) { unmap_raw(base); return nullptr; }
                uint64_t th = oft[idx];
                if (!th) break;
                FARPROC fn = nullptr;
                if (th & (1ULL << 63)) {
                    fn = GetProcAddress(hm, (LPCSTR)(uintptr_t)(th & 0xFFFF));
                } else {
                    uint32_t ibrva = (uint32_t)th;
                    if (ibrva + sizeof(IMAGE_IMPORT_BY_NAME) > opt->SizeOfImage) { unmap_raw(base); return nullptr; }
                    auto* ibn = (IMAGE_IMPORT_BY_NAME*)((uint8_t*)base + ibrva);
                    fn = GetProcAddress(hm, (LPCSTR)ibn->Name);
                }
                if (!fn) { unmap_raw(base); return nullptr; }
                ft[idx] = (uint64_t)fn;
            }
        }
    }

    // TLS setup
    DWORD tls_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    uint64_t tls_callbacks = 0;
    if (tls_rva) {
        if (!ptr_readable((uint8_t*)base + tls_rva, sizeof(IMAGE_TLS_DIRECTORY64))) { unmap_raw(base); return nullptr; }
        auto* tls = (IMAGE_TLS_DIRECTORY64*)((uint8_t*)base + tls_rva);
        if (tls->AddressOfIndex && ptr_readable((void*)tls->AddressOfIndex, 4)) {
            DWORD idx = TlsAlloc();
            if (idx != TLS_OUT_OF_INDEXES) {
                *(DWORD*)tls->AddressOfIndex = idx;
                SIZE_T tls_sz = (tls->EndAddressOfRawData > tls->StartAddressOfRawData)
                              ? (SIZE_T)(tls->EndAddressOfRawData - tls->StartAddressOfRawData) : 0;
                SIZE_T alloc_sz = std::max<SIZE_T>(tls_sz + tls->SizeOfZeroFill, 16);
                void* block = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, alloc_sz);
                if (block) {
                    if (tls_sz && ptr_readable((void*)tls->StartAddressOfRawData, tls_sz))
                        memcpy(block, (const void*)tls->StartAddressOfRawData, tls_sz);
                    TlsSetValue(idx, block);
                }
            }
        }
        tls_callbacks = (uint64_t)tls->AddressOfCallBacks;
    }

    PROBE("MM pre-protect\n");
    // final section protections (W^X)
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        auto& s = sec0[i];
        size_t vsz = std::max<size_t>(s.Misc.VirtualSize, s.SizeOfRawData);
        if (!vsz) continue;
        vsz = (vsz + 0xFFF) & ~(size_t)0xFFF;
        DWORD prot = PAGE_READONLY;
        bool ex = (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        bool wr = (s.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if (ex) prot = wr ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
        else prot = wr ? PAGE_READWRITE : PAGE_READONLY;
        DWORD oldp = 0;
        VirtualProtect((uint8_t*)base + s.VirtualAddress, vsz, prot, &oldp);
    }
    FlushInstructionCache(GetCurrentProcess(), base, opt->SizeOfImage);

    // TLS callbacks
    if (tls_callbacks) {
        auto* cbs = (PIMAGE_TLS_CALLBACK*)tls_callbacks;
        if (ptr_readable(cbs, sizeof(void*))) {
            for (size_t i = 0; cbs[i] && i < 64; ++i) cbs[i]((PVOID)base, DLL_PROCESS_ATTACH, nullptr);
        }
    }

    // DllMain
    PROBE("MM pre-entry\n");
    if (opt->AddressOfEntryPoint) {
        typedef BOOL (WINAPI* DllMainFn)(HINSTANCE, DWORD, LPVOID);
        auto fn = (DllMainFn)((uint8_t*)base + opt->AddressOfEntryPoint);
        // payload receives the guardian API table as lpReserved (guardian is hidden from PEB)
        if (!fn((HINSTANCE)base, DLL_PROCESS_ATTACH, (LPVOID)BstkGetApi())) {
            unmap_raw(base);
            return nullptr;
        }
    }
    // wipe headers: no MZ/PE signature anywhere in the mapped image
    {
        DWORD oldp = 0;
        if (VirtualProtect(base, hdr_len, PAGE_READWRITE, &oldp)) {
            memset(base, 0, hdr_len);
            DWORD tmp = 0;
            VirtualProtect(base, hdr_len, PAGE_READONLY, &tmp);
        }
    }
    PROBE("MM post-entry\n");

    EnterCriticalSection(&g_stealth_cs);
    g_stealth.push_back(StealthMod{ (HMODULE)base, std::move(f) });
    LeaveCriticalSection(&g_stealth_cs);
    return (HMODULE)base;
}

static FARPROC stealth_get_proc(HMODULE h, const char* name) {
    if (!h || !name) return nullptr;
    EnterCriticalSection(&g_stealth_cs);
    FARPROC r = nullptr;
    for (auto& m : g_stealth) {
        if (m.base == h) { r = stealth_export(m.file, (uint8_t*)m.base, name, 0); break; }
    }
    LeaveCriticalSection(&g_stealth_cs);
    return r;
}

// ---------------------------------------------------------------------------
// scan mode state machine
// ---------------------------------------------------------------------------
static void snapshot_gates(Gate* out, LONG* count) {
    LONG n = g_gate_count;
    if (n > kMaxGates) n = kMaxGates;
    for (LONG i = 0; i < n; ++i) out[i] = g_gates[i];
    *count = n;
}

static void enter_scan_mode() {
    InterlockedExchange(&g_scan_mode, 1);

    Gate gates[kMaxGates];
    LONG n = 0;
    snapshot_gates(gates, &n);
    // 1) cheat-owned teardown first (overlay hidden, tick logic can disarm)
    for (LONG i = 0; i < n; ++i) if (gates[i].pause_cb) gates[i].pause_cb();

    // 2) guest RAM back to original bytes for every shadowed patch
    EnterCriticalSection(&g_guest_cs);
    if (g_guest_ready) shadow_flip_locked(true, nullptr);
    guest_disarm_if_armed(); // never let a pending capture breakpoint survive into a scan
    LeaveCriticalSection(&g_guest_cs);

    // 3) restore guarded module executable sections + IAT with other threads parked
    std::vector<HANDLE> held;
    freeze_other_threads(held);
    for (auto& g : g_guards) apply_guard_enter(g);
    thaw_threads(held);

    // 4) generic memory-guard ranges (vtable slots, pointers, trampolines)
    EnterCriticalSection(&g_cs);
    mem_guards_enter();
    LeaveCriticalSection(&g_cs);

    // 5) hide debug registers and PAGE_GUARD probes from the scanner
    hide_hw_breakpoints();
    strip_guard_pages();

    PROBE("ENTER scan\n");
}

static void leave_scan_mode() {
    // undo step 5 first (restore debug registers, guard pages)
    restore_guard_pages();
    restore_hw_breakpoints();

    // undo step 4
    EnterCriticalSection(&g_cs);
    mem_guards_leave();
    LeaveCriticalSection(&g_cs);

    std::vector<HANDLE> held;
    freeze_other_threads(held);
    for (auto& g : g_guards) apply_guard_leave(g);
    thaw_threads(held);

    // guest RAM back to pre-scan state (live snapshot captured at enter; deferred patches win)
    EnterCriticalSection(&g_guest_cs);
    if (g_guest_ready) shadow_restore_live_locked(nullptr);
    InterlockedExchange(&g_scan_mode, 0);
    LeaveCriticalSection(&g_guest_cs);

    Gate gates[kMaxGates];
    LONG n = 0;
    snapshot_gates(gates, &n);
    for (LONG i = 0; i < n; ++i) if (gates[i].resume_cb) gates[i].resume_cb();

    PROBE("LEAVE scan\n");
}

static void run_ticks() {
    LONG n = g_tick_count;
    if (n > kMaxGates) n = kMaxGates;
    ULONGLONG now = GetTickCount64();
    for (LONG i = 0; i < n; ++i) {
        BstkTickCallback cb = g_ticks[i].cb;
        if (!cb) continue;
        UINT iv = g_ticks[i].interval_ms ? g_ticks[i].interval_ms : 120;
        if (now - g_ticks[i].last_ms < iv) continue;
        g_ticks[i].last_ms = now;
        cb(g_ticks[i].user);
    }
}

static volatile LONG64 g_handle_hold_until = 0;

static void CALLBACK scan_timer_proc(HWND, UINT, UINT_PTR, DWORD) {
    guest_try_arm();

    static DWORD s_tick = 0;
    ++s_tick;
    ULONGLONG now = GetTickCount64();
    bool want = poll_scan_state() || (g_force_scan != 0) || (now < (ULONGLONG)g_handle_hold_until);
    // handle poll runs every tick: cuts first-poll exposure to one timer period (~60 ms)
    if (handle_poll_trigger()) {
        InterlockedExchange64(&g_handle_hold_until, (LONG64)(now + 1000));
        if (!want) PROBE("SCAN handle trigger\n");
        want = true;
    }
    if ((s_tick & 3) == 0) {
        if (driver_poll_trigger()) {
            InterlockedExchange64(&g_handle_hold_until, (LONG64)(now + 1500));
            if (!want) PROBE("SCAN driver trigger\n");
            want = true;
        }
    }
    bool cur = (g_scan_mode != 0);
    if (want && !cur) enter_scan_mode();
    else if (!want && cur) leave_scan_mode();

    run_ticks();
}

// ---------------------------------------------------------------------------
// in-target init (runs inside HD-Player on the UI thread via hook proc)
// ---------------------------------------------------------------------------
static void read_cfg_lines(std::vector<std::wstring>& lines) {
    std::wstring map_name = dec_ws(kCfgMapName);
    HANDLE m = OpenFileMappingW(FILE_MAP_READ, FALSE, map_name.c_str());
    if (!m) return;
    const void* view = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 4096);
    if (view) {
        auto* w = (const wchar_t*)view;
        size_t cap = 4096 / sizeof(wchar_t);
        size_t start = 0;
        for (size_t i = 0; i < cap; ++i) {
            if (w[i] == 0) break;
            if (w[i] == L'\n') {
                if (i > start) lines.emplace_back(w + start, i - start);
                start = i + 1;
            }
        }
        size_t len = 0;
        while (start + len < cap && w[start + len]) ++len;
        if (len) lines.emplace_back(w + start, len);
        UnmapViewOfFile(view);
    }
    CloseHandle(m);
}

// Release build publishes no named object: the manual-mapped payload gets the API
// table as lpReserved. The probe build writes it to a file named by BSTK_API_FILE
// so the test harness can discover it without creating any kernel object.
#ifdef BSTK_TEST_PROBE
struct ApiSection { uint32_t abi; uint32_t size; uint64_t api_ptr; };

static void publish_api_probe() {
    wchar_t path[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"BSTK_API_FILE", path, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    HANDLE f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    ApiSection s{ BSTK_ABI_VERSION, (uint32_t)sizeof(BstkApi), (uint64_t)(uintptr_t)BstkGetApi() };
    DWORD w = 0;
    WriteFile(f, &s, sizeof(s), &w, nullptr);
    CloseHandle(f);
    PROBE("API probe file ready\n");
}
#else
static void publish_api_probe() {}
#endif

static void signal_ack_event() {
    std::wstring ack_name = dec_ws(kAckEventName);
    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, ack_name.c_str());
    if (ev) { SetEvent(ev); CloseHandle(ev); }
}

static void init_guardian() {
    PROBE("INIT enter\n");
    // pin the module so removal of the message hook by rundll32 exit cannot unmap us;
    // must happen before the module is unlinked from the PEB loader lists
    HMODULE pinned = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                       (LPCWSTR)&init_guardian, &pinned);

    std::vector<std::wstring> lines, mods, payloads;
    read_cfg_lines(lines);
    for (auto& l : lines) {
        if (!l.empty() && l[0] == L'@') payloads.push_back(l.substr(1));
        else mods.push_back(l);
    }
    std::wstring gl0 = dec_ws(kGlModule);
    bool has_gl = false;
    for (const auto& m : mods) if (_wcsicmp(m.c_str(), gl0.c_str()) == 0) has_gl = true;
    if (!has_gl) mods.insert(mods.begin(), gl0);

    // locate main HD-Player window of this process
    struct Ctx { DWORD pid; HWND fallback; HWND best; } ctx{ GetCurrentProcessId(), nullptr, nullptr };
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = (Ctx*)lp;
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid != c->pid || !IsWindowVisible(hwnd)) return TRUE;
        if (!c->fallback) c->fallback = hwnd;
        wchar_t cls[128];
        int n = GetClassNameW(hwnd, cls, 128);
        if (n > 0) {
            wchar_t low[128]; lower_copy(cls, low, 128);
            std::wstring pc = dec_ws(kPlayerClass);
            if (wcsstr(low, pc.c_str())) { c->best = hwnd; return FALSE; }
        }
        return TRUE;
    }, (LPARAM)&ctx);
    g_hwnd = ctx.best ? ctx.best : ctx.fallback;

    for (const auto& m : mods) guard_module_loaded(m);
    PROBE("INIT guards built\n");

    driver_baseline(); // snapshot loaded kernel drivers; any new one opens a scan window
    guest_try_arm(); // arm one-shot capture breakpoint before the timer starts firing
    if (g_hwnd) g_timer = SetTimer(g_hwnd, 0x4253, 60, scan_timer_proc);
    PROBE("INIT timer set\n");

    // stealth payloads (manual-mapped, no PEB Ldr entry)
    for (const auto& p : payloads) {
        PROBE("PAYLOAD mapping\n");
        HMODULE h = manual_map_file(p);
        (void)h;
        PROBE(h ? "PAYLOAD mapped\n" : "PAYLOAD map failed\n");
    }

    publish_api_probe();

    // hide the guardian from PEB loader enumeration: unlinked from all three lists,
    // name buffers zeroed. Runs last, after every self/name lookup is done.
    hide_self_module(g_hinst);
    PROBE("SELF unhooked from ldr\n");

    signal_ack_event();
    InterlockedExchange(&g_inited, 1);
    PROBE("INIT guardian\n");
}

static LRESULT CALLBACK getmsg_hook_proc(int code, WPARAM wParam, LPARAM lParam) {
    if (code >= 0) {
        if (!g_inited) {
            if (InterlockedCompareExchange(&g_init_lock, 1, 0) == 0) {
                init_guardian();
            }
        } else {
            // idempotent re-attach: a watcher calling BstkInit on an already-initialized
            // HD-Player gets an immediate ack instead of a 6 s timeout
            signal_ack_event();
            PROBE("INIT re-ack\n");
        }
    }
    return CallNextHookEx(nullptr, code, wParam, lParam);
}

// ---------------------------------------------------------------------------
// injection: rundll32 side
// ---------------------------------------------------------------------------
static DWORD find_player_process() {
    std::wstring needle = dec_ws(kPlayerExe);
    wchar_t low_needle[64]; lower_copy(needle.c_str(), low_needle, 64);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            wchar_t low[MAX_PATH]; lower_copy(pe.szExeFile, low, MAX_PATH);
            if (wcscmp(low, low_needle) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static HWND find_player_window(DWORD pid, DWORD* out_tid) {
    struct Ctx { DWORD pid; HWND hwnd; } ctx{ pid, nullptr };
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = (Ctx*)lp;
        DWORD wpid = 0;
        GetWindowThreadProcessId(hwnd, &wpid);
        if (wpid != c->pid || !IsWindowVisible(hwnd)) return TRUE;
        if (GetWindowTextLengthW(hwnd) == 0 && GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
        c->hwnd = hwnd;
        return FALSE;
    }, (LPARAM)&ctx);
    if (ctx.hwnd && out_tid) *out_tid = GetWindowThreadProcessId(ctx.hwnd, nullptr);
    return ctx.hwnd;
}

static std::wstring token_to_wide(const std::string& s) {
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s) w.push_back((wchar_t)c);
    return w;
}

static std::wstring build_cfg_list(LPSTR cmdline) {
    std::wstring gl0 = dec_ws(kGlModule);
    std::wstring list = gl0;
    auto add_line = [&](const std::wstring& l) { if (!l.empty()) { list += L"\n"; list += l; } };
    if (cmdline) {
        const char* p = cmdline;
        while (*p) {
            while (*p == ' ' || *p == '\t') ++p;
            if (!*p) break;
            std::string tok;
            if (*p == '"') {
                ++p;
                const char* s = p;
                while (*p && *p != '"') ++p;
                tok.assign(s, (size_t)(p - s));
                if (*p == '"') ++p;
            } else {
                const char* s = p;
                while (*p && *p != ' ' && *p != '\t') ++p;
                tok.assign(s, (size_t)(p - s));
            }
            if (tok.empty()) continue;
            std::wstring w = token_to_wide(tok);
            bool is_path = w.find(L'\\') != std::wstring::npos || w.find(L'/') != std::wstring::npos || w.find(L':') != std::wstring::npos;
            if (is_path) {
                add_line(L"@" + w);
            } else {
                if (w.find(L'.') == std::wstring::npos) w += L".dll";
                if (_wcsicmp(w.c_str(), gl0.c_str()) != 0) add_line(w);
            }
        }
    }
    return list;
}

// one delivery attempt to a specific HD-Player window/thread. Returns true when the target
// guardian acked (fresh init or idempotent re-attach).
static bool attach_player(HWND hwnd, DWORD tid, const std::wstring& list) {
    std::wstring cfg_map = dec_ws(kCfgMapName);
    std::wstring ack_evt = dec_ws(kAckEventName);

    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 4096, cfg_map.c_str());
    if (map) {
        void* view = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 4096);
        if (view) {
            memset(view, 0, 4096);
            size_t chars = list.size();
            size_t cap = 4096 / sizeof(wchar_t) - 1;
            if (chars > cap) chars = cap;
            memcpy(view, list.data(), chars * sizeof(wchar_t));
            UnmapViewOfFile(view);
        }
    }
    HANDLE ack = CreateEventW(nullptr, FALSE, FALSE, ack_evt.c_str());
    bool ok = false;
    PROBE("INJECT runner start\n");
    HHOOK hk = SetWindowsHookExW(WH_GETMESSAGE, getmsg_hook_proc, g_hinst, tid);
    PROBE(hk ? "INJECT hook set\n" : "INJECT hook failed\n");
    if (hk) {
        PostMessageW(hwnd, WM_APP + 0x4B, 0, 0);
        if (ack) ok = WaitForSingleObject(ack, 6000) == WAIT_OBJECT_0;
        PROBE("INJECT ack done\n");
        UnhookWindowsHookEx(hk);
    }
    if (ack) CloseHandle(ack);
    if (map) CloseHandle(map);
    return ok;
}

extern "C" __declspec(dllexport) void CALLBACK BstkInit(HWND, HINSTANCE, LPSTR cmdline, int) {
    std::wstring list = build_cfg_list(cmdline);
    DWORD pid = find_player_process();
    HWND hwnd = nullptr;
    DWORD tid = 0;
    if (pid) hwnd = find_player_window(pid, &tid);
    if (hwnd && tid) attach_player(hwnd, tid, list);
}

// resident auto-attach watcher: no button, no manual BstkInit. Runs until killed, watches for
// HD-Player's window, delivers the guardian + payloads on first sight, re-delivers after the
// emulator restarts (new PID), ignores repeat calls for an already-armed process (idempotent ack).
extern "C" __declspec(dllexport) void CALLBACK BstkWatch(HWND, HINSTANCE, LPSTR cmdline, int) {
    std::wstring list = build_cfg_list(cmdline);
    PROBE("WATCH start\n");
    DWORD attached_pid = 0;
    ULONGLONG last_try = 0;
    for (;;) {
        DWORD pid = find_player_process();
        if (!pid) {
            if (attached_pid) PROBE("WATCH player gone\n");
            attached_pid = 0;
            last_try = 0;
        } else if (pid != attached_pid) {
            ULONGLONG now = GetTickCount64();
            if (now - last_try >= 400) {
                DWORD tid = 0;
                HWND hwnd = find_player_window(pid, &tid);
                if (hwnd && tid) {
                    last_try = now;
                    bool ok = attach_player(hwnd, tid, list);
                    PROBE(ok ? "WATCH attached\n" : "WATCH attach retry\n");
                    if (ok) attached_pid = pid;
                }
            }
        }
        Sleep(150);
    }
}

// ---------------------------------------------------------------------------
// exported integration surface (called from inside HD-Player.exe)
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) BOOL BstkAddGate(BstkCallback pause_cb, BstkCallback resume_cb) {
    LONG slot = InterlockedIncrement(&g_gate_count) - 1;
    if (slot < 0 || slot >= kMaxGates) {
        InterlockedDecrement(&g_gate_count);
        return FALSE;
    }
    g_gates[slot].pause_cb = pause_cb;
    g_gates[slot].resume_cb = resume_cb;
    return TRUE;
}

extern "C" __declspec(dllexport) BOOL BstkAddTick(BstkTickCallback cb, void* user, UINT interval_ms) {
    if (!cb) return FALSE;
    LONG slot = InterlockedIncrement(&g_tick_count) - 1;
    if (slot < 0 || slot >= kMaxGates) {
        InterlockedDecrement(&g_tick_count);
        return FALSE;
    }
    g_ticks[slot].user = user;
    g_ticks[slot].interval_ms = interval_ms;
    g_ticks[slot].last_ms = 0;
    g_ticks[slot].cb = cb;
    return TRUE;
}

extern "C" __declspec(dllexport) BOOL BstkGuardModule(const wchar_t* module_name) {
    if (!module_name || !*module_name) return FALSE;
    std::wstring n = module_name;
    if (n.find(L'.') == std::wstring::npos) n += L".dll";
    return guard_module_loaded(n) ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) BOOL BstkGuardMemory(const void* addr, size_t len) {
    if (!addr || !len || len > 0x100000) return FALSE;
    const uint8_t* p = (const uint8_t*)addr;
    DWORD want_prot = 0;
    for (size_t off = 0; off < len;) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(p + off, &mbi, sizeof(mbi))) return FALSE;
        if (mbi.State != MEM_COMMIT) return FALSE;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return FALSE;
        DWORD base_prot = mbi.Protect & ~(DWORD)(PAGE_NOCACHE | PAGE_WRITECOMBINE);
        if (!want_prot) want_prot = base_prot;
        else if (base_prot != want_prot) return FALSE; // range must share one protection type
        size_t chunk = (const uint8_t*)mbi.BaseAddress + mbi.RegionSize - (p + off);
        if (!chunk) return FALSE;
        off += chunk;
    }
    EnterCriticalSection(&g_cs);
    for (auto& m : g_mem_guards) {
        if (m.addr == (uint8_t*)addr && m.len == len) { LeaveCriticalSection(&g_cs); return TRUE; }
    }
    MemGuard g;
    g.addr = (uint8_t*)addr;
    g.len = len;
    g.prot = want_prot;
    g.orig.assign(p, p + len);
    g_mem_guards.push_back(std::move(g));
    LeaveCriticalSection(&g_cs);
    return TRUE;
}

extern "C" __declspec(dllexport) BOOL BstkSetScanMode(BOOL on) {
    InterlockedExchange(&g_force_scan, on ? 1 : 0);
    bool want = (on != 0) || poll_scan_state();
    bool cur = (g_scan_mode != 0);
    if (want && !cur) enter_scan_mode();
    else if (!want && cur) leave_scan_mode();
    return TRUE;
}

extern "C" __declspec(dllexport) BOOL BstkIsScanMode(void) {
    return g_scan_mode != 0;
}

extern "C" __declspec(dllexport) BOOL BstkGuestReady(void) {
    return g_guest_ready ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) BOOL BstkGuestRead(uint64_t gpa, void* buf, uint32_t len) {
    if (!buf || !len || !g_guest_ready) return FALSE;
    EnterCriticalSection(&g_guest_cs);
    bool ok = guest_read_raw(gpa, buf, len);
    LeaveCriticalSection(&g_guest_cs);
    return ok ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) BOOL BstkGuestWrite(uint64_t gpa, const void* buf, uint32_t len) {
    if (!buf || !len || !g_guest_ready) return FALSE;
    EnterCriticalSection(&g_guest_cs);
    bool ok = guest_write_raw(gpa, buf, len);
    LeaveCriticalSection(&g_guest_cs);
    return ok ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) BOOL BstkGuestShadowWrite(uint64_t gpa, const void* patch, uint32_t len) {
    if (!patch || !len || !g_guest_ready) return FALSE;
    EnterCriticalSection(&g_guest_cs);
    bool ok = false;
    shadow_write_locked(gpa, (const uint8_t*)patch, len, &ok);
    LeaveCriticalSection(&g_guest_cs);
    return ok ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) BOOL BstkGuestShadowRange(uint64_t gpa, uint32_t len) {
    if (!gpa || !len || !g_guest_ready) return FALSE;
    EnterCriticalSection(&g_guest_cs);
    bool ok = true;
    shadow_range_locked(gpa, len, &ok);
    LeaveCriticalSection(&g_guest_cs);
    return ok ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) BOOL BstkGuestShadowRestore(uint64_t gpa, uint32_t len) {
    if (!len || !g_guest_ready) return FALSE;
    EnterCriticalSection(&g_guest_cs);
    bool ok = false;
    shadow_restore_locked(gpa, len, &ok);
    LeaveCriticalSection(&g_guest_cs);
    return ok ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) BOOL BstkGuestShadowApply(void) {
    if (!g_guest_ready) return FALSE;
    EnterCriticalSection(&g_guest_cs);
    bool ok = true;
    if (g_scan_mode == 0) shadow_apply_locked(&ok);
    LeaveCriticalSection(&g_guest_cs);
    return ok ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) HMODULE BstkLoadStealth(const wchar_t* dll_path) {
    if (!dll_path || !*dll_path) return nullptr;
    return manual_map_file(dll_path);
}

extern "C" __declspec(dllexport) FARPROC BstkStealthProc(HMODULE stealth_module, const char* export_name) {
    return stealth_get_proc(stealth_module, export_name);
}

static HMODULE WINAPI api_self_module(void) { return g_hinst; }

static const BstkApi g_api = {
    BSTK_ABI_VERSION, sizeof(BstkApi),
    &BstkAddGate, &BstkAddTick, &BstkGuardModule, &BstkGuardMemory, &BstkSetScanMode, &BstkIsScanMode,
    &BstkGuestReady, &BstkGuestRead, &BstkGuestWrite,
    &BstkGuestShadowWrite, &BstkGuestShadowRange, &BstkGuestShadowRestore, &BstkGuestShadowApply,
    &BstkLoadStealth, &BstkStealthProc, &api_self_module,
    { 0 }
};

extern "C" __declspec(dllexport) const BstkApi* BstkGetApi(void) {
    return &g_api;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hinst = hinst;
        InitializeCriticalSection(&g_cs);
        InitializeCriticalSection(&g_guest_cs);
        InitializeCriticalSection(&g_stealth_cs);
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}
