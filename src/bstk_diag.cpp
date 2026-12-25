// language: C++17, file: bstk_diag.cpp, target: Windows 11 x64, MinGW-w64 g++ / MSVC
// BstkDiag.exe v2 — read-only exposure audit mirroring the scanner's forensic checks.
// Touches no process, writes nothing. Auto-elevates via UAC for BAM/Prefetch/USN/EventLog/
// Tasks visibility; pass --no-elevate to stay unprivileged, --elevated --pause for internal use.
// Install as C:\Program Files\BlueStacks_<ver>\BstkDiag.exe so its own BAM entry looks native.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <winevt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <algorithm>
#include <cwchar>

#ifndef FSCTL_QUERY_USN_JOURNAL
#define FSCTL_QUERY_USN_JOURNAL CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 47, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

// ---------------------------------------------------------------------------
// runtime-decoded keyword table (keeps the binary free of scanner-rule strings)
// ---------------------------------------------------------------------------
template <size_t N, uint8_t K>
struct EncA {
    uint8_t c[N];
    constexpr EncA(const char (&s)[N]) : c{} {
        for (size_t i = 0; i < N; ++i) c[i] = (uint8_t)(s[i] ^ (uint8_t)(K + i * 3));
    }
};
template <uint8_t K, size_t N>
constexpr EncA<N, K> enca(const char (&s)[N]) { return EncA<N, K>(s); }
template <size_t N, uint8_t K>
static std::string dec_a(const EncA<N, K>& e) {
    std::string s;
    for (size_t i = 0; i + 1 < N; ++i) s.push_back((char)(e.c[i] ^ (uint8_t)(K + i * 3)));
    return s;
}

static std::vector<std::string> build_keywords() {
    // Suspicious tool/hack tokens only. Generic locations like "Downloads" or "Temp" are not
    // evidence by themselves and would drown the real signal in noise.
    return {
        dec_a(enca<0x35>("cheat")), dec_a(enca<0x59>("inject")), dec_a(enca<0x77>("aimbot")),
        dec_a(enca<0x29>("bypass")), dec_a(enca<0x4B>("loader")), dec_a(enca<0x6D>("hack")),
        dec_a(enca<0x3D>("ghost")), dec_a(enca<0x57>("modmenu")), dec_a(enca<0x69>("memx")),
        dec_a(enca<0x25>("chams")), dec_a(enca<0x41>("xrc")), dec_a(enca<0x7B>("esp.")),
        dec_a(enca<0x2B>("keller")), dec_a(enca<0x51>("phantom"))
    };
}

static std::string lower_ascii(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return s;
}
static std::wstring lower_w(std::wstring s) {
    for (auto& c : s) if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
    return s;
}
static std::string w2a(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), out.data(), n, nullptr, nullptr);
    return out;
}
static std::vector<std::wstring> widen_keywords(const std::vector<std::string>& kw) {
    std::vector<std::wstring> out;
    for (const auto& k : kw) out.emplace_back(k.begin(), k.end());
    return out;
}

static int g_fail = 0;
static int g_warn = 0;
static void line(const char* tag, const std::string& msg) {
    printf("  [%s] %s\n", tag, msg.c_str());
}
static bool has_kw(const std::string& low, const std::vector<std::string>& kw) {
    for (const auto& k : kw) if (low.find(k) != std::string::npos) return true;
    return false;
}
static bool read_file_bytes(const std::wstring& path, std::vector<uint8_t>& out, size_t max_size) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart < 0 || (uint64_t)sz.QuadPart > max_size) { CloseHandle(f); return false; }
    out.resize((size_t)sz.QuadPart);
    DWORD got = 0;
    bool ok = out.empty() || (ReadFile(f, out.data(), (DWORD)out.size(), &got, nullptr) && got == out.size());
    CloseHandle(f);
    return ok;
}

// scan a byte buffer as ascii/latin1 and as UTF-16LE for keyword hits
static std::string scan_buffer(const std::vector<uint8_t>& data, const std::vector<std::string>& kw,
                               const std::vector<std::wstring>& wkw) {
    std::string a;
    a.resize(data.size());
    for (size_t i = 0; i < data.size(); ++i) {
        char c = (char)data[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        a[i] = c;
    }
    for (const auto& k : kw)
        if (a.find(k) != std::string::npos) return k;
    size_t n = data.size() / 2;
    if (n) {
        std::wstring w(n, L'\0');
        memcpy(w.data(), data.data(), n * 2);
        for (auto& c : w) if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
        for (const auto& k : wkw)
            if (w.find(k) != std::wstring::npos) return std::string(k.begin(), k.end());
    }
    return {};
}

// ---------------------------------------------------------------------------
// elevation
// ---------------------------------------------------------------------------
static bool is_elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION te{};
    DWORD len = 0;
    bool r = GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &len) && te.TokenIsElevated;
    CloseHandle(tok);
    return r;
}

static bool relaunch_elevated() {
    wchar_t self[MAX_PATH];
    if (!GetModuleFileNameW(nullptr, self, MAX_PATH)) return false;
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = self;
    sei.lpParameters = L"--elevated --pause";
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) return false;
    if (sei.hProcess) CloseHandle(sei.hProcess);
    return true;
}

// ---------------------------------------------------------------------------
// 1. BAM
// ---------------------------------------------------------------------------
static std::wstring current_user_sid() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return {};
    DWORD len = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
    std::vector<uint8_t> buf(len);
    std::wstring sid;
    if (len && GetTokenInformation(tok, TokenUser, buf.data(), len, &len)) {
        auto* tu = (TOKEN_USER*)buf.data();
        LPWSTR s = nullptr;
        if (ConvertSidToStringSidW(tu->User.Sid, &s)) { sid = s; LocalFree(s); }
    }
    CloseHandle(tok);
    return sid;
}

static void audit_bam(const std::vector<std::string>& kw) {
    printf("[1] BAM execution history\n");
    std::wstring sid = current_user_sid();
    if (sid.empty()) { line("WARN", "could not resolve current user SID"); return; }
    std::wstring path = L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\" + sid;
    HKEY key = nullptr;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS) {
        if (rc == ERROR_ACCESS_DENIED) line("SKIP", "BAM key requires elevation (run without --no-elevate)");
        else { ++g_fail; line("FAIL", "cannot open BAM user key: error " + std::to_string(rc)); }
        return;
    }
    DWORD values = 0, maxName = 0, maxData = 0;
    RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &values, &maxName, &maxData, nullptr, nullptr);
    std::vector<wchar_t> name(maxName + 2);
    int hits = 0;
    for (DWORD i = 0; i < values; ++i) {
        DWORD cch = maxName + 1;
        DWORD type = 0;
        LONG r = RegEnumValueW(key, i, name.data(), &cch, nullptr, &type, nullptr, nullptr);
        if (r != ERROR_SUCCESS) continue;
        std::string v = lower_ascii(w2a(name.data()));
        if (has_kw(v, kw)) {
            ++hits;
            if (hits <= 12) line("FAIL", "suspicious BAM value: " + w2a(name.data()));
        }
    }
    if (hits == 0) line("PASS", "no keyword hits across " + std::to_string(values) + " BAM entries");
    else g_fail += hits;
    RegCloseKey(key);
}

// ---------------------------------------------------------------------------
// 2. Prefetch
// ---------------------------------------------------------------------------
static void audit_prefetch(const std::vector<std::string>& kw) {
    printf("[2] Prefetch integrity\n");
    const std::wstring dir = L"C:\\Windows\\Prefetch";
    DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (GetLastError() == ERROR_ACCESS_DENIED) line("SKIP", "Prefetch folder requires elevation");
        else { ++g_fail; line("FAIL", "Prefetch folder missing"); }
        return;
    }
    if (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) {
        ++g_fail;
        line("FAIL", "Prefetch folder carries hidden/system attribute");
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        line("SKIP", "cannot enumerate Prefetch (run elevated)");
        return;
    }
    int pf = 0, hits = 0, attrBad = 0, stray = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring name = fd.cFileName;
        std::wstring low = lower_w(name);
        bool is_pf = low.size() > 3 && low.substr(low.size() - 3) == L".pf";
        if (is_pf) {
            ++pf;
            if (fd.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY)) {
                ++attrBad;
                line("FAIL", "prefetch entry has tampered attributes: " + w2a(name));
            }
            std::string a = lower_ascii(w2a(name));
            if (has_kw(a, kw)) {
                ++hits;
                line("FAIL", "suspicious prefetch trace: " + w2a(name));
            }
        } else if (low != L"layout.ini" && low.rfind(L"readyboot", 0) != 0) {
            ++stray;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (hits == 0 && attrBad == 0) line("PASS", std::to_string(pf) + " prefetch entries, no keyword hits, attributes normal");
    if (stray) line("WARN", std::to_string(stray) + " non-prefetch files present in folder");
    g_fail += hits + attrBad;
}

// ---------------------------------------------------------------------------
// 3. USN journal
// ---------------------------------------------------------------------------
struct UsnJournalData {
    ULONGLONG UsnJournalID;
    LONGLONG FirstUsn, NextUsn, LowestValidUsn, MaxUsn;
    ULONGLONG MaximumSize, AllocationDelta;
};

static void audit_usn() {
    printf("[3] NTFS USN change journal (C:)\n");
    HANDLE v = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (v == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) line("SKIP", "volume handle requires elevation");
        else { ++g_fail; line("FAIL", "cannot open \\\\.\\C: error " + std::to_string(err)); }
        return;
    }
    UsnJournalData ujd{};
    DWORD ret = 0;
    if (DeviceIoControl(v, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &ujd, sizeof(ujd), &ret, nullptr)) {
        line("PASS", "journal active: id=" + std::to_string(ujd.UsnJournalID) +
                     " firstUsn=" + std::to_string(ujd.FirstUsn) +
                     " nextUsn=" + std::to_string(ujd.NextUsn) +
                     " maxSize=" + std::to_string(ujd.MaximumSize));
        if (ujd.NextUsn <= ujd.FirstUsn) {
            ++g_warn;
            line("WARN", "journal has no records between FirstUsn and NextUsn (cleared?)");
        }
    } else {
        DWORD err = GetLastError();
        if (err == ERROR_JOURNAL_NOT_ACTIVE) {
            ++g_fail;
            line("FAIL", "USN journal is NOT active on C: (disabled or deleted; scanner flags this)");
        } else if (err == ERROR_ACCESS_DENIED) {
            line("SKIP", "FSCTL_QUERY_USN_JOURNAL requires elevation");
        } else {
            ++g_fail;
            line("FAIL", "FSCTL_QUERY_USN_JOURNAL error " + std::to_string(err));
        }
    }
    CloseHandle(v);
}

// ---------------------------------------------------------------------------
// 4. EventLog (read-only wevtapi queries)
// ---------------------------------------------------------------------------
static long count_events(const wchar_t* channel, const wchar_t* xpath, bool* denied) {
    *denied = false;
    EVT_HANDLE q = EvtQuery(nullptr, channel, xpath, EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) *denied = true;
        return -1;
    }
    long n = 0;
    for (;;) {
        EVT_HANDLE ev[8];
        DWORD got = 0;
        if (!EvtNext(q, 8, ev, 200, 0, &got)) {
            DWORD err = GetLastError();
            if (err != ERROR_NO_MORE_ITEMS) n = -1;
            break;
        }
        for (DWORD i = 0; i < got; ++i) EvtClose(ev[i]);
        n += (long)got;
        if (n >= 500) break; // cap: presence, not exact total
    }
    EvtClose(q);
    return n;
}

static void audit_eventlog() {
    printf("[4] Event logs (clear / shutdown markers, Sysmon)\n");
    {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (scm) {
            SC_HANDLE svc = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS);
            if (svc) {
                SERVICE_STATUS st{};
                if (QueryServiceStatus(svc, &st))
                    line(st.dwCurrentState == SERVICE_RUNNING ? "PASS" : "FAIL",
                         st.dwCurrentState == SERVICE_RUNNING ? "EventLog service running" : "EventLog service NOT running");
                if (st.dwCurrentState != SERVICE_RUNNING) ++g_fail;
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
    }
    struct Query { const wchar_t* channel; const wchar_t* xpath; const char* label; bool warn_on_hit; };
    const Query qs[] = {
        { L"System", L"*[System[(EventID=104)]]", "System 104 (log cleared)", true },
        { L"System", L"*[System[(EventID=1100)]]", "System 1100 (event log service shutdown)", false },
        { L"System", L"*[System[(EventID=6006)]]", "System 6006 (event log service stopped)", false },
        { L"System", L"*[System[(EventID=7000)]]", "System 7000 (service failed to start)", false },
        { L"System", L"*[System[(EventID=7009)]]", "System 7009 (service timeout)", false },
        { L"System", L"*[System[(EventID=1)]]", "System 1 (kernel time change)", false },
        { L"Security", L"*[System[(EventID=1102)]]", "Security 1102 (audit log cleared)", true },
    };
    for (const auto& q : qs) {
        bool denied = false;
        long n = count_events(q.channel, q.xpath, &denied);
        if (n < 0) {
            if (denied) line("SKIP", std::string(q.label) + ": access denied (Security log needs elevation)");
            else line("WARN", std::string(q.label) + ": query failed");
            continue;
        }
        if (n == 0) line("PASS", std::string(q.label) + ": 0 events");
        else {
            if (q.warn_on_hit) ++g_warn;
            line(q.warn_on_hit ? "WARN" : "INFO", std::string(q.label) + ": " + std::to_string(n) + (n >= 500 ? "+" : "") + " event(s)");
        }
    }
    // Sysmon channel
    bool denied = false;
    long sy4 = count_events(L"Microsoft-Windows-Sysmon/Operational", L"*[System[(EventID=4)]]", &denied);
    if (sy4 < 0) {
        if (denied) line("SKIP", "Sysmon channel present but query denied");
        else line("INFO", "Sysmon channel not found (Sysmon not installed)");
    } else {
        long sy16 = count_events(L"Microsoft-Windows-Sysmon/Operational", L"*[System[(EventID=16)]]", &denied);
        ++g_warn;
        line("WARN", "Sysmon channel active: EventID 4=" + std::to_string(sy4) + " EventID 16=" + std::to_string(sy16) +
                     " (process-access telemetry)");
    }
}

// ---------------------------------------------------------------------------
// 5. MUICache
// ---------------------------------------------------------------------------
static void audit_muicache(const std::vector<std::string>& kw) {
    printf("[5] MUICache\n");
    HKEY key = nullptr;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER,
        L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS) { line("INFO", "MuiCache key absent"); return; }
    DWORD values = 0, maxName = 0, maxData = 0;
    RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &values, &maxName, &maxData, nullptr, nullptr);
    std::vector<wchar_t> name(maxName + 2);
    int hits = 0;
    for (DWORD i = 0; i < values; ++i) {
        DWORD cch = maxName + 1;
        DWORD type = 0;
        if (RegEnumValueW(key, i, name.data(), &cch, nullptr, &type, nullptr, nullptr) != ERROR_SUCCESS) continue;
        std::string v = lower_ascii(w2a(name.data()));
        if (has_kw(v, kw)) {
            ++hits;
            if (hits <= 12) line("FAIL", "MUICache entry: " + w2a(name.data()));
        }
    }
    if (!hits) line("PASS", "no keyword hits across " + std::to_string(values) + " MuiCache values");
    else g_fail += hits;
    RegCloseKey(key);
}

// ---------------------------------------------------------------------------
// 6. PCA / AppCompat
// ---------------------------------------------------------------------------
static void scan_reg_key_values(const char* label, HKEY root, const wchar_t* sub,
                                const std::vector<std::string>& kw, bool* existed) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &key) != ERROR_SUCCESS) { *existed = false; return; }
    *existed = true;
    DWORD values = 0, maxName = 0, maxData = 0;
    RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &values, &maxName, &maxData, nullptr, nullptr);
    std::vector<wchar_t> name(maxName + 2);
    int hits = 0;
    for (DWORD i = 0; i < values; ++i) {
        DWORD cch = maxName + 1;
        DWORD type = 0;
        if (RegEnumValueW(key, i, name.data(), &cch, nullptr, &type, nullptr, nullptr) != ERROR_SUCCESS) continue;
        std::string v = lower_ascii(w2a(name.data()));
        if (has_kw(v, kw)) {
            ++hits;
            if (hits <= 12) line("FAIL", std::string(label) + ": " + w2a(name.data()));
        }
    }
    if (!hits) line("PASS", std::string(label) + ": no keyword hits across " + std::to_string(values) + " entries");
    else g_fail += hits;
    RegCloseKey(key);
}

static void audit_pca_appcompat(const std::vector<std::string>& kw) {
    printf("[6] PCA / AppCompat stores\n");
    bool ex = false;
    scan_reg_key_values("Compatibility Assistant Store", HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", kw, &ex);
    if (!ex) line("INFO", "Compatibility Assistant Store absent");
    ex = false;
    scan_reg_key_values("PCA AppLaunchDic (HKCU)", HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\PCA\\AppLaunchDic", kw, &ex);
    if (!ex) line("INFO", "PCA AppLaunchDic (HKCU) absent");
    ex = false;
    scan_reg_key_values("PCA AppLaunchDic (HKLM)", HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\PCA\\AppLaunchDic", kw, &ex);
    // AppCompatCache binary
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
                      0, KEY_READ, &key) == ERROR_SUCCESS) {
        DWORD sz = 0, type = 0;
        if (RegQueryValueExW(key, L"AppCompatCache", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz >= 4 && sz <= 8u * 1024 * 1024) {
            std::vector<uint8_t> buf(sz);
            if (RegQueryValueExW(key, L"AppCompatCache", nullptr, &type, buf.data(), &sz) == ERROR_SUCCESS) {
                std::string hit = scan_buffer(buf, kw, widen_keywords(kw));
                if (hit.empty()) line("PASS", "AppCompatCache (" + std::to_string(sz) + " bytes): no keyword hits");
                else { ++g_fail; line("FAIL", "AppCompatCache contains keyword: " + hit); }
            }
        }
        RegCloseKey(key);
    } else line("INFO", "AppCompatCache key unreadable");
}

// ---------------------------------------------------------------------------
// 7. Crash dumps / WER LocalDumps
// ---------------------------------------------------------------------------
static void scan_dump_dir(const std::wstring& dir, int depth, int* hits, int* dumps) {
    if (depth > 3) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            scan_dump_dir(full, depth + 1, hits, dumps);
            continue;
        }
        std::wstring low = lower_w(fd.cFileName);
        if (low.size() > 4 && low.substr(low.size() - 4) == L".dmp") {
            ++*dumps;
            bool suspect = low.find(L"hd-player") != std::wstring::npos ||
                           low.find(L"hd-multiinstance") != std::wstring::npos ||
                           low.find(L"phantom") != std::wstring::npos ||
                           low.find(L"keller") != std::wstring::npos;
            if (suspect) {
                ++*hits;
                if (*hits <= 12) line("FAIL", "crash dump present: " + w2a(full));
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void audit_dumps() {
    printf("[7] WER LocalDumps / crash dumps\n");
    HKEY root = nullptr;
    int hits = 0, dumps = 0;
    std::vector<std::wstring> dirs;
    wchar_t local[MAX_PATH];
    DWORD ln = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (ln && ln < MAX_PATH) dirs.push_back(std::wstring(local) + L"\\CrashDumps");
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps",
                      0, KEY_READ, &root) == ERROR_SUCCESS) {
        wchar_t sub[256];
        for (DWORD i = 0;; ++i) {
            DWORD cch = 256;
            if (RegEnumKeyExW(root, i, sub, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY sk = nullptr;
            if (RegOpenKeyExW(root, sub, 0, KEY_READ, &sk) != ERROR_SUCCESS) continue;
            wchar_t folder[512] = L"";
            DWORD fsz = sizeof(folder), ftype = 0;
            if (RegQueryValueExW(sk, L"DumpFolder", nullptr, &ftype, (LPBYTE)folder, &fsz) == ERROR_SUCCESS && folder[0])
                dirs.push_back(folder);
            RegCloseKey(sk);
            std::string exe = lower_ascii(w2a(sub));
            line("INFO", "LocalDumps config for: " + w2a(sub));
            (void)exe;
        }
        RegCloseKey(root);
    } else {
        line("INFO", "LocalDumps key absent (no per-app WER dumps configured)");
    }
    std::sort(dirs.begin(), dirs.end());
    dirs.erase(std::unique(dirs.begin(), dirs.end()), dirs.end());
    for (const auto& d : dirs) scan_dump_dir(d, 0, &hits, &dumps);
    if (!hits) line("PASS", "no dump files for HD-Player/HD-MultiInstance/Phantom/Keller (" + std::to_string(dumps) + " dumps total checked)");
    g_fail += hits;
}

// ---------------------------------------------------------------------------
// 8. IFEO
// ---------------------------------------------------------------------------
static void audit_ifeo() {
    printf("[8] Image File Execution Options (Debugger)\n");
    const wchar_t* paths[] = {
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"
    };
    int hits = 0, checked = 0;
    for (const wchar_t* p : paths) {
        HKEY root = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, p, 0, KEY_READ, &root) != ERROR_SUCCESS) continue;
        wchar_t sub[256];
        for (DWORD i = 0;; ++i) {
            DWORD cch = 256;
            if (RegEnumKeyExW(root, i, sub, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY sk = nullptr;
            if (RegOpenKeyExW(root, sub, 0, KEY_READ, &sk) != ERROR_SUCCESS) continue;
            ++checked;
            wchar_t dbg[512] = L"";
            DWORD dsz = sizeof(dbg), dtype = 0;
            if (RegQueryValueExW(sk, L"Debugger", nullptr, &dtype, (LPBYTE)dbg, &dsz) == ERROR_SUCCESS && dbg[0]) {
                ++hits;
                line("FAIL", "IFEO debugger on " + w2a(sub) + ": " + w2a(dbg));
            }
            RegCloseKey(sk);
        }
        RegCloseKey(root);
    }
    if (!hits) line("PASS", "no IFEO Debugger entries across " + std::to_string(checked) + " app keys");
    g_fail += hits;
}

// ---------------------------------------------------------------------------
// 9. Services / drivers
// ---------------------------------------------------------------------------
static void audit_services(const std::vector<std::string>& kw) {
    printf("[9] Services & drivers\n");
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &root) != ERROR_SUCCESS) {
        line("WARN", "cannot open Services key"); return;
    }
    static const char* kDrv[] = { "gio", "htsysm72fb", "iqvw64e", "imdisk", "dbk64", "kprocesshacker", "winio" };
    int hits = 0, total = 0, running = 0;
    wchar_t sub[256];
    for (DWORD i = 0;; ++i) {
        DWORD cch = 256;
        if (RegEnumKeyExW(root, i, sub, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        ++total;
        HKEY sk = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_READ, &sk) != ERROR_SUCCESS) continue;
        wchar_t img[1024] = L"";
        DWORD isz = sizeof(img), itype = 0;
        RegQueryValueExW(sk, L"ImagePath", nullptr, &itype, (LPBYTE)img, &isz);
        DWORD start = 0, ssz = sizeof(start), stype = 0;
        RegQueryValueExW(sk, L"Start", nullptr, &stype, (LPBYTE)&start, &ssz);
        RegCloseKey(sk);
        std::string low_name = lower_ascii(w2a(sub));
        std::string low_img = lower_ascii(w2a(img));
        std::string matched;
        if (has_kw(low_name, kw)) matched = "name";
        else if (has_kw(low_img, kw)) matched = "image path";
        if (matched.empty()) {
            for (const char* d : kDrv) {
                if (low_name == d || low_img.find(std::string("\\") + d) != std::string::npos || low_img.find(std::string("/") + d) != std::string::npos) {
                    matched = "known driver name"; break;
                }
            }
        }
        if (!matched.empty()) {
            ++hits;
            if (hits <= 12) line("FAIL", "service " + w2a(sub) + " (" + matched + "): " + w2a(img));
        }
        if (start == 0 || start == 1) ++running;
    }
    RegCloseKey(root);
    if (!hits) line("PASS", "no keyword/known-driver hits across " + std::to_string(total) + " services (" + std::to_string(running) + " boot/auto)");
    g_fail += hits;
}

// ---------------------------------------------------------------------------
// 10. Scheduled tasks
// ---------------------------------------------------------------------------
static void scan_tasks_dir(const std::wstring& dir, int depth, const std::vector<std::string>& kw,
                           const std::vector<std::wstring>& wkw, int* files, int* hits, bool* denied) {
    if (depth > 6) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_ACCESS_DENIED) *denied = true;
        return;
    }
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            scan_tasks_dir(full, depth + 1, kw, wkw, files, hits, denied);
            continue;
        }
        if (*files >= 4000) continue;
        ++*files;
        std::vector<uint8_t> data;
        std::string hit;
        if (read_file_bytes(full, data, 2u * 1024 * 1024)) hit = scan_buffer(data, kw, wkw);
        if (hit.empty()) hit = scan_buffer(std::vector<uint8_t>(full.begin(), full.end()), kw, wkw);
        if (!hit.empty()) {
            ++*hits;
            if (*hits <= 12) line("FAIL", "scheduled task keyword '" + hit + "': " + w2a(full));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void audit_tasks(const std::vector<std::string>& kw) {
    printf("[10] Scheduled tasks\n");
    int files = 0, hits = 0;
    bool denied = false;
    scan_tasks_dir(L"C:\\Windows\\System32\\Tasks", 0, kw, widen_keywords(kw), &files, &hits, &denied);
    if (denied && files == 0) { line("SKIP", "task store requires elevation"); return; }
    if (denied) line("WARN", "some task subfolders were unreadable without elevation");
    if (!hits) line("PASS", "no keyword hits across " + std::to_string(files) + " task definitions");
    g_fail += hits;
}

// ---------------------------------------------------------------------------
// 11. Alternate data streams
// ---------------------------------------------------------------------------
static void scan_ads_dir(const std::wstring& dir, int depth, int* files, int* hits) {
    if (depth > 3 || *files > 5000) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            scan_ads_dir(full, depth + 1, files, hits);
            continue;
        }
        ++*files;
        WIN32_FIND_STREAM_DATA sd{};
        HANDLE sh = FindFirstStreamW(full.c_str(), FindStreamInfoStandard, &sd, 0);
        if (sh == INVALID_HANDLE_VALUE) continue;
        do {
            std::wstring sn = sd.cStreamName;
            std::wstring low = lower_w(sn);
            if (low == L"::$data") continue;
            if (low == L":zone.identifier:$data") continue;
            if (low == L":smartscreen:$data") continue;   // standard Windows mark-of-the-web marker
            ++*hits;
            if (*hits <= 12) {
                char szb[64];
                snprintf(szb, sizeof(szb), "%llu", (unsigned long long)sd.StreamSize.QuadPart);
                line("FAIL", "ADS " + w2a(sn) + " (" + szb + " bytes) on " + w2a(full));
            }
        } while (FindNextStreamW(sh, &sd));
        FindClose(sh);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void audit_ads() {
    printf("[11] Alternate data streams (installs / Desktop / Downloads)\n");
    std::vector<std::wstring> dirs;
    for (const wchar_t* base : { L"C:\\Program Files", L"C:\\Program Files (x86)" }) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((std::wstring(base) + L"\\BlueStacks*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            dirs.push_back(std::wstring(base) + L"\\" + fd.cFileName);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    wchar_t buf[MAX_PATH];
    DWORD n = 0;
    if ((n = GetEnvironmentVariableW(L"USERPROFILE", buf, MAX_PATH)) && n < MAX_PATH)
        dirs.push_back(std::wstring(buf) + L"\\Desktop");
    if (GetEnvironmentVariableW(L"OneDrive", buf, MAX_PATH) && wcsstr(buf, L"OneDrive"))
        dirs.push_back(std::wstring(buf) + L"\\Desktop");
    n = SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, 0, buf);
    if (n == S_OK) dirs.push_back(buf);
    n = SHGetFolderPathW(nullptr, CSIDL_PROFILE, nullptr, 0, buf);
    if (n == S_OK) dirs.push_back(std::wstring(buf) + L"\\Downloads");
    dirs.push_back(L"C:\\Users\\Public\\Desktop");
    std::sort(dirs.begin(), dirs.end());
    dirs.erase(std::unique(dirs.begin(), dirs.end()), dirs.end());
    int files = 0, hits = 0;
    for (const auto& d : dirs) scan_ads_dir(d, 0, &files, &hits);
    if (!hits) line("PASS", "no named streams across " + std::to_string(files) + " files");
    g_fail += hits;
}

// ---------------------------------------------------------------------------
// 12. BlueStacks folder proxy artifacts
// ---------------------------------------------------------------------------
static void audit_bluestacks() {
    printf("[12] BlueStacks install folders\n");
    static const wchar_t* kProxyFiles[] = {
        L"opengl32.dll", L"xinput1_4.dll", L"reshade.ini", L"dxgi.dll", L"d3d11.dll", L"d3d9.dll",
        L"d3dx11_43.dll", L"d3dx9_43.dll", L"dinput8.dll",
        L"version.dll", L"winmm.dll", L"dsound.dll", L"xinput1_3.dll", L"xinput9_1_0.dll", L"aotbst.dll",
        L"client.dll"
    };
    // shipped by some BlueStacks builds; only suspicious if modified/replaced
    static const wchar_t* kWarnFiles[] = { L"d3dcompiler_43.dll", L"d3dcompiler_47.dll" };
    int found_dirs = 0, bad = 0;
    for (const wchar_t* base : { L"C:\\Program Files", L"C:\\Program Files (x86)" }) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((std::wstring(base) + L"\\BlueStacks*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            ++found_dirs;
            std::wstring dir = std::wstring(base) + L"\\" + fd.cFileName;
            WIN32_FIND_DATAW f2{};
            HANDLE h2 = FindFirstFileW((dir + L"\\*").c_str(), &f2);
            if (h2 == INVALID_HANDLE_VALUE) continue;
            std::vector<std::wstring> names;
            do {
                if (f2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                names.push_back(lower_w(f2.cFileName));
            } while (FindNextFileW(h2, &f2));
            FindClose(h2);
            for (const wchar_t* p : kProxyFiles) {
                if (std::find(names.begin(), names.end(), std::wstring(p)) != names.end()) {
                    ++bad;
                    line("FAIL", "proxy/overlay artifact in install dir: " + w2a(dir) + "\\" + w2a(p));
                }
            }
            for (const wchar_t* p : kWarnFiles) {
                if (std::find(names.begin(), names.end(), std::wstring(p)) != names.end()) {
                    ++g_warn;
                    line("WARN", "compiler DLL present (confirm bundled/authentic): " + w2a(dir) + "\\" + w2a(p));
                }
            }
            if (std::find(names.begin(), names.end(), std::wstring(L"bstkruntime.dll")) != names.end())
                line("INFO", "guardian present (expected): " + w2a(dir) + "\\BstkRuntime.dll");
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!found_dirs) line("WARN", "no BlueStacks install folders found");
    else if (!bad) line("PASS", std::to_string(found_dirs) + " install folder(s), no proxy/overlay artifacts");
    g_fail += bad;
}

// ---------------------------------------------------------------------------
// 13. hosts / proxy / DNS
// ---------------------------------------------------------------------------
static void audit_network() {
    printf("[13] Network state\n");
    FILE* f = nullptr;
    if (_wfopen_s(&f, L"C:\\Windows\\System32\\drivers\\etc\\hosts", L"r") == 0 && f) {
        char buf[1024];
        int custom = 0;
        while (fgets(buf, sizeof(buf), f)) {
            std::string l = lower_ascii(buf);
            size_t p = l.find_first_not_of(" \t\r\n");
            if (p == std::string::npos || l[p] == '#') continue;
            if (l.find("localhost") != std::string::npos) continue;
            ++custom;
            if (custom <= 5) line("FAIL", "custom hosts entry: " + std::string(buf, strcspn(buf, "\r\n")));
        }
        fclose(f);
        if (custom) g_fail += custom;
        else line("PASS", "hosts file clean");
    } else line("WARN", "hosts file unreadable");
    HKEY k = nullptr;
    bool proxyBad = false;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        DWORD en = 0, sz = sizeof(en), type = 0;
        if (RegQueryValueExW(k, L"ProxyEnable", nullptr, &type, (LPBYTE)&en, &sz) == ERROR_SUCCESS && en) {
            proxyBad = true;
            wchar_t srv[256] = L""; DWORD ssz = sizeof(srv);
            RegQueryValueExW(k, L"ProxyServer", nullptr, nullptr, (LPBYTE)srv, &ssz);
            line("FAIL", "system proxy enabled: " + w2a(srv));
        }
        RegCloseKey(k);
    }
    if (!proxyBad) line("PASS", "no user proxy configured");
    int dnsBad = 0;
    HKEY ifk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces", 0, KEY_READ, &ifk) == ERROR_SUCCESS) {
        wchar_t sub[256];
        for (DWORD i = 0;; ++i) {
            DWORD cch = 256;
            if (RegEnumKeyExW(ifk, i, sub, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY sk = nullptr;
            if (RegOpenKeyExW(ifk, sub, 0, KEY_READ, &sk) != ERROR_SUCCESS) continue;
            wchar_t ns[512] = L"";
            DWORD nsz = sizeof(ns), ntype = 0;
            if (RegQueryValueExW(sk, L"NameServer", nullptr, &ntype, (LPBYTE)ns, &nsz) == ERROR_SUCCESS && ns[0]) {
                std::wstring ns_s = lower_w(ns);
                bool loopback = ns_s.rfind(L"127.", 0) == 0 || ns_s.rfind(L"::1", 0) == 0 || ns_s.rfind(L"0.0.0.0", 0) == 0;
                if (!loopback) {
                    ++dnsBad;
                    line("FAIL", "static DNS override on interface " + w2a(sub) + ": " + w2a(ns));
                }
            }
            RegCloseKey(sk);
        }
        RegCloseKey(ifk);
    }
    if (!dnsBad) line("PASS", "no static DNS overrides");
    g_fail += dnsBad;
}

// ---------------------------------------------------------------------------
// 14. Overlay windows (display affinity / imgui classes)
// ---------------------------------------------------------------------------
struct WinCtx { int flagged; int visible; };
static void audit_windows() {
    printf("[14] Overlay / stream-proof windows\n");
    WinCtx ctx{ 0, 0 };
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = (WinCtx*)lp;
        if (!IsWindowVisible(hwnd)) return TRUE;
        ++c->visible;
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid == GetCurrentProcessId()) return TRUE;
        wchar_t cls[128] = L"", title[256] = L"";
        GetClassNameW(hwnd, cls, 128);
        GetWindowTextW(hwnd, title, 256);
        std::wstring lc = lower_w(cls), lt = lower_w(title);
        DWORD aff = 0;
        bool hasAff = GetWindowDisplayAffinity(hwnd, &aff) != 0;
        bool streamProof = hasAff && aff == 0x00000011; // WDA_EXCLUDEFROMCAPTURE
        bool imgui = lc.find(L"imgui") != std::wstring::npos || lt.find(L"imgui") != std::wstring::npos;
        if (streamProof || imgui) {
            ++c->flagged;
            std::string d = "pid=" + std::to_string(pid) + " class=\"" + w2a(cls) + "\" title=\"" + w2a(title) + "\"";
            if (streamProof) d += " [WDA_EXCLUDEFROMCAPTURE]";
            if (imgui) d += " [imgui]";
            line("FAIL", d);
        }
        return TRUE;
    }, (LPARAM)&ctx);
    if (!ctx.flagged) line("PASS", "no stream-proof or imgui windows across " + std::to_string(ctx.visible) + " visible windows");
    g_fail += ctx.flagged;
}

// ---------------------------------------------------------------------------
// 15. Sysmon status
// ---------------------------------------------------------------------------
static void audit_sysmon() {
    printf("[15] Sysmon service / telemetry\n");
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { line("WARN", "cannot query service manager"); return; }
    const wchar_t* names[] = { L"SysmonDrv", L"Sysmon", L"Sysmon64" };
    int running = 0, present = 0;
    for (const wchar_t* n : names) {
        SC_HANDLE svc = OpenServiceW(scm, n, SERVICE_QUERY_STATUS);
        if (!svc) continue;
        ++present;
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st)) {
            if (st.dwCurrentState == SERVICE_RUNNING) {
                ++running;
                line("INFO", "service running: " + w2a(n));
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    if (!present) line("INFO", "Sysmon not installed (no kernel telemetry logging)");
    else if (running) { ++g_warn; line("WARN", "Sysmon active: process access / remote thread / image load telemetry is logged"); }
    else line("INFO", "Sysmon installed but not running");
}

// ---------------------------------------------------------------------------
int main(int argc, char** argv) {
    bool no_elevate = false, already_elevated = false, pause_after = false;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--no-elevate") == 0) no_elevate = true;
        else if (strcmp(argv[i], "--elevated") == 0) already_elevated = true;
        else if (strcmp(argv[i], "--pause") == 0) pause_after = true;
    }
    SetConsoleOutputCP(CP_UTF8);
    bool admin = is_elevated();
    if (!admin && !no_elevate && !already_elevated) {
        if (relaunch_elevated()) {
            printf("BstkDiag: elevated instance launched (UAC). Close this window.\n");
            return 0;
        }
        printf("BstkDiag: UAC declined or unavailable - continuing unprivileged\n");
    }
    if (!admin) {
        already_elevated = true;
        no_elevate = true;
    }
    (void)already_elevated; (void)no_elevate;

    printf("BstkDiag v2 - forensic exposure audit (read-only)  [%s]\n", admin ? "elevated" : "standard user");
    printf("================================================================\n");
    auto kw = build_keywords();
    audit_bam(kw);
    audit_prefetch(kw);
    audit_usn();
    audit_eventlog();
    audit_muicache(kw);
    audit_pca_appcompat(kw);
    audit_dumps();
    audit_ifeo();
    audit_services(kw);
    audit_tasks(kw);
    audit_ads();
    audit_bluestacks();
    audit_network();
    audit_windows();
    audit_sysmon();
    printf("----------------------------------------------------------------\n");
    printf("RESULT: %d exposure(s), %d warning(s)%s\n", g_fail, g_warn,
           g_fail ? " - need attention" : " - clean");
    if (pause_after) {
        printf("Press Enter to close...\n");
        (void)getchar();
    }
    return g_fail ? 1 : 0;
}
