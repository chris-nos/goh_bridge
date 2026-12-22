// ============================================================================
// Conquest Rouque — Generic, Update-Proof, SignPath-Ready Engine Bridge
// (`version.dll` Proxy for Call to Arms - Gates of Hell, x64)
//
// License: MIT (Open-Source, SignPath.io Reproducible Build Ready)
//
// Security & Stability Invariants:
//   1. Loopback-Only IPC: Binds strictly to 127.0.0.1 (ports 4711..4719 with
//      SO_EXCLUSIVEADDRUSE) and publishes active port metadata to
//      `%LOCALAPPDATA%\digitalmindsoft\gates of hell\bridge_port.json`.
//   2. Zero Executable Code Patching / Zero RWX Memory:
//      Never allocates PAGE_EXECUTE_READWRITE memory and never modifies `.text`
//      instruction bytes. Uses only clean pointer swaps in `.rdata` VTables and
//      the PE Import Address Table (`PAGE_READWRITE`, immediately restored).
//   3. 3-Layer Update-Proof Address Resolution + Crash-Safe Mode:
//      - Layer 1: Automatic position-independent `.text` byte-signature (AOB)
//        discovery + `.rdata` VTable cross-reference resolution.
//      - Layer 2: External `bridge_offsets.json` override & live `POST /configure`
//        JSON reconfiguration from Python without recompiling or re-signing.
//      - Layer 3: Strict `.text`/`.rdata` pointer range verification before any
//        VTable hook installation. On unknown future engine changes, enters
//        crash-free Safe Mode (`"hook_status": "offset_mismatch"`).
//   4. Taskbar-Friendly Window Lifecycle:
//      Uses `SW_SHOWMINNOACTIVE` (never hides Gates of Hell from the Windows
//      taskbar unless explicitly requested via `force_hide`), and wakes DX11 via
//      `SW_SHOWNOACTIVATE` strictly behind the TOPMOST Overlay during 3D load.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

// ============================================================================
// 1. Real System32 `version.dll` Export Forwarders (17 Win32 APIs)
// ============================================================================
static HMODULE g_realVersionDll = nullptr;

#define DEFINE_VERSION_PROXY(name)                                             \
    extern "C" { FARPROC p_orig_##name = nullptr; }                            \
    extern "C" __attribute__((naked)) void proxy_##name() {                    \
        __asm__ __volatile__("jmp *p_orig_" #name "(%rip)\n\t");               \
    }

DEFINE_VERSION_PROXY(GetFileVersionInfoA)
DEFINE_VERSION_PROXY(GetFileVersionInfoByHandle)
DEFINE_VERSION_PROXY(GetFileVersionInfoExA)
DEFINE_VERSION_PROXY(GetFileVersionInfoExW)
DEFINE_VERSION_PROXY(GetFileVersionInfoSizeA)
DEFINE_VERSION_PROXY(GetFileVersionInfoSizeExA)
DEFINE_VERSION_PROXY(GetFileVersionInfoSizeExW)
DEFINE_VERSION_PROXY(GetFileVersionInfoSizeW)
DEFINE_VERSION_PROXY(GetFileVersionInfoW)
DEFINE_VERSION_PROXY(VerFindFileA)
DEFINE_VERSION_PROXY(VerFindFileW)
DEFINE_VERSION_PROXY(VerInstallFileA)
DEFINE_VERSION_PROXY(VerInstallFileW)
DEFINE_VERSION_PROXY(VerLanguageNameA)
DEFINE_VERSION_PROXY(VerLanguageNameW)
DEFINE_VERSION_PROXY(VerQueryValueA)
DEFINE_VERSION_PROXY(VerQueryValueW)

static void LoadRealSystemVersionDll() {
    wchar_t sysDir[MAX_PATH] = {0};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring path = std::wstring(sysDir) + L"\\version.dll";
    g_realVersionDll = LoadLibraryW(path.c_str());
    if (!g_realVersionDll) return;

#define RESOLVE_PROXY(name) p_orig_##name = GetProcAddress(g_realVersionDll, #name)
    RESOLVE_PROXY(GetFileVersionInfoA);
    RESOLVE_PROXY(GetFileVersionInfoByHandle);
    RESOLVE_PROXY(GetFileVersionInfoExA);
    RESOLVE_PROXY(GetFileVersionInfoExW);
    RESOLVE_PROXY(GetFileVersionInfoSizeA);
    RESOLVE_PROXY(GetFileVersionInfoSizeExA);
    RESOLVE_PROXY(GetFileVersionInfoSizeExW);
    RESOLVE_PROXY(GetFileVersionInfoSizeW);
    RESOLVE_PROXY(GetFileVersionInfoW);
    RESOLVE_PROXY(VerFindFileA);
    RESOLVE_PROXY(VerFindFileW);
    RESOLVE_PROXY(VerInstallFileA);
    RESOLVE_PROXY(VerInstallFileW);
    RESOLVE_PROXY(VerLanguageNameA);
    RESOLVE_PROXY(VerLanguageNameW);
    RESOLVE_PROXY(VerQueryValueA);
    RESOLVE_PROXY(VerQueryValueW);
#undef RESOLVE_PROXY
}

// ============================================================================
// 2. Logging & Path Helpers (`%LOCALAPPDATA%\digitalmindsoft\gates of hell`)
// ============================================================================
static std::mutex g_logMtx;
static std::wstring g_userGohDir;
static std::wstring g_exeDir;
static std::wstring g_logFilePath;

static void InitDirectories() {
    wchar_t exeBuf[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
    std::wstring exeFull(exeBuf);
    size_t slash = exeFull.find_last_of(L"\\/");
    g_exeDir = (slash != std::wstring::npos) ? exeFull.substr(0, slash) : L".";

    wchar_t localApp[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring d1 = std::wstring(localApp) + L"\\digitalmindsoft";
        CreateDirectoryW(d1.c_str(), nullptr);
        g_userGohDir = d1 + L"\\gates of hell";
        CreateDirectoryW(g_userGohDir.c_str(), nullptr);
        g_logFilePath = g_userGohDir + L"\\rouque_bridge.log";
    } else {
        g_userGohDir = g_exeDir;
        g_logFilePath = g_exeDir + L"\\rouque_bridge.log";
    }
}

static void BridgeLog(const char* fmt, ...) {
    std::lock_guard<std::mutex> lk(g_logMtx);
    if (g_logFilePath.empty()) return;
    FILE* f = _wfopen(g_logFilePath.c_str(), L"a");
    if (!f) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(f, "[%02d:%02d:%02d.%03d] ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fprintf(f, "\n");
    fclose(f);
}

static std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c >= 0x20) out.push_back((char)c);
                break;
        }
    }
    return out;
}

// ============================================================================
// 3. Configurable Offset Table, PE Section Bounds & Exact MSVC x64 `std::string`
// ============================================================================
struct BridgeOffsets {
    bool auto_discover = true;
    uint32_t verified_exe_timestamp = 0x6AFC6D57;

    // Function & VTable RVAs (defaults verified for GoH v1.069.0 x64)
    uintptr_t rva_op_new            = 0x00373650;
    uintptr_t rva_free              = 0x00DA1E38;
    uintptr_t rva_get_campaign_mgr  = 0x00119110;
    uintptr_t rva_scan_campaigns    = 0x000D6B60;
    uintptr_t rva_load_dyn_campaign = 0x00184100;
    uintptr_t rva_camp_vtable       = 0x0103E4C0;
    uintptr_t rva_camp_evt_vtable   = 0x0103E5A8;
    uintptr_t rva_camp_get_stage    = 0x000F8880;
    uintptr_t rva_get_page_mgr      = 0x002C6720;
    uintptr_t rva_pm_cmd_ctor       = 0x002C7340;
    uintptr_t rva_scene_mp_vtable   = 0x0105C450;
    uintptr_t rva_get_page_stack    = 0x00171AE0; // Optional passive probe for active UI page name (`page_main`)

    // Struct field offsets & VTable indices
    size_t off_mgr_vec_begin        = 0x08;
    size_t off_mgr_vec_end          = 0x10;
    size_t off_camp_view            = 0x438;
    size_t off_view_camp_obj        = 0x1D8;
    size_t off_camp_name            = 0x258; // Offset on `eCampaignView` (`MsvcString`)
    size_t off_evt_listener         = 0x28;
    uint32_t evt_btn_start_id       = 0x1B;

    size_t slot_item_get_name       = 4;
    size_t slot_camp_dtor           = 0;
    size_t slot_camp_onshow         = 5;
    size_t slot_camp_activate       = 11;
    size_t slot_camp_deactivate     = 13;
    size_t slot_evt_onevent         = 1;
    size_t slot_scene_setup         = 20;
    size_t slot_scene_load_start    = 25;
    size_t slot_scene_load_done     = 26;
};

static std::mutex g_cfgMtx;
static BridgeOffsets g_cfg;

static uintptr_t g_exeBase = 0;
static uint32_t  g_exeTimestamp = 0;
static uintptr_t g_textBegin = 0, g_textEnd = 0;
static uintptr_t g_rdataBegin = 0, g_rdataEnd = 0;

static std::string g_hookStatus = "initializing";       // "active" | "offset_mismatch"
static std::string g_resolutionMode = "uninitialized";   // "aob_auto" | "json_override" | "fallback_v1069" | "failed"
static std::atomic<int> g_boundPort{0};

struct MsvcString;

// Exact Engine x64 Calling Conventions (verified against Call to Arms - Gates of Hell x64 ABI)
using FnOpNew               = void*       (__fastcall*)(size_t size);
using FnFree                = void        (__fastcall*)(void* ptr);
using FnGetCampaignManager  = void*       (__fastcall*)();
using FnScanCampaigns       = void        (__fastcall*)(void* mgr);
using FnLoadDynamicCampaign = void        (__fastcall*)(const MsvcString* campaignName);
using FnGetCampaignItemName = MsvcString* (__fastcall*)(void* item, MsvcString* outStr);
using FnCampPageDtor        = void*       (__fastcall*)(void* thisPtr, uint32_t flags);
using FnCampPageVoid        = void        (__fastcall*)(void* thisPtr);
using FnCampPageOnEvent     = void        (__fastcall*)(void* listenerThis, void* evtPtr);
using FnCampGetStage        = int         (__fastcall*)(void* campaignObj);
using FnGetPageManager      = void*       (__fastcall*)();
using FnPmCmdByNameCtor     = void*       (__fastcall*)(void* cmdMem, const MsvcString* pageName, uint32_t flags);
using FnPmQueueCmd          = void        (__fastcall*)(void* pm, void** cmdHolder);
using FnSceneMpVoid         = void        (__fastcall*)(void* sceneThis);

static FnOpNew               fn_OpNew = nullptr;
static FnFree                fn_Free = nullptr;
static FnGetCampaignManager  fn_GetCampaignManager = nullptr;
static FnScanCampaigns       fn_ScanCampaigns = nullptr;
static FnLoadDynamicCampaign fn_LoadDynamicCampaign = nullptr;
static FnCampGetStage        fn_CampGetStage = nullptr;
static FnGetPageManager      fn_GetPageManager = nullptr;
static FnPmCmdByNameCtor     fn_PmCmdByNameCtor = nullptr;

static FnCampPageDtor        orig_CampDtor = nullptr;
static FnCampPageVoid        orig_CampOnShow = nullptr;
static FnCampPageVoid        orig_CampActivate = nullptr;
static FnCampPageVoid        orig_CampDeactivate = nullptr;
static FnCampPageOnEvent     orig_CampOnEvent = nullptr;
static FnSceneMpVoid         orig_SceneMpSetup = nullptr;
static FnSceneMpVoid         orig_SceneMpLoadStart = nullptr;
static FnSceneMpVoid         orig_SceneMpLoadDone = nullptr;

static bool g_vtablesHooked = false;

// Exact MSVC x64 `std::string` layout (32 bytes, SSO capacity = 15)
struct MsvcString {
    union {
        char buf[16];
        char* ptr;
    } u;
    size_t size;
    size_t cap;

    MsvcString() {
        memset(this, 0, sizeof(*this));
        cap = 15;
    }

    void Assign(const std::string& s) {
        size = s.size();
        if (size <= 15) {
            cap = 15;
            memcpy(u.buf, s.data(), size);
            u.buf[size] = '\0';
        } else if (fn_OpNew) {
            size_t allocCap = (size | 15);
            char* mem = static_cast<char*>(fn_OpNew(allocCap + 1));
            memcpy(mem, s.data(), size);
            mem[size] = '\0';
            u.ptr = mem;
            cap = allocCap;
        }
    }

    std::string ToStdString() const {
        const char* p = (cap > 15) ? u.ptr : u.buf;
        if (!p || size > 512) return "";
        return std::string(p, size);
    }

    void FreeIfHeap() {
        if (cap > 15 && u.ptr && cap < 0x1000 && fn_Free) {
            fn_Free(u.ptr);
        }
        u.buf[0] = '\0';
        size = 0;
        cap = 15;
    }
};

// ============================================================================
// 4. Runtime State, Deferred Repeat-Battle Teardown & Taskbar Window Lifecycle
// ============================================================================
static DWORD g_startTick = 0;
static DWORD g_mainThreadId = 0;
static std::atomic<uint64_t> g_mainLoopTicks{0};
static std::atomic<uint64_t> g_firstTickMs{0};

static std::atomic<void*> g_activeCampaignPage{nullptr};
static std::atomic<bool>  g_campaignPageActive{false};
static std::atomic<bool>  g_mpCoreActive{false};
static std::atomic<bool>  g_autoStartPending{false};
static std::atomic<bool>  g_inBattle{false};
static std::atomic<int>   g_campaignStage{-1};
static std::atomic<int>   g_battlesStarted{0};
static std::atomic<int>   g_battlesFinished{0};
static std::atomic<int>   g_loadingSeq{0};
static std::atomic<int>   g_loadDoneSeq{0};
static std::atomic<bool>  g_keepMinimizedBetweenBattles{false};
static std::atomic<bool>  g_autoMinimizeOnBattleEnd{false};
static std::atomic<bool>  g_mainMenuSeen{false};
static std::atomic<bool>  g_menuReadyNow{false};
static std::atomic<HWND>  g_gameHwnd{nullptr};
static std::mutex         g_campNameMtx;
static std::string        g_activeCampaignNameUtf8;
static std::mutex         g_pageNameMtx;
static std::string        g_activePageNameUtf8;

// Passive read-only `.data` probe addresses for `PageStack` (`page_main` readiness verification)
static uintptr_t          g_pageStackGuardAddr = 0;
static uintptr_t          g_pageStackInstanceAddr = 0;
static std::atomic<bool>  g_pageStackProbeValid{false};

// Deferred relaunch state when `page_dynamic_campaign` / `mp.core` is still mounted from a prior battle
static std::atomic<bool> g_deferredPending{false};
static std::string       g_deferredCampaignName;
static bool              g_deferredAutoStart = false;
static int               g_deferredCooloffTicks = 0;
static uint64_t          g_deferredQueuedMs = 0;
static bool              g_deferredRetriedTeardown = false;

struct EnumHwndCtx {
    DWORD pid;
    HWND best;
};

static BOOL CALLBACK EnumGameHwndProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<EnumHwndCtx*>(lParam);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != ctx->pid) return TRUE;
    if (GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
    wchar_t cls[128] = {0};
    wchar_t ttl[256] = {0};
    GetClassNameW(hwnd, cls, 127);
    GetWindowTextW(hwnd, ttl, 255);
    if (wcscmp(cls, L"ConsoleWindowClass") == 0) return TRUE;
    if (wcsstr(ttl, L"Call to Arms") || wcsstr(ttl, L"Gates of Hell") || wcslen(ttl) > 0) {
        ctx->best = hwnd;
        if (wcsstr(ttl, L"Call to Arms") || wcsstr(ttl, L"Gates of Hell")) {
            return FALSE;
        }
    }
    return TRUE;
}

static HWND ResolveGameHwnd() {
    HWND cached = g_gameHwnd.load();
    if (cached && IsWindow(cached)) return cached;
    EnumHwndCtx ctx{GetCurrentProcessId(), nullptr};
    EnumWindows(EnumGameHwndProc, reinterpret_cast<LPARAM>(&ctx));
    if (ctx.best) g_gameHwnd.store(ctx.best);
    return ctx.best;
}

// Taskbar-friendly minimization: ALWAYS uses SW_SHOWMINNOACTIVE (7) so Gates of Hell
// remains visibly parked in the Windows Taskbar without stealing focus from the Overlay!
static bool ParkGameWindowInTaskbar(bool forceHide = false) {
    HWND hwnd = ResolveGameHwnd();
    if (!hwnd) return false;
    if (forceHide) {
        ShowWindowAsync(hwnd, SW_HIDE);
        return true;
    }
    if (!IsIconic(hwnd) || !IsWindowVisible(hwnd)) {
        ShowWindowAsync(hwnd, SW_SHOWMINNOACTIVE);
    }
    return true;
}

static bool ShowGameWindowForeground() {
    HWND hwnd = ResolveGameHwnd();
    if (!hwnd) return false;
    if (IsIconic(hwnd)) {
        ShowWindowAsync(hwnd, SW_RESTORE);
    } else {
        ShowWindowAsync(hwnd, SW_SHOW);
    }
    SetWindowPos(hwnd, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetForegroundWindow(hwnd);
    return true;
}

static void WriteBridgePortDiscoveryJson() {
    if (g_userGohDir.empty()) return;
    std::wstring path = g_userGohDir + L"\\bridge_port.json";
    std::wstring tmpPath = path + L".tmp";
    FILE* f = _wfopen(tmpPath.c_str(), L"wb");
    if (!f) return;
    char tsHex[32] = {0};
    snprintf(tsHex, sizeof(tsHex), "0x%08X", g_exeTimestamp);
    HWND hw = ResolveGameHwnd();
    char hwHex[32] = {0};
    snprintf(hwHex, sizeof(hwHex), "0x%llX", (unsigned long long)(uintptr_t)hw);

    std::string hs, rm;
    {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        hs = g_hookStatus;
        rm = g_resolutionMode;
    }
    fprintf(
        f,
        "{\n"
        "  \"ok\": true,\n"
        "  \"bridge_kind\": \"conquest_rouque_generic_v2\",\n"
        "  \"port\": %d,\n"
        "  \"pid\": %lu,\n"
        "  \"hwnd\": \"%s\",\n"
        "  \"exe_timestamp\": \"%s\",\n"
        "  \"hook_status\": \"%s\",\n"
        "  \"resolution_mode\": \"%s\"\n"
        "}\n",
        g_boundPort.load(),
        (unsigned long)GetCurrentProcessId(),
        hwHex,
        tsHex,
        JsonEscape(hs).c_str(),
        JsonEscape(rm).c_str()
    );
    fclose(f);
    MoveFileExW(tmpPath.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
}

// ============================================================================
// 5. PE Section Parser, Wildcard AOB Scanner & `.rdata` VTable Auto-Discovery
// ============================================================================
static bool ParseMainExecutableSections() {
    HMODULE hExe = GetModuleHandleW(nullptr);
    if (!hExe) return false;
    g_exeBase = reinterpret_cast<uintptr_t>(hExe);

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_exeBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(g_exeBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    g_exeTimestamp = nt->FileHeader.TimeDateStamp;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char name[9] = {0};
        memcpy(name, sec[i].Name, 8);
        uintptr_t begin = g_exeBase + sec[i].VirtualAddress;
        uintptr_t end   = begin + sec[i].Misc.VirtualSize;
        if (strcmp(name, ".text") == 0) {
            g_textBegin = begin;
            g_textEnd   = end;
        } else if (strcmp(name, ".rdata") == 0) {
            g_rdataBegin = begin;
            g_rdataEnd   = end;
        }
    }
    return (g_textBegin != 0 && g_textEnd > g_textBegin && g_rdataBegin != 0 && g_rdataEnd > g_rdataBegin);
}

static inline bool IsValidTextPtr(uintptr_t addr) {
    if (addr < g_textBegin || (addr + 16) > g_textEnd) return false;
    uint8_t b0 = *reinterpret_cast<const uint8_t*>(addr);
    return (b0 != 0x00 && b0 != 0xCC);
}

static inline bool IsValidRdataRange(uintptr_t addr, size_t bytesNeeded) {
    return (addr >= g_rdataBegin && (addr + bytesNeeded) <= g_rdataEnd);
}

static bool IsReadableMemory(const void* ptr, size_t bytesNeeded) {
    if (!ptr || bytesNeeded == 0) return false;
    uintptr_t cur = reinterpret_cast<uintptr_t>(ptr);
    uintptr_t end = cur + bytesNeeded;
    if (end < cur) return false;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) return false;
        constexpr DWORD kReadMask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                    PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((mbi.Protect & kReadMask) == 0) return false;
        uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (regionEnd <= cur) return false;
        cur = regionEnd;
    }
    return true;
}

struct AobPattern {
    std::vector<int> bytes;
};

static AobPattern CompileAob(const char* patStr) {
    AobPattern out;
    const char* p = patStr;
    while (*p) {
        while (*p && std::isspace((unsigned char)*p)) ++p;
        if (!*p) break;
        if (p[0] == '?' && p[1] == '?') {
            out.bytes.push_back(-1);
            p += 2;
        } else {
            char buf[3] = {p[0], p[1] ? p[1] : '\0', '\0'};
            out.bytes.push_back((int)strtol(buf, nullptr, 16));
            p += (p[1] ? 2 : 1);
        }
    }
    return out;
}

static uintptr_t ScanTextAobFirst(const char* patStr) {
    if (!g_textBegin || g_textEnd <= g_textBegin) return 0;
    AobPattern pat = CompileAob(patStr);
    if (pat.bytes.empty()) return 0;

    const uint8_t* buf = reinterpret_cast<const uint8_t*>(g_textBegin);
    size_t len = g_textEnd - g_textBegin;
    size_t plen = pat.bytes.size();
    if (len < plen) return 0;

    int firstByte = pat.bytes[0];
    size_t limit = len - plen;
    for (size_t i = 0; i <= limit; ++i) {
        if (firstByte >= 0 && buf[i] != (uint8_t)firstByte) continue;
        bool ok = true;
        for (size_t j = 1; j < plen; ++j) {
            int want = pat.bytes[j];
            if (want >= 0 && buf[i + j] != (uint8_t)want) {
                ok = false;
                break;
            }
        }
        if (ok) return g_textBegin + i;
    }
    return 0;
}

static uintptr_t ResolveRel32CallTarget(uintptr_t callInstrAddr) {
    if (!IsValidTextPtr(callInstrAddr)) return 0;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(callInstrAddr);
    if (p[0] != 0xE8) return 0;
    int32_t rel = *reinterpret_cast<const int32_t*>(p + 1);
    uintptr_t target = callInstrAddr + 5 + (intptr_t)rel;
    return IsValidTextPtr(target) ? target : 0;
}

static uintptr_t FindVTableInRdata(size_t slotA, uintptr_t fnAddrA, size_t slotB = 0, uintptr_t fnAddrB = 0) {
    if (!fnAddrA || !g_rdataBegin || g_rdataEnd <= g_rdataBegin) return 0;
    size_t maxSlot = (fnAddrB && slotB > slotA) ? slotB : slotA;
    uintptr_t start = (g_rdataBegin + 7) & ~uintptr_t(7);
    for (uintptr_t cur = start; cur + (maxSlot + 1) * sizeof(uintptr_t) <= g_rdataEnd; cur += sizeof(uintptr_t)) {
        const auto* slots = reinterpret_cast<const uintptr_t*>(cur);
        if (slots[slotA] != fnAddrA) continue;
        if (fnAddrB && slots[slotB] != fnAddrB) continue;
        if (!IsValidTextPtr(slots[0])) continue;
        return cur;
    }
    return 0;
}

static bool RunAutoDiscovery(BridgeOffsets& cfg) {
    uintptr_t addrOpNew = ScanTextAobFirst(
        "48 8B D1 F0 48 FF 05 ?? ?? ?? ?? 48 8B 0D ?? ?? ?? ?? 45 33 C0 48 8B 01 48 FF 60 20 CC CC"
    );
    uintptr_t addrFree = ScanTextAobFirst(
        "E9 ?? ?? ?? ?? CC CC CC 48 8D 05 ?? ?? ?? ?? 48 89 01 C3 CC 40 53 48 83 EC 20 48 8D 05 ?? ?? ?? ?? 48 8B D9 48 89 01 F6 C2 01"
    );
    uintptr_t addrScan = ScanTextAobFirst(
        "40 55 53 57 41 54 41 56 48 8D AC 24 B0 FE FF FF 48 81 EC 50 02 00 00 48 8B 59 08 4C 8B F1 48 8B 79 10 48 3B DF"
    );
    uintptr_t addrLoadDyn = ScanTextAobFirst(
        "48 89 5C 24 08 48 89 74 24 18 48 89 7C 24 20 55 41 56 41 57 48 8D 6C 24 B9 48 81 EC A0 00 00 00 4C 8B F1 33 DB B9 F8 04 00 00"
    );
    uintptr_t addrGetStage = ScanTextAobFirst(
        "48 83 EC 48 83 B9 18 02 00 00 04 0F 29 74 24 30 0F 29 7C 24 20 0F 57 FF 48 89 74 24 60 48 8B F1"
    );
    uintptr_t addrPmCmdCtor = ScanTextAobFirst(
        "48 89 5C 24 08 57 48 83 EC 20 48 8D 05 ?? ?? ?? ?? 48 8B F9 48 89 01 41 8B D8 48 83 C1 08 E8 ?? ?? ?? ?? 89 5F 28"
    );

    uintptr_t addrGetCampMgr = 0;
    uintptr_t callSiteCampMgr = ScanTextAobFirst(
        "48 83 EC 50 48 8B F9 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B C8 4C 8D 87 D8 01 00 00 45 33 C9"
    );
    if (callSiteCampMgr) {
        addrGetCampMgr = ResolveRel32CallTarget(callSiteCampMgr + 12);
    }

    uintptr_t addrGetPageMgr = 0;
    uintptr_t callSitePageMgr = ScanTextAobFirst(
        "8D 4D C7 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? B9 38 00 00 00 4C 8B F8 E8"
    );
    if (callSitePageMgr) {
        addrGetPageMgr = ResolveRel32CallTarget(callSitePageMgr + 8);
    }

    uintptr_t addrGetPageStack = 0;
    uintptr_t callSitePageStack = ScanTextAobFirst(
        "48 83 EC 68 83 FA 01 0F 85 ?? ?? 00 00 E8 ?? ?? ?? ?? 48 8B C8 E8 ?? ?? ?? ?? 48 85 C0"
    );
    if (callSitePageStack) {
        addrGetPageStack = ResolveRel32CallTarget(callSitePageStack + 13);
    }

    uintptr_t addrCampOnShow = ScanTextAobFirst(
        "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 48 8D AC 24 20 FF FF FF 48 81 EC E0 01 00 00 48 8B F9 E8 ?? ?? ?? ?? 48 8B B7 38 04 00 00"
    );
    uintptr_t addrCampActivate = ScanTextAobFirst(
        "40 53 48 83 EC 60 48 8B D9 E8 ?? ?? ?? ?? 0F 57 C0 48 C7 44 24 50 00 00 00 00 0F 11 44 24 40 B9 20 00 00 00 C6 44 24 40 00"
    );
    uintptr_t addrCampOnEvent = ScanTextAobFirst(
        "40 53 48 83 EC 20 8B 42 08 48 8B D9 83 C0 EB 83 F8 07 0F 87 ?? ?? 00 00 48 8D 0D ?? ?? ?? ?? 48 98 44 8B 84 81"
    );
    uintptr_t addrSceneSetup = ScanTextAobFirst(
        "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 4C 89 74 24 20 55 48 8D 6C 24 A9 48 81 EC 90 00 00 00 48 8B D9 E8 ?? ?? ?? ?? 4C 8B B0 40 01 00 00"
    );
    uintptr_t addrSceneLoadDone = ScanTextAobFirst(
        "48 89 5C 24 08 48 89 6C 24 10 56 48 81 EC 80 00 00 00 48 8B D9 E8 ?? ?? ?? ?? 45 33 C0 BA 23 10 00 00 48 8B CB E8 ?? ?? ?? ?? C6 83 A0 00 00 00 01"
    );

    uintptr_t addrCampVtable = FindVTableInRdata(
        cfg.slot_camp_activate, addrCampActivate,
        cfg.slot_camp_onshow, addrCampOnShow
    );
    uintptr_t addrCampEvtVtable = FindVTableInRdata(cfg.slot_evt_onevent, addrCampOnEvent);
    uintptr_t addrSceneMpVtable = FindVTableInRdata(
        cfg.slot_scene_load_done, addrSceneLoadDone,
        cfg.slot_scene_setup, addrSceneSetup
    );

    if (addrOpNew)         cfg.rva_op_new            = addrOpNew - g_exeBase;
    if (addrFree)          cfg.rva_free              = addrFree - g_exeBase;
    if (addrGetCampMgr)    cfg.rva_get_campaign_mgr  = addrGetCampMgr - g_exeBase;
    if (addrScan)          cfg.rva_scan_campaigns    = addrScan - g_exeBase;
    if (addrLoadDyn)       cfg.rva_load_dyn_campaign = addrLoadDyn - g_exeBase;
    if (addrGetStage)      cfg.rva_camp_get_stage    = addrGetStage - g_exeBase;
    if (addrGetPageMgr)    cfg.rva_get_page_mgr      = addrGetPageMgr - g_exeBase;
    if (addrPmCmdCtor)     cfg.rva_pm_cmd_ctor       = addrPmCmdCtor - g_exeBase;
    if (addrGetPageStack)  cfg.rva_get_page_stack    = addrGetPageStack - g_exeBase;
    if (addrCampVtable)    cfg.rva_camp_vtable       = addrCampVtable - g_exeBase;
    if (addrCampEvtVtable) cfg.rva_camp_evt_vtable   = addrCampEvtVtable - g_exeBase;
    if (addrSceneMpVtable) cfg.rva_scene_mp_vtable   = addrSceneMpVtable - g_exeBase;

    bool allAobFound = (
        addrOpNew && addrFree && addrGetCampMgr && addrScan && addrLoadDyn &&
        addrGetStage && addrGetPageMgr && addrPmCmdCtor &&
        addrCampVtable && addrCampEvtVtable && addrSceneMpVtable
    );

    BridgeLog(
        "[AutoDiscover] complete=%d opNew=0x%llX free=0x%llX campMgr=0x%llX scan=0x%llX loadDyn=0x%llX "
        "stage=0x%llX pageMgr=0x%llX pmCmd=0x%llX campVt=0x%llX evtVt=0x%llX sceneVt=0x%llX",
        allAobFound ? 1 : 0,
        (unsigned long long)cfg.rva_op_new,
        (unsigned long long)cfg.rva_free,
        (unsigned long long)cfg.rva_get_campaign_mgr,
        (unsigned long long)cfg.rva_scan_campaigns,
        (unsigned long long)cfg.rva_load_dyn_campaign,
        (unsigned long long)cfg.rva_camp_get_stage,
        (unsigned long long)cfg.rva_get_page_mgr,
        (unsigned long long)cfg.rva_pm_cmd_ctor,
        (unsigned long long)cfg.rva_camp_vtable,
        (unsigned long long)cfg.rva_camp_evt_vtable,
        (unsigned long long)cfg.rva_scene_mp_vtable
    );
    return allAobFound;
}

static bool ExtractJsonUint(const std::string& json, const char* key, uintptr_t& outVal) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && std::isspace((unsigned char)json[pos])) ++pos;
    if (pos >= json.size()) return false;

    bool quoted = (json[pos] == '"');
    if (quoted) ++pos;
    char* endPtr = nullptr;
    unsigned long long parsed = strtoull(json.c_str() + pos, &endPtr, 0);
    if (endPtr == json.c_str() + pos) return false;
    outVal = (uintptr_t)parsed;
    return true;
}

static bool ExtractJsonBool(const std::string& json, const char* key, bool& outVal) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && std::isspace((unsigned char)json[pos])) ++pos;
    if (json.compare(pos, 4, "true") == 0) { outVal = true; return true; }
    if (json.compare(pos, 5, "false") == 0) { outVal = false; return true; }
    return false;
}

static bool ApplyJsonOverrides(const std::string& json, BridgeOffsets& cfg) {
    bool changed = false;
    bool bVal = false;
    if (ExtractJsonBool(json, "auto_discover", bVal)) {
        cfg.auto_discover = bVal;
    }

    uintptr_t v = 0;
    if (ExtractJsonUint(json, "verified_exe_timestamp", v)) { cfg.verified_exe_timestamp = (uint32_t)v; }

#define APPLY_UINT_KEY(field) \
    if (ExtractJsonUint(json, #field, v) && v != 0) { cfg.field = (decltype(cfg.field))v; changed = true; }

    APPLY_UINT_KEY(rva_op_new)
    APPLY_UINT_KEY(rva_free)
    APPLY_UINT_KEY(rva_get_campaign_mgr)
    APPLY_UINT_KEY(rva_scan_campaigns)
    APPLY_UINT_KEY(rva_load_dyn_campaign)
    APPLY_UINT_KEY(rva_camp_vtable)
    APPLY_UINT_KEY(rva_camp_evt_vtable)
    APPLY_UINT_KEY(rva_camp_get_stage)
    APPLY_UINT_KEY(rva_get_page_mgr)
    APPLY_UINT_KEY(rva_pm_cmd_ctor)
    APPLY_UINT_KEY(rva_scene_mp_vtable)
    APPLY_UINT_KEY(rva_get_page_stack)

    APPLY_UINT_KEY(off_mgr_vec_begin)
    APPLY_UINT_KEY(off_mgr_vec_end)
    APPLY_UINT_KEY(off_camp_view)
    APPLY_UINT_KEY(off_view_camp_obj)
    APPLY_UINT_KEY(off_camp_name)
    APPLY_UINT_KEY(off_evt_listener)
    APPLY_UINT_KEY(evt_btn_start_id)

    APPLY_UINT_KEY(slot_item_get_name)
    APPLY_UINT_KEY(slot_camp_dtor)
    APPLY_UINT_KEY(slot_camp_onshow)
    APPLY_UINT_KEY(slot_camp_activate)
    APPLY_UINT_KEY(slot_camp_deactivate)
    APPLY_UINT_KEY(slot_evt_onevent)
    APPLY_UINT_KEY(slot_scene_setup)
    APPLY_UINT_KEY(slot_scene_load_start)
    APPLY_UINT_KEY(slot_scene_load_done)
#undef APPLY_UINT_KEY

    return changed;
}

static std::string ReadUtf8FileIfExists(const std::wstring& path) {
    FILE* f = _wfopen(path.c_str(), L"rb");
    if (!f) return "";
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 512 * 1024) {
        fclose(f);
        return "";
    }
    std::string buf((size_t)sz, '\0');
    fread(&buf[0], 1, (size_t)sz, f);
    fclose(f);
    return buf;
}

static void ResolvePassivePageStackDataAddresses(uintptr_t fnGetPageStackAddr) {
    g_pageStackGuardAddr = 0;
    g_pageStackInstanceAddr = 0;
    g_pageStackProbeValid.store(false);
    if (!IsValidTextPtr(fnGetPageStackAddr) || (fnGetPageStackAddr + 0x38) > g_textEnd) {
        return;
    }
    const uint8_t* code = reinterpret_cast<const uint8_t*>(fnGetPageStackAddr);
    uintptr_t foundGuard = 0;
    uintptr_t foundInst = 0;
    // Scan the first 0x34 bytes of `GetPageStack()` for:
    //   `39 05 <disp32>`    -> `cmp [rip+disp32], eax` (MSVC thread-safe static guard int32)
    //   `48 8D 05 <disp32>` -> `lea rax, [rip+disp32]` (static `PageStack` singleton in `.data`)
    for (size_t off = 0; off < 0x30; ++off) {
        if (!foundGuard && code[off] == 0x39 && code[off + 1] == 0x05) {
            int32_t disp = *reinterpret_cast<const int32_t*>(code + off + 2);
            foundGuard = fnGetPageStackAddr + off + 6 + (intptr_t)disp;
        }
        if (!foundInst && code[off] == 0x48 && code[off + 1] == 0x8D && code[off + 2] == 0x05) {
            int32_t disp = *reinterpret_cast<const int32_t*>(code + off + 3);
            foundInst = fnGetPageStackAddr + off + 7 + (intptr_t)disp;
        }
    }
    if (foundGuard && foundInst && IsReadableMemory(reinterpret_cast<const void*>(foundGuard), 4) &&
        IsReadableMemory(reinterpret_cast<const void*>(foundInst + 0x30), 16)) {
        g_pageStackGuardAddr = foundGuard;
        g_pageStackInstanceAddr = foundInst;
        g_pageStackProbeValid.store(true);
        BridgeLog("[PageStack] Passive probe active (guard=0x%llX, inst=0x%llX)",
                  (unsigned long long)foundGuard, (unsigned long long)foundInst);
    }
}

static std::string InspectActiveEnginePageName() {
    if (!g_pageStackProbeValid.load() || !g_pageStackGuardAddr || !g_pageStackInstanceAddr) {
        return "";
    }
    if (!IsReadableMemory(reinterpret_cast<const void*>(g_pageStackGuardAddr), sizeof(int32_t))) {
        return "";
    }
    // MSVC thread-safe static guard: `0` = unconstructed, `-1` = constructing, `< -1` = constructed
    int32_t guardVal = *reinterpret_cast<const int32_t*>(g_pageStackGuardAddr);
    if (guardVal >= -1) {
        return "";
    }
    uintptr_t vecAddr = g_pageStackInstanceAddr + 0x30;
    if (!IsReadableMemory(reinterpret_cast<const void*>(vecAddr), 2 * sizeof(void*))) {
        return "";
    }
    auto* const* beginPtr = *reinterpret_cast<void* const* const*>(vecAddr);
    auto* const* endPtr   = *reinterpret_cast<void* const* const*>(vecAddr + sizeof(void*));
    if (!beginPtr || !endPtr || endPtr <= beginPtr || (endPtr - beginPtr) > 64) {
        return "";
    }
    if (!IsReadableMemory(endPtr - 1, sizeof(void*))) {
        return "";
    }
    const void* topPage = *(endPtr - 1);
    if (!topPage) {
        return "";
    }
    uintptr_t nameAddr = reinterpret_cast<uintptr_t>(topPage) + 0x38;
    if (!IsReadableMemory(reinterpret_cast<const void*>(nameAddr), sizeof(MsvcString))) {
        return "";
    }
    const auto* ms = reinterpret_cast<const MsvcString*>(nameAddr);
    if (ms->size == 0 || ms->size > 64 || ms->cap < 15 || ms->cap > 256) {
        return "";
    }
    const char* chars = (ms->cap > 15) ? ms->u.ptr : ms->u.buf;
    if (!chars || !IsReadableMemory(chars, ms->size)) {
        return "";
    }
    for (size_t i = 0; i < ms->size; ++i) {
        unsigned char c = (unsigned char)chars[i];
        if (c < 0x20 || c > 0x7E) return "";
    }
    return std::string(chars, ms->size);
}
static void QueuePageManagerCommandByName(const char* pageName, uint32_t flags) {
    if (!fn_GetPageManager || !fn_OpNew || !fn_PmCmdByNameCtor) return;
    void* pm = fn_GetPageManager();
    if (!pm) return;
    void* mem = fn_OpNew(0x38);
    if (!mem) return;

    MsvcString nameStr;
    nameStr.Assign(pageName);
    void* cmd = fn_PmCmdByNameCtor(mem, &nameStr, flags);
    nameStr.FreeIfHeap();

    void* cmdHolder = cmd;
    void** pmVt = *reinterpret_cast<void***>(pm);
    if (IsValidRdataRange(reinterpret_cast<uintptr_t>(pmVt), 2 * sizeof(void*)) &&
        IsValidTextPtr(reinterpret_cast<uintptr_t>(pmVt[1]))) {
        reinterpret_cast<FnPmQueueCmd>(pmVt[1])(pm, &cmdHolder);
    }
    if (cmdHolder) {
        void** cmdVt = *reinterpret_cast<void***>(cmdHolder);
        if (IsValidRdataRange(reinterpret_cast<uintptr_t>(cmdVt), sizeof(void*)) &&
            IsValidTextPtr(reinterpret_cast<uintptr_t>(cmdVt[0]))) {
            reinterpret_cast<FnCampPageDtor>(cmdVt[0])(cmdHolder, 1);
        }
    }
}

static void QueueSwitchToMainMenu() {
    BridgeLog("[PageMgr] Queuing native transition to page_main (flags=5) for clean mp.core teardown");
    QueuePageManagerCommandByName("page_loader_popup", 0x400);
    QueuePageManagerCommandByName("page_main", 5);
}

static int RefreshCampaignMetadataFromPage(void* pagePtr) {
    if (!pagePtr) return -1;
    BridgeOffsets cfg;
    {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        cfg = g_cfg;
    }
    uintptr_t viewSlot = reinterpret_cast<uintptr_t>(pagePtr) + cfg.off_camp_view;
    if (!IsReadableMemory(reinterpret_cast<const void*>(viewSlot), sizeof(uintptr_t))) return -1;
    uintptr_t viewPtr = *reinterpret_cast<uintptr_t*>(viewSlot);
    if (!viewPtr) return -1;

    int stage = -1;
    void* campObj = reinterpret_cast<void*>(viewPtr + cfg.off_view_camp_obj);
    if (fn_CampGetStage && IsReadableMemory(campObj, 0x220)) {
        stage = fn_CampGetStage(campObj);
        g_campaignStage.store(stage);
    }

    uintptr_t nameAddr = viewPtr + cfg.off_camp_name;
    if (IsReadableMemory(reinterpret_cast<const void*>(nameAddr), sizeof(MsvcString))) {
        const auto* nameStr = reinterpret_cast<const MsvcString*>(nameAddr);
        if (nameStr->size > 0 && nameStr->size < 256) {
            std::string cname = nameStr->ToStdString();
            std::lock_guard<std::mutex> lk(g_campNameMtx);
            g_activeCampaignNameUtf8 = cname;
        }
    }
    return stage;
}

static bool TriggerBtnStartOnPage(void* pagePtr, std::string* errOut = nullptr) {
    if (!pagePtr) {
        if (errOut) *errOut = "No active campaign page";
        return false;
    }
    BridgeOffsets cfg;
    {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        cfg = g_cfg;
    }
    int stage = RefreshCampaignMetadataFromPage(pagePtr);
    if (stage != 2) {
        BridgeLog("[TriggerBtnStart] stage=%d != 2 (campaign not ready for battle)", stage);
        if (errOut) *errOut = "Campaign stage is not ready for battle (stage != 2)";
        return false;
    }
    if (!orig_CampOnEvent) {
        if (errOut) *errOut = "Campaign OnEvent hook unavailable";
        return false;
    }

    alignas(16) uint8_t fakeEvt[64] = {0};
    *reinterpret_cast<uint32_t*>(fakeEvt + 0x08) = cfg.evt_btn_start_id;
    void* listenerThis = reinterpret_cast<char*>(pagePtr) + cfg.off_evt_listener;

    BridgeLog("[TriggerBtnStart] Dispatching OnEvent(0x%X = btn_start) on page=%p", cfg.evt_btn_start_id, pagePtr);
    g_inBattle.store(true);
    ++g_battlesStarted;
    orig_CampOnEvent(listenerThis, fakeEvt);
    return true;
}

static void* __fastcall HookedCampPageDtor(void* thisPtr, uint32_t flags) {
    if (g_activeCampaignPage.load() == thisPtr) {
        g_activeCampaignPage.store(nullptr);
        g_campaignPageActive.store(false);
    }
    return orig_CampDtor(thisPtr, flags);
}

static void __fastcall HookedCampPageOnShow(void* thisPtr) {
    g_activeCampaignPage.store(thisPtr);
    g_campaignPageActive.store(true);

    if (g_inBattle.exchange(false)) {
        bool shouldMin = g_keepMinimizedBetweenBattles.load() || g_autoMinimizeOnBattleEnd.exchange(false);
        if (shouldMin) {
            ParkGameWindowInTaskbar(false);
        }
        int fin = ++g_battlesFinished;
        BridgeLog("[Lifecycle] Battle finished (#%d) -> parked=%d", fin, shouldMin ? 1 : 0);
    }

    orig_CampOnShow(thisPtr);
    int stage = RefreshCampaignMetadataFromPage(thisPtr);

    // Once `LoadDynamicCampaign` mounts `eMenuDynamicCampaign`, automatically fire `btn_start` (0x1B)!
    if (g_autoStartPending.load() && stage == 2) {
        g_autoStartPending.store(false);
        TriggerBtnStartOnPage(thisPtr, nullptr);
    } else if (!g_inBattle.load() && g_keepMinimizedBetweenBattles.load()) {
        ParkGameWindowInTaskbar(false);
    }
}

static void __fastcall HookedCampPageActivate(void* thisPtr) {
    g_activeCampaignPage.store(thisPtr);
    g_campaignPageActive.store(true);

    if (g_inBattle.load() && (g_keepMinimizedBetweenBattles.load() || g_autoMinimizeOnBattleEnd.load())) {
        ParkGameWindowInTaskbar(false);
    }
    orig_CampActivate(thisPtr);
    g_mpCoreActive.store(true);
    RefreshCampaignMetadataFromPage(thisPtr);
}

static void __fastcall HookedCampPageDeactivate(void* thisPtr) {
    g_campaignPageActive.store(false);
    orig_CampDeactivate(thisPtr);
    g_mpCoreActive.store(false);
    if (g_activeCampaignPage.load() == thisPtr) {
        g_activeCampaignPage.store(nullptr);
    }
}

static void __fastcall HookedCampPageOnEvent(void* listenerThis, void* evtPtr) {
    BridgeOffsets cfg;
    {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        cfg = g_cfg;
    }
    void* page = reinterpret_cast<char*>(listenerThis) - cfg.off_evt_listener;
    g_activeCampaignPage.store(page);
    orig_CampOnEvent(listenerThis, evtPtr);
}

static void __fastcall HookedSceneMpSetup(void* sceneThis) {
    orig_SceneMpSetup(sceneThis);
}

static void __fastcall HookedSceneMpLoadStart(void* sceneThis) {
    g_inBattle.store(true);
    orig_SceneMpLoadStart(sceneThis);
    // Wake DX11 swapchain WITHOUT activating/focusing so scene loads strictly BEHIND the TOPMOST Conquest Rouque Overlay!
    HWND hw = ResolveGameHwnd();
    if (hw && IsWindow(hw)) {
        ShowWindowAsync(hw, SW_SHOWNOACTIVATE);
    }
    int seq = ++g_loadingSeq;
    BridgeLog("[Lifecycle] SceneMpLoadStart (loading_seq=%d, SW_SHOWNOACTIVATE behind overlay)", seq);
}

static void __fastcall HookedSceneMpLoadDone(void* sceneThis) {
    orig_SceneMpLoadDone(sceneThis);
    g_inBattle.store(true);
    int seq = ++g_loadDoneSeq;
    BridgeLog("[Lifecycle] SceneMpLoadDone (load_done_seq=%d)", seq);
}

static bool PatchVTableSlot(uintptr_t vtableAddr, size_t slotIdx, void* newFn, void** outOrigFn) {
    uintptr_t slotAddr = vtableAddr + slotIdx * sizeof(uintptr_t);
    DWORD oldProt = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(slotAddr), sizeof(uintptr_t), PAGE_READWRITE, &oldProt)) {
        return false;
    }
    uintptr_t curVal = *reinterpret_cast<uintptr_t*>(slotAddr);
    if (*outOrigFn == nullptr) {
        *outOrigFn = reinterpret_cast<void*>(curVal);
    }
    *reinterpret_cast<uintptr_t*>(slotAddr) = reinterpret_cast<uintptr_t>(newFn);
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<void*>(slotAddr), sizeof(uintptr_t), oldProt, &dummy);
    return true;
}

static bool ValidateAndInstallHooks(bool allowFallbackTimestamp) {
    std::lock_guard<std::mutex> lk(g_cfgMtx);

    uintptr_t pOpNew       = g_exeBase + g_cfg.rva_op_new;
    uintptr_t pFree        = g_exeBase + g_cfg.rva_free;
    uintptr_t pGetCampMgr  = g_exeBase + g_cfg.rva_get_campaign_mgr;
    uintptr_t pScan        = g_exeBase + g_cfg.rva_scan_campaigns;
    uintptr_t pLoadDyn     = g_exeBase + g_cfg.rva_load_dyn_campaign;
    uintptr_t pGetStage    = g_exeBase + g_cfg.rva_camp_get_stage;
    uintptr_t pGetPageMgr  = g_exeBase + g_cfg.rva_get_page_mgr;
    uintptr_t pPmCmdCtor   = g_exeBase + g_cfg.rva_pm_cmd_ctor;

    uintptr_t vtCamp       = g_exeBase + g_cfg.rva_camp_vtable;
    uintptr_t vtCampEvt    = g_exeBase + g_cfg.rva_camp_evt_vtable;
    uintptr_t vtSceneMp    = g_exeBase + g_cfg.rva_scene_mp_vtable;

    bool funcsOk = (
        IsValidTextPtr(pOpNew) &&
        IsValidTextPtr(pFree) &&
        IsValidTextPtr(pGetCampMgr) &&
        IsValidTextPtr(pScan) &&
        IsValidTextPtr(pLoadDyn) &&
        IsValidTextPtr(pGetStage) &&
        IsValidTextPtr(pGetPageMgr) &&
        IsValidTextPtr(pPmCmdCtor)
    );

    size_t maxCampSlot  = g_cfg.slot_camp_deactivate;
    size_t maxEvtSlot   = g_cfg.slot_evt_onevent;
    size_t maxSceneSlot = g_cfg.slot_scene_load_done;

    bool vtablesOk = (
        IsValidRdataRange(vtCamp, (maxCampSlot + 1) * sizeof(uintptr_t)) &&
        IsValidRdataRange(vtCampEvt, (maxEvtSlot + 1) * sizeof(uintptr_t)) &&
        IsValidRdataRange(vtSceneMp, (maxSceneSlot + 1) * sizeof(uintptr_t))
    );

    if (vtablesOk) {
        const auto* cSlots = reinterpret_cast<const uintptr_t*>(vtCamp);
        const auto* eSlots = reinterpret_cast<const uintptr_t*>(vtCampEvt);
        const auto* sSlots = reinterpret_cast<const uintptr_t*>(vtSceneMp);
        auto checkSlot = [](uintptr_t ptr, void* hookedFn) {
            return (ptr == reinterpret_cast<uintptr_t>(hookedFn)) || IsValidTextPtr(ptr);
        };
        vtablesOk = (
            checkSlot(cSlots[g_cfg.slot_camp_dtor],        (void*)&HookedCampPageDtor) &&
            checkSlot(cSlots[g_cfg.slot_camp_onshow],      (void*)&HookedCampPageOnShow) &&
            checkSlot(cSlots[g_cfg.slot_camp_activate],    (void*)&HookedCampPageActivate) &&
            checkSlot(cSlots[g_cfg.slot_camp_deactivate],  (void*)&HookedCampPageDeactivate) &&
            checkSlot(eSlots[g_cfg.slot_evt_onevent],      (void*)&HookedCampPageOnEvent) &&
            checkSlot(sSlots[g_cfg.slot_scene_setup],      (void*)&HookedSceneMpSetup) &&
            checkSlot(sSlots[g_cfg.slot_scene_load_start], (void*)&HookedSceneMpLoadStart) &&
            checkSlot(sSlots[g_cfg.slot_scene_load_done],  (void*)&HookedSceneMpLoadDone)
        );
    }

    if (!funcsOk || !vtablesOk || !allowFallbackTimestamp) {
        g_hookStatus = "offset_mismatch";
        BridgeLog(
            "[SafeMode] Hook validation refused (funcsOk=%d, vtablesOk=%d, allowTs=%d, exeTs=0x%08X) -> Safe Mode active",
            funcsOk ? 1 : 0, vtablesOk ? 1 : 0, allowFallbackTimestamp ? 1 : 0, g_exeTimestamp
        );
        return false;
    }

    fn_OpNew               = reinterpret_cast<FnOpNew>(pOpNew);
    fn_Free                = reinterpret_cast<FnFree>(pFree);
    fn_GetCampaignManager  = reinterpret_cast<FnGetCampaignManager>(pGetCampMgr);
    fn_ScanCampaigns       = reinterpret_cast<FnScanCampaigns>(pScan);
    fn_LoadDynamicCampaign = reinterpret_cast<FnLoadDynamicCampaign>(pLoadDyn);
    fn_CampGetStage        = reinterpret_cast<FnCampGetStage>(pGetStage);
    fn_GetPageManager      = reinterpret_cast<FnGetPageManager>(pGetPageMgr);
    fn_PmCmdByNameCtor     = reinterpret_cast<FnPmCmdByNameCtor>(pPmCmdCtor);
    ResolvePassivePageStackDataAddresses(g_exeBase + g_cfg.rva_get_page_stack);

    if (!g_vtablesHooked) {
        bool ok = true;
        ok &= PatchVTableSlot(vtCamp,    g_cfg.slot_camp_dtor,        (void*)&HookedCampPageDtor,       (void**)&orig_CampDtor);
        ok &= PatchVTableSlot(vtCamp,    g_cfg.slot_camp_onshow,      (void*)&HookedCampPageOnShow,     (void**)&orig_CampOnShow);
        ok &= PatchVTableSlot(vtCamp,    g_cfg.slot_camp_activate,    (void*)&HookedCampPageActivate,   (void**)&orig_CampActivate);
        ok &= PatchVTableSlot(vtCamp,    g_cfg.slot_camp_deactivate,  (void*)&HookedCampPageDeactivate, (void**)&orig_CampDeactivate);
        ok &= PatchVTableSlot(vtCampEvt, g_cfg.slot_evt_onevent,      (void*)&HookedCampPageOnEvent,    (void**)&orig_CampOnEvent);
        ok &= PatchVTableSlot(vtSceneMp, g_cfg.slot_scene_setup,      (void*)&HookedSceneMpSetup,       (void**)&orig_SceneMpSetup);
        ok &= PatchVTableSlot(vtSceneMp, g_cfg.slot_scene_load_start, (void*)&HookedSceneMpLoadStart,   (void**)&orig_SceneMpLoadStart);
        ok &= PatchVTableSlot(vtSceneMp, g_cfg.slot_scene_load_done,  (void*)&HookedSceneMpLoadDone,    (void**)&orig_SceneMpLoadDone);

        if (!ok) {
            g_hookStatus = "vtable_protect_failed";
            return false;
        }
        g_vtablesHooked = true;
    }

    g_hookStatus = "active";
    BridgeLog("[Hooks] All VTable hooks active (mode=%s, exeTs=0x%08X)", g_resolutionMode.c_str(), g_exeTimestamp);
    return true;
}

static bool InitializeOffsetsAndHooks(const std::string& runtimeJsonOverride = "") {
    if (!ParseMainExecutableSections()) {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        g_hookStatus = "pe_parse_error";
        g_resolutionMode = "failed";
        return false;
    }

    BridgeOffsets nextCfg;
    bool hasExplicitOverride = false;

    std::string fileJson = ReadUtf8FileIfExists(g_userGohDir + L"\\bridge_offsets.json");
    if (fileJson.empty()) {
        fileJson = ReadUtf8FileIfExists(g_exeDir + L"\\bridge_offsets.json");
    }
    if (!fileJson.empty()) {
        bool dummyAuto = true;
        if (ExtractJsonBool(fileJson, "auto_discover", dummyAuto)) {
            nextCfg.auto_discover = dummyAuto;
        }
    }
    if (!runtimeJsonOverride.empty()) {
        bool dummyAuto = nextCfg.auto_discover;
        if (ExtractJsonBool(runtimeJsonOverride, "auto_discover", dummyAuto)) {
            nextCfg.auto_discover = dummyAuto;
        }
    }

    bool aobComplete = false;
    if (nextCfg.auto_discover) {
        aobComplete = RunAutoDiscovery(nextCfg);
    }

    if (!fileJson.empty() && !nextCfg.auto_discover) {
        hasExplicitOverride |= ApplyJsonOverrides(fileJson, nextCfg);
    } else if (!fileJson.empty()) {
        size_t fbPos = fileJson.find("\"fallback_rvas\"");
        std::string topOnly = (fbPos != std::string::npos) ? fileJson.substr(0, fbPos) : fileJson;
        hasExplicitOverride |= ApplyJsonOverrides(topOnly, nextCfg);
    }
    if (!runtimeJsonOverride.empty()) {
        hasExplicitOverride |= ApplyJsonOverrides(runtimeJsonOverride, nextCfg);
    }

    bool allowHooks = false;
    std::string mode = "failed";
    if (hasExplicitOverride) {
        allowHooks = true;
        mode = "json_override";
    } else if (aobComplete) {
        allowHooks = true;
        mode = "aob_auto";
    } else if (g_exeTimestamp == nextCfg.verified_exe_timestamp) {
        allowHooks = true;
        mode = "fallback_v1069";
    } else {
        allowHooks = false;
        mode = "safe_mode_unrecognized_exe";
    }

    {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        g_cfg = nextCfg;
        g_resolutionMode = mode;
    }

    bool ok = ValidateAndInstallHooks(allowHooks);
    WriteBridgePortDiscoveryJson();
    return ok;
}

// ============================================================================
// 7. Game-Thread Command Queue (`SteamAPI_RunCallbacks` IAT Hook)
// ============================================================================
enum BridgeCmdType {
    CMD_LIST_CAMPAIGNS = 1,
    CMD_LOAD_CAMPAIGN  = 2,
    CMD_START_BATTLE   = 3,
    CMD_LAUNCH_DIRECT  = 4,
};

struct BridgeCommand {
    BridgeCmdType type;
    std::string   saveNameUtf8;
    HANDLE        doneEvent = nullptr;
    bool          ok = false;
    std::string   jsonResult;
};

static std::mutex g_cmdMtx;
static BridgeCommand* g_pendingCmd = nullptr;

// Executed ONLY on the main game thread (`SteamAPI_RunCallbacks`)
static std::vector<std::string> ReadDiskCampaignNames(const BridgeOffsets& cfg, bool forceRescan) {
    std::vector<std::string> names;
    if (!fn_GetCampaignManager || !fn_ScanCampaigns) return names;
    void* mgr = fn_GetCampaignManager();
    if (!mgr) return names;

    auto** beginPtr = *reinterpret_cast<void***>(reinterpret_cast<char*>(mgr) + cfg.off_mgr_vec_begin);
    auto** endPtr   = *reinterpret_cast<void***>(reinterpret_cast<char*>(mgr) + cfg.off_mgr_vec_end);
    if (forceRescan || beginPtr == endPtr) {
        fn_ScanCampaigns(mgr);
        beginPtr = *reinterpret_cast<void***>(reinterpret_cast<char*>(mgr) + cfg.off_mgr_vec_begin);
        endPtr   = *reinterpret_cast<void***>(reinterpret_cast<char*>(mgr) + cfg.off_mgr_vec_end);
    }
    if (!beginPtr || endPtr <= beginPtr || (endPtr - beginPtr) > 4096) {
        return names;
    }

    for (auto** it = beginPtr; it < endPtr; ++it) {
        void* item = *it;
        if (!item) continue;
        uintptr_t vt = *reinterpret_cast<uintptr_t*>(item);
        if (!IsValidRdataRange(vt, (cfg.slot_item_get_name + 1) * sizeof(uintptr_t))) continue;
        uintptr_t fnAddr = *reinterpret_cast<uintptr_t*>(vt + cfg.slot_item_get_name * sizeof(uintptr_t));
        if (!IsValidTextPtr(fnAddr)) continue;

        auto fnGetName = reinterpret_cast<FnGetCampaignItemName>(fnAddr);
        MsvcString tmp;
        fnGetName(item, &tmp); // Exact x64 ABI: RCX = item, RDX = &tmp
        names.push_back(tmp.ToStdString());
        tmp.FreeIfHeap();
    }
    return names;
}

static void InvokeNativeLoadDynamicCampaign(const std::string& resolvedName, bool autoStart) {
    if (!fn_GetCampaignManager || !fn_ScanCampaigns || !fn_LoadDynamicCampaign) return;
    void* mgr = fn_GetCampaignManager();
    if (mgr) {
        fn_ScanCampaigns(mgr);
    }
    MsvcString s;
    s.Assign(resolvedName);
    g_autoStartPending.store(autoStart);
    BridgeLog(
        "[LoadCampaign] %s('%s') (mpCore=%d, activePage=%p)",
        autoStart ? "LaunchBattle" : "LoadCampaign",
        resolvedName.c_str(),
        g_mpCoreActive.load() ? 1 : 0,
        g_activeCampaignPage.load()
    );
    fn_LoadDynamicCampaign(&s);
    s.FreeIfHeap();
}

static void ProcessDeferredCampaignLoadOnMainLoop() {
    if (!g_deferredPending.load()) return;

    std::string curPage = InspectActiveEnginePageName();
    bool pageReady = (!g_pageStackProbeValid.load() || curPage == "page_main");

    if (!g_mpCoreActive.load() && g_activeCampaignPage.load() == nullptr && pageReady) {
        if (g_deferredCooloffTicks > 0) {
            --g_deferredCooloffTicks;
            return;
        }
        std::string name = g_deferredCampaignName;
        bool autoStart = g_deferredAutoStart;
        g_deferredPending.store(false);
        BridgeLog("[DeferredLaunch] Main Menu ready -> launching '%s' (autoStart=%d)", name.c_str(), autoStart ? 1 : 0);
        InvokeNativeLoadDynamicCampaign(name, autoStart);
        return;
    }

    uint64_t elapsed = GetTickCount64() - g_deferredQueuedMs;
    if (elapsed > 1400 && !g_deferredRetriedTeardown) {
        g_deferredRetriedTeardown = true;
        BridgeLog("[DeferredLaunch] Still waiting after %llums (page='%s') -> retrying QueueSwitchToMainMenu",
                  (unsigned long long)elapsed, curPage.c_str());
        QueueSwitchToMainMenu();
    } else if (elapsed > 8000) {
        BridgeLog("[DeferredLaunch] Timeout (%llums, page='%s') waiting for page_main -> aborting",
                  (unsigned long long)elapsed, curPage.c_str());
        g_deferredPending.store(false);
        g_autoStartPending.store(false);
    }
}

static void ExecuteCommandOnMainThread(BridgeCommand* cmd) {
    BridgeOffsets cfg;
    std::string hs;
    {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        cfg = g_cfg;
        hs = g_hookStatus;
    }
    if (hs != "active") {
        cmd->ok = false;
        cmd->jsonResult = "{\"ok\":false,\"error\":\"Bridge is in Safe Mode (" + JsonEscape(hs) + ")\"}";
        return;
    }

    if (cmd->type == CMD_LIST_CAMPAIGNS) {
        auto list = ReadDiskCampaignNames(cfg, false);
        std::ostringstream oss;
        oss << "{\"ok\":true,\"campaigns\":[";
        for (size_t i = 0; i < list.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "\"" << JsonEscape(list[i]) << "\"";
        }
        oss << "]}";
        cmd->ok = true;
        cmd->jsonResult = oss.str();
        return;
    }

    if (cmd->type == CMD_LOAD_CAMPAIGN || cmd->type == CMD_LAUNCH_DIRECT) {
        if (g_inBattle.load()) {
            cmd->ok = false;
            cmd->jsonResult = "{\"ok\":false,\"code\":\"in_battle\",\"error\":\"Gates of Hell is currently inside an active 3D battle.\"}";
            return;
        }

        // Crash-Proof Readiness Guard: never invoke `LoadDynamicCampaign` while GoH is still in cold-boot / intro videos!
        std::string curPage = InspectActiveEnginePageName();
        if (curPage == "page_main") {
            g_mainMenuSeen.store(true);
            g_menuReadyNow.store(true);
        }
        bool onDynCamp = (curPage == "page_dynamic_campaign" || g_campaignPageActive.load() || g_mpCoreActive.load());
        if (g_pageStackProbeValid.load() && curPage != "page_main" && !onDynCamp) {
            if (!g_mainMenuSeen.load()) {
                BridgeLog("[LoadCampaign] Refusing premature launch during cold boot (active_page='%s', main_menu_seen=0)",
                          curPage.c_str());
                cmd->ok = false;
                cmd->jsonResult =
                    "{\"ok\":false,\"code\":\"not_in_main_menu\",\"active_page\":\"" + JsonEscape(curPage) +
                    "\",\"error\":\"Gates of Hell has not reached the Main Menu yet (intro/loading still active).\"}";
                return;
            }
        }

        std::string reqName = cmd->saveNameUtf8;
        if (reqName.size() > 4 && _stricmp(reqName.c_str() + reqName.size() - 4, ".sav") == 0) {
            reqName = reqName.substr(0, reqName.size() - 4);
        }

        // Always rescan disk so freshly written `Conquest Rouque.sav` is discovered immediately
        auto list = ReadDiskCampaignNames(cfg, true);
        std::string resolved;
        for (const auto& item : list) {
            if (_stricmp(item.c_str(), reqName.c_str()) == 0) {
                resolved = item;
                break;
            }
        }
        if (resolved.empty()) {
            BridgeLog("[LoadCampaign] '%s' not found on disk (%zu campaigns)", reqName.c_str(), list.size());
            cmd->ok = false;
            cmd->jsonResult = "{\"ok\":false,\"error\":\"Savegame not found on disk: " + JsonEscape(reqName) + "\"}";
            return;
        }

        bool autoStart = (cmd->type == CMD_LAUNCH_DIRECT);
        if (autoStart) {
            g_autoMinimizeOnBattleEnd.store(true);
        }

        // If `page_dynamic_campaign` / `mp.core` or another sub-menu is currently mounted, return to `page_main` first!
        bool needMainTransition = (
            g_mpCoreActive.load() ||
            g_activeCampaignPage.load() != nullptr ||
            (g_pageStackProbeValid.load() && curPage != "page_main")
        );
        if (needMainTransition) {
            g_autoStartPending.store(false);
            g_deferredCampaignName = resolved;
            g_deferredAutoStart = autoStart;
            g_deferredCooloffTicks = 2;
            g_deferredQueuedMs = GetTickCount64();
            g_deferredRetriedTeardown = false;
            g_deferredPending.store(true);
            QueueSwitchToMainMenu();

            cmd->ok = true;
            cmd->jsonResult = "{\"ok\":true,\"mode\":\"deferred_after_teardown\",\"campaign\":\"" + JsonEscape(resolved) + "\"}";
            return;
        }

        InvokeNativeLoadDynamicCampaign(resolved, autoStart);
        cmd->ok = true;
        cmd->jsonResult = "{\"ok\":true,\"mode\":\"native_clean\",\"campaign\":\"" + JsonEscape(resolved) + "\"}";
        return;
    }

    if (cmd->type == CMD_START_BATTLE) {
        g_autoMinimizeOnBattleEnd.store(true);
        std::string startErr;
        if (!TriggerBtnStartOnPage(g_activeCampaignPage.load(), &startErr)) {
            cmd->ok = false;
            cmd->jsonResult = "{\"ok\":false,\"error\":\"" + JsonEscape(startErr) + "\"}";
            return;
        }
        cmd->ok = true;
        cmd->jsonResult = "{\"ok\":true,\"started\":true}";
        return;
    }
}

using FnSteamRunCallbacks = void (__cdecl*)();
static FnSteamRunCallbacks orig_SteamAPI_RunCallbacks = nullptr;

static void __cdecl Hooked_SteamAPI_RunCallbacks() {
    uint64_t ticks = g_mainLoopTicks.fetch_add(1);
    if (ticks == 0) {
        g_mainThreadId = GetCurrentThreadId();
        g_firstTickMs.store(GetTickCount64());
        BridgeLog("[MainLoop] First SteamAPI_RunCallbacks tick on tid=%lu", (unsigned long)g_mainThreadId);
    }

    if (orig_SteamAPI_RunCallbacks) {
        orig_SteamAPI_RunCallbacks();
    }

    // Track active UI page (`page_main` readiness) & auto-skip cold-boot intro videos without stealing focus
    {
        static DWORD lastPageSampleMs = 0;
        static DWORD lastIntroSkipMs = 0;
        static int introSkipPulses = 0;
        DWORD nowMs = GetTickCount();
        if (nowMs - lastPageSampleMs >= 160) {
            lastPageSampleMs = nowMs;
            std::string pName = InspectActiveEnginePageName();
            {
                std::lock_guard<std::mutex> lk(g_pageNameMtx);
                g_activePageNameUtf8 = pName;
            }
            bool onMainOrCamp = (
                pName == "page_main" ||
                pName == "page_dynamic_campaign" ||
                g_campaignPageActive.load() ||
                g_mpCoreActive.load()
            );
            if (pName == "page_main" && !g_mainMenuSeen.exchange(true)) {
                BridgeLog("[Lifecycle] Main Menu ('page_main') confirmed ready after %llu ticks!", (unsigned long long)ticks);
            }
            g_menuReadyNow.store(!g_inBattle.load() && (onMainOrCamp || (!g_pageStackProbeValid.load() && ticks > 600)));

            // Automatically skip cold-boot intro videos (`BWS.avi` & `_dms.avi`) via window message queue
            if (!g_mainMenuSeen.load() && !g_inBattle.load() && ticks > 6 && introSkipPulses < 28 && (nowMs - lastIntroSkipMs >= 850)) {
                HWND hw = ResolveGameHwnd();
                if (hw && IsWindow(hw)) {
                    lastIntroSkipMs = nowMs;
                    ++introSkipPulses;
                    PostMessageW(hw, WM_KEYDOWN, VK_ESCAPE, 0x00010001);
                    PostMessageW(hw, WM_KEYUP,   VK_ESCAPE, 0xC0010001);
                    PostMessageW(hw, WM_KEYDOWN, VK_SPACE,  0x00390001);
                    PostMessageW(hw, WM_KEYUP,   VK_SPACE,  0xC0390001);
                }
            }
        }
    }

    if (g_keepMinimizedBetweenBattles.load() && !g_inBattle.load() && !g_autoStartPending.load() && !g_deferredPending.load()) {
        static DWORD lastParkCheck = 0;
        DWORD now = GetTickCount();
        if (now - lastParkCheck > 800) {
            lastParkCheck = now;
            HWND hw = ResolveGameHwnd();
            if (hw && IsWindowVisible(hw) && !IsIconic(hw)) {
                // If the player deliberately switched to Gates of Hell (e.g. Manual Load mode), yield immediately!
                if (GetForegroundWindow() == hw && g_mainMenuSeen.load()) {
                    g_keepMinimizedBetweenBattles.store(false);
                } else {
                    ShowWindowAsync(hw, SW_SHOWMINNOACTIVE);
                }
            }
        }
    }

    BridgeCommand* cmd = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_cmdMtx);
        if (g_pendingCmd != nullptr) {
            cmd = g_pendingCmd;
            g_pendingCmd = nullptr;
        }
    }
    if (cmd) {
        ExecuteCommandOnMainThread(cmd);
        if (cmd->doneEvent) SetEvent(cmd->doneEvent);
    }

    ProcessDeferredCampaignLoadOnMainLoop();
}

static bool InstallSteamCallbacksIatHook() {
    HMODULE hExe = GetModuleHandleW(nullptr);
    if (!hExe) return false;
    uintptr_t base = reinterpret_cast<uintptr_t>(hExe);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const auto& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!impDir.VirtualAddress || !impDir.Size) return false;

    auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + impDir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* modName = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(modName, "steam_api64.dll") != 0) continue;

        auto* origThunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(
            base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk)
        );
        auto* iatThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);

        for (; origThunk->u1.AddressOfData != 0; ++origThunk, ++iatThunk) {
            if (IMAGE_SNAP_BY_ORDINAL64(origThunk->u1.Ordinal)) continue;
            auto* impByName = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + origThunk->u1.AddressOfData);
            if (strcmp(reinterpret_cast<const char*>(impByName->Name), "SteamAPI_RunCallbacks") == 0) {
                DWORD oldProt = 0;
                if (!VirtualProtect(&iatThunk->u1.Function, sizeof(uintptr_t), PAGE_READWRITE, &oldProt)) {
                    return false;
                }
                orig_SteamAPI_RunCallbacks = reinterpret_cast<FnSteamRunCallbacks>(iatThunk->u1.Function);
                iatThunk->u1.Function = reinterpret_cast<ULONGLONG>(&Hooked_SteamAPI_RunCallbacks);
                DWORD dummy = 0;
                VirtualProtect(&iatThunk->u1.Function, sizeof(uintptr_t), oldProt, &dummy);
                BridgeLog("[IAT] Hooked steam_api64.dll!SteamAPI_RunCallbacks");
                return true;
            }
        }
    }
    return false;
}

static std::string DispatchToGameThread(BridgeCmdType type, const std::string& saveName = "", DWORD timeoutMs = 10000) {
    BridgeCommand cmd;
    cmd.type = type;
    cmd.saveNameUtf8 = saveName;
    cmd.doneEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!cmd.doneEvent) {
        return "{\"ok\":false,\"error\":\"CreateEventW failed\"}";
    }

    {
        std::lock_guard<std::mutex> lk(g_cmdMtx);
        if (g_pendingCmd != nullptr) {
            CloseHandle(cmd.doneEvent);
            return "{\"ok\":false,\"error\":\"Another command is already pending on game thread\"}";
        }
        g_pendingCmd = &cmd;
    }

    DWORD waitRes = WaitForSingleObject(cmd.doneEvent, timeoutMs);
    if (waitRes != WAIT_OBJECT_0) {
        std::lock_guard<std::mutex> lk(g_cmdMtx);
        if (g_pendingCmd == &cmd) g_pendingCmd = nullptr;
        CloseHandle(cmd.doneEvent);
        return "{\"ok\":false,\"error\":\"Timeout waiting for Gates of Hell main thread (SteamAPI_RunCallbacks)\"}";
    }
    CloseHandle(cmd.doneEvent);
    return cmd.jsonResult;
}

// ============================================================================
// 8. Localhost HTTP Server (`127.0.0.1:4711..4719`, `SO_EXCLUSIVEADDRUSE`)
// ============================================================================
static std::string BuildStatusJson() {
    HWND hw = ResolveGameHwnd();
    char hwHex[32] = {0};
    snprintf(hwHex, sizeof(hwHex), "0x%llX", (unsigned long long)(uintptr_t)hw);
    char tsHex[32] = {0};
    snprintf(tsHex, sizeof(tsHex), "0x%08X", g_exeTimestamp);

    std::string campName;
    {
        std::lock_guard<std::mutex> lk(g_campNameMtx);
        campName = g_activeCampaignNameUtf8;
    }
    std::string pageName;
    {
        std::lock_guard<std::mutex> lk(g_pageNameMtx);
        pageName = g_activePageNameUtf8;
    }
    std::string hs, rm;
    {
        std::lock_guard<std::mutex> lk(g_cfgMtx);
        hs = g_hookStatus;
        rm = g_resolutionMode;
    }

    uint64_t firstMs = g_firstTickMs.load();
    uint64_t upMs = (firstMs > 0) ? (GetTickCount64() - firstMs) : (GetTickCount() - g_startTick);
    bool hooksReady = (hs == "active" && orig_SteamAPI_RunCallbacks != nullptr);

    std::ostringstream oss;
    oss << "{"
        << "\"ok\":" << (hooksReady ? "true" : "false") << ","
        << "\"bridge_alive\":true,"
        << "\"bridge_kind\":\"conquest_rouque_generic_v2_2\","
        << "\"hook_status\":\"" << JsonEscape(hs) << "\","
        << "\"resolution_mode\":\"" << JsonEscape(rm) << "\","
        << "\"exe_timestamp\":\"" << tsHex << "\","
        << "\"port\":" << g_boundPort.load() << ","
        << "\"pid\":" << GetCurrentProcessId() << ","
        << "\"hwnd\":\"" << hwHex << "\","
        << "\"window_minimized\":" << ((hw && IsIconic(hw)) ? "true" : "false") << ","
        << "\"window_visible\":" << ((hw && IsWindowVisible(hw)) ? "true" : "false") << ","
        << "\"uptime_ms\":" << upMs << ","
        << "\"main_thread_ready\":" << (g_mainLoopTicks.load() > 0 ? "true" : "false") << ","
        << "\"page_probe_supported\":" << (g_pageStackProbeValid.load() ? "true" : "false") << ","
        << "\"active_page\":\"" << JsonEscape(pageName) << "\","
        << "\"main_menu_seen\":" << (g_mainMenuSeen.load() ? "true" : "false") << ","
        << "\"menu_ready\":" << (g_menuReadyNow.load() ? "true" : "false") << ","
        << "\"mp_core_active\":" << (g_mpCoreActive.load() ? "true" : "false") << ","
        << "\"deferred_pending\":" << (g_deferredPending.load() ? "true" : "false") << ","
        << "\"auto_start\":" << (g_autoStartPending.load() ? "true" : "false") << ","
        << "\"campaign_page_active\":" << (g_campaignPageActive.load() ? "true" : "false") << ","
        << "\"active_campaign\":\"" << JsonEscape(campName) << "\","
        << "\"stage\":" << g_campaignStage.load() << ","
        << "\"in_battle\":" << (g_inBattle.load() ? "true" : "false") << ","
        << "\"loading_seq\":" << g_loadingSeq.load() << ","
        << "\"load_done_seq\":" << g_loadDoneSeq.load() << ","
        << "\"battles_started\":" << g_battlesStarted.load() << ","
        << "\"battles_finished\":" << g_battlesFinished.load()
        << "}";
    return oss.str();
}

static std::string TrimBody(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t' || s.back() == '"')) s.pop_back();
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == '"')) ++i;
    return s.substr(i);
}

static void HandleHttpClient(SOCKET client) {
    DWORD rcvTimeout = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));

    std::string raw;
    char buf[4096];
    size_t headerEnd = std::string::npos;
    size_t contentLen = 0;

    while (raw.size() < 65536) {
        int n = recv(client, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, (size_t)n);
        if (headerEnd == std::string::npos) {
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd != std::string::npos) {
                std::string hdrs = raw.substr(0, headerEnd);
                size_t clPos = hdrs.find("Content-Length:");
                if (clPos == std::string::npos) clPos = hdrs.find("content-length:");
                if (clPos != std::string::npos) {
                    contentLen = (size_t)strtoul(hdrs.c_str() + clPos + 15, nullptr, 10);
                }
            }
        }
        if (headerEnd != std::string::npos && raw.size() >= headerEnd + 4 + contentLen) {
            break;
        }
    }

    if (headerEnd == std::string::npos) {
        closesocket(client);
        return;
    }

    size_t lineEnd = raw.find("\r\n");
    std::string reqLine = raw.substr(0, lineEnd);
    std::string body = raw.substr(headerEnd + 4, contentLen);

    std::string method, path;
    {
        std::istringstream iss(reqLine);
        iss >> method >> path;
    }
    size_t qPos = path.find('?');
    if (qPos != std::string::npos) path = path.substr(0, qPos);

    std::string respJson = "{\"ok\":false,\"error\":\"Unknown endpoint\"}";
    int httpCode = 200;

    if (path == "/status") {
        respJson = BuildStatusJson();
    } else if (path == "/stage") {
        std::ostringstream oss;
        oss << "{\"ok\":true,\"stage\":" << g_campaignStage.load() << "}";
        respJson = oss.str();
    } else if (path == "/campaigns") {
        respJson = DispatchToGameThread(CMD_LIST_CAMPAIGNS);
    } else if (path == "/load") {
        std::string sname = TrimBody(body);
        if (sname.empty()) sname = "Conquest Rouque";
        respJson = DispatchToGameThread(CMD_LOAD_CAMPAIGN, sname);
    } else if (path == "/start_battle") {
        respJson = DispatchToGameThread(CMD_START_BATTLE);
    } else if (path == "/launch") {
        std::string sname = TrimBody(body);
        if (sname.empty()) sname = "Conquest Rouque";
        respJson = DispatchToGameThread(CMD_LAUNCH_DIRECT, sname, 14000);
    } else if (path == "/window") {
        std::string act = TrimBody(body);
        if (act == "show" || act == "restore" || act == "foreground") {
            g_keepMinimizedBetweenBattles.store(false);
            bool ok = ShowGameWindowForeground();
            respJson = ok ? "{\"ok\":true,\"window\":\"shown\"}" : "{\"ok\":false,\"error\":\"HWND not ready\"}";
        } else if (act == "force_hide") {
            bool ok = ParkGameWindowInTaskbar(true);
            respJson = ok ? "{\"ok\":true,\"window\":\"hidden\"}" : "{\"ok\":false,\"error\":\"HWND not ready\"}";
        } else {
            g_keepMinimizedBetweenBattles.store(true);
            bool ok = ParkGameWindowInTaskbar(false);
            respJson = ok ? "{\"ok\":true,\"window\":\"minimized_taskbar\"}" : "{\"ok\":false,\"error\":\"HWND not ready\"}";
        }
    } else if (path == "/configure") {
        bool ok = InitializeOffsetsAndHooks(body);
        respJson = BuildStatusJson();
        (void)ok;
    } else {
        httpCode = 404;
    }

    std::ostringstream resp;
    resp << "HTTP/1.1 " << httpCode << (httpCode == 200 ? " OK" : " Not Found") << "\r\n"
         << "Content-Type: application/json; charset=utf-8\r\n"
         << "Content-Length: " << respJson.size() << "\r\n"
         << "Connection: close\r\n\r\n"
         << respJson;
    std::string wire = resp.str();
    send(client, wire.data(), (int)wire.size(), 0);
    closesocket(client);
}

static SOCKET BindExclusiveLoopbackPort(int& outPort) {
    std::vector<int> candidates;
    char envBuf[32] = {0};
    if (GetEnvironmentVariableA("CONQUEST_BRIDGE_PORT", envBuf, sizeof(envBuf)) > 0) {
        int envP = atoi(envBuf);
        if (envP >= 1024 && envP <= 65535) {
            candidates.push_back(envP);
        }
    }
    for (int p = 4711; p <= 4719; ++p) {
        candidates.push_back(p);
    }

    for (int port : candidates) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) continue;

        BOOL excl = TRUE;
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&excl), sizeof(excl));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((u_short)port);

        if (bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0 &&
            listen(s, SOMAXCONN) == 0) {
            outPort = port;
            return s;
        }
        closesocket(s);
    }
    outPort = 0;
    return INVALID_SOCKET;
}

static DWORD WINAPI BridgeWorkerThread(LPVOID) {
    g_startTick = GetTickCount();
    InitDirectories();

    char minEnv[16] = {0};
    if (GetEnvironmentVariableA("CONQUEST_BRIDGE_MINIMIZED", minEnv, sizeof(minEnv)) > 0 && minEnv[0] == '1') {
        g_keepMinimizedBetweenBattles.store(true);
    } else if (GetEnvironmentVariableA("CONQUEST_BRIDGE_HIDDEN", minEnv, sizeof(minEnv)) > 0 && minEnv[0] == '1') {
        g_keepMinimizedBetweenBattles.store(true);
    }

    BridgeLog("=== Conquest Rouque Generic Bridge v2.1 starting (PID=%lu) ===", (unsigned long)GetCurrentProcessId());

    Sleep(350);
    for (int attempt = 0; attempt < 25; ++attempt) {
        if (InstallSteamCallbacksIatHook()) break;
        Sleep(200);
    }

    InitializeOffsetsAndHooks();

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        BridgeLog("[HTTP] WSAStartup failed!");
        return 1;
    }

    int boundPort = 0;
    SOCKET srv = BindExclusiveLoopbackPort(boundPort);
    if (srv == INVALID_SOCKET) {
        BridgeLog("[HTTP] Could not bind any loopback port in 4711..4719!");
        return 1;
    }
    g_boundPort.store(boundPort);
    WriteBridgePortDiscoveryJson();
    BridgeLog("[HTTP] Listening exclusively on http://127.0.0.1:%d", boundPort);

    while (true) {
        SOCKET client = accept(srv, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            Sleep(50);
            continue;
        }
        HandleHttpClient(client);
    }
    return 0;
}

static bool IsTargetGameExecutable() {
    wchar_t path[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    for (wchar_t* p = path; *p; ++p) *p = (wchar_t)towlower(*p);
    return (wcsstr(path, L"call_to_arms.exe") != nullptr);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        LoadRealSystemVersionDll();
        if (IsTargetGameExecutable()) {
            HANDLE hThread = CreateThread(nullptr, 0, BridgeWorkerThread, nullptr, 0, nullptr);
            if (hThread) CloseHandle(hThread);
        }
    }
    return TRUE;
}
