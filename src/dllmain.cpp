#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include "hooks.hpp"
#include "offsets.hpp"
#include "p2_puppet.hpp"

static FILE* g_logFile = nullptr;
static std::mutex g_logMutex;
static char g_activeLogPath[MAX_PATH]{};
static int g_primaryLogErr = 0;
static bool g_usedTempLogFallback = false;

static std::string GetDllDirectory(HMODULE hMod) {
    char path[MAX_PATH]{};
    if (GetModuleFileNameA(hMod, path, MAX_PATH) > 0) {
        std::string full(path);
        const size_t slash = full.find_last_of("\\/");
        return slash != std::string::npos ? full.substr(0, slash + 1) : std::string();
    }
    return std::string();
}

static void OpenLogBesideDll(HMODULE hMod) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    const std::string primaryPath = GetDllDirectory(hMod) + "uncharted_coop.log";
    g_primaryLogErr = 0;
    g_usedTempLogFallback = false;
    errno_t err = fopen_s(&g_logFile, primaryPath.c_str(), "w");
    if (err == 0 && g_logFile) {
        std::snprintf(g_activeLogPath, sizeof(g_activeLogPath), "%s", primaryPath.c_str());
        OutputDebugStringA("[coop] Log opened beside DLL.\n");
        return;
    }
    g_primaryLogErr = static_cast<int>(err);
    char tempDir[MAX_PATH]{};
    const DWORD tempLen = GetTempPathA(MAX_PATH, tempDir);
    if (tempLen > 0 && tempLen < MAX_PATH) {
        std::string fallbackPath = std::string(tempDir) + "uncharted_coop.log";
        errno_t fbErr = fopen_s(&g_logFile, fallbackPath.c_str(), "w");
        if (fbErr == 0 && g_logFile) {
            g_usedTempLogFallback = true;
            std::snprintf(g_activeLogPath, sizeof(g_activeLogPath), "%s", fallbackPath.c_str());
            OutputDebugStringA("[coop] Log opened in %TEMP% fallback.\n");
            return;
        }
    }
    g_logFile = nullptr;
    std::snprintf(g_activeLogPath, sizeof(g_activeLogPath), "(none)");
    OutputDebugStringA("[coop] ERROR: failed to open uncharted_coop.log beside DLL or in %TEMP%.\n");
}

static std::string TrimCopy(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

static bool LoadLanConfigBesideDll(HMODULE hMod, u1::net::LanConfig& cfg) {
    const std::string cfgPath = GetDllDirectory(hMod) + "coop_lan.ini";
    FILE* f = nullptr;
    if (fopen_s(&f, cfgPath.c_str(), "r") != 0 || !f) return false;
    char lineBuf[256]{};
    while (std::fgets(lineBuf, sizeof(lineBuf), f)) {
        std::string line = TrimCopy(lineBuf);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = TrimCopy(line.substr(0, eq));
        std::string val = TrimCopy(line.substr(eq + 1));
        for (char& c : key) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        if (key == "mode") {
            std::string lv = val;
            for (char& c : lv) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
            if (lv == "host") cfg.mode = u1::net::NetworkMode::Host;
            else if (lv == "guest") cfg.mode = u1::net::NetworkMode::Guest;
            else if (lv == "local") cfg.mode = u1::net::NetworkMode::Local;
            else cfg.mode = u1::net::NetworkMode::Auto;
        } else if (key == "peer_ip" || key == "host_ip" || key == "ip") {
            cfg.peerIp = val;
        } else if (key == "port") {
            const int p = std::atoi(val.c_str());
            if (p >= 1024 && p <= 65535) cfg.port = static_cast<uint16_t>(p);
        } else if (key == "peer_port") {
            const int p = std::atoi(val.c_str());
            if (p >= 1024 && p <= 65535) cfg.peerPort = static_cast<uint16_t>(p);
        }
    }
    std::fclose(f);
    return true;
}

static std::atomic<const char*> g_lastCrashStage{"startup"};
static std::atomic<uintptr_t> g_lastCrashArg{0};

namespace u1::hooks {
void SetCrashStage(const char* stage, uintptr_t arg) {
    g_lastCrashStage.store(stage ? stage : "unknown", std::memory_order_relaxed);
    g_lastCrashArg.store(arg, std::memory_order_relaxed);
}
const char* GetCrashStage() {
    return g_lastCrashStage.load(std::memory_order_relaxed);
}
uintptr_t GetCrashArg() {
    return g_lastCrashArg.load(std::memory_order_relaxed);
}
void Log(const char* fmt, ...) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    if (!g_logFile) {
        char dbgBuf[512]{};
        va_list args;
        va_start(args, fmt);
        std::vsnprintf(dbgBuf, sizeof(dbgBuf) - 2, fmt, args);
        va_end(args);
        const size_t n = std::strlen(dbgBuf);
        dbgBuf[n] = '\n';
        dbgBuf[n + 1] = 0;
        OutputDebugStringA(dbgBuf);
        return;
    }
    va_list args;
    va_start(args, fmt);
    std::vfprintf(g_logFile, fmt, args);
    va_end(args);
    std::fputc('\n', g_logFile);
    std::fflush(g_logFile);
}
} // namespace u1::hooks

// Automatically finds u1_eboot.elf runtime GuestImageBase by matching the
// verified AnimControl vtable at RVA 0x00974A00 (slots +0x00..+0x20).
static uintptr_t AutoDetectGuestBase() {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    MEMORY_BASIC_INFORMATION mbi{};
    while (addr < maxAddr && VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        const uintptr_t regionStart = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t regionEnd = regionStart + mbi.RegionSize;
        const bool readable = (mbi.State == MEM_COMMIT) &&
                              ((mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                               PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0) &&
                              ((mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0);

        if (readable && mbi.RegionSize >= 0x1000) {
            for (uintptr_t page = regionStart; page + 0xA28 <= regionEnd; page += 0x1000) {
                const uintptr_t vtbl = page + 0xA00;
                if (vtbl <= 0x00974A00ULL) continue;
                const uintptr_t base = vtbl - 0x00974A00ULL;
                const auto* slots = reinterpret_cast<const uint64_t*>(vtbl);
                if (slots[0] == base + 0x00652A60ULL &&
                    slots[1] == base + 0x00652AF0ULL &&
                    slots[2] == base + 0x006530F0ULL &&
                    slots[3] == base + 0x006531A0ULL &&
                    slots[4] == base + 0x00653250ULL) {
                    return base;
                }
            }
        }
        if (regionEnd <= addr) break;
        addr = regionEnd;
    }
    return 0;
}

static bool IsCurrentProcessForeground() {
    HWND fg = GetForegroundWindow();
    if (!fg) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    return pid == GetCurrentProcessId();
}

static std::atomic<bool> g_crashLoggerArmed{false};

static bool SafeCopyCrashBytes(uintptr_t addr, void* out, size_t len) {
    if (addr < 0x10000ULL || addr >= 0x00007FFFFFFFFFFFULL) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (addr + len > end) return false;
    std::memcpy(out, reinterpret_cast<const void*>(addr), len);
    return true;
}

static void LogCrashRecord(const char* tag, EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord) return;
    const auto* rec = ep->ExceptionRecord;
    const DWORD code = rec->ExceptionCode;
    const uintptr_t rip = reinterpret_cast<uintptr_t>(rec->ExceptionAddress);
    const uintptr_t base = u1::offsets::g_guestBase;
    const uintptr_t rva = (rip >= base && rip < base + 0x04000000ULL) ? (rip - base) : 0;
    const uintptr_t faultAddr = (rec->NumberParameters >= 2) ? static_cast<uintptr_t>(rec->ExceptionInformation[1]) : 0;
    const unsigned long long op = (rec->NumberParameters >= 1) ? static_cast<unsigned long long>(rec->ExceptionInformation[0]) : 0;
    HMODULE mod = nullptr;
    char modName[MAX_PATH]{};
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(rip), &mod) && mod) {
        GetModuleFileNameA(mod, modName, MAX_PATH);
    }
    u1::hooks::Log("[coop] %s: code=0x%08lX tid=%lu stage=%s arg=0x%llX rip=0x%llX (guestRva=0x%llX mod=%s) op=%llu fault=0x%llX",
                   tag, code, GetCurrentThreadId(),
                   u1::hooks::GetCrashStage(),
                   static_cast<unsigned long long>(u1::hooks::GetCrashArg()),
                   static_cast<unsigned long long>(rip),
                   static_cast<unsigned long long>(rva),
                   modName[0] ? modName : "guest/unknown",
                   op,
                   static_cast<unsigned long long>(faultAddr));
    if (ep->ContextRecord) {
        const auto* ctx = ep->ContextRecord;
        u1::hooks::Log("[coop]   REG: rax=%llX rbx=%llX rcx=%llX rdx=%llX rsi=%llX rdi=%llX rbp=%llX rsp=%llX",
                       static_cast<unsigned long long>(ctx->Rax), static_cast<unsigned long long>(ctx->Rbx),
                       static_cast<unsigned long long>(ctx->Rcx), static_cast<unsigned long long>(ctx->Rdx),
                       static_cast<unsigned long long>(ctx->Rsi), static_cast<unsigned long long>(ctx->Rdi),
                       static_cast<unsigned long long>(ctx->Rbp), static_cast<unsigned long long>(ctx->Rsp));
        u1::hooks::Log("[coop]   R8..15: %llX %llX %llX %llX %llX %llX %llX %llX",
                       static_cast<unsigned long long>(ctx->R8), static_cast<unsigned long long>(ctx->R9),
                       static_cast<unsigned long long>(ctx->R10), static_cast<unsigned long long>(ctx->R11),
                       static_cast<unsigned long long>(ctx->R12), static_cast<unsigned long long>(ctx->R13),
                       static_cast<unsigned long long>(ctx->R14), static_cast<unsigned long long>(ctx->R15));
        uint8_t codeBytes[24]{};
        if (rip > 8 && SafeCopyCrashBytes(rip - 8, codeBytes, sizeof(codeBytes))) {
            char hex[128]{};
            int pos = 0;
            for (int i = 0; i < 24 && pos < 115; ++i) {
                pos += std::snprintf(hex + pos, sizeof(hex) - static_cast<size_t>(pos), "%s%02X ", i == 8 ? "[" : "", codeBytes[i]);
                if (i == 8 && pos < 115) {
                    hex[pos - 1] = ']';
                    hex[pos++] = ' ';
                    hex[pos] = '\0';
                }
            }
            u1::hooks::Log("[coop]   CODE[rip-8..+15]: %s", hex);
        }
        uint64_t stackWords[64]{};
        if (SafeCopyCrashBytes(static_cast<uintptr_t>(ctx->Rsp), stackWords, sizeof(stackWords))) {
            char bt[256]{};
            int pos = 0;
            int found = 0;
            for (int i = 0; i < 64 && found < 8 && pos < 230; ++i) {
                const uintptr_t w = static_cast<uintptr_t>(stackWords[i]);
                if (w >= base && w < base + 0x00A00000ULL) {
                    pos += std::snprintf(bt + pos, sizeof(bt) - static_cast<size_t>(pos), "0x%llX ",
                                         static_cast<unsigned long long>(w - base));
                    ++found;
                }
            }
            if (found > 0) {
                u1::hooks::Log("[coop]   STACK-RVAs: %s", bt);
            }
        }
    }
}

static LONG WINAPI CoopVehCrashFilter(EXCEPTION_POINTERS* ep) {
    if (!g_crashLoggerArmed.load(std::memory_order_acquire) || !ep || !ep->ExceptionRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const auto* rec = ep->ExceptionRecord;
    const DWORD code = rec->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION ||
        code == EXCEPTION_ILLEGAL_INSTRUCTION ||
        code == EXCEPTION_STACK_OVERFLOW ||
        code == EXCEPTION_ARRAY_BOUNDS_EXCEEDED ||
        code == 0xC0000409UL || // STATUS_STACK_BUFFER_OVERRUN / __fastfail / abort
        code == 0x40000015UL || // STATUS_FATAL_APP_EXIT
        code == 0xC0000374UL) { // STATUS_HEAP_CORRUPTION
        // Filter out bb-probe.exe soft write-watch / demand-page faults (0x10..0x1Fxxxxxxxx)
        // on committed RO guest memory or ucrtbase memcpy so real crash slots stay clean.
        if (code == EXCEPTION_ACCESS_VIOLATION && rec->NumberParameters >= 2) {
            const unsigned long long op = static_cast<unsigned long long>(rec->ExceptionInformation[0]);
            const uintptr_t faultAddr = static_cast<uintptr_t>(rec->ExceptionInformation[1]);
            if (op == 1 && faultAddr >= 0x1000000000ULL && faultAddr < 0x2000000000ULL) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(faultAddr), &mbi, sizeof(mbi)) == sizeof(mbi) &&
                    mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READONLY | PAGE_EXECUTE_READ)) != 0) {
                    return EXCEPTION_CONTINUE_SEARCH;
                }
                HMODULE mod = nullptr;
                char modName[MAX_PATH]{};
                if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                       reinterpret_cast<LPCSTR>(rec->ExceptionAddress), &mod) && mod) {
                    GetModuleFileNameA(mod, modName, MAX_PATH);
                    if (std::strstr(modName, "ucrtbase.dll") != nullptr || std::strstr(modName, "UCRTBASE.DLL") != nullptr) {
                        return EXCEPTION_CONTINUE_SEARCH;
                    }
                }
            }
        }
        // Guard verified u1_eboot.elf crashes at RVA 0x1C90D and 0x1C916 inside the DAT_CHARACTER_LIST loop:
        //   0x1C908: 48 85 FF       test rdi, rdi
        //   0x1C90B: 74 33          je  0x1C940
        //   0x1C90D: 48 8B 47 08    mov rax, [rdi+0x08]  <-- fault when rdi is a non-pointer (e.g. packed floats 0x3F7F...)
        //   0x1C911: 48 85 C0       test rax, rax
        //   0x1C914: 74 2A          je  0x1C940
        //   0x1C916: 48 8B 48 50    mov rcx, [rax+0x50]  <-- fault when rax is a non-pointer (e.g. 0x31C)
        // Redirect to 0x1C940 with rax=0 (exact same state as the je 0x1C940 branch).
        if (code == EXCEPTION_ACCESS_VIOLATION && rec->NumberParameters >= 2 && ep->ContextRecord) {
            const unsigned long long op = static_cast<unsigned long long>(rec->ExceptionInformation[0]);
            const uintptr_t rip = reinterpret_cast<uintptr_t>(rec->ExceptionAddress);
            const uintptr_t base = u1::offsets::g_guestBase;
            const uintptr_t rva = (rip >= base && rip < base + 0x04000000ULL) ? (rip - base) : 0;
            auto* ctx = ep->ContextRecord;
            const bool badRdi = (ctx->Rdi < 0x10000ULL || ctx->Rdi >= 0x00007FFFFFFFFFFFULL);
            const bool badRax = (ctx->Rax < 0x10000ULL || ctx->Rax >= 0x00007FFFFFFFFFFFULL);
            if (op == 0 && rva == 0x1C90DULL && badRdi) {
                uint8_t sig[6]{};
                static const uint8_t kExpected0D[6] = { 0x74, 0x33, 0x48, 0x8B, 0x47, 0x08 };
                if (SafeCopyCrashBytes(rip - 2, sig, sizeof(sig)) &&
                    std::memcmp(sig, kExpected0D, sizeof(sig)) == 0) {
                    static std::atomic<int> guardLogs0D{0};
                    if (guardLogs0D.fetch_add(1, std::memory_order_relaxed) < 4) {
                        u1::hooks::Log("[coop] GUARD-1C90D: skipped invalid rdi=0x%llX (rbx=%llu r9=%llu rsi=0x%llX rax=0x%llX)",
                                       static_cast<unsigned long long>(ctx->Rdi),
                                       static_cast<unsigned long long>(ctx->Rbx),
                                       static_cast<unsigned long long>(ctx->R9),
                                       static_cast<unsigned long long>(ctx->Rsi),
                                       static_cast<unsigned long long>(ctx->Rax));
                    }
                    ctx->Rax = 0;
                    ctx->Rip = base + 0x1C940ULL;
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
            if (op == 0 && rva == 0x1C916ULL && badRax) {
                uint8_t sig[6]{};
                static const uint8_t kExpected[6] = { 0x74, 0x2A, 0x48, 0x8B, 0x48, 0x50 };
                if (SafeCopyCrashBytes(rip - 2, sig, sizeof(sig)) &&
                    std::memcmp(sig, kExpected, sizeof(sig)) == 0) {
                    static std::atomic<int> guardLogs{0};
                    if (guardLogs.fetch_add(1, std::memory_order_relaxed) < 4) {
                        uint64_t rdiQ[6]{};
                        SafeCopyCrashBytes(static_cast<uintptr_t>(ctx->Rdi), rdiQ, sizeof(rdiQ));
                        u1::hooks::Log("[coop] GUARD-1C916: skipped invalid [rdi+8]=0x%llX (rdi=0x%llX rva=0x%llX rbx=%llu r9=%llu rsi=0x%llX) rdi[+0..+28]=%llX %llX %llX %llX %llX %llX",
                                       static_cast<unsigned long long>(ctx->Rax),
                                       static_cast<unsigned long long>(ctx->Rdi),
                                       static_cast<unsigned long long>(ctx->Rdi >= base ? (ctx->Rdi - base) : 0),
                                       static_cast<unsigned long long>(ctx->Rbx),
                                       static_cast<unsigned long long>(ctx->R9),
                                       static_cast<unsigned long long>(ctx->Rsi),
                                       static_cast<unsigned long long>(rdiQ[0]),
                                       static_cast<unsigned long long>(rdiQ[1]),
                                       static_cast<unsigned long long>(rdiQ[2]),
                                       static_cast<unsigned long long>(rdiQ[3]),
                                       static_cast<unsigned long long>(rdiQ[4]),
                                       static_cast<unsigned long long>(rdiQ[5]));
                    }
                    ctx->Rax = 0;
                    ctx->Rip = base + 0x1C940ULL;
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
            // Guard byte-verified u1_eboot.elf checkpoint/transition null-r14 crash at RVA 0x33EC44:
            //   0x33EC35: 74 7F                   je  0x33ECB6  (null-exit branch)
            //   0x33EC37: 48 8B 40 08             mov rax, [rax+0x08]
            //   0x33EC44: 49 8B 86 D8 00 00 00    mov rax, [r14+0xD8] <-- fault when r14 == 0
            if (op == 0 && rva == 0x33EC44ULL && ctx->R14 == 0) {
                uint8_t sigPre[6]{};
                uint8_t sigAt[7]{};
                static const uint8_t kPre[6] = { 0x74, 0x7F, 0x48, 0x8B, 0x40, 0x08 };
                static const uint8_t kAt[7]  = { 0x49, 0x8B, 0x86, 0xD8, 0x00, 0x00, 0x00 };
                if (SafeCopyCrashBytes(rip - 0x0F, sigPre, sizeof(sigPre)) &&
                    std::memcmp(sigPre, kPre, sizeof(sigPre)) == 0 &&
                    SafeCopyCrashBytes(rip, sigAt, sizeof(sigAt)) &&
                    std::memcmp(sigAt, kAt, sizeof(sigAt)) == 0) {
                    static std::atomic<int> guard33Logs{0};
                    if (guard33Logs.fetch_add(1, std::memory_order_relaxed) < 6) {
                        u1::hooks::Log("[coop] GUARD-33EC44: skipped null r14 during transition/checkpoint (rbx=0x%llX rsi=0x%llX rdi=0x%llX)",
                                       static_cast<unsigned long long>(ctx->Rbx),
                                       static_cast<unsigned long long>(ctx->Rsi),
                                       static_cast<unsigned long long>(ctx->Rdi));
                    }
                    ctx->Rax = 0;
                    ctx->Rip = base + 0x33ECB6ULL;
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
            // Guard byte-verified u1_eboot.elf null-r8 crash inside SendEventFn at RVA 0xF73BB:
            //   0xF73BB: 41 83 78 08 00    cmp dword ptr [r8+8], 0  <-- fault=0x8 when r8 == 0
            //   0xF73C0: 74 5E             je  0xF7420
            // Redirect r8 to a static zeroed buffer so cmp sets ZF=1 and takes the native je 0xF7420 exit.
            if (op == 0 && rva == 0xF73BBULL && ctx->R8 == 0) {
                uint8_t sigF7[7]{};
                static const uint8_t kF7[7] = { 0x41, 0x83, 0x78, 0x08, 0x00, 0x74, 0x5E };
                if (SafeCopyCrashBytes(rip, sigF7, sizeof(sigF7)) &&
                    std::memcmp(sigF7, kF7, sizeof(sigF7)) == 0) {
                    alignas(16) static uint8_t s_zeroR8Buf[64]{};
                    static std::atomic<int> guardF7Logs{0};
                    if (guardF7Logs.fetch_add(1, std::memory_order_relaxed) < 6) {
                        u1::hooks::Log("[coop] GUARD-F73BB: redirected null r8 to zero buffer (rdi=0x%llX rsi=0x%llX rdx=0x%llX rcx=0x%llX r10=0x%llX rbx=%llu)",
                                       static_cast<unsigned long long>(ctx->Rdi),
                                       static_cast<unsigned long long>(ctx->Rsi),
                                       static_cast<unsigned long long>(ctx->Rdx),
                                       static_cast<unsigned long long>(ctx->Rcx),
                                       static_cast<unsigned long long>(ctx->R10),
                                       static_cast<unsigned long long>(ctx->Rbx));
                    }
                    ctx->R8 = reinterpret_cast<DWORD64>(s_zeroR8Buf);
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
        }
        static std::atomic<int> crashLogs{0};
        if (crashLogs.fetch_add(1, std::memory_order_relaxed) < 8) {
            LogCrashRecord("CRASH-VEH", ep);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI CoopUnhandledCrashFilter(EXCEPTION_POINTERS* ep) {
    LogCrashRecord("CRASH-UNHANDLED", ep);
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI CoopWorkerThread(LPVOID param) {
    auto* selfMod = static_cast<HMODULE>(param);
    OutputDebugStringA("[coop] CoopWorkerThread started.\n");
    OpenLogBesideDll(selfMod);
    SetUnhandledExceptionFilter(CoopUnhandledCrashFilter);
    // Priority 1 runs before bb-probe.exe's handler so fatal guest faults are captured;
    // soft write-watch faults on committed RO guest memory are filtered out above.
    AddVectoredExceptionHandler(1, CoopVehCrashFilter);
    {
        char exePath[MAX_PATH]{};
        char dllPath[MAX_PATH]{};
        GetModuleFileNameA(nullptr, exePath, MAX_PATH);
        GetModuleFileNameA(selfMod, dllPath, MAX_PATH);
        u1::hooks::Log("[coop] Attached pid=%lu exe=\"%s\" dll=\"%s\" log=\"%s\"%s (primaryErr=%d)",
                       static_cast<unsigned long>(GetCurrentProcessId()),
                       exePath,
                       dllPath,
                       g_activeLogPath,
                       g_usedTempLogFallback ? " [TEMP FALLBACK]" : "",
                       g_primaryLogErr);
    }
    u1::hooks::Log("[coop] Worker started (single-DLL auto-role mode). Fallback g_guestBase = 0x%llX",
                   static_cast<unsigned long long>(u1::offsets::g_guestBase));

    uintptr_t detected = AutoDetectGuestBase();
    if (detected != 0) {
        u1::offsets::g_guestBase = detected;
        u1::hooks::Log("[coop] Auto-detected u1_eboot.elf GuestBase = 0x%llX",
                       static_cast<unsigned long long>(detected));
    } else {
        u1::hooks::Log("[coop] AnimControl vtable signature not found; using fallback 0x%llX",
                       static_cast<unsigned long long>(u1::offsets::g_guestBase));
    }

    {
        uint64_t q[4]{};
        if (SafeCopyCrashBytes(u1::offsets::g_guestBase + 0x11A9368ULL, q, sizeof(q))) {
            u1::hooks::Log("[coop] Startup[+0x11A9368]: %llX %llX %llX %llX",
                           static_cast<unsigned long long>(q[0]),
                           static_cast<unsigned long long>(q[1]),
                           static_cast<unsigned long long>(q[2]),
                           static_cast<unsigned long long>(q[3]));
        }
    }

    u1::net::LanConfig lanCfg{};
    const bool hasLanIni = LoadLanConfigBesideDll(static_cast<HMODULE>(param), lanCfg);
    int runtimeRole = 0;
    uint16_t listenPort = lanCfg.port;
    uint16_t peerPort = static_cast<uint16_t>(lanCfg.port + 1);
    bool dedicatedInput = false;
    std::string peerDesc;
    const bool udpOk = u1::hooks::g_udp.InitWithConfig(
        lanCfg, runtimeRole, listenPort, peerPort, dedicatedInput, peerDesc);
    u1::hooks::SetRuntimeRole(runtimeRole, dedicatedInput);
    const char* modeName = (lanCfg.mode == u1::net::NetworkMode::Host) ? "host"
                         : (lanCfg.mode == u1::net::NetworkMode::Guest) ? "guest"
                         : (lanCfg.mode == u1::net::NetworkMode::Local) ? "local"
                         : "auto";
    u1::hooks::Log("[coop] Net init (ini=%d mode=%s bcastIfs=%d localIfs=%d): role=%s listen=%u peer=%s dedicatedP2Input=%d udpOk=%d",
                   hasLanIni ? 1 : 0,
                   modeName,
                   u1::hooks::g_udp.GetBroadcastTargetCount(),
                   u1::hooks::g_udp.GetLocalInterfaceCount(),
                   runtimeRole == 1 ? "GUEST / Elena" : "HOST / Nate",
                   static_cast<unsigned>(listenPort),
                   peerDesc.c_str(),
                   dedicatedInput ? 1 : 0,
                   udpOk ? 1 : 0);

    const bool hooksOk = u1::hooks::InstallAllHooks();
    g_crashLoggerArmed.store(true, std::memory_order_release);
    u1::hooks::Log("[coop] Hooks installed=%d", hooksOk ? 1 : 0);

    while (true) {
        if (IsCurrentProcessForeground()) {
            if (GetAsyncKeyState(VK_F6) & 1) {
                if (u1::hooks::IsGuestRole()) {
                    u1::hooks::ToggleP2DedicatedInput();
                }
            }
            if (GetAsyncKeyState(VK_F7) & 1) {
                u1::hooks::Log("[coop] F7 pressed -> dumping Pad0/Pad1 buffers");
                u1::hooks::RequestPadDump();
            }
            if (GetAsyncKeyState(VK_F8) & 1) {
                uintptr_t p1 = u1::GetLocalOldPlayer();
                uintptr_t p1Core = u1::GetPlayerCharCore(p1);
                u1::hooks::Log("[coop] F8 pressed -> queuing spawn on game thread (OldPlayer=0x%llX, CharCore=0x%llX)",
                               static_cast<unsigned long long>(p1),
                               static_cast<unsigned long long>(p1Core));
                u1::hooks::RequestPartnerSpawn();
            }
            if (GetAsyncKeyState(VK_F9) & 1) {
                u1::hooks::ToggleMirrorTest();
            }
            if (GetAsyncKeyState(VK_F10) & 1) {
                u1::hooks::ToggleWorldLocMirror();
            }
            if (GetAsyncKeyState(VK_F11) & 1) {
                u1::hooks::ToggleP2AiFreeze();
            }
        }
        u1::hooks::TickCoopNetwork();
        Sleep(4);
    }
    return 0;
}

static void LogProcessExit() {
    u1::hooks::Log("[coop] Process exiting (atexit): lastStage=%s arg=0x%llX",
                   u1::hooks::GetCrashStage(),
                   static_cast<unsigned long long>(u1::hooks::GetCrashArg()));
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        OutputDebugStringA("[coop] DLL_PROCESS_ATTACH\n");
        std::atexit(LogProcessExit);
        CreateThread(nullptr, 0, CoopWorkerThread, hModule, 0, nullptr);
    } else if (reason == DLL_PROCESS_DETACH) {
        u1::hooks::Log("[coop] DLL_PROCESS_DETACH: lpReserved=0x%llX lastStage=%s arg=0x%llX p2Active=%d hidden=%d paused=%d",
                       static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(lpReserved)),
                       u1::hooks::GetCrashStage(),
                       static_cast<unsigned long long>(u1::hooks::GetCrashArg()),
                       u1::coop::g_p2Puppet.IsActive() ? 1 : 0,
                       u1::coop::g_p2Puppet.IsHidden() ? 1 : 0,
                       u1::hooks::IsTransitionPaused() ? 1 : 0);
        u1::hooks::RemoveAllHooks();
        u1::hooks::g_udp.Shutdown();
        if (g_logFile) {
            std::fclose(g_logFile);
            g_logFile = nullptr;
        }
    }
    return TRUE;
}
