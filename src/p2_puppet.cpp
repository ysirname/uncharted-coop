#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cctype>
#include <cmath>
#include <cstring>
#include <string>
#include <vector>
#include "p2_puppet.hpp"
#include "hooks.hpp"

namespace u1 {

bool IsReadableGuestMem(uintptr_t addr, size_t size) {
    if (addr < 0x10000ULL || addr >= 0x00007FFFFFFFFFFFULL || size == 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    const DWORD readableMask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                               PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if ((mbi.Protect & readableMask) == 0) return false;
    const uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return addr + size <= regionEnd;
}

} // namespace u1

namespace u1::coop {

P2PuppetManager g_p2Puppet;

using RawHandle128    = unsigned __int128;
using SpawnNpcFn      = RawHandle128 (U1_SYSV_ABI *)(const SpawnTransform*, const char*);
using PreloadAssetFn  = void (U1_SYSV_ABI *)(void*, const char*, int, int);
using UpdateSpatialFn = void (U1_SYSV_ABI *)(uintptr_t charCore, uintptr_t locPtr);
using AnimFindClipFn  = void* (U1_SYSV_ABI *)(uintptr_t animActor, uint32_t crc);
using AnimPlayClipFn  = void (U1_SYSV_ABI *)(uintptr_t channel, void* clip, uintptr_t ctrl, uint64_t a4, uint64_t a5, uint64_t a6, float weight, float blendTime);
// Real SysV ABI observed live: rdi=channel, rsi=int, rdx=int, rcx=node, xmm0=weight (never pass float as 1st param!)
using AnimSetWeightFn = void (U1_SYSV_ABI *)(uintptr_t channel, int a2, int a3, uintptr_t node, float weight);

template <typename T>
static bool SafeRead(uintptr_t addr, T& out) {
    if (addr < 0x10000ULL) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    const DWORD readableMask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                               PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if ((mbi.Protect & readableMask) == 0) return false;
    const uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (addr + sizeof(T) > regionEnd) return false;
    std::memcpy(&out, reinterpret_cast<const void*>(addr), sizeof(T));
    return true;
}

static bool IsWritableGuestPtr(uintptr_t addr, size_t size) {
    if (addr < 0x10000ULL || addr >= 0x00007FFFFFFFFFFFULL) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    const DWORD writableMask = PAGE_READWRITE | PAGE_WRITECOPY |
                               PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if ((mbi.Protect & writableMask) == 0) return false;
    const uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return addr + size <= regionEnd;
}

static void DumpCharacterList(const char* tag) {
    const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
    int32_t count = -1;
    if (!SafeRead(listBase, count)) {
        hooks::Log("[coop] CharList(%s): unreadable at 0x%llX", tag, static_cast<unsigned long long>(listBase));
        return;
    }
    hooks::Log("[coop] CharList(%s): count=%d", tag, count);
    const int limit = (count > 0 && count <= 32) ? count : (count > 32 ? 32 : 0);
    for (int i = 0; i < limit; ++i) {
        const uintptr_t entryAddr = listBase + 0x78 + static_cast<uintptr_t>(i) * sizeof(CharacterSlotEntry);
        CharacterSlotEntry entry{};
        if (!SafeRead(entryAddr, entry)) break;
        const uintptr_t ptr = reinterpret_cast<uintptr_t>(entry.coreOrSlot);
        uintptr_t q0 = 0;
        SafeRead(ptr, q0);
        uintptr_t rva = (q0 >= offsets::g_guestBase && q0 < offsets::g_guestBase + 0x04000000ULL)
                            ? (q0 - offsets::g_guestBase)
                            : 0;
        hooks::Log("[coop]   [%d] ptr=0x%llX id=0x%X *ptr=0x%llX (rva=0x%llX)",
                   i,
                   static_cast<unsigned long long>(ptr),
                   entry.handleId,
                   static_cast<unsigned long long>(q0),
                   static_cast<unsigned long long>(rva));
    }
}

static bool TryResolveSpawnResult(uintptr_t rawLow, uint32_t rawHigh, EntityHandle& outHandle, uintptr_t& outProc) {
    if (!rawLow) return false;

    uintptr_t q0 = 0;
    if (!SafeRead(rawLow, q0)) {
        hooks::Log("[coop]   inspect slot=0x%llX -> unreadable", static_cast<unsigned long long>(rawLow));
        return false;
    }

    uintptr_t q0_vt = 0;
    SafeRead(q0, q0_vt);
    const uintptr_t vtRawRva = (q0 >= offsets::g_guestBase && q0 < offsets::g_guestBase + 0x04000000ULL)
                                   ? (q0 - offsets::g_guestBase)
                                   : 0;
    const uintptr_t vtDerefRva = (q0_vt >= offsets::g_guestBase && q0_vt < offsets::g_guestBase + 0x04000000ULL)
                                     ? (q0_vt - offsets::g_guestBase)
                                     : 0;

    uint32_t rawId = 0;
    uintptr_t rawSlotBack = 0;
    SafeRead(rawLow + offsets::ProcessNpcOff::HANDLE_ID, rawId);
    SafeRead(rawLow + offsets::ProcessNpcOff::HANDLE_SLOT, rawSlotBack);

    uint32_t derefId = 0;
    uintptr_t derefSlotBack = 0;
    if (q0) {
        SafeRead(q0 + offsets::ProcessNpcOff::HANDLE_ID, derefId);
        SafeRead(q0 + offsets::ProcessNpcOff::HANDLE_SLOT, derefSlotBack);
    }

    hooks::Log("[coop]   inspect RAX=0x%llX RDX=0x%X | *RAX=0x%llX (vtRva=0x%llX, **RAX vtRva=0x%llX) | raw(+38=0x%llX,+64=0x%X) deref(+38=0x%llX,+64=0x%X)",
               static_cast<unsigned long long>(rawLow),
               rawHigh,
               static_cast<unsigned long long>(q0),
               static_cast<unsigned long long>(vtRawRva),
               static_cast<unsigned long long>(vtDerefRva),
               static_cast<unsigned long long>(rawSlotBack),
               rawId,
               static_cast<unsigned long long>(derefSlotBack),
               derefId);

    // Case 1: RAX is HandleSlot* (*RAX is ProcessNpc* with vtable 0x00960880)
    if (vtDerefRva == 0x00960880ULL && derefSlotBack == rawLow && derefId != 0) {
        outHandle.slot = reinterpret_cast<void*>(rawLow);
        outHandle.id = rawHigh != 0 ? rawHigh : derefId;
        outProc = q0;
        return true;
    }

    // Case 2: RAX is ProcessNpc* directly (vtable 0x00960880)
    if (vtRawRva == 0x00960880ULL && rawSlotBack != 0 && rawId != 0) {
        uintptr_t slotTarget = 0;
        if (SafeRead(rawSlotBack, slotTarget) && slotTarget == rawLow) {
            outHandle.slot = reinterpret_cast<void*>(rawSlotBack);
            outHandle.id = rawId;
            outProc = rawLow;
            return true;
        }
    }

    return false;
}

static void ScanGuestStringsForSkinHints() {
    static bool s_scanned = false;
    if (s_scanned) return;
    s_scanned = true;
    const uintptr_t start = offsets::g_guestBase + 0x00780000ULL;
    const uintptr_t end   = offsets::g_guestBase + 0x00960000ULL;
    int hits = 0;
    for (uintptr_t addr = start; addr < end && hits < 48; addr += 0x1000ULL) {
        if (!IsReadableGuestMem(addr, 0x1000)) continue;
        const char* page = reinterpret_cast<const char*>(addr);
        size_t i = 0;
        while (i < 0x1000 && hits < 48) {
            while (i < 0x1000 && (page[i] < 0x20 || page[i] > 0x7E)) ++i;
            size_t s = i;
            while (i < 0x1000 && page[i] >= 0x20 && page[i] <= 0x7E) ++i;
            size_t len = i - s;
            if (len >= 4 && len <= 36 && i < 0x1000 && page[i] == '\0') {
                std::string tok(page + s, len);
                std::string low = tok;
                for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                const bool match =
                    (low.find("elena") != std::string::npos) ||
                    (low.find("drake") != std::string::npos) ||
                    (low.find("hero") != std::string::npos) ||
                    (low.find("skin") != std::string::npos);
                if (match && low.find('%') == std::string::npos && low.find(' ') == std::string::npos) {
                    ++hits;
                    hooks::Log("[coop] RodataHint[0x%llX]: \"%s\" crc=0x%08X",
                               static_cast<unsigned long long>((addr + s) - offsets::g_guestBase),
                               tok.c_str(), NdCrc32(tok.c_str()));
                }
            }
        }
    }
    hooks::Log("[coop] RodataHint scan complete (%d hits)", hits);
}

static void ReadHeroSkinTable(std::vector<std::string>& outSkins, bool logEntries = true) {
    outSkins.clear();
    auto readGuestCStr = [](uintptr_t addr, char* buf, size_t maxLen) -> bool {
        if (!buf || maxLen == 0) return false;
        buf[0] = '\0';
        if (addr < 0x10000ULL || addr >= 0x00007FFFFFFFFFFFULL) return false;
        if (!IsReadableGuestMem(addr, 1)) return false;
        size_t i = 0;
        for (; i + 1 < maxLen; ++i) {
            if (!IsReadableGuestMem(addr + i, 1)) break;
            const char ch = *reinterpret_cast<const char*>(addr + i);
            if (ch == '\0') break;
            if (static_cast<unsigned char>(ch) < 0x20 || static_cast<unsigned char>(ch) > 0x7E) {
                buf[0] = '\0';
                return false;
            }
            buf[i] = ch;
        }
        buf[i] = '\0';
        return i > 0;
    };

    const uintptr_t defAddr = offsets::g_guestBase + offsets::DAT_HERO_SKIN_DEFAULT;
    char defBuf[96]{};
    if (readGuestCStr(defAddr, defBuf, sizeof(defBuf))) {
        if (logEntries) {
            hooks::Log("[coop] HeroSkinTable[default @ 0x%X]: \"%s\" crc=0x%08X",
                       static_cast<unsigned>(offsets::DAT_HERO_SKIN_DEFAULT),
                       defBuf, NdCrc32(defBuf));
        }
        outSkins.emplace_back(defBuf);
    } else if (logEntries) {
        hooks::Log("[coop] HeroSkinTable[default @ 0x%X]: unreadable",
                   static_cast<unsigned>(offsets::DAT_HERO_SKIN_DEFAULT));
    }

    const uintptr_t tblAddr = offsets::g_guestBase + offsets::DAT_HERO_SKIN_TABLE;
    if (!IsReadableGuestMem(tblAddr, 14 * sizeof(uintptr_t))) {
        if (logEntries) {
            hooks::Log("[coop] HeroSkinTable[0x%X]: table unreadable",
                       static_cast<unsigned>(offsets::DAT_HERO_SKIN_TABLE));
        }
        return;
    }
    for (uint32_t i = 0; i < 14; ++i) {
        uintptr_t ptr = 0;
        if (!SafeRead(tblAddr + static_cast<uintptr_t>(i) * sizeof(uintptr_t), ptr)) continue;
        char buf[96]{};
        if (readGuestCStr(ptr, buf, sizeof(buf))) {
            const uint32_t crc = NdCrc32(buf);
            if (logEntries) {
                hooks::Log("[coop] HeroSkinTable[%u]: ptr=0x%llX \"%s\" crc=0x%08X",
                           i + 1, static_cast<unsigned long long>(ptr), buf, crc);
            }
            outSkins.emplace_back(buf);
        } else if (logEntries) {
            hooks::Log("[coop] HeroSkinTable[%u]: ptr=0x%llX (unreadable/non-ascii)",
                       i + 1, static_cast<unsigned long long>(ptr));
        }
    }
}

void P2PuppetManager::DumpHeroSkinDiagnostics() {
    static bool s_dumped = false;
    if (s_dumped) return;
    uintptr_t localPlayer = GetLocalOldPlayer();
    uintptr_t p1Core = GetPlayerCharCore(localPlayer);
    if (!localPlayer || !p1Core) return;
    s_dumped = true;

    uint32_t dwords[12]{};
    for (int i = 0; i < 12; ++i) {
        SafeRead(localPlayer + 0x120 + static_cast<uintptr_t>(i) * 4, dwords[i]);
    }
    uintptr_t p1Draw = 0;
    SafeRead(p1Core + offsets::CharCoreOff::DRAW_CONTROL, p1Draw);
    uintptr_t p1Skel = GetSkeletonFromCore(p1Core);
    hooks::Log("[coop] HeroSkinDiag: OldPlayer=0x%llX +0x134(m_heroSkinIndex)=%u (0x%X) core=0x%llX draw=0x%llX skel=0x%llX",
               static_cast<unsigned long long>(localPlayer),
               dwords[5], dwords[5],
               static_cast<unsigned long long>(p1Core),
               static_cast<unsigned long long>(p1Draw),
               static_cast<unsigned long long>(p1Skel));
    hooks::Log("[coop] HeroSkinDiag[+0x120..+0x14C]: %X %X %X %X %X [%X] %X %X %X %X %X %X",
               dwords[0], dwords[1], dwords[2], dwords[3], dwords[4], dwords[5],
               dwords[6], dwords[7], dwords[8], dwords[9], dwords[10], dwords[11]);

    const uintptr_t archReg = offsets::g_guestBase + offsets::DAT_NPC_ARCHETYPES;
    uint64_t regWords[4]{};
    if (IsReadableGuestMem(archReg, sizeof(regWords))) {
        std::memcpy(regWords, reinterpret_cast<const void*>(archReg), sizeof(regWords));
        hooks::Log("[coop] NpcArchReg[0x%X]: %llX %llX %llX %llX",
                   static_cast<unsigned>(offsets::DAT_NPC_ARCHETYPES),
                   static_cast<unsigned long long>(regWords[0]),
                   static_cast<unsigned long long>(regWords[1]),
                   static_cast<unsigned long long>(regWords[2]),
                   static_cast<unsigned long long>(regWords[3]));
    }
    std::vector<std::string> tableSkins;
    ReadHeroSkinTable(tableSkins);
    ScanGuestStringsForSkinHints();
}

using FindArchetypeFn = void* (U1_SYSV_ABI *)(void* registry, uint32_t crc);
using IsAssetLoadedFn = bool  (U1_SYSV_ABI *)(void* pkgMgr, uint32_t crc);

const char* P2PuppetManager::DiscoverDrakeArchetype() {
    static bool s_probed = false;
    static std::string s_foundStr;
    if (s_probed) return s_foundStr.empty() ? nullptr : s_foundStr.c_str();
    s_probed = true;

    DumpHeroSkinDiagnostics();

    const uintptr_t archRegAddr = offsets::g_guestBase + offsets::DAT_NPC_ARCHETYPES;
    const uintptr_t pkgMgrAddr  = offsets::g_guestBase + offsets::DAT_ASSET_REGISTRY;
    if (!IsReadableGuestMem(archRegAddr, 16) || !IsReadableGuestMem(pkgMgrAddr, 16)) {
        hooks::Log("[coop] ArchProbe skipped: registry unreadable");
        return nullptr;
    }

    auto findArch = offsets::GuestPtr<FindArchetypeFn>(offsets::FN_FIND_ARCHETYPE);
    auto isLoaded = offsets::GuestPtr<IsAssetLoadedFn>(offsets::FN_IS_ASSET_LOADED);
    void* archReg = reinterpret_cast<void*>(archRegAddr);
    void* pkgMgr  = reinterpret_cast<void*>(pkgMgrAddr);

    std::vector<std::string> probeList;
    static const char* const kProbeNames[] = {
        "sullivan", "pirate-1", "pirate-2", "pirate-3", "pirate-4", "merc-1", "merc-2", "elena",
        "drake", "hero", "hero-default", "cuthero", "hero-fma", "hero-clean-fma",
        "nate", "nathan", "nathan-drake",
        "drake-hero", "drake-shirt", "drake-wetsuit", "drake-dirty",
        "drake-jacket", "drake-tux", "drake-1",
        "hero-drake", "hero-nate", "hero-1", "hero-elena",
        "elena-base", "elena-divesuit", "elena-clean", "elena-dirty-beatup",
        "elena-alt-clean", "elena-alt-dirty", "elena-igc",
        "elena-wetsuit", "elena-shirt", "elena-dirty",
        "player", "player-1"
    };
    for (const char* n : kProbeNames) probeList.emplace_back(n);

    std::vector<std::string> skinTableNames;
    ReadHeroSkinTable(skinTableNames, false);
    for (const auto& s : skinTableNames) {
        bool dup = false;
        for (const auto& existing : probeList) {
            if (existing == s) { dup = true; break; }
        }
        if (!dup) probeList.push_back(s);
    }

    hooks::SetCrashStage("ArchProbe");
    for (const auto& nameStr : probeList) {
        const char* name = nameStr.c_str();
        const uint32_t crc = NdCrc32(name);
        void* arch = findArch(archReg, crc);
        bool loaded = isLoaded(pkgMgr, crc);
        if (arch || loaded) {
            hooks::Log("[coop] ArchProbe HIT: \"%s\" crc=0x%08X arch=0x%llX loaded=%d",
                       name, crc, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(arch)),
                       loaded ? 1 : 0);
            if (s_foundStr.empty() && arch &&
                (std::strstr(name, "drake") || std::strstr(name, "hero") || std::strstr(name, "nate") || std::strstr(name, "nathan")) &&
                !std::strstr(name, "elena")) {
                s_foundStr = nameStr;
            }
        }
    }
    hooks::SetCrashStage("idle");
    if (!s_foundStr.empty()) {
        hooks::Log("[coop] ArchProbe selected Drake NPC archetype: \"%s\"", s_foundStr.c_str());
        return s_foundStr.c_str();
    }
    hooks::Log("[coop] ArchProbe: no Drake NPC archetype matched in DAT_009BDFB0");
    return nullptr;
}

// Safely inspects a scripted ally's AnimActor clip names to distinguish Elena (1) vs Sullivan (2) vs unknown (0).
static int IdentifyScriptedAllyKind(uintptr_t allyCore) {
    if (!allyCore) return 0;
    uintptr_t animCtrl = 0;
    uintptr_t animActor = 0;
    if (!SafeRead(allyCore + offsets::CharCoreOff::NPC_ANIM_CONTROL, animCtrl) ||
        animCtrl < 0x10000ULL || animCtrl >= 0x00007FFFFFFFFFFFULL) {
        return 0;
    }
    if (!SafeRead(animCtrl + 0x20, animActor) ||
        animActor < 0x10000ULL || animActor >= 0x00007FFFFFFFFFFFULL) {
        return 0;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(animActor), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
        return 0;
    }
    const uintptr_t regEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    const uintptr_t scanStart = (animActor + 0x80ULL + 7ULL) & ~uintptr_t(7);
    const uintptr_t scanMax = (animActor + 0x4000ULL < regEnd) ? (animActor + 0x4000ULL) : regEnd;
    char sampleBuf[128]{};
    int sampleLen = 0;
    int seen = 0;
    int detected = 0;
    for (uintptr_t p = scanStart; p + 0x18ULL <= scanMax && seen < 24; p += 8) {
        uintptr_t owner = 0;
        if (!SafeRead(p + 0x10ULL, owner) || owner != animActor) continue;
        uintptr_t namePtr = 0;
        if (!SafeRead(p, namePtr) || namePtr < 0x10000ULL || namePtr >= 0x00007FFFFFFFFFFFULL) continue;
        char cname[48]{};
        bool ok = true;
        for (int k = 0; k < 47; ++k) {
            char ch = 0;
            if (!SafeRead(namePtr + static_cast<uintptr_t>(k), ch)) { ok = false; break; }
            if (ch == '\0') break;
            if (ch < 32 || ch > 126) { ok = false; break; }
            cname[k] = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        if (!ok || !cname[0]) continue;
        ++seen;
        if (seen <= 4 && sampleLen < 100) {
            sampleLen += std::snprintf(sampleBuf + sampleLen, sizeof(sampleBuf) - static_cast<size_t>(sampleLen),
                                       "%s%s", sampleLen > 0 ? "," : "", cname);
        }
        if (std::strstr(cname, "elena")) { detected = 1; break; }
        if (std::strstr(cname, "sull")) { detected = 2; break; }
    }
    hooks::Log("[coop]   AllyKindProbe: core=0x%llX animActor=0x%llX kind=%d clips=[%s]",
               static_cast<unsigned long long>(allyCore),
               static_cast<unsigned long long>(animActor),
               detected, sampleBuf);
    return detected;
}

bool P2PuppetManager::SpawnPartner(const char* archetypeName) {
    if (IsActive()) {
        return true;
    }

    uintptr_t localPlayer = GetLocalOldPlayer();
    uintptr_t p1Core = GetPlayerCharCore(localPlayer);
    if (!p1Core) {
        hooks::Log("[coop] SpawnPartner aborted: p1Core is null");
        return false;
    }

    DumpCharacterList("before");

    // Inspect active CharList entries so we never double-spawn "elena" on levels where
    // a scripted Elena NPC is already active (e.g. Mission 1 boat, count >= 4), which
    // causes a silent engine abort right after SpawnPartner returns.
    int32_t liveCharCount = 0;
    int allyNpcCount = 0;
    int scriptedAllyKind = 0; // 0 = unknown, 1 = Elena, 2 = Sullivan
    {
        const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
        if (SafeRead(listBase, liveCharCount) && liveCharCount > 0) {
            const int lim = liveCharCount <= 32 ? liveCharCount : 32;
            for (int i = 0; i < lim; ++i) {
                CharacterSlotEntry entry{};
                if (!SafeRead(listBase + 0x78 + static_cast<uintptr_t>(i) * sizeof(CharacterSlotEntry), entry)) break;
                const uintptr_t core = reinterpret_cast<uintptr_t>(entry.coreOrSlot);
                if (!core || core == p1Core) continue;
                int32_t faction = 0;
                uintptr_t animCtrl = 0;
                uintptr_t animActor = 0;
                Vec4 npos{};
                SafeRead(core + offsets::CharCoreOff::FACTION, faction);
                SafeRead(core + offsets::CharCoreOff::NPC_ANIM_CONTROL, animCtrl);
                if (animCtrl >= 0x10000ULL && animCtrl < 0x00007FFFFFFFFFFFULL) {
                    SafeRead(animCtrl + 0x20, animActor);
                }
                SafeRead(core + offsets::CharCoreOff::POS, npos);
                hooks::Log("[coop]   CharDetail[%d]: core=0x%llX id=0x%X faction=%d animActor=0x%llX pos=(%.2f,%.2f,%.2f)",
                           i, static_cast<unsigned long long>(core), entry.handleId,
                           faction, static_cast<unsigned long long>(animActor),
                           npos.x, npos.y, npos.z);
                if (faction == 1 || faction == 6) {
                    ++allyNpcCount;
                    if (scriptedAllyKind == 0) {
                        scriptedAllyKind = IdentifyScriptedAllyKind(core);
                    }
                }
            }
        }
    }

    SpawnTransform tx{};
    const auto& p1Pos = RefAt<Vec4>(p1Core, offsets::CharCoreOff::POS);
    const auto& p1Rot = RefAt<Quat>(p1Core, offsets::CharCoreOff::ROT);
    tx.pos = { p1Pos.x + 1.5f, p1Pos.y, p1Pos.z, 1.0f };
    tx.rot = p1Rot;
    tx.scale[0] = tx.scale[1] = tx.scale[2] = 1.0f;

    auto preload = offsets::GuestPtr<PreloadAssetFn>(offsets::FN_PRELOAD_ASSET);
    auto isAssetLoaded = offsets::GuestPtr<IsAssetLoadedFn>(offsets::FN_IS_ASSET_LOADED);
    void* pkgMgr = offsets::GuestPtr<void*>(offsets::DAT_ASSET_REGISTRY);
    auto spawnNpc = offsets::GuestPtr<SpawnNpcFn>(offsets::FN_SPAWN_NPC);

    // Normalize archetype name to lowercase (engine expects e.g. "elena", "sullivan", "pirate-1")
    std::string primary(archetypeName ? archetypeName : "elena");
    std::string lower = primary;
    for (char& ch : lower) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }

    // Never pass an unverified archetype name (e.g. "drake") directly to SpawnNpc,
    // because SpawnNpc returns slot!=0, id=0 and leaks handle slots on failure.
    const char* candidates[4]{};
    int numCandidates = 0;
    auto pushUnique = [&](const char* cand) {
        for (int k = 0; k < numCandidates; ++k) {
            if (std::strcmp(candidates[k], cand) == 0) return;
        }
        if (numCandidates < 4) candidates[numCandidates++] = cand;
    };

    const uintptr_t archRegAddr = offsets::g_guestBase + offsets::DAT_NPC_ARCHETYPES;
    const bool canFindArch = IsReadableGuestMem(archRegAddr, 16);
    auto findArch = offsets::GuestPtr<FindArchetypeFn>(offsets::FN_FIND_ARCHETYPE);

    auto hasArch = [&](const char* cand) -> bool {
        if (!canFindArch) return false;
        return findArch(reinterpret_cast<void*>(archRegAddr), NdCrc32(cand)) != nullptr;
    };

    if (allyNpcCount >= 1) {
        const char* checkList[] = { "elena", "sullivan", "pirate-1", "pirate-2", "pirate-3", "pirate-4", "merc-1", "merc-2" };
        char availBuf[256]{};
        int availLen = 0;
        for (const char* cname : checkList) {
            const uint32_t ccrc = NdCrc32(cname);
            const bool aOk = hasArch(cname);
            const bool lOk = isAssetLoaded(pkgMgr, ccrc);
            if (aOk || lOk) {
                availLen += std::snprintf(availBuf + availLen, sizeof(availBuf) - static_cast<size_t>(availLen),
                                          "%s%s(a=%d,l=%d)", availLen > 0 ? " " : "", cname, aOk ? 1 : 0, lOk ? 1 : 0);
            }
        }
        hooks::Log("[coop] SpawnPartner ArchAvail (count=%d allies=%d allyKind=%d): %s",
                   liveCharCount, allyNpcCount, scriptedAllyKind, availBuf[0] ? availBuf : "none");

        const bool sullyLoaded = isAssetLoaded(pkgMgr, NdCrc32("sullivan"));
        const bool isCh1ElenaAlly = (scriptedAllyKind == 1) || (scriptedAllyKind == 0 && !sullyLoaded);
        if (isCh1ElenaAlly) {
            // Ch1 boat / Elena ally level: never spawn duplicate "elena" (makes scripted Elena vanish).
            // Prefer "sullivan" if registered; otherwise try "pirate-1" as fallback.
            if (hasArch("sullivan") || sullyLoaded) {
                hooks::Log("[coop] SpawnPartner: scripted Elena detected -> spawning \"sullivan\" so Elena never disappears");
                pushUnique("sullivan");
            } else {
                hooks::Log("[coop] SpawnPartner: scripted Elena detected (no sullivan arch) -> trying \"pirate-1\"");
                pushUnique("pirate-1");
            }
        } else {
            // Ch2 / Sullivan ally level: never spawn duplicate "sullivan"; "elena" is proven valid & safe.
            hooks::Log("[coop] SpawnPartner: scripted Sullivan detected -> spawning \"elena\" (proven valid, keeps Sullivan intact)");
            pushUnique("elena");
            if (lower != "elena" && lower != "sullivan" && hasArch(lower.c_str())) {
                pushUnique(lower.c_str());
            }
        }
    } else {
        bool primaryVerified = (lower == "elena" || lower == "sullivan" || lower == "pirate-1");
        if (!primaryVerified) {
            primaryVerified = hasArch(lower.c_str());
            if (!primaryVerified) {
                hooks::Log("[coop] SpawnPartner skipping unverified archetype \"%s\" -> falling back to \"elena\"", lower.c_str());
            }
        }
        if (primaryVerified) {
            pushUnique(lower.c_str());
        }
        pushUnique("elena");
        pushUnique("pirate-1");
    }

    EntityHandle resolvedHandle{};
    uintptr_t proc = 0;

    for (int i = 0; i < numCandidates; ++i) {
        const char* name = candidates[i];
        const bool alreadyLoaded = isAssetLoaded(pkgMgr, NdCrc32(name));
        if (!alreadyLoaded) {
            hooks::Log("[coop] SpawnPartner try[%d]: PreloadAssetGroup(%s)", i, name);
            preload(pkgMgr, name, 0, 1);
        } else {
            hooks::Log("[coop] SpawnPartner try[%d]: asset \"%s\" already loaded -> skipping PreloadAssetGroup", i, name);
        }

        hooks::Log("[coop] SpawnPartner try[%d]: SpawnNpc(%s) at (%.2f, %.2f, %.2f)",
                   i, name, tx.pos.x, tx.pos.y, tx.pos.z);
        RawHandle128 raw = spawnNpc(&tx, name);
        const uintptr_t rawLow = static_cast<uintptr_t>(raw);
        const uint32_t rawHigh = static_cast<uint32_t>(raw >> 64);
        hooks::Log("[coop] SpawnPartner try[%d]: returned slot=0x%llX, id=0x%X",
                   i, static_cast<unsigned long long>(rawLow), rawHigh);

        if (TryResolveSpawnResult(rawLow, rawHigh, resolvedHandle, proc)) {
            break;
        }
        // When SpawnNpc returns a live ProcessNpc slot with handleId=0, dump its internal
        // header & core pointer before trying fallback candidates (never loop/leak indefinitely).
        if (rawLow != 0 && rawHigh == 0) {
            uintptr_t slotTarget = 0;
            SafeRead(rawLow, slotTarget);
            uint64_t pq[4]{};
            uintptr_t pSlotBack = 0, pCore = 0;
            uint32_t pId = 0;
            if (slotTarget >= 0x10000ULL && slotTarget < 0x00007FFFFFFFFFFFULL) {
                SafeRead(slotTarget + 0x00, pq[0]);
                SafeRead(slotTarget + 0x08, pq[1]);
                SafeRead(slotTarget + 0x10, pq[2]);
                SafeRead(slotTarget + 0x18, pq[3]);
                SafeRead(slotTarget + 0x38, pSlotBack);
                SafeRead(slotTarget + offsets::ProcessNpcOff::HANDLE_ID, pId);
                SafeRead(slotTarget + offsets::ProcessNpcOff::CHARACTER_CORE, pCore);
            }
            uint64_t cq[4]{};
            if (pCore >= 0x10000ULL && pCore < 0x00007FFFFFFFFFFFULL) {
                SafeRead(pCore + 0x00, cq[0]);
                SafeRead(pCore + 0x08, cq[1]);
                SafeRead(pCore + 0x10, cq[2]);
                SafeRead(pCore + 0x18, cq[3]);
            }
            hooks::Log("[coop]   id=0 diag: proc=0x%llX q=[%llX %llX %llX %llX] +38=0x%llX +64=0x%X +F0(core)=0x%llX coreQ=[%llX %llX %llX %llX]",
                       static_cast<unsigned long long>(slotTarget),
                       static_cast<unsigned long long>(pq[0]),
                       static_cast<unsigned long long>(pq[1]),
                       static_cast<unsigned long long>(pq[2]),
                       static_cast<unsigned long long>(pq[3]),
                       static_cast<unsigned long long>(pSlotBack),
                       pId,
                       static_cast<unsigned long long>(pCore),
                       static_cast<unsigned long long>(cq[0]),
                       static_cast<unsigned long long>(cq[1]),
                       static_cast<unsigned long long>(cq[2]),
                       static_cast<unsigned long long>(cq[3]));
            // Do not leak a second ProcessNpc in the same attempt if the handle pool returned id=0.
            break;
        }
    }

    DumpCharacterList("after");

    if (!proc || !resolvedHandle.slot || resolvedHandle.id == 0) {
        hooks::Log("[coop] SpawnPartner aborted: no valid ProcessNpc handle resolved");
        return false;
    }

    p2Handle_     = resolvedHandle;
    p2ProcessNpc_ = proc;
    p2CharCore_   = RefAt<uintptr_t>(proc, offsets::ProcessNpcOff::CHARACTER_CORE);
    p2Npc_        = proc + offsets::ProcessNpcOff::EMBEDDED_NPC;
    spawnPos_[0]  = tx.pos.x;
    spawnPos_[1]  = tx.pos.y;
    spawnPos_[2]  = tx.pos.z;
    hasSpawnPos_  = true;
    hidden_       = false;
    ResetCachedClips();

    if (!p2CharCore_) {
        hooks::Log("[coop] SpawnPartner aborted: ProcessNpc CharacterCore is null (proc=0x%llX)",
                   static_cast<unsigned long long>(proc));
        Despawn();
        return false;
    }

    // Save native AI state before freezing for puppet control
    origAiState_ = RefAt<int32_t>(p2Npc_, offsets::NpcOff::AI_STATE);
    origBehMask_ = RefAt<uint32_t>(p2Npc_, offsets::NpcOff::BEHAVIOR_MASK);
    aiFrozen_ = true;

    // Set P2 faction = 6 (Ally/Companion, matching Sully) so level triggers & Sully AI
    // keep treating local OldPlayer (faction = 1) as the sole player entity.
    if (IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::FACTION, sizeof(int32_t))) {
        RefAt<int32_t>(p2CharCore_, offsets::CharCoreOff::FACTION) = 6;
    }
    // Disable friendly-fire between P1 and P2 (bit 2 = no FF)
    if (IsWritableGuestPtr(p2Npc_ + offsets::NpcOff::COMBAT_FLAGS, sizeof(uint32_t))) {
        RefAt<uint32_t>(p2Npc_, offsets::NpcOff::COMBAT_FLAGS) |= 0x04u;
    }

    // Lock out autonomous AI & configure authoritative remote health
    RefAt<int32_t>(p2Npc_, offsets::NpcOff::AI_STATE) = 4; // Bypass NPC::Update AI
    RefAt<uint32_t>(p2Npc_, offsets::NpcOff::BEHAVIOR_MASK) = 0;
    RefAt<uint8_t>(p2Npc_, offsets::NpcOff::CAN_DIE) = 0;
    spawnedVisRefreshUntilMs_ = GetTickCount64() + 2000ULL;
    lastSeenNpc_ = p2Npc_;

    const uintptr_t p2AnimCtrl = RefAt<uintptr_t>(p2CharCore_, offsets::CharCoreOff::NPC_ANIM_CONTROL);
    hooks::Log("[coop] SpawnPartner OK: proc=0x%llX, core=0x%llX, npc=0x%llX, handleId=0x%X, origAI=%d, origMask=0x%X, animCtrl=0x%llX",
               static_cast<unsigned long long>(p2ProcessNpc_),
               static_cast<unsigned long long>(p2CharCore_),
               static_cast<unsigned long long>(p2Npc_),
               p2Handle_.id, origAiState_, origBehMask_,
               static_cast<unsigned long long>(p2AnimCtrl));
    DumpAnimControlState("P2-Spawn", p2AnimCtrl);
    return true;
}

void P2PuppetManager::ResetCachedClips() {
    cachedAnimActor_ = 0;
    clipIdle_ = clipWalk_ = clipJog_ = clipRun_ = clipReady_ = nullptr;
    clipJump_ = clipFall_ = clipLand_ = clipHang_ = clipClimb_ = clipCrouch_ = clipStairs_ = clipRoll_ = nullptr;
    crcIdle_ = crcWalk_ = crcJog_ = crcRun_ = crcReady_ = 0;
    crcJump_ = crcFall_ = crcLand_ = crcHang_ = crcClimb_ = crcCrouch_ = crcStairs_ = crcRoll_ = 0;
    currentClip_ = nullptr;
    lastClipSwitchMs_ = 0;
    lastSpeedSampleMs_ = 0;
    hasPrevSamplePos_ = false;
    prevSamplePos_[0] = prevSamplePos_[1] = prevSamplePos_[2] = 0.0f;
    smoothedSpeed_ = 0.0f;
    smoothedVy_ = 0.0f;
    lastAirborneMs_ = 0;
    smoothedPos_[0] = smoothedPos_[1] = smoothedPos_[2] = 0.0f;
    hasSmoothedPos_ = false;
    smoothedRot_[0] = smoothedRot_[1] = smoothedRot_[2] = 0.0f;
    smoothedRot_[3] = 1.0f;
    hasSmoothedRot_ = false;
    lastSmoothMs_ = 0;
    for (uint16_t i = 0; i < net::MAX_TOTAL_SYNCED_JOINTS; ++i) {
        retargetMap_[i] = -1;
    }
    retargetMatched_ = 0;
    retargetP1Local_ = 0;
    retargetP1Hier_ = 0;
    retargetP2Hier_ = 0;
}

static void ClearNpcSyncCaches();

void P2PuppetManager::Despawn() {
    p2Handle_ = {};
    p2ProcessNpc_ = 0;
    p2CharCore_   = 0;
    p2Npc_        = 0;
    hasRemoteState_ = false;
    syncedJointCount_ = 0;
    hasSpawnPos_ = false;
    hidden_ = false;
    spawnedVisRefreshUntilMs_ = 0;
    lastSeenNpc_ = 0;
    ResetCachedClips();
}

void P2PuppetManager::OnWorldReset(const char* reason) {
    if (p2ProcessNpc_ || p2CharCore_ || hasRemoteState_) {
        hooks::Log("[coop] World reset (%s) -> clearing P2 puppet & NPC sync caches",
                   reason ? reason : "?");
    }
    Despawn();
    ClearNpcSyncCaches();
}

bool P2PuppetManager::IsActive() const {
    if (!p2ProcessNpc_ || !p2CharCore_) return false;
    if (p2Handle_.slot && p2Handle_.id != 0) {
        uintptr_t slotVal = 0;
        if (!SafeRead(reinterpret_cast<uintptr_t>(p2Handle_.slot), slotVal) || slotVal == 0) {
            return false;
        }
        // Reject stale/freed pointers after checkpoint reload or before RefreshHandle updates relocation
        if (slotVal != p2ProcessNpc_) {
            static bool loggedMismatch = false;
            if (!loggedMismatch) {
                loggedMismatch = true;
                uintptr_t coreVal = 0;
                SafeRead(p2ProcessNpc_ + offsets::ProcessNpcOff::CHARACTER_CORE, coreVal);
                hooks::Log("[coop] IsActive diagnostic: slot=0x%llX *slot=0x%llX (expProc=0x%llX, ok=0) | coreAtProc=0x%llX (expCore=0x%llX, ok=%d)",
                           static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(p2Handle_.slot)),
                           static_cast<unsigned long long>(slotVal),
                           static_cast<unsigned long long>(p2ProcessNpc_),
                           static_cast<unsigned long long>(coreVal),
                           static_cast<unsigned long long>(p2CharCore_),
                           coreVal == p2CharCore_ ? 1 : 0);
            }
            return false;
        }
        uintptr_t vt = 0;
        uint32_t hId = 0;
        uintptr_t coreVal = 0;
        if (!SafeRead(p2ProcessNpc_, vt) || vt != offsets::g_guestBase + 0x00960880ULL) return false;
        if (!SafeRead(p2ProcessNpc_ + offsets::ProcessNpcOff::HANDLE_ID, hId) || hId != p2Handle_.id) return false;
        if (!SafeRead(p2ProcessNpc_ + offsets::ProcessNpcOff::CHARACTER_CORE, coreVal) || coreVal != p2CharCore_) return false;
    } else {
        uintptr_t dummyVt = 0;
        if (!SafeRead(p2ProcessNpc_, dummyVt)) return false;
    }
    uintptr_t coreCheck = 0;
    if (!IsReadableGuestMem(p2CharCore_, 0xE0) || !SafeRead(p2CharCore_, coreCheck)) return false;
    if (p2Npc_ && !IsReadableGuestMem(p2Npc_, 8)) return false;
    return true;
}

static bool SyncSkeletonWorldMatrixPos(uintptr_t charCore, const float target[3], bool forceSnap = false) {
    uintptr_t draw = 0;
    if (!SafeRead(charCore + offsets::CharCoreOff::DRAW_CONTROL, draw) || draw < 0x10000ULL || draw >= 0x00007FFFFFFFFFFFULL) {
        return false;
    }
    uintptr_t skel = 0;
    if (!SafeRead(draw, skel) || skel < 0x10000ULL || skel >= 0x00007FFFFFFFFFFFULL) {
        return false;
    }
    const uintptr_t mtxAddr = skel + offsets::SkeletonOff::WORLD_MATRIX;
    float m[16]{};
    if (!SafeRead(mtxAddr, m)) return false;
    if (!std::isfinite(m[12]) || !std::isfinite(m[13]) || !std::isfinite(m[14]) || !std::isfinite(m[15])) return false;
    // Only write when verified row-major affine matrix (m[15] ~= 1.0)
    if (std::fabs(m[15] - 1.0f) > 0.05f) return false;
    const float dx = m[12] - target[0];
    const float dz = m[14] - target[2];
    const float maxHorizSq = forceSnap ? 250000.0f : 625.0f;
    if (dx * dx + dz * dz > maxHorizSq) return false;
    if (std::fabs(m[12] - target[0]) <= 0.005f &&
        std::fabs(m[13] - target[1]) <= 0.005f &&
        std::fabs(m[14] - target[2]) <= 0.005f) {
        return false;
    }
    if (!IsWritableGuestPtr(mtxAddr + 12 * sizeof(float), 3 * sizeof(float))) return false;
    auto* dst = reinterpret_cast<float*>(mtxAddr);
    dst[12] = target[0];
    dst[13] = target[1];
    dst[14] = target[2];
    return true;
}

void P2PuppetManager::SyncSkeletonWorldPosOnly() {
    if (hidden_ || !aiFrozen_ || !hasRemoteState_ || hooks::IsTransitionPaused() || !IsActive() || !p2CharCore_) return;
    const float* tgt = hasSmoothedPos_ ? smoothedPos_ : lastRemoteState_.pos;
    if (!std::isfinite(tgt[0]) || !std::isfinite(tgt[1]) || !std::isfinite(tgt[2])) return;
    SyncSkeletonWorldMatrixPos(p2CharCore_, tgt);
}

static void ApplyVerifiedCachedYFields(uintptr_t charCore, uintptr_t npc, const float targetPos[3]) {
    if (!targetPos || !std::isfinite(targetPos[0]) || !std::isfinite(targetPos[1]) || !std::isfinite(targetPos[2])) return;
    // Verified across every spawn & checkpoint reload on both instances:
    // Npc+0x19B0, Npc+0x1B00, Npc+0x2050, Npc+0x20B0, Draw+0x150 store full Vec4 positions.
    // Update X, Y, Z together (never Y alone!) so horizontal and vertical positions never split apart.
    auto syncVec3 = [&](uintptr_t vecAddr) {
        if (!IsWritableGuestPtr(vecAddr, 3 * sizeof(float))) return;
        float cur[3]{};
        if (!SafeRead(vecAddr, cur)) return;
        if (!std::isfinite(cur[0]) || !std::isfinite(cur[1]) || !std::isfinite(cur[2])) return;
        const float dx = cur[0] - targetPos[0];
        const float dy = cur[1] - targetPos[1];
        const float dz = cur[2] - targetPos[2];
        const float distSq = dx * dx + dy * dy + dz * dz;
        if (distSq > 0.0001f && distSq < 2500.0f) {
            auto* dst = reinterpret_cast<float*>(vecAddr);
            dst[0] = targetPos[0];
            dst[1] = targetPos[1];
            dst[2] = targetPos[2];
        }
    };
    static const uint32_t kNpcVecOffsets[4] = { 0x19B0u, 0x1B00u, 0x2050u, 0x20B0u };
    if (npc) {
        for (uint32_t off : kNpcVecOffsets) syncVec3(npc + off);
    }
    uintptr_t draw = 0;
    if (charCore && SafeRead(charCore + offsets::CharCoreOff::DRAW_CONTROL, draw) &&
        draw >= 0x10000ULL && draw < 0x00007FFFFFFFFFFFULL && (draw & 0xFFFFFFFFULL) != 0xCCCCCCCCULL) {
        syncVec3(draw + 0x150u);
    }
}

static void RestoreAllJointScales(uintptr_t skel) {
    if (!skel) return;
    auto isUserPtr = [](uintptr_t p) {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
    };
    uintptr_t hierarchy = 0;
    uintptr_t localJointsPtr = 0;
    if (!SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hierarchy) || !isUserPtr(hierarchy)) return;
    if (!SafeRead(skel + offsets::SkeletonOff::LOCAL_JOINTS, localJointsPtr) || !isUserPtr(localJointsPtr)) return;
    uint16_t localCount = 0;
    if (!SafeRead(hierarchy + 0x0E, localCount) || localCount == 0 || localCount > 256) return;
    if (!IsWritableGuestPtr(localJointsPtr, static_cast<size_t>(localCount) * sizeof(LocalJoint))) return;
    auto* dst = reinterpret_cast<LocalJoint*>(localJointsPtr);
    for (uint16_t i = 0; i < localCount; ++i) {
        dst[i].scale.x = 1.0f;
        dst[i].scale.y = 1.0f;
        dst[i].scale.z = 1.0f;
        dst[i].scale.w = 1.0f;
    }
}

void P2PuppetManager::SetHidden(bool hidden) {
    if (hidden_ == hidden) return;
    hidden_ = hidden;
    if (hidden_) {
        hooks::Log("[coop] Remote player not in game -> hiding P2 puppet");
    } else {
        hooks::Log("[coop] Remote player back in game -> showing P2 puppet");
        spawnedVisRefreshUntilMs_ = GetTickCount64() + 2000ULL;
        if (IsActive() && p2CharCore_) {
            if (IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::SCALE, 3 * sizeof(float))) {
                auto* sc = reinterpret_cast<float*>(p2CharCore_ + offsets::CharCoreOff::SCALE);
                sc[0] = 1.0f; sc[1] = 1.0f; sc[2] = 1.0f;
            }
            RestoreAllJointScales(GetSkeletonFromCore(p2CharCore_));
        }
    }
}

static void StepSmoothedTransform(const float rawPos[3], const float rawRot[4],
                                  float smPos[3], bool& hasSmPos,
                                  float smRot[4], bool& hasSmRot,
                                  unsigned long long& lastMs) {
    const ULONGLONG now = GetTickCount64();
    const bool finiteCur = hasSmPos &&
        std::isfinite(smPos[0]) && std::isfinite(smPos[1]) && std::isfinite(smPos[2]);
    const float dx = finiteCur ? (rawPos[0] - smPos[0]) : 999.0f;
    const float dy = finiteCur ? (rawPos[1] - smPos[1]) : 999.0f;
    const float dz = finiteCur ? (rawPos[2] - smPos[2]) : 999.0f;
    const float distSq = dx * dx + dy * dy + dz * dz;

    // Hard snap on first frame, stale gap (>400ms), or genuine teleport (>=4.0m)
    if (!finiteCur || !hasSmRot || lastMs == 0 || (now - lastMs > 400) || distSq >= 16.0f) {
        smPos[0] = rawPos[0];
        smPos[1] = rawPos[1];
        smPos[2] = rawPos[2];
        smRot[0] = rawRot[0];
        smRot[1] = rawRot[1];
        smRot[2] = rawRot[2];
        smRot[3] = rawRot[3];
        hasSmPos = true;
        hasSmRot = true;
        lastMs = now;
        return;
    }

    const ULONGLONG dtMs = now - lastMs;
    if (dtMs == 0) return; // avoid double-stepping within the same ms
    lastMs = now;
    float dt = static_cast<float>(dtMs) * 0.001f;
    if (dt > 0.2f) dt = 0.2f;

    // Single UNIFORM smoothing factor for X, Y, and Z so horizontal motion never
    // runs ahead of vertical motion (jumping onto ledges moves along a clean arc).
    const float alphaPos = 1.0f - std::exp(-20.0f * dt);
    const float alphaR   = 1.0f - std::exp(-16.0f * dt);

    smPos[0] += (rawPos[0] - smPos[0]) * alphaPos;
    smPos[1] += (rawPos[1] - smPos[1]) * alphaPos;
    smPos[2] += (rawPos[2] - smPos[2]) * alphaPos;

    // Shortest-hemisphere quaternion nlerp
    float tx = rawRot[0], ty = rawRot[1], tz = rawRot[2], tw = rawRot[3];
    const float dot = smRot[0] * tx + smRot[1] * ty + smRot[2] * tz + smRot[3] * tw;
    if (dot < 0.0f) {
        tx = -tx; ty = -ty; tz = -tz; tw = -tw;
    }
    smRot[0] += (tx - smRot[0]) * alphaR;
    smRot[1] += (ty - smRot[1]) * alphaR;
    smRot[2] += (tz - smRot[2]) * alphaR;
    smRot[3] += (tw - smRot[3]) * alphaR;
    const float rLen = std::sqrt(smRot[0] * smRot[0] + smRot[1] * smRot[1] +
                                 smRot[2] * smRot[2] + smRot[3] * smRot[3]);
    if (rLen > 0.0001f) {
        const float inv = 1.0f / rLen;
        smRot[0] *= inv; smRot[1] *= inv; smRot[2] *= inv; smRot[3] *= inv;
    } else {
        smRot[0] = rawRot[0]; smRot[1] = rawRot[1]; smRot[2] = rawRot[2]; smRot[3] = rawRot[3];
    }
}

void P2PuppetManager::EnforceRemoteTransform(const char* stage) {
    (void)stage;
    if (!aiFrozen_ || hooks::IsTransitionPaused() || !IsActive() || !p2CharCore_) return;
    static thread_local bool t_inEnforce = false;
    if (t_inEnforce) return;
    t_inEnforce = true;

    if (hidden_) {
        uintptr_t p1Core = GetPlayerCharCore(GetLocalOldPlayer());
        Vec4 p1Pos{};
        if (p1Core && SafeRead(p1Core + offsets::CharCoreOff::POS, p1Pos) &&
            std::isfinite(p1Pos.x) && std::isfinite(p1Pos.y) && std::isfinite(p1Pos.z)) {
            const float parkPos[3] = { p1Pos.x, p1Pos.y + 15.0f, p1Pos.z };
            if (IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::POS, sizeof(Vec4))) {
                auto& pos = RefAt<Vec4>(p2CharCore_, offsets::CharCoreOff::POS);
                pos.x = parkPos[0]; pos.y = parkPos[1]; pos.z = parkPos[2];
                if (!std::isfinite(pos.w) || pos.w == 0.0f) pos.w = 1.0f;
            }
            if (IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::SCALE, 3 * sizeof(float))) {
                auto* sc = reinterpret_cast<float*>(p2CharCore_ + offsets::CharCoreOff::SCALE);
                sc[0] = 0.0f; sc[1] = 0.0f; sc[2] = 0.0f;
            }
            ApplyVerifiedCachedYFields(p2CharCore_, p2Npc_, parkPos);
            auto updateSpatial = offsets::GuestPtr<UpdateSpatialFn>(offsets::FN_UPDATE_SPATIAL);
            updateSpatial(p2CharCore_, p2CharCore_ + offsets::CharCoreOff::POS);
            SyncSkeletonWorldMatrixPos(p2CharCore_, parkPos);
        }
        t_inEnforce = false;
        return;
    }

    if (!hasRemoteState_) {
        t_inEnforce = false;
        return;
    }

    const float* rawPos = lastRemoteState_.pos;
    const float* rawRot = lastRemoteState_.rot;
    if (!std::isfinite(rawPos[0]) || !std::isfinite(rawPos[1]) || !std::isfinite(rawPos[2]) ||
        !std::isfinite(rawRot[0]) || !std::isfinite(rawRot[1]) || !std::isfinite(rawRot[2]) || !std::isfinite(rawRot[3])) {
        t_inEnforce = false;
        return;
    }

    StepSmoothedTransform(rawPos, rawRot, smoothedPos_, hasSmoothedPos_, smoothedRot_, hasSmoothedRot_, lastSmoothMs_);
    const float* tgt = smoothedPos_;
    const float* tRot = smoothedRot_;

    const ULONGLONG nowEnf = GetTickCount64();
    const bool forceVisRefresh = (nowEnf < spawnedVisRefreshUntilMs_) || (p2Npc_ != lastSeenNpc_);
    if (forceVisRefresh) {
        lastSeenNpc_ = p2Npc_;
    }

    // Guarantee P2 puppet never gets stuck invisible at scale=0 after a brief hide/checkpoint flicker
    if (IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::SCALE, 3 * sizeof(float))) {
        auto* sc = reinterpret_cast<float*>(p2CharCore_ + offsets::CharCoreOff::SCALE);
        if (forceVisRefresh || !std::isfinite(sc[0]) || sc[0] < 0.99f || sc[1] < 0.99f || sc[2] < 0.99f) {
            sc[0] = 1.0f; sc[1] = 1.0f; sc[2] = 1.0f;
            RestoreAllJointScales(GetSkeletonFromCore(p2CharCore_));
        }
    }

    ApplyVerifiedCachedYFields(p2CharCore_, p2Npc_, tgt);

    Vec4 curPos{};
    Quat curRot{};
    const bool gotPos = SafeRead(p2CharCore_ + offsets::CharCoreOff::POS, curPos);
    const bool gotRot = SafeRead(p2CharCore_ + offsets::CharCoreOff::ROT, curRot);

    const float dx = gotPos ? (tgt[0] - curPos.x) : 999.0f;
    const float dy = gotPos ? (tgt[1] - curPos.y) : 999.0f;
    const float dz = gotPos ? (tgt[2] - curPos.z) : 999.0f;
    const float distSq = dx * dx + dy * dy + dz * dz;
    const bool needWritePos = !gotPos || distSq > 0.0004f || std::fabs(dy) > 0.008f;
    const bool needWriteRot = !gotRot ||
        std::fabs(curRot.x - tRot[0]) > 0.006f ||
        std::fabs(curRot.y - tRot[1]) > 0.006f ||
        std::fabs(curRot.z - tRot[2]) > 0.006f ||
        std::fabs(curRot.w - tRot[3]) > 0.006f;

    if ((forceVisRefresh || needWritePos || needWriteRot) &&
        IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::POS, sizeof(Vec4)) &&
        IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::ROT, sizeof(Quat))) {
        auto& pos = RefAt<Vec4>(p2CharCore_, offsets::CharCoreOff::POS);
        pos.x = tgt[0];
        pos.y = tgt[1];
        pos.z = tgt[2];
        if (!std::isfinite(pos.w) || pos.w == 0.0f) pos.w = 1.0f;
        auto& rot = RefAt<Quat>(p2CharCore_, offsets::CharCoreOff::ROT);
        rot.x = tRot[0];
        rot.y = tRot[1];
        rot.z = tRot[2];
        rot.w = tRot[3];

        auto updateSpatial = offsets::GuestPtr<UpdateSpatialFn>(offsets::FN_UPDATE_SPATIAL);
        updateSpatial(p2CharCore_, p2CharCore_ + offsets::CharCoreOff::POS);
    }

    SyncSkeletonWorldMatrixPos(p2CharCore_, tgt, forceVisRefresh);
    t_inEnforce = false;
}

void P2PuppetManager::ApplyRemoteState(const net::PlayerStatePacket& pkt, bool forceNativeClips) {
    (void)forceNativeClips;
    if (!std::isfinite(pkt.pos[0]) || !std::isfinite(pkt.pos[1]) || !std::isfinite(pkt.pos[2]) ||
        !std::isfinite(pkt.rot[0]) || !std::isfinite(pkt.rot[1]) || !std::isfinite(pkt.rot[2]) || !std::isfinite(pkt.rot[3])) {
        return;
    }
    lastRemoteState_ = pkt;
    if (lastRemoteState_.jointCount > net::MAX_SYNCED_JOINTS) {
        lastRemoteState_.jointCount = net::MAX_SYNCED_JOINTS;
    }
    if (lastRemoteState_.jointCount > 0) {
        const uint16_t copyCnt = lastRemoteState_.jointCount <= net::MAX_TOTAL_SYNCED_JOINTS
                                     ? lastRemoteState_.jointCount : net::MAX_TOTAL_SYNCED_JOINTS;
        std::memcpy(syncedJoints_, lastRemoteState_.joints, static_cast<size_t>(copyCnt) * sizeof(net::CompressedJoint));
        if (syncedJointCount_ < copyCnt) syncedJointCount_ = copyCnt;
    }
    hasRemoteState_ = true;
    if (hidden_ || hooks::IsTransitionPaused() || !IsActive() || !p2CharCore_ || !p2Npc_) return;

    if (aiFrozen_) {
        if (IsWritableGuestPtr(p2Npc_ + offsets::NpcOff::AI_STATE, sizeof(int32_t))) {
            RefAt<int32_t>(p2Npc_, offsets::NpcOff::AI_STATE) = 4;
        }
        if (IsWritableGuestPtr(p2Npc_ + offsets::NpcOff::BEHAVIOR_MASK, sizeof(uint32_t))) {
            RefAt<uint32_t>(p2Npc_, offsets::NpcOff::BEHAVIOR_MASK) = 0;
        }
    }

    const bool needScaleRestore = (GetTickCount64() < spawnedVisRefreshUntilMs_);
    if (IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::SCALE, 3 * sizeof(float))) {
        auto* sc = reinterpret_cast<float*>(p2CharCore_ + offsets::CharCoreOff::SCALE);
        const bool wasHiddenScale = !std::isfinite(sc[0]) || sc[0] < 0.99f || sc[1] < 0.99f || sc[2] < 0.99f;
        sc[0] = 1.0f; sc[1] = 1.0f; sc[2] = 1.0f;
        if (needScaleRestore || wasHiddenScale) {
            RestoreAllJointScales(GetSkeletonFromCore(p2CharCore_));
        }
    }

    StepSmoothedTransform(pkt.pos, pkt.rot, smoothedPos_, hasSmoothedPos_, smoothedRot_, hasSmoothedRot_, lastSmoothMs_);
    ApplyVerifiedCachedYFields(p2CharCore_, p2Npc_, smoothedPos_);

    // Update world transform & spatial hierarchy (smoothed X, Y, Z + Quaternion)
    if (IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::POS, sizeof(Vec4)) &&
        IsWritableGuestPtr(p2CharCore_ + offsets::CharCoreOff::ROT, sizeof(Quat))) {
        auto& pos = RefAt<Vec4>(p2CharCore_, offsets::CharCoreOff::POS);
        pos.x = smoothedPos_[0];
        pos.y = smoothedPos_[1];
        pos.z = smoothedPos_[2];
        if (!std::isfinite(pos.w) || pos.w == 0.0f) pos.w = 1.0f;

        auto& rot = RefAt<Quat>(p2CharCore_, offsets::CharCoreOff::ROT);
        rot.x = smoothedRot_[0];
        rot.y = smoothedRot_[1];
        rot.z = smoothedRot_[2];
        rot.w = smoothedRot_[3];

        auto updateSpatial = offsets::GuestPtr<UpdateSpatialFn>(offsets::FN_UPDATE_SPATIAL);
        updateSpatial(p2CharCore_, p2CharCore_ + offsets::CharCoreOff::POS);
        SyncSkeletonWorldMatrixPos(p2CharCore_, smoothedPos_, true);
    }

    // Sync authoritative remote health onto local NPC HealthComponent
    if (IsWritableGuestPtr(p2Npc_ + offsets::NpcOff::HEALTH, sizeof(float))) {
        RefAt<float>(p2Npc_, offsets::NpcOff::HEALTH) = pkt.health > 0.0f ? pkt.health : 0.01f;
    }

    // Keep native locomotion clip playback active until FN_SKEL_UPDATE_WORLD (0x372100) is verified,
    // because overwriting LOCAL_JOINTS after o_AnimControlUpdate without updating WORLD_LOCS (+0x38)
    // leaves the rendered mesh frozen on s_idle.
    uint16_t p2LocalCount = 0;
    {
        uintptr_t p2Skel = GetSkeletonFromCore(p2CharCore_);
        uintptr_t hier = 0;
        if (p2Skel && SafeRead(p2Skel + offsets::SkeletonOff::HIERARCHY, hier) &&
            hier >= 0x10000ULL && hier < 0x00007FFFFFFFFFFFULL) {
            SafeRead(hier + 0x0E, p2LocalCount);
        }
    }
    const bool boneMismatch = (p2LocalCount > 0 && syncedJointCount_ > 0 && syncedJointCount_ != p2LocalCount);
    if (forceNativeClips || syncedJointCount_ == 0 || boneMismatch) {
        UpdateLocomotionClipFromMotion(pkt.pos, pkt.activeAnimCrc, pkt.flags);
    }

    static bool loggedFirstApply = false;
    if (!loggedFirstApply) {
        loggedFirstApply = true;
        hooks::Log("[coop] First ApplyRemoteState OK (pos=(%.2f, %.2f, %.2f), joints=%u, totalCached=%u, p2Bones=%u, nativeClips=%d)",
                   pkt.pos[0], pkt.pos[1], pkt.pos[2],
                   static_cast<unsigned>(lastRemoteState_.jointCount),
                   static_cast<unsigned>(syncedJointCount_),
                   static_cast<unsigned>(p2LocalCount),
                   (forceNativeClips || syncedJointCount_ == 0 || boneMismatch) ? 1 : 0);
    }
}

void P2PuppetManager::ApplyRemotePoseChunk(const net::PlayerPoseChunkPacket& chunk) {
    if (chunk.jointOffset >= net::MAX_TOTAL_SYNCED_JOINTS || chunk.jointCount == 0) return;
    uint16_t cnt = chunk.jointCount;
    if (cnt > net::POSE_CHUNK_JOINTS) cnt = net::POSE_CHUNK_JOINTS;
    if (chunk.jointOffset + cnt > net::MAX_TOTAL_SYNCED_JOINTS) {
        cnt = static_cast<uint16_t>(net::MAX_TOTAL_SYNCED_JOINTS - chunk.jointOffset);
    }
    std::memcpy(&syncedJoints_[chunk.jointOffset], chunk.joints, static_cast<size_t>(cnt) * sizeof(net::CompressedJoint));
    uint16_t endIdx = static_cast<uint16_t>(chunk.jointOffset + cnt);
    if (chunk.totalJoints > 0 && chunk.totalJoints <= net::MAX_TOTAL_SYNCED_JOINTS) {
        if (endIdx > chunk.totalJoints) endIdx = chunk.totalJoints;
        if (syncedJointCount_ > chunk.totalJoints) syncedJointCount_ = chunk.totalJoints;
    }
    if (endIdx > syncedJointCount_) syncedJointCount_ = endIdx;
}

void P2PuppetManager::UpdateLocomotionClipFromMotion(const float targetPos[3], uint32_t explicitClipCrc, uint8_t motionFlags) {
    if (!IsActive() || !p2CharCore_) return;

    const uintptr_t animCtrl = RefAt<uintptr_t>(p2CharCore_, offsets::CharCoreOff::NPC_ANIM_CONTROL);
    if (!animCtrl) return;

    uintptr_t animActor = 0;
    uintptr_t baseChannel = 0;
    SafeRead(animCtrl + 0x20, animActor);
    SafeRead(animCtrl + 0x30, baseChannel);
    if (!animActor || !baseChannel) return;

    if (animActor != cachedAnimActor_) {
        DumpAnimActorAndChannels("P2-AutoCache", animCtrl);
    }

    const ULONGLONG now = GetTickCount64();
    if (!hasPrevSamplePos_) {
        prevSamplePos_[0] = targetPos[0];
        prevSamplePos_[1] = targetPos[1];
        prevSamplePos_[2] = targetPos[2];
        lastSpeedSampleMs_ = now;
        hasPrevSamplePos_ = true;
    } else {
        const ULONGLONG dtMs = now - lastSpeedSampleMs_;
        if (dtMs >= 25) {
            if (dtMs > 350) {
                smoothedSpeed_ = 0.0f;
                smoothedVy_ = 0.0f;
            } else {
                const float dx = targetPos[0] - prevSamplePos_[0];
                const float dy = targetPos[1] - prevSamplePos_[1];
                const float dz = targetPos[2] - prevSamplePos_[2];
                const float dist = std::sqrt(dx * dx + dz * dz);
                if (dist > 4.5f || std::fabs(dy) > 4.5f) {
                    smoothedSpeed_ = 0.0f;
                    smoothedVy_ = 0.0f;
                } else {
                    const float dt = static_cast<float>(dtMs) * 0.001f;
                    const float instSpeed = dist / dt;
                    const float instVy = (std::fabs(dy) < 0.04f) ? 0.0f : (dy / dt);
                    smoothedSpeed_ = smoothedSpeed_ * 0.65f + instSpeed * 0.35f;
                    smoothedVy_ = smoothedVy_ * 0.72f + instVy * 0.28f;
                }
            }
            prevSamplePos_[0] = targetPos[0];
            prevSamplePos_[1] = targetPos[1];
            prevSamplePos_[2] = targetPos[2];
            lastSpeedSampleMs_ = now;
        }
    }

    const bool isAiming   = (motionFlags & net::PLAYER_FLAG_AIMING) != 0;
    const bool isAirborne = (motionFlags & net::PLAYER_FLAG_AIRBORNE) != 0;
    const bool isCrouch   = (motionFlags & net::PLAYER_FLAG_CROUCH) != 0;
    const bool isHanging  = (motionFlags & net::PLAYER_FLAG_HANGING) != 0;
    const bool isRolling  = (motionFlags & net::PLAYER_FLAG_ROLL) != 0;

    if (isAirborne || smoothedVy_ > 1.85f || smoothedVy_ < -2.40f) {
        lastAirborneMs_ = now;
    }

    void* desiredClip = nullptr;
    const char* role = "idle";
    bool urgentParkour = false;

    if (explicitClipCrc != 0) {
        if (explicitClipCrc == crcIdle_ && clipIdle_) { desiredClip = clipIdle_; role = "idle"; }
        else if (explicitClipCrc == crcWalk_ && clipWalk_) { desiredClip = clipWalk_; role = "walk"; }
        else if (explicitClipCrc == crcJog_ && clipJog_) { desiredClip = clipJog_; role = "jog"; }
        else if (explicitClipCrc == crcRun_ && clipRun_) { desiredClip = clipRun_; role = "run"; }
        else if (explicitClipCrc == crcReady_ && clipReady_) { desiredClip = clipReady_; role = "ready"; }
        else if (explicitClipCrc == crcJump_ && clipJump_) { desiredClip = clipJump_; role = "jump"; urgentParkour = true; }
        else if (explicitClipCrc == crcFall_ && clipFall_) { desiredClip = clipFall_; role = "fall"; urgentParkour = true; }
        else if (explicitClipCrc == crcHang_ && clipHang_) { desiredClip = clipHang_; role = "hang"; urgentParkour = true; }
        else if (explicitClipCrc == crcClimb_ && clipClimb_) { desiredClip = clipClimb_; role = "climb"; urgentParkour = true; }
        else if (explicitClipCrc == crcCrouch_ && clipCrouch_) { desiredClip = clipCrouch_; role = "crouch"; }
        else if (explicitClipCrc == crcStairs_ && clipStairs_) { desiredClip = clipStairs_; role = "stairs"; }
        else if (explicitClipCrc == crcRoll_ && clipRoll_) { desiredClip = clipRoll_; role = "roll"; urgentParkour = true; }
        else {
            auto findClip = offsets::GuestPtr<AnimFindClipFn>(offsets::FN_ANIM_FIND_CLIP);
            desiredClip = findClip(animActor, explicitClipCrc);
            if (desiredClip) role = "crc";
        }
    }

    // Note: Elena's NPC AnimActor has no generic jump/hang/ledge clips; scripted clips like
    // elena-temple-edge-jump / s_evade-fl immediately revert to s_idle inside AnimControlUpdate
    // and can yank her mesh with baked root offsets. Until P1->P2 bone retargeting is mapped,
    // use clean looping locomotion clips (idle/walk/jog/run/crouch/stairs) without root pops.
    if (!desiredClip) {
        if (isCrouch && clipCrouch_) {
            desiredClip = clipCrouch_;
            role = "crouch";
        } else if (std::fabs(smoothedVy_) > 0.75f && smoothedSpeed_ > 1.20f && clipStairs_) {
            desiredClip = clipStairs_;
            role = "stairs";
        } else if (smoothedSpeed_ < (currentClip_ == clipIdle_ ? 0.38f : 0.22f)) {
            if (lastAirborneMs_ != 0 && (now - lastAirborneMs_ < 260) && clipLand_) {
                desiredClip = clipLand_;
                role = "land";
            } else if (isAiming && clipReady_) { desiredClip = clipReady_; role = "ready"; }
            else { desiredClip = clipIdle_; role = "idle"; }
        } else if (smoothedSpeed_ < 2.20f) {
            if (clipWalk_) { desiredClip = clipWalk_; role = "walk"; }
            else if (clipJog_) { desiredClip = clipJog_; role = "jog"; }
            else { desiredClip = clipRun_; role = "run"; }
        } else if (smoothedSpeed_ < 4.50f) {
            if (clipJog_) { desiredClip = clipJog_; role = "jog"; }
            else if (clipRun_) { desiredClip = clipRun_; role = "run"; }
            else { desiredClip = clipWalk_; role = "walk"; }
        } else {
            if (clipRun_) { desiredClip = clipRun_; role = "run"; }
            else if (clipJog_) { desiredClip = clipJog_; role = "jog"; }
            else { desiredClip = clipWalk_; role = "walk"; }
        }
    }

    if (!desiredClip || desiredClip == currentClip_) return;
    const ULONGLONG minCooldown = urgentParkour ? 180 : 220;
    if (currentClip_ != nullptr && (now - lastClipSwitchMs_ < minCooldown)) return;

    auto playClip = offsets::GuestPtr<AnimPlayClipFn>(offsets::FN_ANIM_PLAY_CLIP);
    playClip(baseChannel, desiredClip, animCtrl, 0, 0, 1, 1.0f, urgentParkour ? 0.14f : 0.22f);
    // Note: Do NOT call FN_ANIM_SET_WEIGHT with float as 1st arg — in SysV ABI rdi is the channel
    // pointer (passing 1.0f leaves rdi=0 and crashes at guestRva=0x85183 writing [rbx+0x48]).
    // playClip already applies weight=1.0f and blendTime.

    currentClip_ = desiredClip;
    lastClipSwitchMs_ = now;

    static int switchLogs = 0;
    if (switchLogs < 30) {
        ++switchLogs;
        uintptr_t node10 = 0;
        uintptr_t activeClip = 0;
        SafeRead(baseChannel + 0x10, node10);
        if (node10) SafeRead(node10 + 0x10, activeClip);
        hooks::Log("[coop] PlayClip[%s]: speed=%.2f m/s target=%p -> Ch0.node10=%llX activeClip=0x%llX",
                   role, smoothedSpeed_, desiredClip,
                   static_cast<unsigned long long>(node10),
                   static_cast<unsigned long long>(activeClip));
    }
}

void P2PuppetManager::ApplyHiddenPose() {
    if (!hidden_ || !IsActive() || !p2CharCore_) return;
    uintptr_t skel = GetSkeletonFromCore(p2CharCore_);
    if (!skel) return;
    uintptr_t hierarchy = 0;
    uintptr_t localJointsPtr = 0;
    if (!SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hierarchy)) return;
    if (!SafeRead(skel + offsets::SkeletonOff::LOCAL_JOINTS, localJointsPtr)) return;
    auto isUserPtr = [](uintptr_t p) {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
    };
    if (!isUserPtr(hierarchy) || !isUserPtr(localJointsPtr)) return;
    uint16_t localCount = 0;
    if (!SafeRead(hierarchy + 0x0E, localCount) || localCount == 0 || localCount > 256) return;
    if (!IsWritableGuestPtr(localJointsPtr, static_cast<size_t>(localCount) * sizeof(LocalJoint))) return;
    auto* dst = reinterpret_cast<LocalJoint*>(localJointsPtr);
    for (uint16_t i = 0; i < localCount; ++i) {
        dst[i].scale.x = 0.0f;
        dst[i].scale.y = 0.0f;
        dst[i].scale.z = 0.0f;
        dst[i].scale.w = 0.0f;
    }
}

static void CopyCompressedJointsToSkeleton(uintptr_t skel, const net::CompressedJoint* src, uint16_t srcCount,
                                           uint16_t& outCopied, uint16_t& outLocalCount) {
    outCopied = 0;
    outLocalCount = 0;
    if (!skel || !src || srcCount == 0) return;

    auto isUserPtr = [](uintptr_t p) {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
    };
    uintptr_t hierarchy = 0;
    uintptr_t localJointsPtr = 0;
    if (!SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hierarchy) || !isUserPtr(hierarchy)) return;
    if (!SafeRead(skel + offsets::SkeletonOff::LOCAL_JOINTS, localJointsPtr) || !isUserPtr(localJointsPtr)) return;

    uint16_t localCount = 0;
    if (!SafeRead(hierarchy + 0x0E, localCount) || localCount == 0 || localCount > 256) return;
    outLocalCount = localCount;

    uint16_t count = srcCount < localCount ? srcCount : localCount;
    if (count > net::MAX_TOTAL_SYNCED_JOINTS) count = net::MAX_TOTAL_SYNCED_JOINTS;
    if (!IsWritableGuestPtr(localJointsPtr, static_cast<size_t>(localCount) * sizeof(LocalJoint))) return;

    auto* dst = reinterpret_cast<LocalJoint*>(localJointsPtr);
    for (uint16_t i = 0; i < count; ++i) {
        const auto& j = src[i];
        if (!std::isfinite(j.tx) || !std::isfinite(j.ty) || !std::isfinite(j.tz)) continue;
        float qx = 0.0f, qy = 0.0f, qz = 0.0f, qw = 1.0f;
        net::UnpackQuat(j.rot, qx, qy, qz, qw);
        const float lenSq = qx * qx + qy * qy + qz * qz + qw * qw;
        if (!std::isfinite(lenSq) || lenSq < 1e-6f) continue;
        const float invLen = 1.0f / std::sqrt(lenSq);
        dst[i].translation.x = j.tx;
        dst[i].translation.y = j.ty;
        dst[i].translation.z = j.tz;
        dst[i].rotation.x = qx * invLen;
        dst[i].rotation.y = qy * invLen;
        dst[i].rotation.z = qz * invLen;
        dst[i].rotation.w = qw * invLen;
        dst[i].scale.x = 1.0f;
        dst[i].scale.y = 1.0f;
        dst[i].scale.z = 1.0f;
        dst[i].scale.w = 1.0f;
    }
    // Restore scale on any uncopied trailing bones so they don't stay stuck at (0,0,0,0) after ApplyHiddenPose.
    for (uint16_t i = count; i < localCount; ++i) {
        dst[i].scale.x = 1.0f;
        dst[i].scale.y = 1.0f;
        dst[i].scale.z = 1.0f;
        dst[i].scale.w = 1.0f;
    }
    outCopied = count;
}

static void DumpHierSectionU32(const char* tag, const char* sec, uintptr_t hier, uint32_t off, uint32_t totalSize, int words) {
    if (off >= totalSize || off + static_cast<uint32_t>(words * 4) > totalSize) return;
    if (!IsReadableGuestMem(hier + off, static_cast<size_t>(words) * 4)) return;
    const auto* d = reinterpret_cast<const uint32_t*>(hier + off);
    if (words >= 16) {
        hooks::Log("[coop] HierSec(%s.%s @ +0x%X): %08X %08X %08X %08X %08X %08X %08X %08X | %08X %08X %08X %08X %08X %08X %08X %08X",
                   tag, sec, off,
                   d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
                   d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]);
    }
}

static void DumpSkeletonHierarchyOnce(const char* tag, uintptr_t skel, bool& dumpedFlag) {
    if (dumpedFlag || !skel) return;
    uintptr_t hier = 0;
    if (!SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hier) ||
        hier < 0x10000ULL || hier >= 0x00007FFFFFFFFFFFULL) return;
    if (!IsReadableGuestMem(hier, 0x40)) return;
    dumpedFlag = true;
    uint16_t worldCnt = 0, localCnt = 0;
    uint32_t totalSize = 0;
    SafeRead(hier + 0x08, totalSize);
    SafeRead(hier + 0x0C, worldCnt);
    SafeRead(hier + 0x0E, localCnt);
    uint64_t q[8]{};
    for (int i = 0; i < 8; ++i) SafeRead(hier + static_cast<uintptr_t>(i) * 8, q[i]);
    uint32_t tailOff = 0;
    SafeRead(hier + 0x38, tailOff);
    hooks::Log("[coop] HierDump(%s): skel=0x%llX hier=0x%llX world=%u local=%u size=0x%X | +00..+38: %llX %llX %llX %llX %llX %llX %llX %llX",
               tag,
               static_cast<unsigned long long>(skel),
               static_cast<unsigned long long>(hier),
               static_cast<unsigned>(worldCnt), static_cast<unsigned>(localCnt), totalSize,
               static_cast<unsigned long long>(q[0]), static_cast<unsigned long long>(q[1]),
               static_cast<unsigned long long>(q[2]), static_cast<unsigned long long>(q[3]),
               static_cast<unsigned long long>(q[4]), static_cast<unsigned long long>(q[5]),
               static_cast<unsigned long long>(q[6]), static_cast<unsigned long long>(q[7]));
    if (tailOff >= 0x40 && tailOff < 0x10000 && IsReadableGuestMem(hier + tailOff, 64)) {
        const auto* td = reinterpret_cast<const uint32_t*>(hier + tailOff);
        hooks::Log("[coop] HierTail(%s +0x%X): %08X %08X %08X %08X %08X %08X %08X %08X | %08X %08X %08X %08X %08X %08X %08X %08X",
                   tag, tailOff,
                   td[0], td[1], td[2], td[3], td[4], td[5], td[6], td[7],
                   td[8], td[9], td[10], td[11], td[12], td[13], td[14], td[15]);
        // Dump key sub-tables (joint parent indices / CRCs / bind pose) for exact Drake<->Elena retargeting
        const uint32_t s5Off = td[5];
        const uint32_t s5Len = td[4] >> 16;
        const uint32_t s7Off = td[7];
        const uint32_t s7Len = td[6] >> 16;
        DumpHierSectionU32(tag, "t50", hier, 0x50, totalSize, 16);
        DumpHierSectionU32(tag, "s5", hier, s5Off, totalSize, 16);
        DumpHierSectionU32(tag, "s7", hier, s7Off, totalSize, 16);
        if (s7Off > 0 && s7Len > 0) {
            DumpHierSectionU32(tag, "end", hier, s7Off + s7Len, totalSize, 16);
        }
        // Dump readable bone name strings inside the hierarchy blob (if embedded)
        if (s7Off > 0 && totalSize > s7Off + s7Len && totalSize <= 0x20000) {
            const uint32_t scanStart = s7Off + s7Len;
            int foundStrs = 0;
            for (uint32_t o = scanStart; o + 4 < totalSize && foundStrs < 4; ++o) {
                if (IsReadableGuestMem(hier + o, 32)) {
                    const char* s = reinterpret_cast<const char*>(hier + o);
                    bool ok = (s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z');
                    int len = 0;
                    while (ok && len < 24 && s[len] != 0) {
                        char c = s[len];
                        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
                            ok = false;
                        }
                        ++len;
                    }
                    if (ok && len >= 3 && s[len] == 0) {
                        hooks::Log("[coop] HierStr(%s +0x%X): \"%.*s\"", tag, o, len, s);
                        ++foundStrs;
                        o += static_cast<uint32_t>(len);
                    }
                }
            }
            if (foundStrs == 0 && s5Len > 0) {
                DumpHierSectionU32(tag, "tailEnd", hier, totalSize - 64, totalSize, 16);
            }
        }
    }
    // Dump first 12 joint local translations (tx,ty,tz) so we can verify exact bone index correspondence
    uintptr_t ljPtr = 0;
    if (SafeRead(skel + offsets::SkeletonOff::LOCAL_JOINTS, ljPtr) &&
        ljPtr >= 0x10000ULL && ljPtr < 0x00007FFFFFFFFFFFULL &&
        IsReadableGuestMem(ljPtr, 12 * sizeof(LocalJoint))) {
        const auto* lj = reinterpret_cast<const LocalJoint*>(ljPtr);
        hooks::Log("[coop] Joints(%s): [0]=(%.2f,%.2f,%.2f) [1]=(%.2f,%.2f,%.2f) [2]=(%.2f,%.2f,%.2f) [3]=(%.2f,%.2f,%.2f) [4]=(%.2f,%.2f,%.2f) [5]=(%.2f,%.2f,%.2f)",
                   tag,
                   lj[0].translation.x, lj[0].translation.y, lj[0].translation.z,
                   lj[1].translation.x, lj[1].translation.y, lj[1].translation.z,
                   lj[2].translation.x, lj[2].translation.y, lj[2].translation.z,
                   lj[3].translation.x, lj[3].translation.y, lj[3].translation.z,
                   lj[4].translation.x, lj[4].translation.y, lj[4].translation.z,
                   lj[5].translation.x, lj[5].translation.y, lj[5].translation.z);
    }
}

static bool ReadHierarchyJointHashes(uintptr_t skel, uintptr_t& outHier, uint16_t& outLocalCount,
                                     uint32_t outHashes[net::MAX_TOTAL_SYNCED_JOINTS]) {
    outHier = 0;
    outLocalCount = 0;
    if (!skel) return false;
    auto isUserPtr = [](uintptr_t p) {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
    };
    uintptr_t hier = 0;
    if (!SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hier) || !isUserPtr(hier)) return false;
    if (!IsReadableGuestMem(hier, 0x40)) return false;

    uint32_t totalSize = 0;
    uint16_t localCount = 0;
    uint32_t tailOff = 0;
    if (!SafeRead(hier + 0x08, totalSize) || totalSize < 0x80 || totalSize > 0x40000) return false;
    if (!SafeRead(hier + 0x0E, localCount) || localCount == 0 || localCount > net::MAX_TOTAL_SYNCED_JOINTS) return false;
    if (!SafeRead(hier + 0x38, tailOff) || tailOff < 0x40 || tailOff + 0x20 > totalSize) return false;
    if (!IsReadableGuestMem(hier + tailOff, 0x20)) return false;

    uint32_t td[8]{};
    if (!SafeRead(hier + tailOff, td)) return false;
    const uint32_t s7Len = td[6] >> 16;
    const uint32_t s7Off = td[7];
    if (s7Off == 0 || s7Len == 0) return false;
    const uint32_t endOff = s7Off + s7Len;
    if (endOff + 0x20 > totalSize || !IsReadableGuestMem(hier + endOff, 8)) return false;

    uint32_t hashTag = 0;
    if (!SafeRead(hier + endOff + 4, hashTag) || hashTag != 0x20u) return false;
    const uint32_t tableOff = endOff + 0x20u;
    const size_t tableBytes = static_cast<size_t>(localCount) * sizeof(uint32_t);
    if (tableOff + static_cast<uint32_t>(tableBytes) > totalSize) return false;
    if (!IsReadableGuestMem(hier + tableOff, tableBytes)) return false;

    std::memcpy(outHashes, reinterpret_cast<const void*>(hier + tableOff), tableBytes);
    outHier = hier;
    outLocalCount = localCount;
    return true;
}

void P2PuppetManager::ApplySyncedJointPose() {
    if (hidden_) {
        ApplyHiddenPose();
        return;
    }
    if (!aiFrozen_ || !hasRemoteState_ || hooks::IsTransitionPaused() || !IsActive() || syncedJointCount_ == 0) return;

    uintptr_t skel = GetSkeletonFromCore(p2CharCore_);
    if (!skel) return;

    uintptr_t p1Core = GetPlayerCharCore(GetLocalOldPlayer());
    uintptr_t p1Skel = p1Core ? GetSkeletonFromCore(p1Core) : 0;

    static bool s_dumpedP1Hier = false;
    static bool s_dumpedP2Hier = false;
    if (!s_dumpedP1Hier && p1Skel) {
        DumpSkeletonHierarchyOnce("P1-OldPlayer", p1Skel, s_dumpedP1Hier);
        DumpP1AnimAndPoseState("P1-Once");
    }
    DumpSkeletonHierarchyOnce("P2-Puppet", skel, s_dumpedP2Hier);

    auto isUserPtr = [](uintptr_t p) {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
    };
    uintptr_t hierarchy = 0;
    uint16_t localCount = 0;
    if (SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hierarchy) && isUserPtr(hierarchy)) {
        SafeRead(hierarchy + 0x0E, localCount);
    }

    // Exact 1:1 joint-count match: fast direct copy
    if (localCount > 0 && syncedJointCount_ == localCount) {
        uint16_t copied = 0;
        uint16_t outLocal = 0;
        CopyCompressedJointsToSkeleton(skel, syncedJoints_, syncedJointCount_, copied, outLocal);
        static bool loggedFirstPose = false;
        if (copied > 0 && !loggedFirstPose) {
            loggedFirstPose = true;
            hooks::Log("[coop] ApplySyncedJointPose OK (direct %u/%u bones)",
                       static_cast<unsigned>(copied), static_cast<unsigned>(outLocal));
        }
        return;
    }

    // Cross-skeleton retargeting (e.g. Drake 116 -> Elena 130) via verified CRC hash table at hier+end+0x20.
    // Wait until at least one full pose frame arrives (>= 64 joints).
    if (localCount == 0 || localCount > net::MAX_TOTAL_SYNCED_JOINTS || syncedJointCount_ < 64) {
        return;
    }

    uintptr_t p1HierCur = 0;
    if (p1Skel) SafeRead(p1Skel + offsets::SkeletonOff::HIERARCHY, p1HierCur);
    if (isUserPtr(p1HierCur) && isUserPtr(hierarchy) &&
        (p1HierCur != retargetP1Hier_ || hierarchy != retargetP2Hier_)) {
        uint32_t p1Hashes[net::MAX_TOTAL_SYNCED_JOINTS]{};
        uint32_t p2Hashes[net::MAX_TOTAL_SYNCED_JOINTS]{};
        uintptr_t p1Hier = 0, p2Hier = 0;
        uint16_t p1Local = 0, p2Local = 0;
        if (ReadHierarchyJointHashes(p1Skel, p1Hier, p1Local, p1Hashes) &&
            ReadHierarchyJointHashes(skel, p2Hier, p2Local, p2Hashes)) {
            for (uint16_t i = 0; i < net::MAX_TOTAL_SYNCED_JOINTS; ++i) retargetMap_[i] = -1;
            uint16_t matched = 0;
            char sampleBuf[256]{};
            int sPos = 0;
            int sCnt = 0;
            for (uint16_t p2Idx = 0; p2Idx < p2Local; ++p2Idx) {
                const uint32_t h = p2Hashes[p2Idx];
                if (h == 0) continue;
                for (uint16_t p1Idx = 0; p1Idx < p1Local; ++p1Idx) {
                    if (p1Hashes[p1Idx] == h) {
                        retargetMap_[p2Idx] = static_cast<int16_t>(p1Idx);
                        ++matched;
                        if (sCnt < 12 && sPos < 230) {
                            sPos += std::snprintf(sampleBuf + sPos, sizeof(sampleBuf) - static_cast<size_t>(sPos),
                                                  "%u->%u:%08X ", static_cast<unsigned>(p2Idx),
                                                  static_cast<unsigned>(p1Idx), h);
                            ++sCnt;
                        }
                        break;
                    }
                }
            }
            retargetP1Hier_ = p1Hier;
            retargetP2Hier_ = p2Hier;
            retargetP1Local_ = p1Local;
            retargetMatched_ = matched;
            hooks::Log("[coop] RetargetMap OK: matched=%u/%u (p1Local=%u) pairs=[%s]",
                       static_cast<unsigned>(matched), static_cast<unsigned>(p2Local),
                       static_cast<unsigned>(p1Local), sampleBuf);
        }
    }

    if (retargetMatched_ < 50) {
        RestoreAllJointScales(skel);
        return;
    }

    // One-shot diagnostic comparing LocalJoints vs WorldLocs so we verify exact skinning input
    // & FN_SKEL_UPDATE_WORLD (0x372100) before overwriting LOCAL_JOINTS on mismatched skeletons.
    static bool s_loggedSkelDiag = false;
    if (!s_loggedSkelDiag) {
        s_loggedSkelDiag = true;
        uintptr_t ljPtr = 0, wlPtr = 0;
        SafeRead(skel + offsets::SkeletonOff::LOCAL_JOINTS, ljPtr);
        SafeRead(skel + offsets::SkeletonOff::WORLD_LOCS, wlPtr);
        LocalJoint l0{}, l4{};
        WorldLoc w0{}, w4{};
        if (isUserPtr(ljPtr)) {
            SafeRead(ljPtr, l0);
            SafeRead(ljPtr + 4 * sizeof(LocalJoint), l4);
        }
        if (isUserPtr(wlPtr)) {
            SafeRead(wlPtr, w0);
            SafeRead(wlPtr + 4 * sizeof(WorldLoc), w4);
        }
        uint64_t sh[8]{};
        for (int i = 0; i < 8; ++i) SafeRead(skel + static_cast<uintptr_t>(i) * 8, sh[i]);
        hooks::Log("[coop] SkelDiag(P2): skel=0x%llX +00..+38=%llX %llX %llX %llX %llX %llX %llX %llX",
                   static_cast<unsigned long long>(skel),
                   static_cast<unsigned long long>(sh[0]), static_cast<unsigned long long>(sh[1]),
                   static_cast<unsigned long long>(sh[2]), static_cast<unsigned long long>(sh[3]),
                   static_cast<unsigned long long>(sh[4]), static_cast<unsigned long long>(sh[5]),
                   static_cast<unsigned long long>(sh[6]), static_cast<unsigned long long>(sh[7]));
        hooks::Log("[coop] SkelDiag(P2): L0=(%.2f,%.2f,%.2f|q=%.2f,%.2f,%.2f,%.2f) W0=(%.2f,%.2f,%.2f|q=%.2f,%.2f,%.2f,%.2f)",
                   l0.translation.x, l0.translation.y, l0.translation.z,
                   l0.rotation.x, l0.rotation.y, l0.rotation.z, l0.rotation.w,
                   w0.pos.x, w0.pos.y, w0.pos.z,
                   w0.rot.x, w0.rot.y, w0.rot.z, w0.rot.w);
        hooks::Log("[coop] SkelDiag(P2): L4=(%.2f,%.2f,%.2f|q=%.2f,%.2f,%.2f,%.2f) W4=(%.2f,%.2f,%.2f|q=%.2f,%.2f,%.2f,%.2f)",
                   l4.translation.x, l4.translation.y, l4.translation.z,
                   l4.rotation.x, l4.rotation.y, l4.rotation.z, l4.rotation.w,
                   w4.pos.x, w4.pos.y, w4.pos.z,
                   w4.rot.x, w4.rot.y, w4.rot.z, w4.rot.w);
        // Also dump P1 World[0] / World[4] so we confirm coordinate space
        if (p1Skel) {
            uintptr_t p1WlPtr = 0;
            if (SafeRead(p1Skel + offsets::SkeletonOff::WORLD_LOCS, p1WlPtr) && isUserPtr(p1WlPtr)) {
                WorldLoc pw0{}, pw4{};
                SafeRead(p1WlPtr, pw0);
                SafeRead(p1WlPtr + 4 * sizeof(WorldLoc), pw4);
                hooks::Log("[coop] SkelDiag(P1): W0=(%.2f,%.2f,%.2f|q=%.2f,%.2f,%.2f,%.2f) W4=(%.2f,%.2f,%.2f|q=%.2f,%.2f,%.2f,%.2f)",
                           pw0.pos.x, pw0.pos.y, pw0.pos.z,
                           pw0.rot.x, pw0.rot.y, pw0.rot.z, pw0.rot.w,
                           pw4.pos.x, pw4.pos.y, pw4.pos.z,
                           pw4.rot.x, pw4.rot.y, pw4.rot.z, pw4.rot.w);
            }
        }
    }

    // Do NOT overwrite LOCAL_JOINTS post-AnimCtrl without rebuilding WORLD_LOCS (+0x38) —
    // keep Elena's native clip animations running smoothly while we wire FN_SKEL_UPDATE_WORLD (0x372100).
    RestoreAllJointScales(skel);
}

void P2PuppetManager::MirrorDirectSkeletonFromP1(bool syncWorldLocs) {
    if (!IsActive() || !p2CharCore_) return;
    uintptr_t p1 = GetLocalOldPlayer();
    uintptr_t p1Core = GetPlayerCharCore(p1);
    if (!p1Core) return;

    uintptr_t p1Skel = GetSkeletonFromCore(p1Core);
    uintptr_t p2Skel = GetSkeletonFromCore(p2CharCore_);
    if (!p1Skel || !p2Skel) return;

    uintptr_t p1Hier = RefAt<uintptr_t>(p1Skel, offsets::SkeletonOff::HIERARCHY);
    uintptr_t p2Hier = RefAt<uintptr_t>(p2Skel, offsets::SkeletonOff::HIERARCHY);
    uintptr_t p1LocalsPtr = RefAt<uintptr_t>(p1Skel, offsets::SkeletonOff::LOCAL_JOINTS);
    uintptr_t p2LocalsPtr = RefAt<uintptr_t>(p2Skel, offsets::SkeletonOff::LOCAL_JOINTS);
    uintptr_t p1WorldsPtr = RefAt<uintptr_t>(p1Skel, offsets::SkeletonOff::WORLD_LOCS);
    uintptr_t p2WorldsPtr = RefAt<uintptr_t>(p2Skel, offsets::SkeletonOff::WORLD_LOCS);
    if (!p1Hier || !p2Hier) return;

    const uint16_t p1LocalCnt = RefAt<uint16_t>(p1Hier, 0x0E);
    const uint16_t p2LocalCnt = RefAt<uint16_t>(p2Hier, 0x0E);
    const uint16_t p1WorldCnt = RefAt<uint16_t>(p1Hier, 0x0C);
    const uint16_t p2WorldCnt = RefAt<uint16_t>(p2Hier, 0x0C);

    static ULONGLONG lastSnapMs = 0;
    static int snapCount = 0;
    const ULONGLONG now = GetTickCount64();
    if (snapCount < 4 && now - lastSnapMs >= 1500) {
        lastSnapMs = now;
        ++snapCount;

        const auto& p1Pos = RefAt<Vec4>(p1Core, offsets::CharCoreOff::POS);
        const auto& p2Pos = RefAt<Vec4>(p2CharCore_, offsets::CharCoreOff::POS);
        uintptr_t p2Draw = RefAt<uintptr_t>(p2CharCore_, offsets::CharCoreOff::DRAW_CONTROL);

        hooks::Log("[coop] SkelSnap#%d: P1(local=%u,world=%u,pos=(%.2f,%.2f,%.2f),skel=0x%llX) P2(local=%u,world=%u,pos=(%.2f,%.2f,%.2f),skel=0x%llX)",
                   snapCount,
                   p1LocalCnt, p1WorldCnt, p1Pos.x, p1Pos.y, p1Pos.z,
                   static_cast<unsigned long long>(p1Skel),
                   p2LocalCnt, p2WorldCnt, p2Pos.x, p2Pos.y, p2Pos.z,
                   static_cast<unsigned long long>(p2Skel));

        if (snapCount == 1) {
            uint64_t d[8]{};
            uint64_t s[8]{};
            for (int k = 0; k < 8; ++k) {
                SafeRead(p2Draw + static_cast<uintptr_t>(k) * 8, d[k]);
                SafeRead(p2Skel + static_cast<uintptr_t>(k) * 8, s[k]);
            }
            hooks::Log("[coop]   P2 DrawCtrl(0x%llX) +00..+38: %llX %llX %llX %llX %llX %llX %llX %llX",
                       static_cast<unsigned long long>(p2Draw),
                       static_cast<unsigned long long>(d[0]), static_cast<unsigned long long>(d[1]),
                       static_cast<unsigned long long>(d[2]), static_cast<unsigned long long>(d[3]),
                       static_cast<unsigned long long>(d[4]), static_cast<unsigned long long>(d[5]),
                       static_cast<unsigned long long>(d[6]), static_cast<unsigned long long>(d[7]));
            hooks::Log("[coop]   P2 Skel(0x%llX)     +00..+38: %llX %llX %llX %llX %llX %llX %llX %llX",
                       static_cast<unsigned long long>(p2Skel),
                       static_cast<unsigned long long>(s[0]), static_cast<unsigned long long>(s[1]),
                       static_cast<unsigned long long>(s[2]), static_cast<unsigned long long>(s[3]),
                       static_cast<unsigned long long>(s[4]), static_cast<unsigned long long>(s[5]),
                       static_cast<unsigned long long>(s[6]), static_cast<unsigned long long>(s[7]));
        }

        if (p1LocalsPtr && p1LocalCnt > 4) {
            const auto* l = reinterpret_cast<const LocalJoint*>(p1LocalsPtr);
            hooks::Log("[coop]   P1 Local[0]=(%.3f,%.3f,%.3f | q=%.2f,%.2f,%.2f,%.2f) Local[4]=(%.3f,%.3f,%.3f | q=%.2f,%.2f,%.2f,%.2f)",
                       l[0].translation.x, l[0].translation.y, l[0].translation.z,
                       l[0].rotation.x, l[0].rotation.y, l[0].rotation.z, l[0].rotation.w,
                       l[4].translation.x, l[4].translation.y, l[4].translation.z,
                       l[4].rotation.x, l[4].rotation.y, l[4].rotation.z, l[4].rotation.w);
        }
        if (p1WorldsPtr && p1WorldCnt > 4) {
            const auto* w = reinterpret_cast<const WorldLoc*>(p1WorldsPtr);
            hooks::Log("[coop]   P1 World[0]=(%.3f,%.3f,%.3f | q=%.2f,%.2f,%.2f,%.2f) World[4]=(%.3f,%.3f,%.3f | q=%.2f,%.2f,%.2f,%.2f)",
                       w[0].pos.x, w[0].pos.y, w[0].pos.z,
                       w[0].rot.x, w[0].rot.y, w[0].rot.z, w[0].rot.w,
                       w[4].pos.x, w[4].pos.y, w[4].pos.z,
                       w[4].rot.x, w[4].rot.y, w[4].rot.z, w[4].rot.w);
        }
    }

    if (p1LocalsPtr && p2LocalsPtr) {
        const uint16_t cnt = p1LocalCnt < p2LocalCnt ? p1LocalCnt : p2LocalCnt;
        std::memcpy(reinterpret_cast<void*>(p2LocalsPtr),
                    reinterpret_cast<const void*>(p1LocalsPtr),
                    static_cast<size_t>(cnt) * sizeof(LocalJoint));
    }

    if (syncWorldLocs && p1WorldsPtr && p2WorldsPtr) {
        const uint16_t cnt = p1WorldCnt < p2WorldCnt ? p1WorldCnt : p2WorldCnt;
        const auto* src = reinterpret_cast<const WorldLoc*>(p1WorldsPtr);
        auto* dst = reinterpret_cast<WorldLoc*>(p2WorldsPtr);

        const auto& p1Pos = RefAt<Vec4>(p1Core, offsets::CharCoreOff::POS);
        const auto& p2Pos = RefAt<Vec4>(p2CharCore_, offsets::CharCoreOff::POS);

        float dxWorld = src[0].pos.x - p1Pos.x;
        float dyWorld = src[0].pos.y - p1Pos.y;
        float dzWorld = src[0].pos.z - p1Pos.z;
        float dWorldSq = dxWorld * dxWorld + dyWorld * dyWorld + dzWorld * dzWorld;
        float dOriginSq = src[0].pos.x * src[0].pos.x + src[0].pos.y * src[0].pos.y + src[0].pos.z * src[0].pos.z;
        const bool isWorldSpace = (cnt > 0) && (dWorldSq < dOriginSq);

        const float shiftX = isWorldSpace ? (p2Pos.x - p1Pos.x) : 0.0f;
        const float shiftY = isWorldSpace ? (p2Pos.y - p1Pos.y) : 0.0f;
        const float shiftZ = isWorldSpace ? (p2Pos.z - p1Pos.z) : 0.0f;

        for (uint16_t i = 0; i < cnt; ++i) {
            dst[i] = src[i];
            dst[i].pos.x += shiftX;
            dst[i].pos.y += shiftY;
            dst[i].pos.z += shiftZ;
        }

        static bool loggedWorld = false;
        if (!loggedWorld) {
            loggedWorld = true;
            hooks::Log("[coop] First WorldLoc mirror OK (copied %u bones, worldSpace=%d, shift=(%.2f,%.2f,%.2f))",
                       static_cast<unsigned>(cnt), isWorldSpace ? 1 : 0, shiftX, shiftY, shiftZ);
        }
    }
}

void P2PuppetManager::DebugLogP2Bone4(const char* stage) {
    if (!IsActive() || !p2CharCore_) return;
    uintptr_t p2Skel = GetSkeletonFromCore(p2CharCore_);
    if (!p2Skel) return;
    uintptr_t p2WorldsPtr = RefAt<uintptr_t>(p2Skel, offsets::SkeletonOff::WORLD_LOCS);
    uintptr_t p2Hier = RefAt<uintptr_t>(p2Skel, offsets::SkeletonOff::HIERARCHY);
    if (!p2WorldsPtr || !p2Hier) return;
    if (RefAt<uint16_t>(p2Hier, 0x0C) <= 4) return;
    const auto* w = reinterpret_cast<const WorldLoc*>(p2WorldsPtr);
    hooks::Log("[coop] BoneCheck(%s): P2 World[4]=(%.3f,%.3f,%.3f | q=%.2f,%.2f,%.2f,%.2f)",
               stage, w[4].pos.x, w[4].pos.y, w[4].pos.z,
               w[4].rot.x, w[4].rot.y, w[4].rot.z, w[4].rot.w);
}

void P2PuppetManager::SetAiFrozen(bool frozen) {
    aiFrozen_ = frozen;
    hasPrevSamplePos_ = false;
    smoothedSpeed_ = 0.0f;
    currentClip_ = nullptr;
    if (!frozen) {
        hasRemoteState_ = false;
    }
    if (!IsActive() || !p2Npc_) {
        uintptr_t slotVal = 0;
        uint32_t procId = 0;
        if (p2Handle_.slot) SafeRead(reinterpret_cast<uintptr_t>(p2Handle_.slot), slotVal);
        if (slotVal) SafeRead(slotVal + offsets::ProcessNpcOff::HANDLE_ID, procId);
        hooks::Log("[coop] P2 SetAiFrozen(%d) aborted: IsActive=0 (slot=0x%llX *slot=0x%llX expectedProc=0x%llX procId=0x%X expectedId=0x%X)",
                   frozen ? 1 : 0,
                   static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(p2Handle_.slot)),
                   static_cast<unsigned long long>(slotVal),
                   static_cast<unsigned long long>(p2ProcessNpc_),
                   procId, p2Handle_.id);
        return;
    }
    if (frozen) {
        RefAt<int32_t>(p2Npc_, offsets::NpcOff::AI_STATE) = 4;
        RefAt<uint32_t>(p2Npc_, offsets::NpcOff::BEHAVIOR_MASK) = 0;
    } else {
        RefAt<int32_t>(p2Npc_, offsets::NpcOff::AI_STATE) = (origAiState_ == 4 ? 0 : origAiState_);
        RefAt<uint32_t>(p2Npc_, offsets::NpcOff::BEHAVIOR_MASK) = (origBehMask_ == 0 ? 0x00FFFFFFu : origBehMask_);
    }
    hooks::Log("[coop] P2 SetAiFrozen(%d) -> AI_STATE=%d, MASK=0x%X",
               frozen ? 1 : 0,
               RefAt<int32_t>(p2Npc_, offsets::NpcOff::AI_STATE),
               RefAt<uint32_t>(p2Npc_, offsets::NpcOff::BEHAVIOR_MASK));
}

void P2PuppetManager::DumpAnimControlState(const char* tag, uintptr_t animCtrl) {
    if (!animCtrl) {
        hooks::Log("[coop] AnimCtrl(%s): null", tag);
        return;
    }
    uint64_t q[10]{};
    for (int i = 0; i < 10; ++i) {
        SafeRead(animCtrl + static_cast<uintptr_t>(i) * 8, q[i]);
    }
    const uintptr_t vtRva = (q[0] >= offsets::g_guestBase && q[0] < offsets::g_guestBase + 0x04000000ULL)
                                ? (q[0] - offsets::g_guestBase) : 0;
    hooks::Log("[coop] AnimCtrl(%s @ 0x%llX): vtRva=0x%llX +18=%llX animActor(+20)=%llX +28=%llX ch0(+30)=%llX ch1(+38)=%llX ch2(+40)=%llX",
               tag,
               static_cast<unsigned long long>(animCtrl),
               static_cast<unsigned long long>(vtRva),
               static_cast<unsigned long long>(q[3]),
               static_cast<unsigned long long>(q[4]),
               static_cast<unsigned long long>(q[5]),
               static_cast<unsigned long long>(q[6]),
               static_cast<unsigned long long>(q[7]),
               static_cast<unsigned long long>(q[8]));

    const uintptr_t ch0 = static_cast<uintptr_t>(q[6]);
    if (ch0) {
        uint64_t c[8]{};
        for (int i = 0; i < 8; ++i) SafeRead(ch0 + static_cast<uintptr_t>(i) * 8, c[i]);
        hooks::Log("[coop]   Ch0(0x%llX): %llX %llX %llX %llX %llX %llX %llX %llX",
                   static_cast<unsigned long long>(ch0),
                   static_cast<unsigned long long>(c[0]), static_cast<unsigned long long>(c[1]),
                   static_cast<unsigned long long>(c[2]), static_cast<unsigned long long>(c[3]),
                   static_cast<unsigned long long>(c[4]), static_cast<unsigned long long>(c[5]),
                   static_cast<unsigned long long>(c[6]), static_cast<unsigned long long>(c[7]));
    }
}

static bool EqualsAsciiCI(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (std::tolower(static_cast<unsigned char>(*a)) !=
            std::tolower(static_cast<unsigned char>(*b))) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

static bool ContainsAsciiCI(const char* haystack, const char* needle) {
    if (!haystack || !needle) return false;
    const size_t nlen = std::strlen(needle);
    for (const char* p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               std::tolower(static_cast<unsigned char>(p[i])) ==
                   std::tolower(static_cast<unsigned char>(needle[i]))) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static uint32_t CalcCrc32Lower(const char* s) {
    uint32_t crc = 0xFFFFFFFFu;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p; ++p) {
        uint8_t c = static_cast<uint8_t>(std::tolower(*p));
        crc ^= c;
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

static bool ReadCStringBounded(uintptr_t ptr, uintptr_t regStart, uintptr_t regEnd, char* out, size_t cap) {
    if (ptr < regStart || ptr + 4 > regEnd) return false;
    const char* s = reinterpret_cast<const char*>(ptr);
    size_t len = 0;
    while (len + 1 < cap && (ptr + len) < regEnd) {
        const unsigned char c = static_cast<unsigned char>(s[len]);
        if (c == 0) {
            out[len] = 0;
            return len >= 2;
        }
        if (c < 0x20 || c > 0x7E) return false;
        out[len++] = static_cast<char>(c);
    }
    return false;
}

void P2PuppetManager::DumpAnimActorAndChannels(const char* tag, uintptr_t animCtrl) {
    if (!animCtrl) {
        hooks::Log("[coop] AnimDump(%s): null animCtrl", tag);
        return;
    }
    uintptr_t animActor = 0;
    SafeRead(animCtrl + 0x20, animActor);
    hooks::Log("[coop] AnimDump(%s): ctrl=0x%llX animActor=0x%llX",
               tag, static_cast<unsigned long long>(animCtrl), static_cast<unsigned long long>(animActor));
    if (!animActor) return;

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(animActor), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT) {
        return;
    }
    const uintptr_t regStart = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    const uintptr_t regEnd = regStart + mbi.RegionSize;
    auto findClip = offsets::GuestPtr<AnimFindClipFn>(offsets::FN_ANIM_FIND_CLIP);

    if (animActor != cachedAnimActor_) {
        cachedAnimActor_ = animActor;
        clipIdle_ = clipWalk_ = clipJog_ = clipRun_ = clipReady_ = nullptr;
        clipJump_ = clipFall_ = clipLand_ = clipHang_ = clipClimb_ = clipCrouch_ = clipStairs_ = clipRoll_ = nullptr;
        crcIdle_ = crcWalk_ = crcJog_ = crcRun_ = crcReady_ = 0;
        crcJump_ = crcFall_ = crcLand_ = crcHang_ = crcClimb_ = crcCrouch_ = crcStairs_ = crcRoll_ = 0;
    }

    uintptr_t ch0InitialClip = 0;
    uint32_t ch0InitialCrc = 0;

    // Inspect active channels and decode their AnimClip* (+0x00 namePtr, +0x08 crc, +0x10 animActor)
    for (int chIdx : {0, 1, 2, 3, 11, 12, 13}) {
        uintptr_t ch = 0;
        if (!SafeRead(animCtrl + 0x30 + static_cast<uintptr_t>(chIdx) * 8, ch) || !ch) continue;
        uint64_t cw[8]{};
        for (int i = 0; i < 8; ++i) SafeRead(ch + static_cast<uintptr_t>(i) * 8, cw[i]);
        const uintptr_t node10 = static_cast<uintptr_t>(cw[2]);
        uintptr_t clipPtr = 0;
        if (node10) SafeRead(node10 + 0x10, clipPtr);
        char clipName[64] = "?";
        uint32_t clipCrc = 0;
        void* found = nullptr;
        if (clipPtr >= regStart && clipPtr + 0x18 <= regEnd) {
            const uintptr_t namePtr = *reinterpret_cast<const uintptr_t*>(clipPtr);
            clipCrc = *reinterpret_cast<const uint32_t*>(clipPtr + 0x08);
            ReadCStringBounded(namePtr, regStart, regEnd, clipName, sizeof(clipName));
            if (clipCrc) found = findClip(animActor, clipCrc);
            if (chIdx == 0) {
                ch0InitialClip = found ? reinterpret_cast<uintptr_t>(found) : clipPtr;
                ch0InitialCrc = clipCrc;
            }
        }
        hooks::Log("[coop]   Ch[%d] tag=0x%08X +28=%llX clip=0x%llX crc=0x%08X(hit=%p) name=\"%s\"",
                   chIdx,
                   static_cast<unsigned>(cw[0] & 0xFFFFFFFFULL),
                   static_cast<unsigned long long>(cw[5]),
                   static_cast<unsigned long long>(clipPtr),
                   clipCrc, found, clipName);
    }

    // Fast (<0.2ms) single-region scan for all AnimClip descriptors (*(+0x10) == animActor)
    const uintptr_t scanStart = (animActor + 0x80 + 7) & ~uintptr_t(7);
    const uintptr_t scanMax = animActor + 0x14000;
    const uintptr_t scanEnd = scanMax < regEnd ? scanMax : regEnd;

    int totalClips = 0;
    int locoLogged = 0;
    int parkourLogged = 0;
    int firstFewLogged = 0;

    void* idleFb = nullptr; uint32_t idleFbCrc = 0;
    void* walkFb = nullptr; uint32_t walkFbCrc = 0;
    void* jogFb  = nullptr; uint32_t jogFbCrc  = 0;
    void* runFb  = nullptr; uint32_t runFbCrc  = 0;

    for (uintptr_t p = scanStart; p + 0x18 <= scanEnd; p += 8) {
        if (*reinterpret_cast<const uintptr_t*>(p + 0x10) != animActor) continue;
        const uintptr_t namePtr = *reinterpret_cast<const uintptr_t*>(p);
        char nameBuf[64]{};
        if (!ReadCStringBounded(namePtr, regStart, regEnd, nameBuf, sizeof(nameBuf))) continue;

        const uint32_t clipCrc = *reinterpret_cast<const uint32_t*>(p + 0x08);
        ++totalClips;

        void* resolved = clipCrc ? findClip(animActor, clipCrc) : nullptr;
        void* usable = resolved ? resolved : reinterpret_cast<void*>(p);

        if (EqualsAsciiCI(nameBuf, "s_idle")) { clipIdle_ = usable; crcIdle_ = clipCrc; }
        else if (EqualsAsciiCI(nameBuf, "nw-idle") || EqualsAsciiCI(nameBuf, "idle-tense") || EqualsAsciiCI(nameBuf, "amb-idle")) {
            if (!idleFb || EqualsAsciiCI(nameBuf, "nw-idle")) { idleFb = usable; idleFbCrc = clipCrc; }
        }
        if (EqualsAsciiCI(nameBuf, "s_idle-tense") || EqualsAsciiCI(nameBuf, "nw-idle-ready")) {
            if (!clipReady_ || EqualsAsciiCI(nameBuf, "s_idle-tense")) { clipReady_ = usable; crcReady_ = clipCrc; }
        }

        if (EqualsAsciiCI(nameBuf, "s_walk")) { clipWalk_ = usable; crcWalk_ = clipCrc; }
        else if (EqualsAsciiCI(nameBuf, "nw-walk") || EqualsAsciiCI(nameBuf, "s_test-walk") || ContainsAsciiCI(nameBuf, "walk")) {
            if (!walkFb || EqualsAsciiCI(nameBuf, "nw-walk")) { walkFb = usable; walkFbCrc = clipCrc; }
        }

        if (EqualsAsciiCI(nameBuf, "s_test-run-slow") || EqualsAsciiCI(nameBuf, "nw-jog")) {
            if (!clipJog_ || EqualsAsciiCI(nameBuf, "s_test-run-slow")) { clipJog_ = usable; crcJog_ = clipCrc; }
        } else if (EqualsAsciiCI(nameBuf, "s_test-run") || ContainsAsciiCI(nameBuf, "jog")) {
            if (!jogFb) { jogFb = usable; jogFbCrc = clipCrc; }
        }

        if (EqualsAsciiCI(nameBuf, "s_run")) { clipRun_ = usable; crcRun_ = clipCrc; }
        else if (EqualsAsciiCI(nameBuf, "nw-run") || EqualsAsciiCI(nameBuf, "s_test-run-fast") || EqualsAsciiCI(nameBuf, "s_test-run-hard")) {
            if (!runFb || EqualsAsciiCI(nameBuf, "nw-run")) { runFb = usable; runFbCrc = clipCrc; }
        }

        // Filter out cutscene / prop-specific scripted clips so we pick true locomotion/parkour clips
        const bool isJunkParkour =
            ContainsAsciiCI(nameBuf, "igc-") || ContainsAsciiCI(nameBuf, "crane") ||
            ContainsAsciiCI(nameBuf, "torch") || ContainsAsciiCI(nameBuf, "bridge") ||
            ContainsAsciiCI(nameBuf, "filming") || ContainsAsciiCI(nameBuf, "port") ||
            ContainsAsciiCI(nameBuf, "wire") || ContainsAsciiCI(nameBuf, "pillar") ||
            ContainsAsciiCI(nameBuf, "jetski") || ContainsAsciiCI(nameBuf, "water") ||
            ContainsAsciiCI(nameBuf, "broken") || ContainsAsciiCI(nameBuf, "ocean") ||
            ContainsAsciiCI(nameBuf, "boat") || ContainsAsciiCI(nameBuf, "cutscene") ||
            ContainsAsciiCI(nameBuf, "cinema");

        // Parkour / traversal clip matching (jump, fall, land, hang/ledge, climb/mantle, crouch, stairs, roll)
        if (!isJunkParkour) {
            const bool isJumpWord = ContainsAsciiCI(nameBuf, "jump") && !ContainsAsciiCI(nameBuf, "idle");
            if (isJumpWord) {
                const bool isGenericJump = !ContainsAsciiCI(nameBuf, "temple") && !ContainsAsciiCI(nameBuf, "down");
                if (!clipJump_ || isGenericJump) {
                    clipJump_ = usable; crcJump_ = clipCrc;
                }
            }
            if (ContainsAsciiCI(nameBuf, "fall") || ContainsAsciiCI(nameBuf, "drop-down") || ContainsAsciiCI(nameBuf, "jumps-down")) {
                if (!clipFall_ || ContainsAsciiCI(nameBuf, "fall")) {
                    clipFall_ = usable; crcFall_ = clipCrc;
                }
            }
            if (ContainsAsciiCI(nameBuf, "land") && !clipLand_) {
                clipLand_ = usable; crcLand_ = clipCrc;
            }
            if (ContainsAsciiCI(nameBuf, "hang") || ContainsAsciiCI(nameBuf, "ledge") ||
                ContainsAsciiCI(nameBuf, "shimmy") || ContainsAsciiCI(nameBuf, "grab")) {
                const bool isPreferredHang = ContainsAsciiCI(nameBuf, "hang-idle") || ContainsAsciiCI(nameBuf, "ledge-idle") ||
                                             ContainsAsciiCI(nameBuf, "shimmy") || ContainsAsciiCI(nameBuf, "hang") ||
                                             ContainsAsciiCI(nameBuf, "ledge");
                if (!clipHang_ || isPreferredHang) {
                    clipHang_ = usable; crcHang_ = clipCrc;
                }
            }
            if (ContainsAsciiCI(nameBuf, "climb") || ContainsAsciiCI(nameBuf, "mantle") ||
                ContainsAsciiCI(nameBuf, "vault") || ContainsAsciiCI(nameBuf, "pull-up")) {
                const bool isPreferredClimb = ContainsAsciiCI(nameBuf, "mantle") || ContainsAsciiCI(nameBuf, "vault") ||
                                              ContainsAsciiCI(nameBuf, "pull-up") || ContainsAsciiCI(nameBuf, "climb-up");
                if (!clipClimb_ || isPreferredClimb) {
                    clipClimb_ = usable; crcClimb_ = clipCrc;
                }
            }
            if (EqualsAsciiCI(nameBuf, "amb-crouch-cycle") || (ContainsAsciiCI(nameBuf, "crouch") && !clipCrouch_)) {
                clipCrouch_ = usable; crcCrouch_ = clipCrc;
            }
            if (EqualsAsciiCI(nameBuf, "stairs-up") || EqualsAsciiCI(nameBuf, "stairs-down")) {
                if (!clipStairs_ || EqualsAsciiCI(nameBuf, "stairs-up")) {
                    clipStairs_ = usable; crcStairs_ = clipCrc;
                }
            } else if (ContainsAsciiCI(nameBuf, "stair") && !clipStairs_) {
                clipStairs_ = usable; crcStairs_ = clipCrc;
            }
            if ((ContainsAsciiCI(nameBuf, "roll") || ContainsAsciiCI(nameBuf, "dive") || ContainsAsciiCI(nameBuf, "evade")) && !clipRoll_) {
                clipRoll_ = usable; crcRoll_ = clipCrc;
            }
        }

        const bool isParkour = !isJunkParkour && (
            ContainsAsciiCI(nameBuf, "jump") || ContainsAsciiCI(nameBuf, "fall") ||
            ContainsAsciiCI(nameBuf, "drop") || ContainsAsciiCI(nameBuf, "land") ||
            ContainsAsciiCI(nameBuf, "hang") || ContainsAsciiCI(nameBuf, "ledge") ||
            ContainsAsciiCI(nameBuf, "grab") || ContainsAsciiCI(nameBuf, "climb") ||
            ContainsAsciiCI(nameBuf, "mantle") || ContainsAsciiCI(nameBuf, "shimmy") ||
            ContainsAsciiCI(nameBuf, "vault") || ContainsAsciiCI(nameBuf, "crouch") ||
            ContainsAsciiCI(nameBuf, "stair") || ContainsAsciiCI(nameBuf, "roll") ||
            ContainsAsciiCI(nameBuf, "dive") || ContainsAsciiCI(nameBuf, "evade") ||
            ContainsAsciiCI(nameBuf, "ladder") || ContainsAsciiCI(nameBuf, "swing"));

        const bool isLocoOrCombat =
            ContainsAsciiCI(nameBuf, "walk") || ContainsAsciiCI(nameBuf, "run") ||
            ContainsAsciiCI(nameBuf, "jog") || ContainsAsciiCI(nameBuf, "idle") ||
            ContainsAsciiCI(nameBuf, "stand") || ContainsAsciiCI(nameBuf, "breath") ||
            ContainsAsciiCI(nameBuf, "aim") || ContainsAsciiCI(nameBuf, "pistol") ||
            ContainsAsciiCI(nameBuf, "rifle") || ContainsAsciiCI(nameBuf, "strafe") ||
            ContainsAsciiCI(nameBuf, "move") || ContainsAsciiCI(nameBuf, "turn");

        if ((isParkour && parkourLogged < 70) || (isLocoOrCombat && locoLogged < 20) || firstFewLogged < 5) {
            if (isParkour) ++parkourLogged;
            else if (isLocoOrCombat) ++locoLogged;
            else ++firstFewLogged;
            const uint32_t stdCrc = CalcCrc32Lower(nameBuf);
            hooks::Log("[coop]   Clip[%d] ptr=0x%llX crc=0x%08X(std=0x%08X, hit=%p) name=\"%s\"",
                       totalClips - 1, static_cast<unsigned long long>(p),
                       clipCrc, stdCrc, resolved, nameBuf);
        }
    }

    if (!clipIdle_) {
        if (idleFb) { clipIdle_ = idleFb; crcIdle_ = idleFbCrc; }
        else if (ch0InitialClip) { clipIdle_ = reinterpret_cast<void*>(ch0InitialClip); crcIdle_ = ch0InitialCrc; }
    }
    if (!clipWalk_ && walkFb) { clipWalk_ = walkFb; crcWalk_ = walkFbCrc; }
    if (!clipJog_ && jogFb) { clipJog_ = jogFb; crcJog_ = jogFbCrc; }
    if (!clipRun_ && runFb) { clipRun_ = runFb; crcRun_ = runFbCrc; }

    hooks::Log("[coop] AnimDump(%s): scanned %d clips | Loco: idle=%p(0x%X) walk=%p(0x%X) jog=%p(0x%X) run=%p(0x%X) ready=%p(0x%X)",
               tag, totalClips,
               clipIdle_, crcIdle_, clipWalk_, crcWalk_,
               clipJog_, crcJog_, clipRun_, crcRun_, clipReady_, crcReady_);
    hooks::Log("[coop] AnimDump(%s): Parkour: jump=%p(0x%X) fall=%p(0x%X) land=%p(0x%X) hang=%p(0x%X) climb=%p(0x%X) crouch=%p(0x%X) stairs=%p(0x%X) roll=%p(0x%X)",
               tag,
               clipJump_, crcJump_, clipFall_, crcFall_, clipLand_, crcLand_,
               clipHang_, crcHang_, clipClimb_, crcClimb_, clipCrouch_, crcCrouch_,
               clipStairs_, crcStairs_, clipRoll_, crcRoll_);
}

void P2PuppetManager::DumpP1AnimAndPoseState(const char* tag) {
    uintptr_t p1 = GetLocalOldPlayer();
    uintptr_t p1Core = GetPlayerCharCore(p1);
    if (!p1 || !p1Core) {
        hooks::Log("[coop] P1Dump(%s): p1=0x%llX p1Core=0x%llX (missing)",
                   tag, static_cast<unsigned long long>(p1), static_cast<unsigned long long>(p1Core));
        return;
    }

    uintptr_t draw = 0, loco = 0, animState = 0, npcAnim = 0, coll = 0;
    SafeRead(p1Core + offsets::CharCoreOff::DRAW_CONTROL, draw);
    SafeRead(p1Core + offsets::CharCoreOff::LOCO_ANIM_CONTROL, loco);
    SafeRead(p1Core + offsets::CharCoreOff::ANIM_STATE, animState);
    SafeRead(p1Core + offsets::CharCoreOff::NPC_ANIM_CONTROL, npcAnim);
    SafeRead(p1Core + offsets::CharCoreOff::SPATIAL_TRANSFORM + 8, coll);

    Vec4 pos{};
    Quat rot{};
    SafeRead(p1Core + offsets::CharCoreOff::POS, pos);
    SafeRead(p1Core + offsets::CharCoreOff::ROT, rot);

    hooks::Log("[coop] P1Dump(%s): p1=0x%llX core=0x%llX pos=(%.2f,%.2f,%.2f) rot=(%.2f,%.2f,%.2f,%.2f) draw=0x%llX loco=0x%llX animState=0x%llX npcAnim=0x%llX coll=0x%llX",
               tag,
               static_cast<unsigned long long>(p1), static_cast<unsigned long long>(p1Core),
               pos.x, pos.y, pos.z, rot.x, rot.y, rot.z, rot.w,
               static_cast<unsigned long long>(draw), static_cast<unsigned long long>(loco),
               static_cast<unsigned long long>(animState), static_cast<unsigned long long>(npcAnim),
               static_cast<unsigned long long>(coll));

    if (loco) {
        uint64_t lw[16]{};
        for (int i = 0; i < 16; ++i) SafeRead(loco + static_cast<uintptr_t>(i) * 8, lw[i]);
        hooks::Log("[coop]   P1 Loco(0x%llX) +00..+38: %llX %llX %llX %llX %llX %llX %llX %llX",
                   static_cast<unsigned long long>(loco),
                   static_cast<unsigned long long>(lw[0]), static_cast<unsigned long long>(lw[1]),
                   static_cast<unsigned long long>(lw[2]), static_cast<unsigned long long>(lw[3]),
                   static_cast<unsigned long long>(lw[4]), static_cast<unsigned long long>(lw[5]),
                   static_cast<unsigned long long>(lw[6]), static_cast<unsigned long long>(lw[7]));
        hooks::Log("[coop]   P1 Loco(0x%llX) +40..+78: %llX %llX %llX %llX %llX %llX %llX %llX",
                   static_cast<unsigned long long>(loco),
                   static_cast<unsigned long long>(lw[8]), static_cast<unsigned long long>(lw[9]),
                   static_cast<unsigned long long>(lw[10]), static_cast<unsigned long long>(lw[11]),
                   static_cast<unsigned long long>(lw[12]), static_cast<unsigned long long>(lw[13]),
                   static_cast<unsigned long long>(lw[14]), static_cast<unsigned long long>(lw[15]));
    }
    if (animState) {
        uint64_t sw[16]{};
        for (int i = 0; i < 16; ++i) SafeRead(animState + static_cast<uintptr_t>(i) * 8, sw[i]);
        hooks::Log("[coop]   P1 AnimState(0x%llX) +00..+38: %llX %llX %llX %llX %llX %llX %llX %llX",
                   static_cast<unsigned long long>(animState),
                   static_cast<unsigned long long>(sw[0]), static_cast<unsigned long long>(sw[1]),
                   static_cast<unsigned long long>(sw[2]), static_cast<unsigned long long>(sw[3]),
                   static_cast<unsigned long long>(sw[4]), static_cast<unsigned long long>(sw[5]),
                   static_cast<unsigned long long>(sw[6]), static_cast<unsigned long long>(sw[7]));
        hooks::Log("[coop]   P1 AnimState(0x%llX) +40..+78: %llX %llX %llX %llX %llX %llX %llX %llX",
                   static_cast<unsigned long long>(animState),
                   static_cast<unsigned long long>(sw[8]), static_cast<unsigned long long>(sw[9]),
                   static_cast<unsigned long long>(sw[10]), static_cast<unsigned long long>(sw[11]),
                   static_cast<unsigned long long>(sw[12]), static_cast<unsigned long long>(sw[13]),
                   static_cast<unsigned long long>(sw[14]), static_cast<unsigned long long>(sw[15]));
    }

    uintptr_t p1Skel = GetSkeletonFromCore(p1Core);
    if (p1Skel) {
        uintptr_t p1LocalsPtr = 0;
        SafeRead(p1Skel + offsets::SkeletonOff::LOCAL_JOINTS, p1LocalsPtr);
        if (p1LocalsPtr) {
            for (int j : {0, 4}) {
                Vec4 v0{}, v1{}, v2{};
                const uintptr_t base = p1LocalsPtr + static_cast<uintptr_t>(j) * 0x30;
                SafeRead(base + 0x00, v0);
                SafeRead(base + 0x10, v1);
                SafeRead(base + 0x20, v2);
                hooks::Log("[coop]   P1 Local[%d] +00=(%.3f,%.3f,%.3f,%.3f) +10=(%.3f,%.3f,%.3f,%.3f) +20=(%.3f,%.3f,%.3f,%.3f)",
                           j, v0.x, v0.y, v0.z, v0.w, v1.x, v1.y, v1.z, v1.w, v2.x, v2.y, v2.z, v2.w);
            }
        }
    }
}

static uint32_t ReadActiveClipCrc(uintptr_t charCore) {
    auto isUserPtr = [](uintptr_t p) {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
    };
    uintptr_t animCtrl = 0;
    if (!SafeRead(charCore + offsets::CharCoreOff::NPC_ANIM_CONTROL, animCtrl) || !isUserPtr(animCtrl)) return 0;
    uintptr_t ch0 = 0;
    if (!SafeRead(animCtrl + 0x30, ch0) || !isUserPtr(ch0)) return 0;
    uintptr_t node10 = 0;
    if (!SafeRead(ch0 + 0x10, node10) || !isUserPtr(node10)) return 0;
    uintptr_t clipPtr = 0;
    if (!SafeRead(node10 + 0x10, clipPtr) || !isUserPtr(clipPtr)) return 0;
    uint32_t crc = 0;
    if (!SafeRead(clipPtr + 0x08, crc)) return 0;
    return crc;
}

static uint16_t CaptureSkeletonLocalJoints(uintptr_t core, net::CompressedJoint* outJoints, uint16_t maxOut, uint16_t& outTotal) {
    outTotal = 0;
    if (!core || !outJoints || maxOut == 0) return 0;
    auto isUserPtr = [](uintptr_t p) {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
    };
    uintptr_t skel = GetSkeletonFromCore(core);
    if (!skel) return 0;
    uintptr_t hierarchy = 0;
    uintptr_t jointsPtr = 0;
    if (!SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hierarchy) || !isUserPtr(hierarchy)) return 0;
    if (!SafeRead(skel + offsets::SkeletonOff::LOCAL_JOINTS, jointsPtr) || !isUserPtr(jointsPtr)) return 0;
    uint16_t localCount = 0;
    if (!SafeRead(hierarchy + 0x0E, localCount) || localCount == 0 || localCount > 256) return 0;
    outTotal = localCount;
    uint16_t count = localCount < maxOut ? localCount : maxOut;
    if (!IsReadableGuestMem(jointsPtr, static_cast<size_t>(count) * sizeof(LocalJoint))) return 0;
    const auto* src = reinterpret_cast<const LocalJoint*>(jointsPtr);
    for (uint16_t i = 0; i < count; ++i) {
        outJoints[i].tx = std::isfinite(src[i].translation.x) ? src[i].translation.x : 0.0f;
        outJoints[i].ty = std::isfinite(src[i].translation.y) ? src[i].translation.y : 0.0f;
        outJoints[i].tz = std::isfinite(src[i].translation.z) ? src[i].translation.z : 0.0f;
        float qx = std::isfinite(src[i].rotation.x) ? src[i].rotation.x : 0.0f;
        float qy = std::isfinite(src[i].rotation.y) ? src[i].rotation.y : 0.0f;
        float qz = std::isfinite(src[i].rotation.z) ? src[i].rotation.z : 0.0f;
        float qw = std::isfinite(src[i].rotation.w) ? src[i].rotation.w : 1.0f;
        outJoints[i].rot = net::PackQuat(qx, qy, qz, qw);
    }
    return count;
}

bool P2PuppetManager::CaptureLocalP1State(net::PlayerStatePacket& outPkt, uint16_t seq,
                                          net::PlayerPoseChunkPacket* outChunks, int maxChunks, int* outChunkCount) {
    if (outChunkCount) *outChunkCount = 0;
    uintptr_t player = GetLocalOldPlayer();
    uintptr_t core = GetPlayerCharCore(player);
    if (!player || !core) return false;

    std::memset(&outPkt, 0, sizeof(outPkt));
    outPkt.magic = net::PACKET_MAGIC;
    outPkt.type  = net::PacketType::PlayerState;
    outPkt.seq   = seq;

    Vec4 pos{};
    Quat rot{};
    if (!SafeRead(core + offsets::CharCoreOff::POS, pos) || !SafeRead(core + offsets::CharCoreOff::ROT, rot)) {
        return false;
    }
    if (!std::isfinite(pos.x) || !std::isfinite(pos.y) || !std::isfinite(pos.z)) return false;
    if (!std::isfinite(rot.x) || !std::isfinite(rot.y) || !std::isfinite(rot.z) || !std::isfinite(rot.w)) return false;

    outPkt.pos[0] = pos.x; outPkt.pos[1] = pos.y; outPkt.pos[2] = pos.z;
    outPkt.rot[0] = rot.x; outPkt.rot[1] = rot.y; outPkt.rot[2] = rot.z; outPkt.rot[3] = rot.w;

    outPkt.flags |= net::PLAYER_FLAG_IN_GAME;
    SafeRead(player + offsets::OldPlayerOff::HEALTH, outPkt.health);
    if (!std::isfinite(outPkt.health)) outPkt.health = 1.0f;
    if (outPkt.health > 0.0f) outPkt.flags |= net::PLAYER_FLAG_ALIVE;
    bool injured = false;
    SafeRead(player + offsets::OldPlayerOff::IS_INJURED, injured);
    if (injured) outPkt.flags |= net::PLAYER_FLAG_INJURED;
    outPkt.activeAnimCrc = ReadActiveClipCrc(core);

    // Derive vertical airborne/jump, roll, crouch, and ledge-hang motion flags from local P1 delta + pad
    static bool s_hasPrevP1Pos = false;
    static float s_prevP1X = 0.0f, s_prevP1Y = 0.0f, s_prevP1Z = 0.0f;
    static ULONGLONG s_prevP1Ms = 0;
    static uint32_t s_prevPadBtns = 0;
    static ULONGLONG s_rollUntilMs = 0;
    static uint32_t s_seenP1Crcs[25]{};
    static int s_seenP1CrcCount = 0;
    const ULONGLONG capNow = GetTickCount64();

    const uintptr_t localPadRva = hooks::IsGuestRole() ? 0x00AA3790ULL : 0x00AA3618ULL;
    uint32_t localBtns = 0;
    SafeRead(offsets::g_guestBase + localPadRva, localBtns);

    float instVy = 0.0f;
    float instSpd = 0.0f;
    if (s_hasPrevP1Pos && capNow > s_prevP1Ms && (capNow - s_prevP1Ms) <= 250) {
        const float dt = static_cast<float>(capNow - s_prevP1Ms) * 0.001f;
        const float dx = pos.x - s_prevP1X;
        const float dy = pos.y - s_prevP1Y;
        const float dz = pos.z - s_prevP1Z;
        if (dt > 0.005f && std::fabs(dy) < 4.0f) {
            instVy = dy / dt;
            instSpd = std::sqrt(dx * dx + dz * dz) / dt;
            if (instVy > 1.65f || instVy < -2.20f) {
                outPkt.flags |= net::PLAYER_FLAG_AIRBORNE;
            }
        }
    }

    // Circle (0x2000) pressed while moving triggers roll flag briefly; held while still triggers crouch.
    const bool circleNow = (localBtns & 0x00002000u) != 0;
    const bool circlePrev = (s_prevPadBtns & 0x00002000u) != 0;
    if (circleNow && !circlePrev && instSpd > 1.6f) {
        s_rollUntilMs = capNow + 420;
    }
    if (capNow < s_rollUntilMs) {
        outPkt.flags |= net::PLAYER_FLAG_ROLL;
    } else if (circleNow && instSpd < 1.6f) {
        outPkt.flags |= net::PLAYER_FLAG_CROUCH;
    }
    s_prevPadBtns = localBtns;

    if (outPkt.activeAnimCrc != 0 && s_seenP1CrcCount < 25) {
        bool already = false;
        for (int i = 0; i < s_seenP1CrcCount; ++i) {
            if (s_seenP1Crcs[i] == outPkt.activeAnimCrc) { already = true; break; }
        }
        if (!already) {
            s_seenP1Crcs[s_seenP1CrcCount++] = outPkt.activeAnimCrc;
            hooks::Log("[coop] P1AnimCrc[%d]: crc=0x%08X spd=%.2f vy=%.2f btns=0x%06X",
                       s_seenP1CrcCount - 1, outPkt.activeAnimCrc, instSpd, instVy, localBtns);
        }
    }

    if (!s_hasPrevP1Pos || (capNow - s_prevP1Ms) >= 20) {
        s_hasPrevP1Pos = true;
        s_prevP1X = pos.x;
        s_prevP1Y = pos.y;
        s_prevP1Z = pos.z;
        s_prevP1Ms = capNow;
    }

    // Always capture full-body LocalJoint pose (split across compact UDP chunks <= 64 bones each)
    net::CompressedJoint allJoints[net::MAX_TOTAL_SYNCED_JOINTS]{};
    uint16_t totalJoints = 0;
    const uint16_t captured = CaptureSkeletonLocalJoints(core, allJoints, net::MAX_TOTAL_SYNCED_JOINTS, totalJoints);
    const uint16_t primaryCount = captured < net::MAX_SYNCED_JOINTS ? captured : net::MAX_SYNCED_JOINTS;
    outPkt.jointCount = primaryCount;
    if (primaryCount > 0) {
        std::memcpy(outPkt.joints, allJoints, static_cast<size_t>(primaryCount) * sizeof(net::CompressedJoint));
    }

    int chunkCount = 0;
    if (outChunks && maxChunks > 0 && captured > primaryCount) {
        uint16_t offset = primaryCount;
        while (offset < captured && chunkCount < maxChunks) {
            uint16_t rem = static_cast<uint16_t>(captured - offset);
            uint16_t cnt = rem < net::POSE_CHUNK_JOINTS ? rem : net::POSE_CHUNK_JOINTS;
            auto& ch = outChunks[chunkCount++];
            std::memset(&ch, 0, sizeof(ch));
            ch.magic = net::PACKET_MAGIC;
            ch.type = net::PacketType::PlayerPoseChunk;
            ch.seq = seq;
            ch.jointOffset = offset;
            ch.jointCount = cnt;
            ch.totalJoints = captured;
            std::memcpy(ch.joints, &allJoints[offset], static_cast<size_t>(cnt) * sizeof(net::CompressedJoint));
            offset = static_cast<uint16_t>(offset + cnt);
        }
    }
    if (outChunkCount) *outChunkCount = chunkCount;

    static bool loggedFirstCap = false;
    if (!loggedFirstCap && captured > 0) {
        loggedFirstCap = true;
        hooks::Log("[coop] First CaptureLocalP1State pose OK: %u/%u bones (%u primary + %d extra chunks)",
                   static_cast<unsigned>(captured), static_cast<unsigned>(totalJoints),
                   static_cast<unsigned>(primaryCount), chunkCount);
    }
    return true;
}

void P2PuppetManager::RefreshHandle() {
    if (!p2Handle_.slot || p2Handle_.id == 0) return;
    uintptr_t slotVal = 0;
    if (!SafeRead(reinterpret_cast<uintptr_t>(p2Handle_.slot), slotVal)) return;
    if (slotVal == p2ProcessNpc_) return;

    // Verify if the engine relocated the exact same ProcessNpc inside the handle slot
    if (slotVal >= 0x10000ULL && slotVal < 0x00007FFFFFFFFFFFULL) {
        uintptr_t vt = 0;
        uint32_t hId = 0;
        uintptr_t newCore = 0;
        if (SafeRead(slotVal, vt) &&
            vt == offsets::g_guestBase + 0x00960880ULL &&
            SafeRead(slotVal + offsets::ProcessNpcOff::HANDLE_ID, hId) &&
            hId == p2Handle_.id &&
            SafeRead(slotVal + offsets::ProcessNpcOff::CHARACTER_CORE, newCore) &&
            newCore >= 0x10000ULL && newCore < 0x00007FFFFFFFFFFFULL) {
            p2ProcessNpc_ = slotVal;
            p2CharCore_ = newCore;
            p2Npc_ = slotVal + offsets::ProcessNpcOff::EMBEDDED_NPC;
            spawnedVisRefreshUntilMs_ = GetTickCount64() + 2000ULL;
            hooks::Log("[coop] Refreshed relocated P2 handle: proc=0x%llX core=0x%llX npc=0x%llX",
                       static_cast<unsigned long long>(p2ProcessNpc_),
                       static_cast<unsigned long long>(p2CharCore_),
                       static_cast<unsigned long long>(p2Npc_));
        }
    }
}

static bool IsValidNpcCore(uintptr_t core, uintptr_t& outNpc) {
    if (core < 0x10000ULL || core >= 0x00007FFFFFFFFFFFULL || (core & 0xFFFFFFFFULL) == 0xCCCCCCCCULL) {
        return false;
    }
    uintptr_t npc = 0;
    if (!SafeRead(core + offsets::CharCoreOff::NPC_PTR, npc)) return false;
    if (npc < 0x10000ULL || npc >= 0x00007FFFFFFFFFFFULL || (npc & 0xFFFFFFFFULL) == 0xCCCCCCCCULL) {
        return false;
    }
    uintptr_t backCore = 0;
    if (!SafeRead(npc + offsets::NpcOff::CHARACTER_CORE, backCore) || backCore != core) {
        return false;
    }
    outNpc = npc;
    return true;
}

static bool IsCoreDeadFlag(uintptr_t core) {
    uintptr_t focusable = 0;
    if (!SafeRead(core + offsets::CharCoreOff::FOCUSABLE, focusable)) return false;
    if (focusable < 0x10000ULL || focusable >= 0x00007FFFFFFFFFFFULL) return false;
    uint32_t fFlags = 0;
    if (!SafeRead(focusable + 0x18, fFlags)) return false;
    return (fFlags & 1u) != 0;
}

bool P2PuppetManager::GetNpcSyncInfo(uintptr_t npc, uint32_t& outHandleId, float outPos[3], uint8_t& outFaction) const {
    if (npc < 0x10000ULL || npc >= 0x00007FFFFFFFFFFFULL) return false;
    uintptr_t core = 0;
    if (!SafeRead(npc + offsets::NpcOff::CHARACTER_CORE, core)) return false;
    if (core < 0x10000ULL || core >= 0x00007FFFFFFFFFFFULL) return false;
    uint32_t hId = 0;
    int32_t faction = 0;
    Vec4 pos{};
    if (!SafeRead(core + offsets::CharCoreOff::HANDLE_ID, hId)) return false;
    if (!SafeRead(core + offsets::CharCoreOff::FACTION, faction)) return false;
    if (!SafeRead(core + offsets::CharCoreOff::POS, pos)) return false;
    outHandleId = hId;
    outFaction = static_cast<uint8_t>(faction & 0xFF);
    outPos[0] = pos.x;
    outPos[1] = pos.y;
    outPos[2] = pos.z;
    return true;
}

static inline bool IsAllyFaction(uint8_t faction) {
    return faction == 1 || faction == 6; // Sully reports faction=6 in u1_eboot.elf
}

struct TrackedNpcSyncState {
    uint32_t  handleId;
    uint8_t   faction;
    bool      hasPrev;
    float     lastPos[3];
    ULONGLONG lastLocalPushMs;
    ULONGLONG lastRemotePushMs;
    ULONGLONG lastSeenMs;
};

static TrackedNpcSyncState g_npcTrack[64]{};
static uintptr_t g_killedNpcs[64]{};
static uintptr_t g_killedCores[64]{};
static uint32_t  g_killedHandleIds[64]{};
static uint32_t  g_killedSrcHandleIds[64]{};
static uint8_t   g_killedSrcFactions[64]{};
static int g_killedNpcCursor = 0;
static int g_killedSrcCursor = 0;

struct NpcIdMapEntry {
    uint32_t  remoteHandleId;
    uint32_t  localHandleId;
    uint8_t   faction;
    ULONGLONG lastSeenMs;
};
static NpcIdMapEntry g_npcIdMap[48]{};
static int g_npcIdMapCursor = 0;
static float     g_lastLocalP1Pos[3]{};
static bool      g_hasLastLocalP1Pos = false;
static ULONGLONG g_lastLocalP1MoveMs = 0;

struct NpcPoseCacheEntry {
    bool      active;
    uint32_t  handleId;
    uint8_t   faction;
    uintptr_t animCtrl;
    uint16_t  totalJoints;
    ULONGLONG lastUpdateMs;
    net::CompressedJoint joints[net::MAX_TOTAL_SYNCED_JOINTS];
};
static NpcPoseCacheEntry g_npcPoseCache[24]{};
static int g_npcPoseCursor = 0;
static int g_sullyStateLogs = 0;
static int32_t g_lastSullyAiState = -999;
static uint32_t g_lastSullyMask = 0xFFFFFFFFu;
static uint32_t g_lastSullyClip = 0xFFFFFFFFu;

static void ClearNpcSyncCaches() {
    std::memset(g_npcTrack, 0, sizeof(g_npcTrack));
    std::memset(g_killedNpcs, 0, sizeof(g_killedNpcs));
    std::memset(g_killedCores, 0, sizeof(g_killedCores));
    std::memset(g_killedHandleIds, 0, sizeof(g_killedHandleIds));
    std::memset(g_killedSrcHandleIds, 0, sizeof(g_killedSrcHandleIds));
    std::memset(g_killedSrcFactions, 0, sizeof(g_killedSrcFactions));
    std::memset(g_npcIdMap, 0, sizeof(g_npcIdMap));
    std::memset(g_npcPoseCache, 0, sizeof(g_npcPoseCache));
    g_npcIdMapCursor = 0;
    g_npcPoseCursor = 0;
    g_sullyStateLogs = 0;
    g_lastSullyAiState = -999;
    g_lastSullyMask = 0xFFFFFFFFu;
    g_lastSullyClip = 0xFFFFFFFFu;
    g_killedNpcCursor = 0;
    g_killedSrcCursor = 0;
    g_lastLocalP1Pos[0] = g_lastLocalP1Pos[1] = g_lastLocalP1Pos[2] = 0.0f;
    g_hasLastLocalP1Pos = false;
    g_lastLocalP1MoveMs = 0;
}

static void RecordNpcIdMapping(uint32_t remoteHandleId, uint32_t localHandleId, uint8_t faction, ULONGLONG nowMs) {
    if (remoteHandleId == 0 || localHandleId == 0) return;
    for (int i = 0; i < 48; ++i) {
        if (g_npcIdMap[i].lastSeenMs != 0 &&
            g_npcIdMap[i].remoteHandleId == remoteHandleId &&
            g_npcIdMap[i].faction == faction) {
            g_npcIdMap[i].localHandleId = localHandleId;
            g_npcIdMap[i].lastSeenMs = nowMs;
            return;
        }
    }
    g_npcIdMap[g_npcIdMapCursor] = { remoteHandleId, localHandleId, faction, nowMs };
    g_npcIdMapCursor = (g_npcIdMapCursor + 1) % 48;
}

static bool LookupLocalHandleForRemote(uint32_t remoteHandleId, uint8_t faction, ULONGLONG nowMs, uint32_t& outLocalId) {
    for (int i = 0; i < 48; ++i) {
        if (g_npcIdMap[i].lastSeenMs != 0 &&
            (nowMs - g_npcIdMap[i].lastSeenMs <= 3000) &&
            g_npcIdMap[i].remoteHandleId == remoteHandleId &&
            g_npcIdMap[i].faction == faction) {
            outLocalId = g_npcIdMap[i].localHandleId;
            return outLocalId != 0;
        }
    }
    return false;
}

static TrackedNpcSyncState& FindOrCreateNpcTrack(uint32_t handleId, uint8_t faction, ULONGLONG nowMs) {
    int freeIdx = -1;
    int oldestIdx = 0;
    ULONGLONG oldestMs = g_npcTrack[0].lastSeenMs;
    for (int i = 0; i < 64; ++i) {
        if (g_npcTrack[i].lastSeenMs != 0 &&
            g_npcTrack[i].handleId == handleId &&
            g_npcTrack[i].faction == faction) {
            g_npcTrack[i].lastSeenMs = nowMs;
            return g_npcTrack[i];
        }
        if (freeIdx < 0 && g_npcTrack[i].lastSeenMs == 0) {
            freeIdx = i;
        }
        if (g_npcTrack[i].lastSeenMs < oldestMs) {
            oldestMs = g_npcTrack[i].lastSeenMs;
            oldestIdx = i;
        }
    }
    const int idx = (freeIdx >= 0) ? freeIdx : oldestIdx;
    g_npcTrack[idx] = {};
    g_npcTrack[idx].handleId = handleId;
    g_npcTrack[idx].faction = faction;
    g_npcTrack[idx].lastSeenMs = nowMs;
    return g_npcTrack[idx];
}

static inline void NlerpQuat(Quat& dst, const float target[4], float alpha) {
    if (!std::isfinite(dst.x) || !std::isfinite(dst.y) || !std::isfinite(dst.z) || !std::isfinite(dst.w)) {
        dst.x = target[0];
        dst.y = target[1];
        dst.z = target[2];
        dst.w = target[3];
        return;
    }
    float dot = dst.x * target[0] + dst.y * target[1] + dst.z * target[2] + dst.w * target[3];
    const float sign = (dot < 0.0f) ? -1.0f : 1.0f;
    float x = dst.x + (target[0] * sign - dst.x) * alpha;
    float y = dst.y + (target[1] * sign - dst.y) * alpha;
    float z = dst.z + (target[2] * sign - dst.z) * alpha;
    float w = dst.w + (target[3] * sign - dst.w) * alpha;
    const float lenSq = x * x + y * y + z * z + w * w;
    if (std::isfinite(lenSq) && lenSq > 1e-8f) {
        const float invLen = 1.0f / std::sqrt(lenSq);
        dst.x = x * invLen;
        dst.y = y * invLen;
        dst.z = z * invLen;
        dst.w = w * invLen;
    } else {
        dst.x = target[0];
        dst.y = target[1];
        dst.z = target[2];
        dst.w = target[3];
    }
}

bool P2PuppetManager::CaptureNpcSync(net::NpcSyncPacket& outPkt, uint16_t seq, bool isHost) {
    if (hooks::IsTransitionPaused()) return false;
    outPkt = {};
    outPkt.magic = net::PACKET_MAGIC;
    outPkt.type = net::PacketType::NpcSync;
    outPkt.seq = seq;

    const ULONGLONG nowMs = GetTickCount64();
    const uintptr_t p1Core = GetPlayerCharCore(GetLocalOldPlayer());
    Vec4 p1Pos{};
    float p1Dx = 0.0f;
    float p1Dz = 0.0f;
    float p1HorizStep = 0.0f;
    bool hasP1Pos = false;
    if (p1Core && SafeRead(p1Core + offsets::CharCoreOff::POS, p1Pos) &&
        std::isfinite(p1Pos.x) && std::isfinite(p1Pos.y) && std::isfinite(p1Pos.z)) {
        hasP1Pos = true;
        if (g_hasLastLocalP1Pos) {
            p1Dx = p1Pos.x - g_lastLocalP1Pos[0];
            p1Dz = p1Pos.z - g_lastLocalP1Pos[2];
            p1HorizStep = std::sqrt(p1Dx * p1Dx + p1Dz * p1Dz);
            if (p1HorizStep >= 0.015f) {
                g_lastLocalP1MoveMs = nowMs;
            }
        }
        g_lastLocalP1Pos[0] = p1Pos.x;
        g_lastLocalP1Pos[1] = p1Pos.y;
        g_lastLocalP1Pos[2] = p1Pos.z;
        g_hasLastLocalP1Pos = true;
    }

    const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
    int32_t count = 0;
    if (!SafeRead(listBase, count) || count <= 0) return false;
    if (count > 32) count = 32;

    uint8_t outCount = 0;
    for (int i = 0; i < count && outCount < net::MAX_SYNCED_NPCS; ++i) {
        CharacterSlotEntry entry{};
        if (!SafeRead(listBase + 0x78 + static_cast<uintptr_t>(i) * sizeof(CharacterSlotEntry), entry)) break;
        const uintptr_t core = reinterpret_cast<uintptr_t>(entry.coreOrSlot);
        if (core == p1Core || core == p2CharCore_) continue;

        uintptr_t npc = 0;
        if (!IsValidNpcCore(core, npc)) continue;

        Vec4 pos{};
        Quat rot{};
        int32_t factionRaw = 0;
        int32_t aiState = 0;
        float health = 1.0f;
        uint32_t hId = 0;
        if (!SafeRead(core + offsets::CharCoreOff::HANDLE_ID, hId)) continue;
        if (!SafeRead(core + offsets::CharCoreOff::POS, pos)) continue;
        if (!SafeRead(core + offsets::CharCoreOff::ROT, rot)) continue;
        SafeRead(core + offsets::CharCoreOff::FACTION, factionRaw);
        SafeRead(npc + offsets::NpcOff::AI_STATE, aiState);
        SafeRead(npc + offsets::NpcOff::HEALTH, health);
        if (!std::isfinite(pos.x) || !std::isfinite(pos.y) || !std::isfinite(pos.z)) continue;
        if (!std::isfinite(rot.x) || !std::isfinite(rot.y) || !std::isfinite(rot.z) || !std::isfinite(rot.w)) continue;
        if (!std::isfinite(health)) health = 0.0f;

        const uint8_t faction = static_cast<uint8_t>(factionRaw & 0xFF);
        const bool isAlly = IsAllyFaction(faction);
        // Never treat uninitialized/story-invulnerable allies (Sullivan/Elena) as dead based on HP==0 alone.
        const bool dead = isAlly ? IsCoreDeadFlag(core) : (IsCoreDeadFlag(core) || health <= 0.0f);
        const uint32_t clipCrc = ReadActiveClipCrc(core);
        uint32_t behMask = 0;
        SafeRead(npc + offsets::NpcOff::BEHAVIOR_MASK, behMask);

        if (!isAlly) {
            static uint32_t s_loggedEnemyIds[24]{};
            static int s_loggedEnemyCnt = 0;
            bool seenEnemy = false;
            for (int e = 0; e < s_loggedEnemyCnt; ++e) {
                if (s_loggedEnemyIds[e] == hId) { seenEnemy = true; break; }
            }
            if (!seenEnemy && s_loggedEnemyCnt < 24) {
                s_loggedEnemyIds[s_loggedEnemyCnt++] = hId;
                uint16_t jCnt = 0;
                uintptr_t skel = GetSkeletonFromCore(core);
                uintptr_t hier = 0;
                if (skel && SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hier) && hier >= 0x10000ULL && hier < 0x00007FFFFFFFFFFFULL) {
                    SafeRead(hier + 0x0E, jCnt);
                }
                hooks::Log("[coop] EnemyInfo(%s id=0x%X f=%u hp=%.2f dead=%d bones=%u clip=0x%08X pos=(%.2f,%.2f,%.2f))",
                           isHost ? "Host" : "Guest", hId, static_cast<unsigned>(faction),
                           health, dead ? 1 : 0, static_cast<unsigned>(jCnt), clipCrc,
                           pos.x, pos.y, pos.z);
            }
        }

        if (isAlly && g_sullyStateLogs < 25 &&
            (aiState != g_lastSullyAiState || behMask != g_lastSullyMask || clipCrc != g_lastSullyClip)) {
            const bool aiChanged = (aiState != g_lastSullyAiState || behMask != g_lastSullyMask);
            g_lastSullyAiState = aiState;
            g_lastSullyMask = behMask;
            g_lastSullyClip = clipCrc;
            ++g_sullyStateLogs;
            hooks::Log("[coop] AllyState(%s id=0x%X f=%u): ai=%d mask=0x%X clip=0x%08X pos=(%.2f,%.2f,%.2f)",
                       isHost ? "Host" : "Guest", hId, static_cast<unsigned>(faction),
                       aiState, behMask, clipCrc, pos.x, pos.y, pos.z);
            if (isHost && aiChanged) {
                const float allyPos[3] = { pos.x, pos.y, pos.z };
                hooks::QueueOutgoingGameEvent(net::GameEventKind::PuzzleProgress, clipCrc, hId, allyPos, static_cast<float>(aiState), behMask);
            }
        }

        auto& track = FindOrCreateNpcTrack(hId, faction, nowMs);

        float npcDx = 0.0f;
        float npcDz = 0.0f;
        float npcHorizStep = 0.0f;
        if (track.hasPrev) {
            npcDx = pos.x - track.lastPos[0];
            npcDz = pos.z - track.lastPos[2];
            npcHorizStep = std::sqrt(npcDx * npcDx + npcDz * npcDz);
        }
        track.lastPos[0] = pos.x;
        track.lastPos[1] = pos.y;
        track.lastPos[2] = pos.z;
        track.hasPrev = true;

        // Protect allies (Sully) from Guest push overrides so scripted lever/door triggers never hardlock
        bool isActiveShove = false;
        if (!dead && !( !isHost && isAlly ) && hasP1Pos && p1HorizStep >= 0.015f && npcHorizStep >= 0.015f && npcHorizStep <= 0.14f) {
            const float px = pos.x - p1Pos.x;
            const float py = pos.y - p1Pos.y;
            const float pz = pos.z - p1Pos.z;
            if (px * px + py * py + pz * pz <= 1.32f) {
                const float dot = (p1Dx * npcDx + p1Dz * npcDz) / (p1HorizStep * npcHorizStep);
                if (dot > 0.35f) {
                    isActiveShove = true;
                }
            }
        }

        const bool underRemotePush = (track.lastRemotePushMs != 0 && (nowMs - track.lastRemotePushMs <= 300));
        if (isActiveShove) {
            track.lastLocalPushMs = nowMs;
        }
        const bool localPushActive = !dead && (track.lastLocalPushMs != 0 && (nowMs - track.lastLocalPushMs <= 250));

        // Guest only transmits non-ally NPCs that the guest player is actively shoving
        if (!isHost) {
            if (isAlly || !localPushActive) continue;
        }

        uint8_t flags = dead ? net::NPC_FLAG_DEAD : 0u;
        if (localPushActive && (!isHost || !underRemotePush)) {
            flags |= net::NPC_FLAG_PUSHED_BY_SENDER;
        }
        if (!isHost) {
            flags |= net::NPC_FLAG_FROM_GUEST;
        }

        auto& dst = outPkt.npcs[outCount++];
        dst.handleId = hId;
        dst.faction = faction;
        dst.flags = flags;
        dst.aiState = static_cast<int16_t>(aiState);
        dst.pos[0] = pos.x; dst.pos[1] = pos.y; dst.pos[2] = pos.z;
        dst.rot[0] = rot.x; dst.rot[1] = rot.y; dst.rot[2] = rot.z; dst.rot[3] = rot.w;
        dst.health = health;
        dst.animClipCrc = clipCrc;
    }

    outPkt.count = outCount;
    static bool loggedFirstCapture = false;
    static bool loggedFirstGuestPush = false;
    if (isHost && !loggedFirstCapture && outCount > 0) {
        loggedFirstCapture = true;
        hooks::Log("[coop] Host NPC sync active (50Hz): capturing %u NPCs (first id=0x%X faction=%u ally=%d hp=%.2f pos=(%.2f,%.2f,%.2f))",
                   static_cast<unsigned>(outCount),
                   outPkt.npcs[0].handleId,
                   static_cast<unsigned>(outPkt.npcs[0].faction),
                   IsAllyFaction(outPkt.npcs[0].faction) ? 1 : 0,
                   outPkt.npcs[0].health,
                   outPkt.npcs[0].pos[0], outPkt.npcs[0].pos[1], outPkt.npcs[0].pos[2]);
    } else if (!isHost && !loggedFirstGuestPush && outCount > 0) {
        loggedFirstGuestPush = true;
        hooks::Log("[coop] Guest push sync active: sending id=0x%X faction=%u pos=(%.2f,%.2f,%.2f)",
                   outPkt.npcs[0].handleId,
                   static_cast<unsigned>(outPkt.npcs[0].faction),
                   outPkt.npcs[0].pos[0], outPkt.npcs[0].pos[1], outPkt.npcs[0].pos[2]);
    }
    return outCount > 0;
}

void P2PuppetManager::ApplyNpcSync(const net::NpcSyncPacket& pkt, ApplyNpcDamageFn applyDmg, bool isHost) {
    if (pkt.count == 0 || hooks::IsTransitionPaused()) return;
    const ULONGLONG nowMs = GetTickCount64();
    const uintptr_t p1Core = GetPlayerCharCore(GetLocalOldPlayer());
    const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
    int32_t listCount = 0;
    if (!SafeRead(listBase, listCount) || listCount <= 0) return;
    if (listCount > 32) listCount = 32;

    struct LocalNpcInfo {
        uintptr_t core;
        uintptr_t npc;
        uint32_t  handleId;
        uint8_t   faction;
        bool      dead;
        bool      matched;
        Vec4      pos;
        Quat      rot;
        float     health;
    };
    LocalNpcInfo locals[32]{};
    int localNum = 0;

    for (int i = 0; i < listCount && localNum < 32; ++i) {
        CharacterSlotEntry entry{};
        if (!SafeRead(listBase + 0x78 + static_cast<uintptr_t>(i) * sizeof(CharacterSlotEntry), entry)) break;
        const uintptr_t core = reinterpret_cast<uintptr_t>(entry.coreOrSlot);
        if (core == p1Core || core == p2CharCore_) continue;
        uintptr_t npc = 0;
        if (!IsValidNpcCore(core, npc)) continue;

        LocalNpcInfo l{};
        l.core = core;
        l.npc = npc;
        if (!SafeRead(core + offsets::CharCoreOff::HANDLE_ID, l.handleId)) continue;
        int32_t faction = 0;
        if (!SafeRead(core + offsets::CharCoreOff::FACTION, faction)) continue;
        l.faction = static_cast<uint8_t>(faction & 0xFF);
        if (!SafeRead(core + offsets::CharCoreOff::POS, l.pos)) continue;
        if (!SafeRead(core + offsets::CharCoreOff::ROT, l.rot)) continue;
        if (!std::isfinite(l.pos.x) || !std::isfinite(l.pos.y) || !std::isfinite(l.pos.z)) continue;
        if (!std::isfinite(l.rot.x) || !std::isfinite(l.rot.y) || !std::isfinite(l.rot.z) || !std::isfinite(l.rot.w)) continue;
        if (!SafeRead(npc + offsets::NpcOff::HEALTH, l.health)) l.health = 1.0f;
        if (!std::isfinite(l.health)) l.health = 0.0f;
        l.dead = IsCoreDeadFlag(core) || l.health <= 0.0f;
        l.matched = false;
        locals[localNum++] = l;
    }

    if (localNum == 0) return;

    auto updateSpatial = offsets::GuestPtr<UpdateSpatialFn>(offsets::FN_UPDATE_SPATIAL);
    auto alreadyKilled = [&](uintptr_t npc, uintptr_t core, uint32_t handleId) {
        for (int k = 0; k < 64; ++k) {
            if (g_killedNpcs[k] == npc) return true;
            if (core && g_killedCores[k] == core && g_killedHandleIds[k] == handleId) return true;
        }
        return false;
    };

    auto alreadyConsumedSrcKill = [&](uint32_t srcHandleId, uint8_t srcFaction) {
        if (srcHandleId == 0) return false;
        for (int k = 0; k < 64; ++k) {
            if (g_killedSrcHandleIds[k] == srcHandleId && g_killedSrcFactions[k] == srcFaction) return true;
        }
        return false;
    };
    auto recordConsumedSrcKill = [&](uint32_t srcHandleId, uint8_t srcFaction) {
        if (srcHandleId == 0 || alreadyConsumedSrcKill(srcHandleId, srcFaction)) return;
        const int sSlot = g_killedSrcCursor & 63;
        g_killedSrcHandleIds[sSlot] = srcHandleId;
        g_killedSrcFactions[sSlot] = srcFaction;
        ++g_killedSrcCursor;
    };

    int matchedCount = 0;
    static bool loggedHostYield = false;
    const uint8_t n = pkt.count <= net::MAX_SYNCED_NPCS ? pkt.count : net::MAX_SYNCED_NPCS;
    int matchIdx[net::MAX_SYNCED_NPCS];
    uint8_t matchPass[net::MAX_SYNCED_NPCS]{};
    bool validSrc[net::MAX_SYNCED_NPCS]{};
    bool srcIsDead[net::MAX_SYNCED_NPCS]{};
    for (uint8_t i = 0; i < n; ++i) {
        matchIdx[i] = -1;
        matchPass[i] = 0;
        const auto& src = pkt.npcs[i];
        srcIsDead[i] = (src.flags & net::NPC_FLAG_DEAD) != 0 || src.health <= 0.0f;
        const bool finite = std::isfinite(src.pos[0]) && std::isfinite(src.pos[1]) && std::isfinite(src.pos[2]) &&
                            std::isfinite(src.rot[0]) && std::isfinite(src.rot[1]) && std::isfinite(src.rot[2]) &&
                            std::isfinite(src.rot[3]);
        // Never allow an already-consumed dead Host enemy handleId to match/kill a second Guest enemy
        validSrc[i] = finite && !(!isHost && srcIsDead[i] && !IsAllyFaction(src.faction) &&
                                  alreadyConsumedSrcKill(src.handleId, src.faction));
    }

    // Pass 0 (Guest): follow prior living-enemy ID mapping so kills stay locked to the exact counterpart
    if (!isHost) {
        for (uint8_t i = 0; i < n; ++i) {
            if (!validSrc[i]) continue;
            const auto& src = pkt.npcs[i];
            uint32_t mappedLocalId = 0;
            if (!LookupLocalHandleForRemote(src.handleId, src.faction, nowMs, mappedLocalId)) continue;
            const float maxMapDistSq = IsAllyFaction(src.faction) ? 144.0f : (srcIsDead[i] ? 225.0f : 625.0f); // 12m ally, 15m dead, 25m live
            for (int j = 0; j < localNum; ++j) {
                if (locals[j].matched || locals[j].handleId != mappedLocalId || locals[j].faction != src.faction) continue;
                const float dx = locals[j].pos.x - src.pos[0];
                const float dy = locals[j].pos.y - src.pos[1];
                const float dz = locals[j].pos.z - src.pos[2];
                const float d2 = dx * dx + dy * dy + dz * dz;
                if (d2 <= maxMapDistSq) {
                    matchIdx[i] = j;
                    matchPass[i] = 1;
                    locals[j].matched = true;
                    break;
                }
            }
        }
    }

    // Pass 1: exact handleId + same faction ONLY when spatially close (prevents cross-wave ID collisions e.g. 153m apart)
    for (uint8_t i = 0; i < n; ++i) {
        if (!validSrc[i] || matchIdx[i] >= 0) continue;
        const auto& src = pkt.npcs[i];
        const float maxIdDistSq = IsAllyFaction(src.faction) ? 144.0f : (srcIsDead[i] ? 100.0f : 625.0f); // 12m allies, 10m dead, 25m live
        for (int j = 0; j < localNum; ++j) {
            if (locals[j].matched || locals[j].handleId != src.handleId || locals[j].faction != src.faction) continue;
            const float dx = locals[j].pos.x - src.pos[0];
            const float dy = locals[j].pos.y - src.pos[1];
            const float dz = locals[j].pos.z - src.pos[2];
            const float d2 = dx * dx + dy * dy + dz * dz;
            if (d2 <= maxIdDistSq) {
                matchIdx[i] = j;
                matchPass[i] = 1;
                locals[j].matched = true;
                break;
            }
        }
    }

    // Pass 2: greedy closest-pair matching among remaining unmatched same-faction NPCs
    // Cap dead enemy fuzzy matching strictly at 4.5m so dead pirates never kill passing alive boat pirates!
    while (true) {
        int bestSrc = -1;
        int bestLoc = -1;
        float bestD2 = 1e30f;
        for (uint8_t i = 0; i < n; ++i) {
            if (!validSrc[i] || matchIdx[i] >= 0) continue;
            const auto& src = pkt.npcs[i];
            const float maxDistSq = (IsAllyFaction(src.faction) || srcIsDead[i]) ? 20.25f : 324.0f; // 4.5m ally/dead, 18m live
            for (int j = 0; j < localNum; ++j) {
                if (locals[j].matched || locals[j].faction != src.faction) continue;
                const float dx = locals[j].pos.x - src.pos[0];
                const float dy = locals[j].pos.y - src.pos[1];
                const float dz = locals[j].pos.z - src.pos[2];
                const float d2 = dx * dx + dy * dy + dz * dz;
                if (d2 < maxDistSq && d2 < bestD2) {
                    bestD2 = d2;
                    bestSrc = static_cast<int>(i);
                    bestLoc = j;
                }
            }
        }
        if (bestSrc < 0 || bestLoc < 0) break;
        matchIdx[bestSrc] = bestLoc;
        matchPass[bestSrc] = 2;
        locals[bestLoc].matched = true;
    }

    for (uint8_t i = 0; i < n; ++i) {
        if (!validSrc[i]) continue;
        const auto& src = pkt.npcs[i];
        const int idx = matchIdx[i];
        if (idx < 0) {
            if (!isHost && !IsAllyFaction(src.faction) && !srcIsDead[i]) {
                static uint32_t s_missId[16]{};
                static ULONGLONG s_missMs[16]{};
                static int s_missCur = 0;
                bool logMiss = true;
                for (int m = 0; m < 16; ++m) {
                    if (s_missId[m] == src.handleId && (nowMs - s_missMs[m] < 5000)) {
                        logMiss = false;
                        break;
                    }
                }
                if (logMiss) {
                    s_missId[s_missCur] = src.handleId;
                    s_missMs[s_missCur] = nowMs;
                    s_missCur = (s_missCur + 1) & 15;
                    hooks::Log("[coop] Enemy MISSING on Guest: id=0x%X faction=%u hp=%.2f pos=(%.2f,%.2f,%.2f) (localCount=%d)",
                               src.handleId, static_cast<unsigned>(src.faction), src.health,
                               src.pos[0], src.pos[1], src.pos[2], localNum);
                }
            }
            continue;
        }

        auto& dst = locals[idx];
        ++matchedCount;
        // Never pollute the ID map from a fuzzy dead-enemy match
        if (!isHost && (!srcIsDead[i] || matchPass[i] == 1)) {
            RecordNpcIdMapping(src.handleId, dst.handleId, dst.faction, nowMs);
        }

        const bool isAlly = IsAllyFaction(dst.faction);
        const bool senderPushing = (src.flags & net::NPC_FLAG_PUSHED_BY_SENDER) != 0;
        auto& track = FindOrCreateNpcTrack(dst.handleId, dst.faction, nowMs);

        if (isHost) {
            // Host stays strictly authoritative on allies (Sully lever/trigger AI), HP & death;
            // only accept living non-ally NPC pushes from Guest.
            if (isAlly) continue;
            if (!senderPushing || dst.dead || srcIsDead[i]) continue;
            // If Nate is actively pushing right this instant (<= 150ms), Host wins ties
            if (track.lastLocalPushMs != 0 && (nowMs - track.lastLocalPushMs <= 150)) continue;

            track.lastRemotePushMs = nowMs;
            if (!loggedHostYield) {
                loggedHostYield = true;
                hooks::Log("[coop] Host yielded push authority for id=0x%X faction=%u",
                           dst.handleId, static_cast<unsigned>(dst.faction));
            }
        } else {
            // Guest: Host death is always authoritative for ENEMIES only — never synthetic-kill story allies (Sullivan / Elena)!
            if (srcIsDead[i]) {
                if (isAlly) {
                    static uint32_t s_allyDeathWarned[8]{};
                    static int s_allyDeathCnt = 0;
                    bool warned = false;
                    for (int w = 0; w < s_allyDeathCnt; ++w) {
                        if (s_allyDeathWarned[w] == dst.handleId) { warned = true; break; }
                    }
                    if (!warned && s_allyDeathCnt < 8) {
                        s_allyDeathWarned[s_allyDeathCnt++] = dst.handleId;
                        hooks::Log("[coop] Ally death flag ignored (protecting story NPC): id=0x%X faction=%u srcHp=%.2f srcFlags=0x%X",
                                   dst.handleId, static_cast<unsigned>(dst.faction), src.health, static_cast<unsigned>(src.flags));
                    }
                    continue;
                }
                // Consume this dead Host enemy handleId even if Guest already killed the counterpart locally
                recordConsumedSrcKill(src.handleId, src.faction);
                if (!dst.dead && !alreadyKilled(dst.npc, dst.core, dst.handleId) && applyDmg) {
                    const int kSlot = g_killedNpcCursor & 63;
                    g_killedNpcs[kSlot] = dst.npc;
                    g_killedCores[kSlot] = dst.core;
                    g_killedHandleIds[kSlot] = dst.handleId;
                    ++g_killedNpcCursor;
                    hooks::Log("[coop] NPC sync kill applied: id=0x%X (host=0x%X, pass=%u) faction=%u npc=0x%llX",
                               dst.handleId, src.handleId, static_cast<unsigned>(matchPass[i]),
                               static_cast<unsigned>(dst.faction),
                               static_cast<unsigned long long>(dst.npc));
                    applyDmg(999.0f, dst.npc, false);
                }
                continue;
            }

            // Keep enemy HP synced down to Host authoritative value
            if (!isAlly && std::isfinite(src.health) && src.health > 0.0f && src.health < dst.health - 0.01f &&
                IsWritableGuestPtr(dst.npc + offsets::NpcOff::HEALTH, sizeof(float))) {
                RefAt<float>(dst.npc, offsets::NpcOff::HEALTH) = src.health;
            }

            // Guest push grace window: don't let stale Host state pull Sully back during a shove
            const bool guestRecentlyPushed = (track.lastLocalPushMs != 0 && (nowMs - track.lastLocalPushMs <= 450));
            const bool guestActivelyPushingNow = (track.lastLocalPushMs != 0 && (nowMs - track.lastLocalPushMs <= 120));
            if (guestRecentlyPushed && (!senderPushing || guestActivelyPushingNow)) {
                continue;
            }
        }

        // Keep scripted allies (e.g. Sullivan in Ch2 chain door) strictly on their native navmesh
        // so scripted door/lever/trigger sequences always run to completion.
        // Only hard-snap an ally on extreme multi-zone desync (>50m).
        const float dx = src.pos[0] - dst.pos.x;
        const float dy = src.pos[1] - dst.pos.y;
        const float dz = src.pos[2] - dst.pos.z;
        const float distSq = dx * dx + dy * dy + dz * dz;
        const bool needsAllyCorrection = (distSq > 2500.0f);
        const bool shouldSync = isAlly
            ? needsAllyCorrection
            : (senderPushing
                ? (distSq > 0.0025f || std::fabs(dy) > 0.05f)
                : (distSq > 0.0225f || std::fabs(dy) > 0.06f));

        if (shouldSync) {
            uintptr_t checkNpc = 0;
            if (!IsValidNpcCore(dst.core, checkNpc) || checkNpc != dst.npc) continue;
            if (!IsWritableGuestPtr(dst.core + offsets::CharCoreOff::POS, sizeof(Vec4)) ||
                !IsWritableGuestPtr(dst.core + offsets::CharCoreOff::ROT, sizeof(Quat))) {
                continue;
            }
            auto& posRef = RefAt<Vec4>(dst.core, offsets::CharCoreOff::POS);
            auto& rotRef = RefAt<Quat>(dst.core, offsets::CharCoreOff::ROT);
            if (distSq < 4.0f) {
                const float alpha = senderPushing ? 0.65f : (isAlly ? 0.25f : 0.60f);
                posRef.x = dst.pos.x + dx * alpha;
                posRef.y = (std::fabs(dy) > 0.25f) ? src.pos[1] : (dst.pos.y + dy * alpha);
                posRef.z = dst.pos.z + dz * alpha;
                NlerpQuat(rotRef, src.rot, alpha);
            } else {
                posRef.x = src.pos[0];
                posRef.y = src.pos[1];
                posRef.z = src.pos[2];
                rotRef.x = src.rot[0];
                rotRef.y = src.rot[1];
                rotRef.z = src.rot[2];
                rotRef.w = src.rot[3];
            }
            if (!std::isfinite(posRef.w) || posRef.w == 0.0f) posRef.w = 1.0f;
            hooks::SetCrashStage("ApplyNpcSync:updateSpatial");
            updateSpatial(dst.core, dst.core + offsets::CharCoreOff::POS);
            const float appliedPos[3] = { posRef.x, posRef.y, posRef.z };
            SyncSkeletonWorldMatrixPos(dst.core, appliedPos);
            hooks::SetCrashStage("ApplyNpcSync");

            // Record applied position so CaptureNpcSync never mistakes a remote sync for a local push
            track.lastPos[0] = posRef.x;
            track.lastPos[1] = posRef.y;
            track.lastPos[2] = posRef.z;
            track.hasPrev = true;
        }
    }

    // Refresh animCtrl bindings for any cached NPC poses on Guest
    if (!isHost) {
        for (int i = 0; i < 24; ++i) {
            auto& entry = g_npcPoseCache[i];
            if (!entry.active) continue;
            for (int j = 0; j < localNum; ++j) {
                if (locals[j].handleId == entry.handleId && locals[j].faction == entry.faction) {
                    uintptr_t animCtrl = 0;
                    if (SafeRead(locals[j].core + offsets::CharCoreOff::NPC_ANIM_CONTROL, animCtrl) &&
                        animCtrl >= 0x10000ULL && animCtrl < 0x00007FFFFFFFFFFFULL) {
                        entry.animCtrl = animCtrl;
                    }
                    break;
                }
            }
        }
    }

    static bool loggedFirstApplyNpc = false;
    if (!isHost && !loggedFirstApplyNpc && matchedCount > 0) {
        loggedFirstApplyNpc = true;
        hooks::Log("[coop] Guest NPC sync active (50Hz): matched %d/%u host NPCs (local=%d)",
                   matchedCount, static_cast<unsigned>(n), localNum);
    }
}

int P2PuppetManager::CaptureNextNpcPoseChunks(net::NpcPosePacket* outPkts, int maxPkts, uint16_t seq) {
    if (!outPkts || maxPkts <= 0) return 0;
    const uintptr_t p1Core = GetPlayerCharCore(GetLocalOldPlayer());
    const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
    int32_t listCount = 0;
    if (!SafeRead(listBase, listCount) || listCount <= 0) return 0;
    if (listCount > 32) listCount = 32;

    struct CandNpc {
        uintptr_t core;
        uint32_t handleId;
        uint8_t faction;
        bool isAlly;
    };
    CandNpc cands[24]{};
    int numCands = 0;
    for (int i = 0; i < listCount && numCands < 24; ++i) {
        CharacterSlotEntry entry{};
        if (!SafeRead(listBase + 0x78 + static_cast<uintptr_t>(i) * sizeof(CharacterSlotEntry), entry)) break;
        const uintptr_t core = reinterpret_cast<uintptr_t>(entry.coreOrSlot);
        if (core == p1Core || core == p2CharCore_) continue;
        uintptr_t npc = 0;
        if (!IsValidNpcCore(core, npc)) continue;
        uint32_t hId = 0;
        int32_t factionRaw = 0;
        if (!SafeRead(core + offsets::CharCoreOff::HANDLE_ID, hId)) continue;
        if (!SafeRead(core + offsets::CharCoreOff::FACTION, factionRaw)) continue;
        const uint8_t faction = static_cast<uint8_t>(factionRaw & 0xFF);
        // Scripted allies animate natively on each instance; dedicate 100% of NpcPose bandwidth to enemies.
        if (IsAllyFaction(faction)) continue;
        cands[numCands++] = { core, hId, faction, false };
    }
    if (numCands == 0) return 0;

    // Pick one enemy round-robin for smooth 1:1 enemy skeleton animation sync
    const int pick = g_npcPoseCursor % numCands;
    ++g_npcPoseCursor;

    const auto& c = cands[pick];
    net::CompressedJoint allJoints[net::MAX_TOTAL_SYNCED_JOINTS]{};
    uint16_t totalJoints = 0;
    const uint16_t captured = CaptureSkeletonLocalJoints(c.core, allJoints, net::MAX_TOTAL_SYNCED_JOINTS, totalJoints);
    if (captured == 0) return 0;

    int outCount = 0;
    uint16_t offset = 0;
    while (offset < captured && outCount < maxPkts) {
        uint16_t rem = static_cast<uint16_t>(captured - offset);
        uint16_t cnt = rem < net::POSE_CHUNK_JOINTS ? rem : net::POSE_CHUNK_JOINTS;
        auto& p = outPkts[outCount++];
        std::memset(&p, 0, sizeof(p));
        p.magic = net::PACKET_MAGIC;
        p.type = net::PacketType::NpcPose;
        p.faction = c.faction;
        p.seq = seq;
        p.handleId = c.handleId;
        p.jointOffset = offset;
        p.jointCount = cnt;
        p.totalJoints = totalJoints;
        std::memcpy(p.joints, &allJoints[offset], static_cast<size_t>(cnt) * sizeof(net::CompressedJoint));
        offset = static_cast<uint16_t>(offset + cnt);
    }

    static bool loggedFirstNpcPoseCap = false;
    if (!loggedFirstNpcPoseCap && outCount > 0) {
        loggedFirstNpcPoseCap = true;
        hooks::Log("[coop] Host NPC pose sync active: id=0x%X faction=%u captured=%u/%u bones (%d chunks)",
                   c.handleId, static_cast<unsigned>(c.faction),
                   static_cast<unsigned>(captured), static_cast<unsigned>(totalJoints), outCount);
    }
    return outCount;
}

void P2PuppetManager::StoreIncomingNpcPose(const net::NpcPosePacket& pkt) {
    if (pkt.jointOffset >= net::MAX_TOTAL_SYNCED_JOINTS || pkt.jointCount == 0) return;
    const ULONGLONG nowMs = GetTickCount64();

    // Translate Host handleId -> spatially matched local handleId so drifted IDs never animate the wrong wave.
    uint32_t targetLocalHandleId = pkt.handleId;
    if (!LookupLocalHandleForRemote(pkt.handleId, pkt.faction, nowMs, targetLocalHandleId)) {
        return;
    }

    int slot = -1;
    int oldest = 0;
    ULONGLONG oldestMs = g_npcPoseCache[0].lastUpdateMs;
    for (int i = 0; i < 24; ++i) {
        if (g_npcPoseCache[i].active &&
            g_npcPoseCache[i].handleId == targetLocalHandleId &&
            g_npcPoseCache[i].faction == pkt.faction) {
            slot = i;
            break;
        }
        if (slot < 0 && !g_npcPoseCache[i].active) slot = i;
        if (g_npcPoseCache[i].lastUpdateMs < oldestMs) {
            oldestMs = g_npcPoseCache[i].lastUpdateMs;
            oldest = i;
        }
    }
    if (slot < 0) slot = oldest;

    auto& entry = g_npcPoseCache[slot];
    if (!entry.active || entry.handleId != targetLocalHandleId || entry.faction != pkt.faction) {
        std::memset(&entry, 0, sizeof(entry));
        entry.active = true;
        entry.handleId = targetLocalHandleId;
        entry.faction = pkt.faction;
    }

    uint16_t cnt = pkt.jointCount;
    if (cnt > net::POSE_CHUNK_JOINTS) cnt = net::POSE_CHUNK_JOINTS;
    if (pkt.jointOffset + cnt > net::MAX_TOTAL_SYNCED_JOINTS) {
        cnt = static_cast<uint16_t>(net::MAX_TOTAL_SYNCED_JOINTS - pkt.jointOffset);
    }
    std::memcpy(&entry.joints[pkt.jointOffset], pkt.joints, static_cast<size_t>(cnt) * sizeof(net::CompressedJoint));
    entry.totalJoints = pkt.totalJoints;
    entry.lastUpdateMs = nowMs;

    // Resolve animCtrl if not yet cached
    if (!entry.animCtrl) {
        const uintptr_t p1Core = GetPlayerCharCore(GetLocalOldPlayer());
        const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
        int32_t listCount = 0;
        if (SafeRead(listBase, listCount) && listCount > 0) {
            if (listCount > 32) listCount = 32;
            for (int i = 0; i < listCount; ++i) {
                CharacterSlotEntry se{};
                if (!SafeRead(listBase + 0x78 + static_cast<uintptr_t>(i) * sizeof(CharacterSlotEntry), se)) break;
                const uintptr_t core = reinterpret_cast<uintptr_t>(se.coreOrSlot);
                if (core == p1Core || core == p2CharCore_) continue;
                uintptr_t npc = 0;
                if (!IsValidNpcCore(core, npc)) continue;
                uint32_t hId = 0;
                int32_t factionRaw = 0;
                if (SafeRead(core + offsets::CharCoreOff::HANDLE_ID, hId) &&
                    SafeRead(core + offsets::CharCoreOff::FACTION, factionRaw) &&
                    hId == targetLocalHandleId && static_cast<uint8_t>(factionRaw & 0xFF) == pkt.faction) {
                    uintptr_t animCtrl = 0;
                    if (SafeRead(core + offsets::CharCoreOff::NPC_ANIM_CONTROL, animCtrl) &&
                        animCtrl >= 0x10000ULL && animCtrl < 0x00007FFFFFFFFFFFULL) {
                        entry.animCtrl = animCtrl;
                    }
                    break;
                }
            }
        }
    }
}

void P2PuppetManager::TryApplyNpcPoseForAnimCtrl(uintptr_t animCtrl) {
    if (!animCtrl || hooks::IsTransitionPaused()) return;
    const ULONGLONG nowMs = GetTickCount64();
    for (int i = 0; i < 24; ++i) {
        const auto& entry = g_npcPoseCache[i];
        if (!entry.active || entry.animCtrl != animCtrl) continue;
        // Let scripted allies (e.g. Sullivan) animate natively so their door/trigger interactions are never disturbed.
        if (IsAllyFaction(entry.faction)) return;
        if (entry.lastUpdateMs == 0 || (nowMs - entry.lastUpdateMs > 600)) return;

        // Resolve CharacterCore from the live list matching handleId + faction
        const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
        int32_t listCount = 0;
        if (!SafeRead(listBase, listCount) || listCount <= 0) return;
        if (listCount > 32) listCount = 32;
        for (int j = 0; j < listCount; ++j) {
            CharacterSlotEntry se{};
            if (!SafeRead(listBase + 0x78 + static_cast<uintptr_t>(j) * sizeof(CharacterSlotEntry), se)) break;
            const uintptr_t core = reinterpret_cast<uintptr_t>(se.coreOrSlot);
            if (!core || core == p2CharCore_) continue;
            uintptr_t curCtrl = 0;
            if (!SafeRead(core + offsets::CharCoreOff::NPC_ANIM_CONTROL, curCtrl) || curCtrl != animCtrl) continue;
            uintptr_t skel = GetSkeletonFromCore(core);
            if (!skel) return;
            uintptr_t hierarchy = 0;
            if (!SafeRead(skel + offsets::SkeletonOff::HIERARCHY, hierarchy) ||
                hierarchy < 0x10000ULL || hierarchy >= 0x00007FFFFFFFFFFFULL) return;
            uint16_t localCount = 0;
            if (!SafeRead(hierarchy + 0x0E, localCount) || localCount == 0 || localCount > 256) return;
            if (entry.totalJoints != 0 && entry.totalJoints != localCount) return;

            uint16_t srcCount = localCount < net::MAX_TOTAL_SYNCED_JOINTS ? localCount : net::MAX_TOTAL_SYNCED_JOINTS;
            uint16_t copied = 0;
            uint16_t outLocal = 0;
            CopyCompressedJointsToSkeleton(skel, entry.joints, srcCount, copied, outLocal);
            static bool loggedFirstNpcPoseApply = false;
            if (!loggedFirstNpcPoseApply && copied > 0) {
                loggedFirstNpcPoseApply = true;
                hooks::Log("[coop] Guest NPC pose apply OK: id=0x%X faction=%u copied=%u/%u bones",
                           entry.handleId, static_cast<unsigned>(entry.faction),
                           static_cast<unsigned>(copied), static_cast<unsigned>(outLocal));
            }
            return;
        }
        return;
    }
}

void P2PuppetManager::ApplyReportedNpcDamage(const net::NpcDamageReportPacket& dmg, ApplyNpcDamageFn applyDmg) {
    if (!applyDmg || !std::isfinite(dmg.damage) || dmg.damage <= 0.0f) return;
    if (!std::isfinite(dmg.pos[0]) || !std::isfinite(dmg.pos[1]) || !std::isfinite(dmg.pos[2])) return;

    const uintptr_t p1Core = GetPlayerCharCore(GetLocalOldPlayer());
    const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
    int32_t listCount = 0;
    if (!SafeRead(listBase, listCount) || listCount <= 0) return;
    if (listCount > 32) listCount = 32;

    uintptr_t bestNpc = 0;
    float bestDistSq = 16.0f; // 4.0m fallback match radius
    for (int i = 0; i < listCount; ++i) {
        CharacterSlotEntry entry{};
        if (!SafeRead(listBase + 0x78 + static_cast<uintptr_t>(i) * sizeof(CharacterSlotEntry), entry)) break;
        const uintptr_t core = reinterpret_cast<uintptr_t>(entry.coreOrSlot);
        if (core == p1Core || core == p2CharCore_) continue;
        uintptr_t npc = 0;
        if (!IsValidNpcCore(core, npc)) continue;

        // Never apply Guest-reported damage onto story allies (e.g. Sullivan in Ch2)
        int32_t factionRaw = 0;
        if (SafeRead(core + offsets::CharCoreOff::FACTION, factionRaw) &&
            IsAllyFaction(static_cast<uint8_t>(factionRaw & 0xFF))) {
            continue;
        }

        Vec4 pos{};
        if (!SafeRead(core + offsets::CharCoreOff::POS, pos) ||
            !std::isfinite(pos.x) || !std::isfinite(pos.y) || !std::isfinite(pos.z)) {
            continue;
        }
        const float dx = pos.x - dmg.pos[0];
        const float dy = pos.y - dmg.pos[1];
        const float dz = pos.z - dmg.pos[2];
        const float d2 = dx * dx + dy * dy + dz * dz;

        uint32_t hId = 0;
        SafeRead(core + offsets::CharCoreOff::HANDLE_ID, hId);
        // Require spatial proximity (<=10m) even on exact handleId match to prevent cross-wave damage
        if (hId == dmg.handleId && d2 <= 100.0f) {
            bestNpc = npc;
            break;
        }
        if (d2 < bestDistSq) {
            bestDistSq = d2;
            bestNpc = npc;
        }
    }

    if (bestNpc) {
        static int relayLogs = 0;
        if (relayLogs < 10) {
            ++relayLogs;
            hooks::Log("[coop] Host applying guest damage=%.2f to id=0x%X npc=0x%llX",
                       dmg.damage, dmg.handleId, static_cast<unsigned long long>(bestNpc));
        }
        applyDmg(dmg.damage, bestNpc, dmg.isExplosion != 0);
    }
}

int P2PuppetManager::GetCharacterListCount() const {
    const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
    int32_t count = 0;
    if (!SafeRead(listBase, count) || count < 0) return 0;
    return count > 32 ? 32 : count;
}

bool P2PuppetManager::TeleportLocalP1(const float pos[3], const float rot[4]) {
    if (!pos || !std::isfinite(pos[0]) || !std::isfinite(pos[1]) || !std::isfinite(pos[2])) return false;
    if (hooks::IsTransitionPaused()) return false;
    uintptr_t player = GetLocalOldPlayer();
    uintptr_t core = GetPlayerCharCore(player);
    if (!player || !core) return false;
    if (!IsWritableGuestPtr(core + offsets::CharCoreOff::POS, sizeof(Vec4)) ||
        !IsWritableGuestPtr(core + offsets::CharCoreOff::ROT, sizeof(Quat))) {
        return false;
    }
    auto& pRef = RefAt<Vec4>(core, offsets::CharCoreOff::POS);
    pRef.x = pos[0];
    pRef.y = pos[1];
    pRef.z = pos[2];
    if (!std::isfinite(pRef.w) || pRef.w == 0.0f) pRef.w = 1.0f;
    if (rot && std::isfinite(rot[0]) && std::isfinite(rot[1]) && std::isfinite(rot[2]) && std::isfinite(rot[3])) {
        auto& rRef = RefAt<Quat>(core, offsets::CharCoreOff::ROT);
        rRef.x = rot[0];
        rRef.y = rot[1];
        rRef.z = rot[2];
        rRef.w = rot[3];
    }
    ApplyVerifiedCachedYFields(core, 0, pos);
    hooks::SetCrashStage("TeleportLocalP1:updateSpatial", core);
    auto updateSpatial = offsets::GuestPtr<UpdateSpatialFn>(offsets::FN_UPDATE_SPATIAL);
    updateSpatial(core, core + offsets::CharCoreOff::POS);
    SyncSkeletonWorldMatrixPos(core, pos);
    hooks::SetCrashStage("idle");
    return true;
}

void P2PuppetManager::NotifyRemoteShot(const net::FireEventPacket& fire) {
    static int s_shotLogs = 0;
    if (s_shotLogs < 20) {
        ++s_shotLogs;
        hooks::Log("[coop] RemoteShot rx: seq=%u weapon=0x%08X muzzle=(%.2f,%.2f,%.2f) dir=(%.2f,%.2f,%.2f)",
                   static_cast<unsigned>(fire.seq), fire.weaponCrc,
                   fire.muzzlePos[0], fire.muzzlePos[1], fire.muzzlePos[2],
                   fire.aimDir[0], fire.aimDir[1], fire.aimDir[2]);
    }
}

} // namespace u1::coop
