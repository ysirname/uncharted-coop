#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <MinHook.h>
#include <xmmintrin.h>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include "hooks.hpp"
#include "offsets.hpp"
#include "p2_puppet.hpp"

namespace u1::hooks {

net::UdpTransport g_udp;

using NpcUpdateFn         = void (U1_SYSV_ABI *)(uintptr_t npc);
using NpcThinkFn          = void (U1_SYSV_ABI *)(uintptr_t npc);
using AnimControlUpdateFn = void (U1_SYSV_ABI *)(uintptr_t animControl);
using NpcTakeDamageFn     = void (U1_SYSV_ABI *)(float dmg, uintptr_t npc, bool isExplosion);
using LocoUpdateFn        = void (U1_SYSV_ABI *)(uintptr_t loco, uintptr_t motionOut);
using Generic6Fn          = uintptr_t (U1_SYSV_ABI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
using VtableCallFn        = uintptr_t (U1_SYSV_ABI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, double, double);
using RawAnimApiFn        = uintptr_t (U1_SYSV_ABI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t,
                                                      uintptr_t, uintptr_t, uintptr_t, __m128, __m128, __m128, __m128);
using ScePadGetInfoFn     = int32_t (U1_SYSV_ABI *)(int32_t handle, uint8_t* info);
using ScePadReadFn        = int32_t (U1_SYSV_ABI *)(int32_t handle, uint8_t* data, int32_t count);
using HeroSkinResolveFn   = const char* (U1_SYSV_ABI *)(uintptr_t oldPlayer);
using SendEventFn         = uintptr_t (U1_SYSV_ABI *)(uint32_t eventCrc, void* targetSlot, uint64_t targetId, void* arg3, void* arg4, void* arg5);
using PlayerHandleEventFn = void (U1_SYSV_ABI *)(uintptr_t oldPlayer, void* ev);
using ApplyDamageEventFn  = uintptr_t (U1_SYSV_ABI *)(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6);

static NpcUpdateFn         o_NpcUpdate = nullptr;
static NpcThinkFn          o_NpcThink = nullptr;
static AnimControlUpdateFn o_AnimControlUpdate = nullptr;
static NpcTakeDamageFn     o_NpcTakeDamage = nullptr;
static LocoUpdateFn        o_LocoUpdate = nullptr;
static Generic6Fn          o_AnimV3 = nullptr;
static Generic6Fn          o_AnimV4 = nullptr;

static VtableCallFn        o_Anim38 = nullptr;
static VtableCallFn        o_Anim40 = nullptr;
static VtableCallFn        o_Anim48 = nullptr;
static VtableCallFn        o_Anim50 = nullptr;
static VtableCallFn        o_Proc1E0 = nullptr;
static VtableCallFn        o_Proc1E8 = nullptr;
static VtableCallFn        o_Proc1F0 = nullptr;
static VtableCallFn        o_Proc1F8 = nullptr;
static VtableCallFn        o_Proc218 = nullptr;
static RawAnimApiFn        o_PlayClip = nullptr;
static RawAnimApiFn        o_SetWeight = nullptr;
static ScePadGetInfoFn     o_ScePadGetInfo = nullptr;
static ScePadReadFn        o_ScePadRead = nullptr;
static HeroSkinResolveFn   o_HeroSkinResolve = nullptr;
static SendEventFn         o_SendEvent = nullptr;
static PlayerHandleEventFn o_PlayerHandleEvent = nullptr;
static ApplyDamageEventFn  o_ApplyDamageEvent = nullptr;
static std::atomic<int>    g_heroSkinLogs{0};
static std::atomic<ULONGLONG> g_transitionPauseUntilMs{0};

bool IsTransitionPaused() {
    const ULONGLONG until = g_transitionPauseUntilMs.load(std::memory_order_acquire);
    return until != 0 && GetTickCount64() < until;
}

static bool SafeReadHookBytes(uintptr_t addr, void* out, size_t len) {
    if (addr < 0x10000ULL || addr >= 0x00007FFFFFFFFFFFULL || !out || len == 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const uintptr_t regEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (addr + len > regEnd) return false;
    std::memcpy(out, reinterpret_cast<const void*>(addr), len);
    return true;
}

// Dynamic XInput loader so no extra CMake link library is required
struct CoopXInputGamepad {
    uint16_t wButtons;
    uint8_t  bLeftTrigger;
    uint8_t  bRightTrigger;
    int16_t  sThumbLX;
    int16_t  sThumbLY;
    int16_t  sThumbRX;
    int16_t  sThumbRY;
};
struct CoopXInputState {
    uint32_t dwPacketNumber;
    CoopXInputGamepad Gamepad;
};
using XInputGetStateFn = DWORD (WINAPI*)(DWORD dwUserIndex, CoopXInputState* pState);
static XInputGetStateFn g_xinputGetState = nullptr;
static bool g_xinputLoaded = false;

static void EnsureXInputLoaded() {
    if (g_xinputLoaded) return;
    g_xinputLoaded = true;
    const char* dlls[] = { "xinput1_4.dll", "xinput1_3.dll", "xinput9_1_0.dll" };
    for (const char* name : dlls) {
        HMODULE mod = LoadLibraryA(name);
        if (mod) {
            auto fn = reinterpret_cast<XInputGetStateFn>(GetProcAddress(mod, "XInputGetState"));
            if (fn) {
                g_xinputGetState = fn;
                Log("[coop] Loaded %s for Controller 2 (XInput slot 1) background input", name);
                return;
            }
        }
    }
    Log("[coop] XInput DLL not found; Instance 2 will use secondary keyboard bindings");
}

static constexpr uint32_t PS4_BTN_L3       = 0x00000002u;
static constexpr uint32_t PS4_BTN_R3       = 0x00000004u;
static constexpr uint32_t PS4_BTN_OPTIONS  = 0x00000008u;
static constexpr uint32_t PS4_BTN_UP       = 0x00000010u;
static constexpr uint32_t PS4_BTN_RIGHT    = 0x00000020u;
static constexpr uint32_t PS4_BTN_DOWN     = 0x00000040u;
static constexpr uint32_t PS4_BTN_LEFT     = 0x00000080u;
static constexpr uint32_t PS4_BTN_L2       = 0x00000100u;
static constexpr uint32_t PS4_BTN_R2       = 0x00000200u;
static constexpr uint32_t PS4_BTN_L1       = 0x00000400u;
static constexpr uint32_t PS4_BTN_R1       = 0x00000800u;
static constexpr uint32_t PS4_BTN_TRIANGLE = 0x00001000u;
static constexpr uint32_t PS4_BTN_CIRCLE   = 0x00002000u;
static constexpr uint32_t PS4_BTN_CROSS    = 0x00004000u;
static constexpr uint32_t PS4_BTN_SQUARE   = 0x00008000u;
static constexpr uint32_t PS4_BTN_TOUCHPAD = 0x00100000u;

static uint8_t StickShortToByte(int16_t v, bool invertY) {
    // Apply small deadzone so idle sticks sit cleanly at 0x80
    if (v > -5000 && v < 5000) return 0x80;
    int32_t scaled = (static_cast<int32_t>(v) + 32768) >> 8; // 0..255
    if (invertY) scaled = 255 - scaled;
    if (scaled < 0) scaled = 0;
    if (scaled > 255) scaled = 255;
    return static_cast<uint8_t>(scaled);
}

static std::atomic<int>  g_runtimeRole{0}; // 0 = Host/Nate (27015), 1 = Guest/Elena (27016)
static std::atomic<bool> g_p2DedicatedInput{false};

void SetRuntimeRole(int role, bool dedicatedP2Input) {
    const int normalized = (role == 1) ? 1 : 0;
    g_runtimeRole.store(normalized, std::memory_order_release);
    g_p2DedicatedInput.store(normalized == 1 && dedicatedP2Input, std::memory_order_release);
}
int GetRuntimeRole() { return g_runtimeRole.load(std::memory_order_acquire); }
bool IsHostRole()    { return g_runtimeRole.load(std::memory_order_acquire) == 0; }
bool IsGuestRole()   { return g_runtimeRole.load(std::memory_order_acquire) == 1; }

static std::atomic<bool> g_loggedPadGetInfo{false};
static std::atomic<bool> g_loggedPadRead{false};
static std::atomic<bool> g_loggedPad2Source{false};
static std::atomic<int>  g_lastPad2SourceKind{0}; // 0=none, 1=XInput1, 2=SecKeyboard

static uint16_t g_seq = 0;
static ULONGLONG g_lastSendMs = 0;

static std::atomic<bool> g_spawnRequested{false};
static std::atomic<bool> g_padDumpRequested{false};
static std::atomic<bool> g_mirrorTest{false};
static std::atomic<bool> g_mirrorWorldLocs{false};
static std::atomic<bool> g_p2AiFrozen{true};
static std::atomic<bool> g_applyAiToggle{false};
static std::atomic<bool> g_dumpAfterDelay{false};
static ULONGLONG g_dumpTriggerAtMs = 0;
static std::atomic<ULONGLONG> g_lastLocoTickMs{0};
static ULONGLONG g_lastAutoSpawnMs = 0;
static std::atomic<bool> g_loggedMirrorApply{false};
static std::atomic<bool> g_loggedMirrorNull{false};
static std::atomic<bool> g_hitNpcUpdate{false};
static std::atomic<bool> g_hitThink{false};
static std::atomic<bool> g_hitAnim{false};
static std::atomic<bool> g_hitLoco{false};
static std::atomic<bool> g_hitAnimV3{false};
static std::atomic<bool> g_hitAnimV4{false};
static std::atomic<bool> g_hitAnim38{false};
static std::atomic<bool> g_hitAnim40{false};
static std::atomic<bool> g_hitAnim48{false};
static std::atomic<bool> g_hitAnim50{false};
static std::atomic<bool> g_hitProc1E0{false};
static std::atomic<bool> g_hitProc1E8{false};
static std::atomic<bool> g_hitProc1F0{false};
static std::atomic<bool> g_hitProc1F8{false};
static std::atomic<bool> g_hitProc218{false};
static std::atomic<int>  g_playClipLogs{0};
static std::atomic<int>  g_setWeightLogs{0};
static std::mutex g_remoteMutex;
static net::PlayerStatePacket g_pendingRemoteState{};
static net::PlayerPoseChunkPacket g_pendingRemoteChunks[4]{};
static int g_pendingRemoteChunkCount = 0;
static bool g_hasPendingRemoteState = false;
static std::mutex g_localMutex;
static net::PlayerStatePacket g_latestLocalState{};
static net::PlayerPoseChunkPacket g_latestLocalPoseChunks[4]{};
static int g_latestLocalPoseChunkCount = 0;
static bool g_hasLatestLocalState = false;
static std::atomic<bool> g_localInGame{false};
static std::atomic<ULONGLONG> g_lastRemoteInGameMs{0};
static ULONGLONG g_lastMenuHeartbeatMs = 0;

static std::mutex g_npcSyncMutex;
static net::NpcSyncPacket g_latestHostNpcSync{};
static bool g_hasLatestHostNpcSync = false;
static net::NpcPosePacket g_latestHostNpcPoses[4]{};
static int g_latestHostNpcPoseCount = 0;
static net::NpcSyncPacket g_pendingNpcSync{};
static bool g_hasPendingNpcSync = false;
static net::NpcPosePacket g_pendingNpcPoses[8]{};
static int g_pendingNpcPoseCount = 0;
static net::NpcDamageReportPacket g_pendingNpcDamages[16]{};
static int g_pendingNpcDamageCount = 0;
static ULONGLONG g_lastNpcSendMs = 0;
static uint16_t g_npcSeq = 0;
static thread_local bool t_inSyntheticDamage = false;

static std::mutex g_gameActionMutex;
static net::TeleportPacket g_pendingTeleport{};
static bool g_hasPendingTeleport = false;
static net::GameEventPacket g_pendingEvents[16]{};
static int g_pendingEventCount = 0;
static net::TeleportPacket g_outTeleport{};
static bool g_hasOutTeleport = false;
static net::GameEventPacket g_outEvents[16]{};
static int g_outEventCount = 0;
static net::FireEventPacket g_outFire{};
static bool g_hasOutFire = false;
static uint16_t g_eventSeq = 0;
static ULONGLONG g_lastAppliedTeleportMs = 0;
static float g_lastHostP1Pos[3]{};
static bool g_hasLastHostP1Pos = false;
static float g_lastPeerPos[3]{};
static bool g_hasLastPeerPos = false;
static bool g_sendPostResetWarp = false;
static ULONGLONG g_farApartSinceMs = 0;
static ULONGLONG g_lastDistanceWarpMs = 0;
static int g_lastObservedCharCount = -1;
static ULONGLONG g_lastCharCountChangeMs = 0;
static ULONGLONG g_lastLocalShotMs = 0;
static thread_local bool t_inSyncedEvent = false;
static thread_local bool t_inSendEvent = false;

static void QueueOutgoingTeleport(uint8_t reason, const float pos[3], const float rot[4], uint32_t animCrc) {
    if (t_inSyncedEvent) return;
    std::lock_guard<std::mutex> lock(g_gameActionMutex);
    g_outTeleport.magic = net::PACKET_MAGIC;
    g_outTeleport.type = net::PacketType::Teleport;
    g_outTeleport.reason = reason;
    g_outTeleport.seq = ++g_eventSeq;
    g_outTeleport.pos[0] = pos[0];
    g_outTeleport.pos[1] = pos[1];
    g_outTeleport.pos[2] = pos[2];
    g_outTeleport.rot[0] = rot[0];
    g_outTeleport.rot[1] = rot[1];
    g_outTeleport.rot[2] = rot[2];
    g_outTeleport.rot[3] = rot[3];
    g_outTeleport.animCrc = animCrc;
    g_hasOutTeleport = true;
}

void QueueOutgoingGameEvent(net::GameEventKind kind, uint32_t eventCrc, uint32_t handleId,
                            const float pos[3], float paramF, uint32_t paramU,
                            const uint32_t payload[4]) {
    if (t_inSyncedEvent) return;
    std::lock_guard<std::mutex> lock(g_gameActionMutex);
    if (g_outEventCount >= 16) return;
    auto& ev = g_outEvents[g_outEventCount++];
    ev = {};
    ev.magic = net::PACKET_MAGIC;
    ev.type = net::PacketType::GameEvent;
    ev.kind = kind;
    ev.seq = ++g_eventSeq;
    ev.eventCrc = eventCrc;
    ev.handleId = handleId;
    if (pos) {
        ev.pos[0] = pos[0];
        ev.pos[1] = pos[1];
        ev.pos[2] = pos[2];
    }
    ev.paramF = paramF;
    ev.paramU = paramU;
    if (payload) {
        ev.payload[0] = payload[0];
        ev.payload[1] = payload[1];
        ev.payload[2] = payload[2];
        ev.payload[3] = payload[3];
    }
}

static void CallOriginalNpcDamage(float dmg, uintptr_t npc, bool isExplosion) {
    if (!o_NpcTakeDamage) return;
    t_inSyntheticDamage = true;
    o_NpcTakeDamage(dmg, npc, isExplosion);
    t_inSyntheticDamage = false;
}

// =========================================================================
// 0x120-stride CharacterCore / Entity Pool Resolver (Props, Triggers, NPCs)
// Verified live across all 14 observed pointers on Host & Guest (GCD=0x120).
// =========================================================================
struct CachedWorldEntity {
    uintptr_t core;
    uintptr_t ownerSlot;
    uint32_t  handleId;
    float     pos[3];
    ULONGLONG seenMs;
};
static std::mutex g_worldEntMutex;
static CachedWorldEntity g_worldEntCache[64]{};
static int g_worldEntCount = 0;

static void RecordWorldEntity(uintptr_t core, uint32_t handleId, const float pos[3], uintptr_t ownerSlot) {
    if (core < 0x10000ULL || core >= 0x00007FFFFFFFFFFFULL || handleId == 0 || !pos) return;
    if (!std::isfinite(pos[0]) || !std::isfinite(pos[1]) || !std::isfinite(pos[2])) return;
    const ULONGLONG now = GetTickCount64();
    std::lock_guard<std::mutex> lock(g_worldEntMutex);
    for (int i = 0; i < g_worldEntCount; ++i) {
        if (g_worldEntCache[i].core == core) {
            g_worldEntCache[i].handleId = handleId;
            g_worldEntCache[i].ownerSlot = ownerSlot;
            g_worldEntCache[i].pos[0] = pos[0];
            g_worldEntCache[i].pos[1] = pos[1];
            g_worldEntCache[i].pos[2] = pos[2];
            g_worldEntCache[i].seenMs = now;
            return;
        }
    }
    int idx = g_worldEntCount;
    if (idx < 64) {
        ++g_worldEntCount;
    } else {
        // Evict oldest entry
        idx = 0;
        for (int i = 1; i < 64; ++i) {
            if (g_worldEntCache[i].seenMs < g_worldEntCache[idx].seenMs) idx = i;
        }
    }
    g_worldEntCache[idx] = { core, ownerSlot, handleId, { pos[0], pos[1], pos[2] }, now };
}

static bool IsValidUserPtrHook(uintptr_t p) {
    return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL;
}

static bool IsNonReplayableLifecycleCrc(uint32_t crc) {
    return crc == 0x9C75F0E8u || // checkpoint/transition @ 0x3CC73
           crc == 0xAE21CBBFu || // pre-transition @ 0x31A84C
           crc == 0xD8B09E0Cu || // teardown @ 0x9D9CC
           crc == 0xC8887624u || // kill/reset @ 0x321285
           crc == 0x09E6A697u || // player fall/death-pit @ 0x1A815
           crc == 0x17EE2AC8u;   // paired fall/death-pit @ 0x1A9C0
}

// Resolves a target pos and slot kind from SendEvent's targetSlot/targetId.
// Returns:
//   1 = direct CharacterCore* (safe to replay with matched localCore)
//   4 = indirect Slot* ({core, id}) (safe to replay with matched localOwnerSlot)
//   0 = non-entity / unknown
static uint32_t ResolveTargetSlotPos(uintptr_t slotOrCore, uint32_t targetId, float outPos[3], uintptr_t& outCore, uintptr_t& outOwnerSlot) {
    outCore = 0;
    outOwnerSlot = 0;
    if (!IsValidUserPtrHook(slotOrCore) || targetId == 0 || targetId >= 0x100000u) return 0;

    uint32_t idAt0 = 0;
    if (SafeReadHookBytes(slotOrCore + offsets::CharCoreOff::HANDLE_ID, &idAt0, sizeof(idAt0)) && idAt0 == targetId) {
        float pos[3]{};
        if (SafeReadHookBytes(slotOrCore + offsets::CharCoreOff::POS, pos, sizeof(pos)) &&
            std::isfinite(pos[0]) && std::isfinite(pos[1]) && std::isfinite(pos[2]) &&
            (std::fabs(pos[0]) + std::fabs(pos[1]) + std::fabs(pos[2]) > 0.01f)) {
            uintptr_t owner = 0;
            SafeReadHookBytes(slotOrCore + offsets::CharCoreOff::OWNER_SLOT, &owner, sizeof(owner));
            outPos[0] = pos[0]; outPos[1] = pos[1]; outPos[2] = pos[2];
            outCore = slotOrCore;
            outOwnerSlot = IsValidUserPtrHook(owner) ? owner : 0;
            RecordWorldEntity(outCore, targetId, outPos, outOwnerSlot);
            return 1u;
        }
    }

    auto isSaneWorldPos = [](const float p[3]) -> bool {
        if (!std::isfinite(p[0]) || !std::isfinite(p[1]) || !std::isfinite(p[2])) return false;
        const float mag = std::fabs(p[0]) + std::fabs(p[1]) + std::fabs(p[2]);
        return mag > 0.01f && std::fabs(p[0]) < 10000.0f && std::fabs(p[1]) < 10000.0f && std::fabs(p[2]) < 10000.0f;
    };

    // Check indirect slot struct: { uintptr_t ptr; uint32_t handleId; }
    // Also accept slots where only *slot == objPtr and obj->+0x64 == targetId (matching ProcessNpc slots).
    struct SlotPair { uintptr_t ptr; uint32_t id; } pair{};
    if (SafeReadHookBytes(slotOrCore, &pair, sizeof(pair)) && IsValidUserPtrHook(pair.ptr)) {
        const bool pairIdMatch = (pair.id == targetId);
        uint32_t coreId = 0;
        float pos[3]{};
        if (pairIdMatch &&
            SafeReadHookBytes(pair.ptr + offsets::CharCoreOff::HANDLE_ID, &coreId, sizeof(coreId)) &&
            coreId == targetId &&
            SafeReadHookBytes(pair.ptr + offsets::CharCoreOff::POS, pos, sizeof(pos)) &&
            isSaneWorldPos(pos)) {
            outPos[0] = pos[0]; outPos[1] = pos[1]; outPos[2] = pos[2];
            outCore = pair.ptr;
            outOwnerSlot = slotOrCore;
            RecordWorldEntity(outCore, targetId, outPos, outOwnerSlot);
            return 4u;
        }
        // Live dumps (Crash33EC00 & FireCtrl254400) proved Process/Entity objects store handleId at +0x64
        // and slotPtr at +0x38, with CharacterCore* at +0xF0.
        uint32_t entId = 0;
        uintptr_t slotBack = 0;
        SafeReadHookBytes(pair.ptr + 0x38ULL, &slotBack, sizeof(slotBack));
        if (SafeReadHookBytes(pair.ptr + 0x64ULL, &entId, sizeof(entId)) && entId == targetId &&
            (pairIdMatch || slotBack == slotOrCore)) {
            uintptr_t corePtr = 0;
            if (SafeReadHookBytes(pair.ptr + offsets::OldPlayerOff::CHARACTER_CORE, &corePtr, sizeof(corePtr)) &&
                IsValidUserPtrHook(corePtr) &&
                SafeReadHookBytes(corePtr + offsets::CharCoreOff::POS, pos, sizeof(pos)) &&
                isSaneWorldPos(pos)) {
                outPos[0] = pos[0]; outPos[1] = pos[1]; outPos[2] = pos[2];
                outCore = corePtr;
                outOwnerSlot = slotOrCore;
                RecordWorldEntity(outCore, targetId, outPos, outOwnerSlot);
                return 4u;
            }
        }
    }

    // Check direct Process/Entity* where handleId is at +0x64 and CharacterCore* is at +0xF0
    uint32_t idAt64 = 0;
    if (SafeReadHookBytes(slotOrCore + 0x64ULL, &idAt64, sizeof(idAt64)) && idAt64 == targetId) {
        uintptr_t corePtr = 0;
        uintptr_t ownerSlot = 0;
        float pos[3]{};
        SafeReadHookBytes(slotOrCore + 0x38ULL, &ownerSlot, sizeof(ownerSlot));
        if (SafeReadHookBytes(slotOrCore + offsets::OldPlayerOff::CHARACTER_CORE, &corePtr, sizeof(corePtr)) &&
            IsValidUserPtrHook(corePtr) &&
            SafeReadHookBytes(corePtr + offsets::CharCoreOff::POS, pos, sizeof(pos)) &&
            isSaneWorldPos(pos)) {
            outPos[0] = pos[0]; outPos[1] = pos[1]; outPos[2] = pos[2];
            outCore = corePtr;
            outOwnerSlot = IsValidUserPtrHook(ownerSlot) ? ownerSlot : 0;
            RecordWorldEntity(outCore, targetId, outPos, outOwnerSlot);
            return 1u;
        }
    }
    return 0;
}

static bool FindLocalCoreByPos(const float targetPos[3], float maxDist, bool excludePlayers, bool requireFocusable,
                               uintptr_t& outCore, uint32_t& outId, uintptr_t& outOwnerSlot,
                               uintptr_t& outFocusable, float& outBestDist) {
    outCore = 0;
    outId = 0;
    outOwnerSlot = 0;
    outFocusable = 0;
    outBestDist = 1e9f;
    if (!targetPos || !std::isfinite(targetPos[0]) || !std::isfinite(targetPos[1]) || !std::isfinite(targetPos[2])) {
        return false;
    }
    if (std::fabs(targetPos[0]) + std::fabs(targetPos[1]) + std::fabs(targetPos[2]) < 0.01f) {
        return false;
    }

    const uintptr_t p1Core = u1::GetPlayerCharCore(u1::GetLocalOldPlayer());
    const uintptr_t p2Core = coop::g_p2Puppet.IsActive() ? coop::g_p2Puppet.GetCharCore() : 0;
    const float maxDistSq = maxDist * maxDist;
    float bestDistSq = maxDistSq;
    bool bestHasFocus = false;

    auto consider = [&](uintptr_t candCore, uint32_t id, const float pos[3], uintptr_t ownerSlot, uintptr_t focusable) {
        if (id == 0 || id >= 0x100000u) return;
        if (excludePlayers && (candCore == p1Core || (p2Core && candCore == p2Core))) return;
        if (!std::isfinite(pos[0]) || !std::isfinite(pos[1]) || !std::isfinite(pos[2])) return;
        const bool hasFocus = IsValidUserPtrHook(focusable);
        if (requireFocusable && !hasFocus) return;
        const float dx = pos[0] - targetPos[0];
        const float dy = pos[1] - targetPos[1];
        const float dz = pos[2] - targetPos[2];
        const float d2 = dx * dx + dy * dy + dz * dz;
        if (d2 > maxDistSq) return;
        const bool better = (!outCore) ||
                            (hasFocus && !bestHasFocus) ||
                            (hasFocus == bestHasFocus && d2 < bestDistSq);
        if (better) {
            outCore = candCore;
            outId = id;
            outOwnerSlot = IsValidUserPtrHook(ownerSlot) ? ownerSlot : 0;
            outFocusable = hasFocus ? focusable : 0;
            bestDistSq = d2;
            bestHasFocus = hasFocus;
            outBestDist = std::sqrt(d2);
        }
    };

    // 1) Scan verified 0x120-stride CharacterCore pool anchored at p1Core across all committed
    //    readable VirtualQuery sub-regions (bb-probe splits the pool across per-page RO/RW regions,
    //    e.g. 0x1061B8A000, which previously hid barrels/pillars/props in 0x1061B86000..0x1061B89FFF).
    if (IsValidUserPtrHook(p1Core)) {
        constexpr uintptr_t kStride = 0x120ULL;
        uintptr_t cachedStart = 0;
        uintptr_t cachedEnd = 0;
        bool cachedReadable = false;
        for (int k = -2048; k <= 2048; ++k) {
            const int64_t off = static_cast<int64_t>(k) * static_cast<int64_t>(kStride);
            if (off < 0 && static_cast<uintptr_t>(-off) > p1Core) continue;
            const uintptr_t cand = static_cast<uintptr_t>(static_cast<int64_t>(p1Core) + off);
            if (cand < cachedStart || cand + 0x80ULL > cachedEnd) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(cand), &mbi, sizeof(mbi)) == sizeof(mbi)) {
                    cachedStart = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                    cachedEnd = cachedStart + mbi.RegionSize;
                    cachedReadable = (mbi.State == MEM_COMMIT) &&
                                     ((mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0) &&
                                     ((mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                                      PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                                      PAGE_EXECUTE_WRITECOPY)) != 0);
                } else {
                    cachedStart = cand;
                    cachedEnd = cand + 0x1000ULL;
                    cachedReadable = false;
                }
            }
            if (!cachedReadable || cand + 0x80ULL > cachedEnd) continue;
            uint8_t buf[0x80]{};
            std::memcpy(buf, reinterpret_cast<const void*>(cand), sizeof(buf));
            uint32_t id = 0;
            float pos[3]{};
            uintptr_t ownerSlot = 0;
            uintptr_t focusable = 0;
            std::memcpy(&id, buf + offsets::CharCoreOff::HANDLE_ID, sizeof(id));
            if (id == 0 || id >= 0x100000u) continue;
            std::memcpy(pos, buf + offsets::CharCoreOff::POS, sizeof(pos));
            std::memcpy(&ownerSlot, buf + offsets::CharCoreOff::OWNER_SLOT, sizeof(ownerSlot));
            std::memcpy(&focusable, buf + offsets::CharCoreOff::FOCUSABLE, sizeof(focusable));
            consider(cand, id, pos, ownerSlot, focusable);
        }
    }

    // 2) Fallback: check cached entities seen in ApplyDamageEvent / SendEvent
    if (!outCore) {
        CachedWorldEntity snapshot[64]{};
        int cnt = 0;
        {
            std::lock_guard<std::mutex> lock(g_worldEntMutex);
            cnt = g_worldEntCount;
            for (int i = 0; i < cnt; ++i) snapshot[i] = g_worldEntCache[i];
        }
        for (int i = 0; i < cnt; ++i) {
            uint8_t buf[0x80]{};
            if (!SafeReadHookBytes(snapshot[i].core, buf, sizeof(buf))) continue;
            uint32_t id = 0;
            float pos[3]{};
            uintptr_t ownerSlot = 0;
            uintptr_t focusable = 0;
            std::memcpy(&id, buf + offsets::CharCoreOff::HANDLE_ID, sizeof(id));
            if (id != snapshot[i].handleId) continue;
            std::memcpy(pos, buf + offsets::CharCoreOff::POS, sizeof(pos));
            std::memcpy(&ownerSlot, buf + offsets::CharCoreOff::OWNER_SLOT, sizeof(ownerSlot));
            std::memcpy(&focusable, buf + offsets::CharCoreOff::FOCUSABLE, sizeof(focusable));
            consider(snapshot[i].core, id, pos, ownerSlot, focusable);
        }
    }
    return outCore != 0;
}

void RequestPartnerSpawn() {
    g_spawnRequested.store(true, std::memory_order_release);
}

void RequestPadDump() {
    g_padDumpRequested.store(true, std::memory_order_release);
}

void ToggleP2DedicatedInput() {
    const bool next = !g_p2DedicatedInput.load(std::memory_order_relaxed);
    g_p2DedicatedInput.store(next, std::memory_order_release);
    g_lastPad2SourceKind.store(0, std::memory_order_relaxed);
    g_loggedPad2Source.store(false, std::memory_order_relaxed);
    Log("[coop] F6 Dedicated P2 Background Input %s",
        next ? "ENABLED (XInput Slot 1 or Arrows/IJKL/U/O/Numpad)" : "DISABLED (normal focused window input)");
}

void ToggleMirrorTest() {
    const bool next = !g_mirrorTest.load(std::memory_order_relaxed);
    if (next) {
        g_mirrorWorldLocs.store(false, std::memory_order_release);
        if (!g_p2AiFrozen.load(std::memory_order_relaxed)) {
            g_p2AiFrozen.store(true, std::memory_order_release);
            g_applyAiToggle.store(true, std::memory_order_release);
        }
        g_dumpTriggerAtMs = GetTickCount64() + 2000;
        g_dumpAfterDelay.store(true, std::memory_order_release);
    } else {
        g_loggedMirrorApply.store(false, std::memory_order_relaxed);
    }
    g_mirrorTest.store(next, std::memory_order_release);
    Log("[coop] F9 Mirror + Native AnimClip locomotion %s",
        next ? "ENABLED (P2 follows P1 +1.5m X using native idle/walk/jog/run clips)" : "DISABLED");
}

void ToggleWorldLocMirror() {
    const bool next = !g_mirrorWorldLocs.load(std::memory_order_relaxed);
    g_mirrorWorldLocs.store(next, std::memory_order_release);
    if (next) {
        if (!g_p2AiFrozen.load(std::memory_order_relaxed)) {
            g_p2AiFrozen.store(true, std::memory_order_release);
            g_applyAiToggle.store(true, std::memory_order_release);
        }
        g_mirrorTest.store(true, std::memory_order_release);
        g_dumpTriggerAtMs = GetTickCount64() + 2000;
        g_dumpAfterDelay.store(true, std::memory_order_release);
    }
    Log("[coop] F10 Raw Skeleton (LocalJoint+WorldLoc) diagnostic override %s", next ? "ENABLED" : "DISABLED");
}

void ToggleP2AiFreeze() {
    const bool next = !g_p2AiFrozen.load(std::memory_order_relaxed);
    g_p2AiFrozen.store(next, std::memory_order_release);
    g_applyAiToggle.store(true, std::memory_order_release);
    if (!next) {
        g_mirrorTest.store(false, std::memory_order_release);
        g_mirrorWorldLocs.store(false, std::memory_order_release);
        g_dumpAfterDelay.store(false, std::memory_order_release);
    }
    Log("[coop] F11 P2 AI freeze %s", next ? "FROZEN (puppet mode)" : "UNFROZEN (native AI + mirror paused)");
}

static void DumpPadStateBuffer(const char* label, uintptr_t rva) {
    const uintptr_t base = offsets::g_guestBase + rva;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(base), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT) {
        Log("[coop] Pad[%s @ 0x%llX]: unreadable", label, static_cast<unsigned long long>(rva));
        return;
    }
    const auto* dw = reinterpret_cast<const uint32_t*>(base);
    for (int off = 0; off < 0x178; off += 32) {
        const int idx = off / 4;
        Log("[coop] Pad[%s+0x%03X]: %08X %08X %08X %08X  %08X %08X %08X %08X",
            label, off,
            dw[idx + 0], dw[idx + 1], dw[idx + 2], dw[idx + 3],
            dw[idx + 4], dw[idx + 5], dw[idx + 6], dw[idx + 7]);
    }
}

static void ProcessGameThreadTasks(const char* hookName) {
    if (g_padDumpRequested.exchange(false, std::memory_order_acq_rel)) {
        DumpPadStateBuffer("Pad0", 0x00AA3618ULL);
        DumpPadStateBuffer("Pad1", 0x00AA3790ULL);
    }

    if (g_spawnRequested.exchange(false, std::memory_order_acq_rel)) {
        if (!coop::g_p2Puppet.IsActive()) {
            const char* drakeArch = IsGuestRole() ? coop::g_p2Puppet.DiscoverDrakeArchetype() : nullptr;
            const char* targetArch = drakeArch ? drakeArch : "elena";
            Log("[coop] %s (tid=%lu) executing SpawnPartner(\"%s\")...",
                hookName, GetCurrentThreadId(), targetArch);
            if (coop::g_p2Puppet.SpawnPartner(targetArch) && coop::g_p2Puppet.GetCharCore()) {
                coop::g_p2Puppet.DumpAnimActorAndChannels(
                    "P2-Spawn",
                    RefAt<uintptr_t>(coop::g_p2Puppet.GetCharCore(), offsets::CharCoreOff::NPC_ANIM_CONTROL));
                coop::g_p2Puppet.DumpP1AnimAndPoseState("P1-Spawn");
            }
        }
    }

    if (g_applyAiToggle.exchange(false, std::memory_order_acq_rel)) {
        const bool frozen = g_p2AiFrozen.load(std::memory_order_acquire);
        coop::g_p2Puppet.SetAiFrozen(frozen);
    }

    if (g_dumpAfterDelay.load(std::memory_order_acquire) && GetTickCount64() >= g_dumpTriggerAtMs) {
        if (g_dumpAfterDelay.exchange(false, std::memory_order_acq_rel)) {
            coop::g_p2Puppet.DumpP1AnimAndPoseState("P1-Delayed");
            if (coop::g_p2Puppet.IsActive() && coop::g_p2Puppet.GetCharCore()) {
                coop::g_p2Puppet.DumpAnimControlState(
                    "P2-Delayed",
                    RefAt<uintptr_t>(coop::g_p2Puppet.GetCharCore(), offsets::CharCoreOff::NPC_ANIM_CONTROL));
            }
        }
    }

    // Detect checkpoint reload / level transition / player respawn and clear stale P2 & NPC pointers immediately
    static uintptr_t g_lastP1Core = 0;
    static uint32_t  g_lastP1HandleId = 0;
    static ULONGLONG g_firstReadyMs = 0;
    static bool      g_autoSpawnedOnce = false;
    static int       g_autoSpawnAttempts = 0;
    static bool      g_loggedAutoSpawnCap = false;
    static ULONGLONG g_p2SpawnedAtMs = 0;
    static bool      g_wasDeadBeforeReset = false;
    static bool      g_sendGuestForwardCkpt = false;
    static ULONGLONG g_lastLocalCheckpointMs = 0;
    static ULONGLONG g_lastPeerWarpMs = 0;
    {
        const uintptr_t curP1 = GetLocalOldPlayer();
        const uintptr_t curP1Core = GetPlayerCharCore(curP1);
        uint32_t curP1Id = 0;
        if (curP1) {
            SafeReadHookBytes(curP1 + offsets::OldPlayerOff::HANDLE_ID, &curP1Id, sizeof(curP1Id));
        }
        // Track whether local player died right before a reset so death reloads never drag the living peer back.
        bool curDead = false;
        if (curP1) {
            float hp = 1.0f;
            if (SafeReadHookBytes(curP1 + offsets::OldPlayerOff::HEALTH, &hp, sizeof(hp)) && std::isfinite(hp) && hp <= 0.001f) {
                curDead = true;
            }
        }
        if (curP1Core) {
            uintptr_t foc = 0;
            uint32_t fFlags = 0;
            if (SafeReadHookBytes(curP1Core + offsets::CharCoreOff::FOCUSABLE, &foc, sizeof(foc)) &&
                IsValidUserPtrHook(foc) &&
                SafeReadHookBytes(foc + 0x18ULL, &fFlags, sizeof(fFlags)) &&
                (fFlags & 1u) != 0) {
                curDead = true;
            }
        }
        const bool lostPlayer = (curP1 == 0 || curP1Core == 0) && (g_lastP1Core != 0);
        const bool swappedPlayer = (curP1Core != 0 && g_lastP1Core != 0) &&
                                   (curP1Core != g_lastP1Core || curP1Id != g_lastP1HandleId);
        if (lostPlayer || swappedPlayer) {
            const bool isDeathReload = g_wasDeadBeforeReset;
            coop::g_p2Puppet.OnWorldReset(lostPlayer ? "player-lost/loading" : (isDeathReload ? "player-death-reload" : "player-swapped/checkpoint"));
            {
                std::lock_guard<std::mutex> lock(g_remoteMutex);
                g_hasPendingRemoteState = false;
                g_pendingRemoteChunkCount = 0;
            }
            {
                std::lock_guard<std::mutex> lock(g_npcSyncMutex);
                g_hasPendingNpcSync = false;
                g_hasLatestHostNpcSync = false;
                g_latestHostNpcPoseCount = 0;
                g_pendingNpcPoseCount = 0;
                g_pendingNpcDamageCount = 0;
            }
            {
                std::lock_guard<std::mutex> lock(g_gameActionMutex);
                g_hasPendingTeleport = false;
                g_pendingEventCount = 0;
            }
            if (swappedPlayer && !isDeathReload) {
                const ULONGLONG resetNowMs = GetTickCount64();
                g_lastLocalCheckpointMs = resetNowMs;
                // Do not echo a checkpoint warp back if this reset was caused by applying a peer warp.
                if (resetNowMs - g_lastPeerWarpMs >= 5000) {
                    if (IsHostRole()) {
                        g_sendPostResetWarp = true;
                    } else {
                        g_sendGuestForwardCkpt = true;
                    }
                }
            } else if (swappedPlayer && isDeathReload) {
                Log("[coop] Death reload detected (%s) -> skipping backward checkpoint warp",
                    IsHostRole() ? "Host" : "Guest");
            }
            g_wasDeadBeforeReset = false;
            g_hasLastHostP1Pos = false;
            g_hasLastPeerPos = false;
            g_farApartSinceMs = 0;
            g_lastObservedCharCount = -1;
            g_lastCharCountChangeMs = 0;
            g_firstReadyMs = 0;
            g_autoSpawnedOnce = false;
            g_autoSpawnAttempts = 0;
            g_loggedAutoSpawnCap = false;
            g_lastAutoSpawnMs = 0;
            g_p2SpawnedAtMs = 0;
        } else if (curP1Core != 0) {
            g_wasDeadBeforeReset = curDead;
        }
        g_lastP1Core = curP1Core;
        g_lastP1HandleId = curP1Id;
    }

    // Refresh P2 handle in case the engine relocated the ProcessNpc inside the slot
    hooks::SetCrashStage("RefreshHandle");
    coop::g_p2Puppet.RefreshHandle();

    // Safely capture local OldPlayer state (+ full-body pose chunks) on the main game thread
    hooks::SetCrashStage("CaptureLocalP1State");
    net::PlayerStatePacket localCap{};
    net::PlayerPoseChunkPacket localChunks[4]{};
    int localChunkCount = 0;
    const bool hasLocalCap = coop::g_p2Puppet.CaptureLocalP1State(localCap, g_seq + 1, localChunks, 4, &localChunkCount);
    g_localInGame.store(hasLocalCap, std::memory_order_release);
    if (hasLocalCap) {
        ++g_seq;
        std::lock_guard<std::mutex> lock(g_localMutex);
        g_latestLocalState = localCap;
        g_latestLocalPoseChunkCount = localChunkCount;
        for (int i = 0; i < localChunkCount; ++i) {
            g_latestLocalPoseChunks[i] = localChunks[i];
        }
        g_hasLatestLocalState = true;
    } else {
        std::lock_guard<std::mutex> lock(g_localMutex);
        g_hasLatestLocalState = false;
        g_latestLocalPoseChunkCount = 0;
    }

    if (g_mirrorTest.load(std::memory_order_acquire)) {
        if (!coop::g_p2Puppet.IsActive()) {
            static bool loggedInactive = false;
            if (coop::g_p2Puppet.GetProcessNpc() != 0 && !loggedInactive) {
                loggedInactive = true;
                Log("[coop] Mirror skipped: P2 IsActive()=0 (proc=0x%llX, core=0x%llX)",
                    static_cast<unsigned long long>(coop::g_p2Puppet.GetProcessNpc()),
                    static_cast<unsigned long long>(coop::g_p2Puppet.GetCharCore()));
            }
            hooks::SetCrashStage("idle");
            return;
        }
        const bool rawBoneOverride = g_mirrorWorldLocs.load(std::memory_order_acquire);
        if (hasLocalCap) {
            net::PlayerStatePacket mirrorPkt = localCap;
            g_loggedMirrorNull.store(false, std::memory_order_relaxed);
            mirrorPkt.pos[0] += 1.5f;
            if (!rawBoneOverride) {
                mirrorPkt.jointCount = 0;
            }
            hooks::SetCrashStage("ApplyRemoteState:mirror");
            coop::g_p2Puppet.ApplyRemoteState(mirrorPkt, !rawBoneOverride);
            coop::g_p2Puppet.MirrorDirectSkeletonFromP1(true);
            if (!g_loggedMirrorApply.exchange(true, std::memory_order_relaxed)) {
                Log("[coop] First ApplyRemoteState OK (mirror pos=(%.2f, %.2f, %.2f), mode=%s)",
                    mirrorPkt.pos[0], mirrorPkt.pos[1], mirrorPkt.pos[2],
                    rawBoneOverride ? "F10-RawSkeleton" : "F9-NativeClips");
            }
        } else if (!g_loggedMirrorNull.exchange(true, std::memory_order_relaxed)) {
            Log("[coop] Mirror skipped: CaptureLocalP1State returned false");
        }
        hooks::SetCrashStage("idle");
        return;
    }

    net::PlayerStatePacket pkt{};
    net::PlayerPoseChunkPacket remoteChunks[4]{};
    int remoteChunkCount = 0;
    bool applyRemote = false;
    {
        std::lock_guard<std::mutex> lock(g_remoteMutex);
        if (g_hasPendingRemoteState) {
            pkt = g_pendingRemoteState;
            g_hasPendingRemoteState = false;
            applyRemote = true;
        }
        remoteChunkCount = g_pendingRemoteChunkCount;
        for (int i = 0; i < remoteChunkCount; ++i) {
            remoteChunks[i] = g_pendingRemoteChunks[i];
        }
        g_pendingRemoteChunkCount = 0;
    }

    const ULONGLONG nowTick = GetTickCount64();
    const ULONGLONG lastRemoteOk = g_lastRemoteInGameMs.load(std::memory_order_acquire);
    const bool peerInGame = (lastRemoteOk != 0 && (nowTick - lastRemoteOk <= 5000));

    if (!hasLocalCap || !peerInGame) {
        g_hasLastPeerPos = false;
        g_farApartSinceMs = 0;
        std::lock_guard<std::mutex> lock(g_npcSyncMutex);
        g_hasPendingNpcSync = false;
        g_hasLatestHostNpcSync = false;
        g_latestHostNpcPoseCount = 0;
        g_pendingNpcPoseCount = 0;
        g_pendingNpcDamageCount = 0;
    }

    if (coop::g_p2Puppet.IsActive()) {
        if (!peerInGame) {
            coop::g_p2Puppet.SetHidden(true);
        } else {
            coop::g_p2Puppet.SetHidden(false);
        }
    }

    if (applyRemote && hasLocalCap && peerInGame) {
        const ULONGLONG now = nowTick;
        if (!coop::g_p2Puppet.IsActive()) {
            const int curCharCnt = coop::g_p2Puppet.GetCharacterListCount();
            if (curCharCnt != g_lastObservedCharCount) {
                g_lastObservedCharCount = curCharCnt;
                g_lastCharCountChangeMs = now;
            }
            if (g_firstReadyMs == 0) {
                g_firstReadyMs = now;
            }
            const bool charListStable = (g_lastCharCountChangeMs != 0 && (now - g_lastCharCountChangeMs >= 1500));
            const int shift = g_autoSpawnAttempts > 2 ? 2 : g_autoSpawnAttempts;
            const ULONGLONG retryCooldownMs = 4000ULL << shift;
            if (!g_autoSpawnedOnce && g_autoSpawnAttempts >= 3) {
                if (!g_loggedAutoSpawnCap) {
                    g_loggedAutoSpawnCap = true;
                    Log("[coop] Auto-spawn paused after %d failed attempts to prevent ProcessNpc leaks (press F8 to retry manually)",
                        g_autoSpawnAttempts);
                }
            } else if (!g_autoSpawnedOnce && charListStable && (now - g_firstReadyMs >= 2500) && (now - g_lastAutoSpawnMs >= retryCooldownMs)) {
                g_lastAutoSpawnMs = now;
                ++g_autoSpawnAttempts;
                const char* drakeArch = coop::g_p2Puppet.DiscoverDrakeArchetype();
                const char* targetArch = drakeArch ? drakeArch : "elena";
                Log("[coop] %s auto-spawning remote P2 puppet as \"%s\" (attempt %d/3, charCount=%d, peer pos=(%.2f, %.2f, %.2f))",
                    hookName, targetArch, g_autoSpawnAttempts, curCharCnt, pkt.pos[0], pkt.pos[1], pkt.pos[2]);
                hooks::SetCrashStage("SpawnPartner:auto");
                if (coop::g_p2Puppet.SpawnPartner(targetArch)) {
                    g_autoSpawnedOnce = true;
                    g_autoSpawnAttempts = 0;
                    g_loggedAutoSpawnCap = false;
                    g_p2SpawnedAtMs = now;
                }
            }
        }
        // Give the engine ~250ms after spawn to finish deferred init & ProcessNpc relocation
        // before calling updateSpatial / SyncSkeletonWorldMatrixPos on the new puppet.
        if (coop::g_p2Puppet.IsActive() && (g_p2SpawnedAtMs == 0 || (now - g_p2SpawnedAtMs >= 250))) {
            hooks::SetCrashStage("ApplyRemoteState", coop::g_p2Puppet.GetNpc());
            coop::g_p2Puppet.ApplyRemoteState(pkt);
            for (int i = 0; i < remoteChunkCount; ++i) {
                coop::g_p2Puppet.ApplyRemotePoseChunk(remoteChunks[i]);
            }
        }
    } else if (remoteChunkCount > 0 && peerInGame && coop::g_p2Puppet.IsActive()) {
        for (int i = 0; i < remoteChunkCount; ++i) {
            coop::g_p2Puppet.ApplyRemotePoseChunk(remoteChunks[i]);
        }
    }

    if (applyRemote && hasLocalCap && peerInGame) {
        g_lastPeerPos[0] = pkt.pos[0];
        g_lastPeerPos[1] = pkt.pos[1];
        g_lastPeerPos[2] = pkt.pos[2];
        g_hasLastPeerPos = true;
    }

    // Host-authoritative NPC sync, Teleport/Cutscene-Warp sync, GameEvent sync & pose sync (while BOTH players are in-world):
    if (hasLocalCap && peerInGame) {
        const bool isHostRole = IsHostRole();

        // Forward-checkpoint & genuine teleport sync only (no blind >35m distance tether pulling players backward)
        if (isHostRole) {
            if (g_sendPostResetWarp && (nowTick - g_lastLocalCheckpointMs >= 1200)) {
                g_sendPostResetWarp = false;
                if ((nowTick - g_lastPeerWarpMs >= 5000) && !IsTransitionPaused()) {
                    Log("[coop] Host post-checkpoint/cutscene warp -> Guest (%.2f, %.2f, %.2f)",
                        localCap.pos[0], localCap.pos[1], localCap.pos[2]);
                    QueueOutgoingGameEvent(net::GameEventKind::Checkpoint, 0u, 0u, localCap.pos, 0.0f, 1u);
                    QueueOutgoingTeleport(3, localCap.pos, localCap.rot, localCap.activeAnimCrc);
                }
            }
            if (g_hasLastHostP1Pos && !IsTransitionPaused() && (nowTick - g_lastPeerWarpMs >= 4000)) {
                const float dx = localCap.pos[0] - g_lastHostP1Pos[0];
                const float dy = localCap.pos[1] - g_lastHostP1Pos[1];
                const float dz = localCap.pos[2] - g_lastHostP1Pos[2];
                const float d2 = dx * dx + dy * dy + dz * dz;
                if (d2 > 225.0f && d2 < 250000.0f) {
                    Log("[coop] Host teleport detected (dist=%.1fm) -> syncing Guest to (%.2f, %.2f, %.2f)",
                        std::sqrt(d2), localCap.pos[0], localCap.pos[1], localCap.pos[2]);
                    QueueOutgoingTeleport(1, localCap.pos, localCap.rot, localCap.activeAnimCrc);
                }
            }
            g_farApartSinceMs = 0;
            g_lastHostP1Pos[0] = localCap.pos[0];
            g_lastHostP1Pos[1] = localCap.pos[1];
            g_lastHostP1Pos[2] = localCap.pos[2];
            g_hasLastHostP1Pos = true;
        } else {
            // If Guest cleanly advanced into a new forward checkpoint (not a death reload), notify Host
            if (g_sendGuestForwardCkpt && (nowTick - g_lastLocalCheckpointMs >= 1200)) {
                g_sendGuestForwardCkpt = false;
                if (!IsTransitionPaused()) {
                    Log("[coop] Guest forward checkpoint -> notifying Host (%.2f, %.2f, %.2f)",
                        localCap.pos[0], localCap.pos[1], localCap.pos[2]);
                    QueueOutgoingGameEvent(net::GameEventKind::Checkpoint, 0u, 0u, localCap.pos, 0.0f, 2u);
                }
            }
            // Guest applies incoming Host teleports only when settled and outside transition pause
            const bool guestSettled = (g_firstReadyMs != 0 && (nowTick - g_firstReadyMs >= 2500)) &&
                                      (nowTick - g_lastLocalCheckpointMs >= 2500) &&
                                      !IsTransitionPaused();
            net::TeleportPacket tp{};
            bool doTp = false;
            if (guestSettled && (nowTick - g_lastAppliedTeleportMs >= 1500)) {
                std::lock_guard<std::mutex> lock(g_gameActionMutex);
                if (g_hasPendingTeleport) {
                    tp = g_pendingTeleport;
                    g_hasPendingTeleport = false;
                    doTp = true;
                }
            }
            if (doTp) {
                g_lastAppliedTeleportMs = nowTick;
                g_lastPeerWarpMs = nowTick;
                g_farApartSinceMs = 0;
                t_inSyncedEvent = true;
                // Warp to exact verified walkable peer position (+0.08m Y lift; no +1m X shift into walls/pits)
                float warpPos[3] = { tp.pos[0], tp.pos[1] + 0.08f, tp.pos[2] };
                if (coop::g_p2Puppet.TeleportLocalP1(warpPos, tp.rot)) {
                    Log("[coop] Guest applied Host teleport (reason=%u) -> (%.2f, %.2f, %.2f)",
                        static_cast<unsigned>(tp.reason), warpPos[0], warpPos[1], warpPos[2]);
                }
                t_inSyncedEvent = false;
            }
        }

        // BOTH Host and Guest replay incoming GameEvents (ObjectDamage + SendEvent triggers)
        {
            net::GameEventPacket evBatch[16]{};
            int evCnt = 0;
            {
                std::lock_guard<std::mutex> lock(g_gameActionMutex);
                evCnt = g_pendingEventCount;
                for (int i = 0; i < evCnt; ++i) evBatch[i] = g_pendingEvents[i];
                g_pendingEventCount = 0;
            }
            for (int i = 0; i < evCnt; ++i) {
                const auto& ev = evBatch[i];
                if (ev.kind == net::GameEventKind::ObjectDamage) {
                    // Ignore type=0 player/self contact damage (noisy retRva=0x34A2E4 events)
                    if (ev.eventCrc == 0u) continue;
                    uintptr_t localCore = 0, localOwnerSlot = 0, localFocusable = 0;
                    uint32_t localId = 0;
                    float dist = 0.0f;
                    // First try exact-coordinate match (0.35m, ignoring focusable) so foc=0 pots/barrels
                    // always hit themselves instead of a random foc!=0 prop up to 2m away.
                    bool matched = FindLocalCoreByPos(ev.pos, 0.35f, true, false,
                                                      localCore, localId, localOwnerSlot, localFocusable, dist);
                    if (!matched && ev.payload[3] != 0u) {
                        matched = FindLocalCoreByPos(ev.pos, 2.5f, true, true,
                                                     localCore, localId, localOwnerSlot, localFocusable, dist);
                    }
                    if (!matched) {
                        matched = FindLocalCoreByPos(ev.pos, 1.25f, true, false,
                                                     localCore, localId, localOwnerSlot, localFocusable, dist);
                    }
                    if (matched && o_ApplyDamageEvent) {
                        uint32_t matchedFaction = 0;
                        SafeReadHookBytes(localCore + offsets::CharCoreOff::FACTION, &matchedFaction, sizeof(matchedFaction));
                        // Never replay stray ObjectDamage onto players or scripted story allies (Sullivan / Elena).
                        if (matchedFaction == 1u || matchedFaction == 6u) {
                            continue;
                        }
                        uint8_t deadBefore = 0;
                        if (localFocusable) {
                            SafeReadHookBytes(localFocusable + 0x18ULL, &deadBefore, sizeof(deadBefore));
                        }
                        // Verified live dmgPkt layout from 0x294622 / 0x294673:
                        //   w[0] = dmg type (1 = melee, 3 = bullet/explosion)
                        //   w[1] = zone/bone/flags CRC (preserved from sender)
                        //   w[2..3] = shooter CharacterCore* (use valid local core)
                        //   w[4] = extra flag/ptr word (preserved only if non-ptr)
                        //   w[5] & w[6] = float damage (both hold e.g. 0x42C80000 = 100.0f)
                        uint32_t dmgPkt[12]{};
                        dmgPkt[0] = ev.eventCrc;
                        dmgPkt[1] = ev.payload[0];
                        const uintptr_t shooterCore = coop::g_p2Puppet.IsActive() && coop::g_p2Puppet.GetCharCore()
                                                          ? coop::g_p2Puppet.GetCharCore()
                                                          : u1::GetPlayerCharCore(u1::GetLocalOldPlayer());
                        std::memcpy(&dmgPkt[2], &shooterCore, sizeof(shooterCore));
                        dmgPkt[4] = ev.payload[1];
                        const float dmgVal = (ev.paramF > 0.0f && std::isfinite(ev.paramF)) ? ev.paramF : 100.0f;
                        std::memcpy(&dmgPkt[5], &dmgVal, sizeof(dmgVal));
                        std::memcpy(&dmgPkt[6], &dmgVal, sizeof(dmgVal));
                        dmgPkt[7] = ev.payload[2];
                        t_inSyncedEvent = true;
                        const uintptr_t r = o_ApplyDamageEvent(reinterpret_cast<uintptr_t>(dmgPkt),
                                                               localCore, localId, 0, 0, 0);
                        t_inSyncedEvent = false;
                        uint8_t deadAfter = 0;
                        if (localFocusable) {
                            SafeReadHookBytes(localFocusable + 0x18ULL, &deadAfter, sizeof(deadAfter));
                        }
                        Log("[coop] REPLAYED ObjectDamage: type=%u w1=%08X dmg=%.1f pos=(%.2f,%.2f,%.2f) core=0x%llX id=0x%X foc=0x%llX dist=%.3f dead=%u->%u res=%llu",
                            dmgPkt[0], dmgPkt[1], dmgVal, ev.pos[0], ev.pos[1], ev.pos[2],
                            static_cast<unsigned long long>(localCore), localId,
                            static_cast<unsigned long long>(localFocusable), dist,
                            static_cast<unsigned>(deadBefore & 1u), static_cast<unsigned>(deadAfter & 1u),
                            static_cast<unsigned long long>(r & 0xFFULL));
                    } else {
                        Log("[coop] ObjectDamage MISS: dmg=%.1f type=%u pos=(%.2f,%.2f,%.2f) matched=%d",
                            ev.paramF, ev.eventCrc, ev.pos[0], ev.pos[1], ev.pos[2], matched ? 1 : 0);
                    }
                } else if (ev.kind == net::GameEventKind::CutsceneOrTrigger) {
                    if (IsNonReplayableLifecycleCrc(ev.eventCrc)) continue;
                    const uint32_t mode = ev.paramU & 0x0Fu;
                    const bool hasSafeA3 = (ev.paramU & 0x10u) != 0;
                    const bool isPlayerTarget = (ev.paramU & 0x20u) != 0;
                    const bool isAllyTarget = (ev.paramU & 0x40u) != 0;
                    uintptr_t localCore = 0, localOwnerSlot = 0, localFocusable = 0;
                    uint32_t localId = 0;
                    float dist = 0.0f;
                    bool matched = false;
                    if (isPlayerTarget) {
                        const uintptr_t p1 = u1::GetLocalOldPlayer();
                        localCore = u1::GetPlayerCharCore(p1);
                        if (IsValidUserPtrHook(p1) && IsValidUserPtrHook(localCore)) {
                            SafeReadHookBytes(p1 + offsets::OldPlayerOff::HANDLE_ID, &localId, sizeof(localId));
                            SafeReadHookBytes(localCore + offsets::CharCoreOff::OWNER_SLOT, &localOwnerSlot, sizeof(localOwnerSlot));
                            matched = (localId != 0);
                        }
                    } else if (isAllyTarget) {
                        // Match closest local scripted ally (faction == 6, e.g. Sullivan / Elena) within 6m
                        const uintptr_t listBase = offsets::g_guestBase + offsets::DAT_CHARACTER_LIST;
                        int32_t cnt = 0;
                        float bestD2 = 36.0f;
                        if (SafeReadHookBytes(listBase, &cnt, sizeof(cnt)) && cnt > 0) {
                            if (cnt > 32) cnt = 32;
                            for (int k = 0; k < cnt; ++k) {
                                struct { void* ptr; uint32_t id; uint32_t pad; } ent{};
                                if (!SafeReadHookBytes(listBase + 0x78ULL + static_cast<uintptr_t>(k) * 16ULL, &ent, sizeof(ent))) break;
                                const uintptr_t c = reinterpret_cast<uintptr_t>(ent.ptr);
                                if (!IsValidUserPtrHook(c) || c == coop::g_p2Puppet.GetCharCore()) continue;
                                uint32_t fac = 0;
                                float cpos[3]{};
                                SafeReadHookBytes(c + offsets::CharCoreOff::FACTION, &fac, sizeof(fac));
                                if (fac != 6u) continue;
                                if (!SafeReadHookBytes(c + offsets::CharCoreOff::POS, cpos, sizeof(cpos))) continue;
                                const float dx = cpos[0] - ev.pos[0], dy = cpos[1] - ev.pos[1], dz = cpos[2] - ev.pos[2];
                                const float d2 = dx * dx + dy * dy + dz * dz;
                                if (d2 < bestD2) {
                                    bestD2 = d2;
                                    localCore = c;
                                    localId = ent.id;
                                    SafeReadHookBytes(c + offsets::CharCoreOff::OWNER_SLOT, &localOwnerSlot, sizeof(localOwnerSlot));
                                    dist = std::sqrt(d2);
                                    matched = (localId != 0);
                                }
                            }
                        }
                    } else {
                        matched = FindLocalCoreByPos(ev.pos, 2.5f, true, false,
                                                     localCore, localId, localOwnerSlot, localFocusable, dist);
                        // Protect scripted allies (e.g. Sullivan) from untargeted world/door SendEvents
                        if (matched) {
                            uint32_t matchedFac = 0;
                            SafeReadHookBytes(localCore + offsets::CharCoreOff::FACTION, &matchedFac, sizeof(matchedFac));
                            if (matchedFac == 1u || matchedFac == 6u) {
                                matched = false;
                            }
                        }
                    }
                    uint32_t a3Buf[4]{ hasSafeA3 ? ev.payload[0] : 0u,
                                       hasSafeA3 ? ev.payload[1] : 0u,
                                       hasSafeA3 ? ev.payload[2] : 0u,
                                       hasSafeA3 ? ev.payload[3] : 0u };
                    uint32_t zeroArg[8]{};
                    // SendEventFn unconditionally dereferences arg3+8 (0xF7374) and r8/arg4+8 (0xF73BB).
                    void* a3Ptr = static_cast<void*>(a3Buf);
                    if (mode == 1u && matched && o_SendEvent && !IsTransitionPaused()) {
                        t_inSyncedEvent = true;
                        const uintptr_t r = o_SendEvent(ev.eventCrc, reinterpret_cast<void*>(localCore),
                                                        localId, a3Ptr, zeroArg, zeroArg);
                        t_inSyncedEvent = false;
                        Log("[coop] REPLAYED SendEvent(direct,a3=%d,p1=%d): crc=0x%08X core=0x%llX id=0x%X dist=%.3f pos=(%.2f,%.2f,%.2f) res=%llu",
                            hasSafeA3 ? 1 : 0, isPlayerTarget ? 1 : 0,
                            ev.eventCrc, static_cast<unsigned long long>(localCore), localId, dist,
                            ev.pos[0], ev.pos[1], ev.pos[2], static_cast<unsigned long long>(r & 0xFFULL));
                    } else if (mode == 4u && matched && IsValidUserPtrHook(localOwnerSlot) && o_SendEvent && !IsTransitionPaused()) {
                        uintptr_t slotObj = 0;
                        uintptr_t slotObjCore = 0;
                        SafeReadHookBytes(localOwnerSlot, &slotObj, sizeof(slotObj));
                        if (IsValidUserPtrHook(slotObj)) {
                            SafeReadHookBytes(slotObj + offsets::OldPlayerOff::CHARACTER_CORE, &slotObjCore, sizeof(slotObjCore));
                        }
                        if (slotObj == localCore || slotObjCore == localCore) {
                            t_inSyncedEvent = true;
                            const uintptr_t r = o_SendEvent(ev.eventCrc, reinterpret_cast<void*>(localOwnerSlot),
                                                            localId, a3Ptr, zeroArg, zeroArg);
                            t_inSyncedEvent = false;
                            Log("[coop] REPLAYED SendEvent(slot,a3=%d,p1=%d): crc=0x%08X slot=0x%llX id=0x%X dist=%.3f pos=(%.2f,%.2f,%.2f) res=%llu",
                                hasSafeA3 ? 1 : 0, isPlayerTarget ? 1 : 0,
                                ev.eventCrc, static_cast<unsigned long long>(localOwnerSlot), localId, dist,
                                ev.pos[0], ev.pos[1], ev.pos[2], static_cast<unsigned long long>(r & 0xFFULL));
                        }
                    } else {
                        // Rate-limit/dedup log-only trigger diagnostics (max once per 5s per CRC)
                        static uint32_t s_rxLogCrc[32]{};
                        static ULONGLONG s_rxLogMs[32]{};
                        static int s_rxLogCursor = 0;
                        bool shouldLogRx = true;
                        for (int k = 0; k < 32; ++k) {
                            if (s_rxLogCrc[k] == ev.eventCrc && (nowTick - s_rxLogMs[k] < 5000)) {
                                shouldLogRx = false;
                                break;
                            }
                        }
                        if (shouldLogRx) {
                            int slot = -1;
                            for (int k = 0; k < 32; ++k) {
                                if (s_rxLogCrc[k] == ev.eventCrc) { slot = k; break; }
                            }
                            if (slot < 0) {
                                slot = s_rxLogCursor;
                                s_rxLogCursor = (s_rxLogCursor + 1) & 31;
                            }
                            s_rxLogCrc[slot] = ev.eventCrc;
                            s_rxLogMs[slot] = nowTick;
                            Log("[coop] Trigger rx (log-only pU=%u): crc=0x%08X matchCore=0x%llX matchId=0x%X pos=(%.2f,%.2f,%.2f)",
                                ev.paramU, ev.eventCrc, static_cast<unsigned long long>(localCore), localId,
                                ev.pos[0], ev.pos[1], ev.pos[2]);
                        }
                    }
                } else if (ev.kind == net::GameEventKind::Checkpoint &&
                    (std::fabs(ev.pos[0]) + std::fabs(ev.pos[1]) + std::fabs(ev.pos[2]) > 0.01f) &&
                    !IsTransitionPaused() &&
                    (g_firstReadyMs != 0 && (nowTick - g_firstReadyMs >= 1500)) &&
                    (nowTick - g_lastAppliedTeleportMs >= 1500)) {
                    const bool fromHostToGuest = (IsGuestRole() && ev.paramU == 1u);
                    const bool fromGuestAheadToHost = (IsHostRole() && ev.paramU == 2u &&
                                                       (nowTick - g_lastLocalCheckpointMs >= 3000));
                    if (fromHostToGuest || fromGuestAheadToHost) {
                        const float dx = ev.pos[0] - localCap.pos[0];
                        const float dy = ev.pos[1] - localCap.pos[1];
                        const float dz = ev.pos[2] - localCap.pos[2];
                        const float distSq = dx * dx + dy * dy + dz * dz;
                        if (fromHostToGuest || distSq > 225.0f) {
                            g_lastAppliedTeleportMs = nowTick;
                            g_lastPeerWarpMs = nowTick;
                            g_farApartSinceMs = 0;
                            t_inSyncedEvent = true;
                            float warpPos[3] = { ev.pos[0], ev.pos[1] + 0.08f, ev.pos[2] };
                            if (coop::g_p2Puppet.TeleportLocalP1(warpPos, nullptr)) {
                                if (IsHostRole()) {
                                    g_lastHostP1Pos[0] = warpPos[0];
                                    g_lastHostP1Pos[1] = warpPos[1];
                                    g_lastHostP1Pos[2] = warpPos[2];
                                    g_hasLastHostP1Pos = true;
                                }
                                Log("[coop] %s warped to peer checkpoint -> (%.2f, %.2f, %.2f)",
                                    IsHostRole() ? "Host" : "Guest",
                                    warpPos[0], warpPos[1], warpPos[2]);
                            }
                            t_inSyncedEvent = false;
                        }
                    }
                } else if (ev.kind == net::GameEventKind::PuzzleProgress) {
                    Log("[coop] rx PuzzleProgress: crc=0x%08X id=0x%X pos=(%.2f,%.2f,%.2f) pU=%u",
                        ev.eventCrc, ev.handleId, ev.pos[0], ev.pos[1], ev.pos[2], ev.paramU);
                }
            }
        }

        // Track local R2 shot presses for FireEvent sync (best-effort muzzle + forward dir)
        if (true) {
            const uintptr_t padRva = IsGuestRole() ? 0x00AA3790ULL : 0x00AA3618ULL;
            uint32_t buttons = 0;
            const uintptr_t padAddr = offsets::g_guestBase + padRva;
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(padAddr), &mbi, sizeof(mbi)) == sizeof(mbi) &&
                mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0) {
                std::memcpy(&buttons, reinterpret_cast<const void*>(padAddr), sizeof(buttons));
            }
            const bool firingNow = (buttons & PS4_BTN_R2) != 0;
            if (firingNow && (nowTick - g_lastLocalShotMs >= 160)) {
                g_lastLocalShotMs = nowTick;
                const float qx = localCap.rot[0], qy = localCap.rot[1], qz = localCap.rot[2], qw = localCap.rot[3];
                const float fwdX = 2.0f * (qx * qz + qw * qy);
                const float fwdY = 2.0f * (qy * qz - qw * qx);
                const float fwdZ = 1.0f - 2.0f * (qx * qx + qy * qy);
                std::lock_guard<std::mutex> lock(g_gameActionMutex);
                g_outFire.magic = net::PACKET_MAGIC;
                g_outFire.type = net::PacketType::FireEvent;
                g_outFire.seq = ++g_eventSeq;
                g_outFire.muzzlePos[0] = localCap.pos[0];
                g_outFire.muzzlePos[1] = localCap.pos[1] + 1.35f;
                g_outFire.muzzlePos[2] = localCap.pos[2];
                g_outFire.aimDir[0] = fwdX;
                g_outFire.aimDir[1] = fwdY;
                g_outFire.aimDir[2] = fwdZ;
                g_outFire.weaponCrc = localCap.activeAnimCrc;
                g_hasOutFire = true;
            }
        }

        net::NpcSyncPacket syncPkt{};
        bool hasSync = false;
        net::NpcPosePacket npcPoseBatch[8]{};
        int npcPoseBatchCount = 0;
        {
            std::lock_guard<std::mutex> lock(g_npcSyncMutex);
            if (g_hasPendingNpcSync) {
                syncPkt = g_pendingNpcSync;
                g_hasPendingNpcSync = false;
                hasSync = true;
            }
            npcPoseBatchCount = g_pendingNpcPoseCount;
            for (int i = 0; i < npcPoseBatchCount; ++i) {
                npcPoseBatch[i] = g_pendingNpcPoses[i];
            }
            g_pendingNpcPoseCount = 0;
        }
        if (hasSync) {
            hooks::SetCrashStage("ApplyNpcSync");
            coop::g_p2Puppet.ApplyNpcSync(syncPkt, &CallOriginalNpcDamage, isHostRole);
        }
        if (!isHostRole && npcPoseBatchCount > 0) {
            hooks::SetCrashStage("StoreIncomingNpcPose");
            for (int i = 0; i < npcPoseBatchCount; ++i) {
                coop::g_p2Puppet.StoreIncomingNpcPose(npcPoseBatch[i]);
            }
        }

        if (isHostRole) {
            net::NpcDamageReportPacket dmgBatch[16]{};
            int dmgCount = 0;
            {
                std::lock_guard<std::mutex> lock(g_npcSyncMutex);
                dmgCount = g_pendingNpcDamageCount;
                for (int i = 0; i < dmgCount; ++i) dmgBatch[i] = g_pendingNpcDamages[i];
                g_pendingNpcDamageCount = 0;
            }
            if (dmgCount > 0) {
                hooks::SetCrashStage("ApplyReportedNpcDamage");
                for (int i = 0; i < dmgCount; ++i) {
                    coop::g_p2Puppet.ApplyReportedNpcDamage(dmgBatch[i], &CallOriginalNpcDamage);
                }
            }
        }

        static ULONGLONG lastNpcCapMs = 0;
        const ULONGLONG nowMs = GetTickCount64();
        if (nowMs - lastNpcCapMs >= 20) {
            lastNpcCapMs = nowMs;
            hooks::SetCrashStage("CaptureNpcSync");
            net::NpcSyncPacket npcPkt{};
            if (coop::g_p2Puppet.CaptureNpcSync(npcPkt, ++g_npcSeq, isHostRole)) {
                std::lock_guard<std::mutex> lock(g_npcSyncMutex);
                g_latestHostNpcSync = npcPkt;
                g_hasLatestHostNpcSync = true;
            }
            if (isHostRole) {
                net::NpcPosePacket poseChunks[4]{};
                const int poseCnt = coop::g_p2Puppet.CaptureNextNpcPoseChunks(poseChunks, 4, g_npcSeq);
                if (poseCnt > 0) {
                    std::lock_guard<std::mutex> lock(g_npcSyncMutex);
                    g_latestHostNpcPoseCount = poseCnt;
                    for (int i = 0; i < poseCnt; ++i) {
                        g_latestHostNpcPoses[i] = poseChunks[i];
                    }
                }
            }
        }
    }
    hooks::SetCrashStage("idle");
}

static void U1_SYSV_ABI HookedNpcUpdate(uintptr_t npc) {
    if (!g_hitNpcUpdate.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: HookedNpcUpdate (tid=%lu, npc=0x%llX)",
            GetCurrentThreadId(), static_cast<unsigned long long>(npc));
    }

    coop::g_p2Puppet.RefreshHandle();
    const bool isP2 = coop::g_p2Puppet.IsActive() && npc == coop::g_p2Puppet.GetNpc();
    const bool mirrorWorld = isP2 && g_mirrorWorldLocs.load(std::memory_order_acquire);
    static int npcDbgCount = 0;
    static ULONGLONG npcLastDbgMs = 0;
    bool doDbg = false;
    if (mirrorWorld && npcDbgCount < 3) {
        ULONGLONG now = GetTickCount64();
        if (now - npcLastDbgMs >= 2000) {
            npcLastDbgMs = now;
            ++npcDbgCount;
            doDbg = true;
            coop::g_p2Puppet.DebugLogP2Bone4("NpcUpd-pre");
        }
    }

    const char* prevStage = hooks::GetCrashStage();
    const uintptr_t prevArg = hooks::GetCrashArg();
    hooks::SetCrashStage(isP2 ? "o_NpcUpdate:P2" : "o_NpcUpdate:other", npc);
    o_NpcUpdate(npc);
    hooks::SetCrashStage(prevStage, prevArg);

    if (isP2) {
        // Counter gravity / navmesh ground-clamping so remote Y (jumps, stairs, ledges) stays locked
        hooks::SetCrashStage("EnforceRemoteTransform:NpcPost", npc);
        coop::g_p2Puppet.EnforceRemoteTransform("NpcPost");
        hooks::SetCrashStage(prevStage, prevArg);
    }

    if (doDbg) {
        coop::g_p2Puppet.DebugLogP2Bone4("NpcUpd-post");
    }
    if (mirrorWorld) {
        coop::g_p2Puppet.MirrorDirectSkeletonFromP1(true);
    }

    // Run deferred main-thread tasks AFTER o_NpcUpdate returns, throttled to ~60Hz, with recursion guard
    static thread_local bool t_inTasks = false;
    static std::atomic<ULONGLONG> g_lastNpcTaskMs{0};
    if (!t_inTasks) {
        const ULONGLONG now = GetTickCount64();
        if (now - g_lastLocoTickMs.load(std::memory_order_relaxed) > 100) {
            ULONGLONG prev = g_lastNpcTaskMs.load(std::memory_order_relaxed);
            if (now - prev >= 16 && g_lastNpcTaskMs.compare_exchange_strong(prev, now, std::memory_order_relaxed)) {
                t_inTasks = true;
                ProcessGameThreadTasks("HookedNpcUpdate");
                t_inTasks = false;
            }
        }
    }
}

static void U1_SYSV_ABI HookedNpcThink(uintptr_t npc) {
    if (!g_hitThink.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: HookedNpcThink (tid=%lu, npc=0x%llX)",
            GetCurrentThreadId(), static_cast<unsigned long long>(npc));
    }

    coop::g_p2Puppet.RefreshHandle();
    const bool isP2 = coop::g_p2Puppet.IsActive() && npc == coop::g_p2Puppet.GetNpc();

    // Suppress autonomous AI strictly for our P2 puppet when AI freeze is active
    if (g_p2AiFrozen.load(std::memory_order_acquire) && isP2) {
        return;
    }
    const char* prevStage = hooks::GetCrashStage();
    const uintptr_t prevArg = hooks::GetCrashArg();
    hooks::SetCrashStage(isP2 ? "o_NpcThink:P2" : "o_NpcThink:other", npc);
    o_NpcThink(npc);
    hooks::SetCrashStage(prevStage, prevArg);
}

static void U1_SYSV_ABI HookedAnimControlUpdate(uintptr_t animControl) {
    if (!g_hitAnim.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: HookedAnimControlUpdate (tid=%lu, ctrl=0x%llX)",
            GetCurrentThreadId(), static_cast<unsigned long long>(animControl));
        coop::g_p2Puppet.DumpAnimControlState("FirstNpcHit", animControl);
    }

    coop::g_p2Puppet.RefreshHandle();
    const bool isP2 = coop::g_p2Puppet.IsActive() &&
                      coop::g_p2Puppet.GetCharCore() &&
                      RefAt<uintptr_t>(coop::g_p2Puppet.GetCharCore(), offsets::CharCoreOff::NPC_ANIM_CONTROL) == animControl;
    const bool mirrorWorld = isP2 && g_mirrorWorldLocs.load(std::memory_order_acquire);
    static int animDbgCount = 0;
    static ULONGLONG animLastDbgMs = 0;
    bool doDbg = false;
    if (mirrorWorld && animDbgCount < 3) {
        ULONGLONG now = GetTickCount64();
        if (now - animLastDbgMs >= 2000) {
            animLastDbgMs = now;
            ++animDbgCount;
            doDbg = true;
            coop::g_p2Puppet.DebugLogP2Bone4("AnimUpd-pre");
        }
    }

    const char* prevStage = hooks::GetCrashStage();
    const uintptr_t prevArg = hooks::GetCrashArg();
    if (isP2) {
        // Ensure skeleton world matrix receives exact remote Y before animation evaluates
        hooks::SetCrashStage("EnforceRemoteTransform:AnimPre", animControl);
        coop::g_p2Puppet.EnforceRemoteTransform("AnimPre");
    }

    hooks::SetCrashStage(isP2 ? "o_AnimControlUpdate:P2" : "o_AnimControlUpdate:other", animControl);
    o_AnimControlUpdate(animControl);
    hooks::SetCrashStage(prevStage, prevArg);

    if (isP2) {
        coop::g_p2Puppet.SyncSkeletonWorldPosOnly();
    }

    if (doDbg) {
        coop::g_p2Puppet.DebugLogP2Bone4("AnimUpd-post");
    }

    // Only overwrite P2's Skeleton pose when F10 Raw Skeleton mode or remote joint_cache sync is active.
    if (isP2) {
        static uintptr_t lastChClip[4]{};
        static int chChangeLogs = 0;
        if (chChangeLogs < 40) {
            auto isUserPtr = [](uintptr_t p) {
                return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL && (p & 0xFFFFFFFFULL) != 0xCCCCCCCCULL;
            };
            for (int ci = 0; ci < 4; ++ci) {
                const uintptr_t ch = RefAt<uintptr_t>(animControl, 0x30 + static_cast<uintptr_t>(ci) * 8);
                if (!isUserPtr(ch)) continue;
                const uintptr_t node10 = RefAt<uintptr_t>(ch, 0x10);
                uintptr_t clipPtr = 0;
                if (isUserPtr(node10)) {
                    clipPtr = RefAt<uintptr_t>(node10, 0x10);
                }
                if (clipPtr != lastChClip[ci]) {
                    lastChClip[ci] = clipPtr;
                    ++chChangeLogs;
                    const uint32_t wFlags = RefAt<uint32_t>(ch, 0x28);
                    const uint32_t crc = isUserPtr(clipPtr) ? RefAt<uint32_t>(clipPtr, 0x08) : 0;
                    const uintptr_t nameAddr = isUserPtr(clipPtr) ? RefAt<uintptr_t>(clipPtr, 0x00) : 0;
                    const char* cname = isUserPtr(nameAddr) ? reinterpret_cast<const char*>(nameAddr) : "?";
                    Log("[coop] P2 Ch[%d] -> ch=0x%llX +28=0x%X clip=0x%llX crc=0x%08X name=%s",
                        ci, static_cast<unsigned long long>(ch), wFlags,
                        static_cast<unsigned long long>(clipPtr), crc, cname);
                }
            }
        }
        if (mirrorWorld) {
            hooks::SetCrashStage("MirrorDirectSkeletonFromP1");
            coop::g_p2Puppet.MirrorDirectSkeletonFromP1(true);
        } else if (!g_mirrorTest.load(std::memory_order_acquire)) {
            hooks::SetCrashStage("ApplySyncedJointPose");
            coop::g_p2Puppet.ApplySyncedJointPose();
        }
        hooks::SetCrashStage("idle");
        if (doDbg) {
            coop::g_p2Puppet.DebugLogP2Bone4("AnimUpd-afterCopy");
        }
    } else if (IsGuestRole()) {
        // Guest applies synced Host NPC skeleton poses (Sully + enemies) after native eval
        hooks::SetCrashStage("TryApplyNpcPose", animControl);
        coop::g_p2Puppet.TryApplyNpcPoseForAnimCtrl(animControl);
        hooks::SetCrashStage(prevStage, prevArg);
    }
}

static void U1_SYSV_ABI HookedNpcTakeDamage(float dmg, uintptr_t npc, bool isExplosion) {
    if (coop::g_p2Puppet.IsActive() && npc == coop::g_p2Puppet.GetNpc()) {
        // Ignore local damage when remote P2 client is authoritative
        return;
    }
    if (!t_inSyntheticDamage) {
        uint32_t hId = 0;
        float pos[3]{};
        uint8_t faction = 0;
        const bool gotInfo = coop::g_p2Puppet.GetNpcSyncInfo(npc, hId, pos, faction);
        static int dmgLogs = 0;
        if (gotInfo && dmgLogs < 10) {
            ++dmgLogs;
            Log("[coop] TakeDamage: role=%s id=0x%X faction=%u dmg=%.2f exp=%d pos=(%.2f,%.2f,%.2f)",
                IsHostRole() ? "Host" : "Guest",
                hId, static_cast<unsigned>(faction), dmg, isExplosion ? 1 : 0,
                pos[0], pos[1], pos[2]);
        }
        // Guest forwards damage on non-P2 NPCs to Host so enemy HP/death stays authoritative
        if (IsGuestRole() && gotInfo && dmg > 0.0f) {
            net::NpcDamageReportPacket pkt{};
            pkt.magic = net::PACKET_MAGIC;
            pkt.type = net::PacketType::NpcDamageReport;
            pkt.isExplosion = isExplosion ? 1 : 0;
            pkt.seq = ++g_npcSeq;
            pkt.handleId = hId;
            pkt.pos[0] = pos[0];
            pkt.pos[1] = pos[1];
            pkt.pos[2] = pos[2];
            pkt.damage = dmg;
            g_udp.SendNpcDamage(pkt);
        }
    }
    o_NpcTakeDamage(dmg, npc, isExplosion);
}

// Runs on the main game thread when OldPlayer locomotion updates
static void U1_SYSV_ABI HookedLocoUpdate(uintptr_t loco, uintptr_t motionOut) {
    if (!g_hitLoco.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: HookedLocoUpdate (tid=%lu, loco=0x%llX)",
            GetCurrentThreadId(), static_cast<unsigned long long>(loco));
    }
    g_lastLocoTickMs.store(GetTickCount64(), std::memory_order_relaxed);
    o_LocoUpdate(loco, motionOut);
    ProcessGameThreadTasks("HookedLocoUpdate");
}

static uintptr_t U1_SYSV_ABI HookedAnimV3(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6) {
    if (!g_hitAnimV3.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: HookedAnimV3 (tid=%lu, a1=0x%llX, a2=0x%llX)",
            GetCurrentThreadId(), static_cast<unsigned long long>(a1), static_cast<unsigned long long>(a2));
    }
    const bool isP2 = coop::g_p2Puppet.IsActive() && coop::g_p2Puppet.GetCharCore() &&
                      RefAt<uintptr_t>(coop::g_p2Puppet.GetCharCore(), offsets::CharCoreOff::NPC_ANIM_CONTROL) == a1;
    const bool mirrorWorld = isP2 && g_mirrorWorldLocs.load(std::memory_order_acquire);
    static int dbg = 0;
    static ULONGLONG lastMs = 0;
    bool doDbg = false;
    if (mirrorWorld && dbg < 3) {
        ULONGLONG now = GetTickCount64();
        if (now - lastMs >= 2000) {
            lastMs = now;
            ++dbg;
            doDbg = true;
            coop::g_p2Puppet.DebugLogP2Bone4("AnimV3-pre");
        }
    }
    uintptr_t r = o_AnimV3(a1, a2, a3, a4, a5, a6);
    if (doDbg) coop::g_p2Puppet.DebugLogP2Bone4("AnimV3-post");
    if (mirrorWorld) {
        coop::g_p2Puppet.MirrorDirectSkeletonFromP1(true);
    }
    return r;
}

static uintptr_t U1_SYSV_ABI HookedAnimV4(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6) {
    if (!g_hitAnimV4.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: HookedAnimV4 (tid=%lu, a1=0x%llX, a2=0x%llX)",
            GetCurrentThreadId(), static_cast<unsigned long long>(a1), static_cast<unsigned long long>(a2));
    }
    const bool isP2 = coop::g_p2Puppet.IsActive() && coop::g_p2Puppet.GetCharCore() &&
                      RefAt<uintptr_t>(coop::g_p2Puppet.GetCharCore(), offsets::CharCoreOff::NPC_ANIM_CONTROL) == a1;
    const bool mirrorWorld = isP2 && g_mirrorWorldLocs.load(std::memory_order_acquire);
    static int dbg = 0;
    static ULONGLONG lastMs = 0;
    bool doDbg = false;
    if (mirrorWorld && dbg < 3) {
        ULONGLONG now = GetTickCount64();
        if (now - lastMs >= 2000) {
            lastMs = now;
            ++dbg;
            doDbg = true;
            coop::g_p2Puppet.DebugLogP2Bone4("AnimV4-pre");
        }
    }
    uintptr_t r = o_AnimV4(a1, a2, a3, a4, a5, a6);
    if (doDbg) coop::g_p2Puppet.DebugLogP2Bone4("AnimV4-post");
    if (mirrorWorld) {
        coop::g_p2Puppet.MirrorDirectSkeletonFromP1(true);
    }
    return r;
}

static uintptr_t RunLatePoseHook(const char* name, std::atomic<bool>& hitFlag, int& dbgCount, ULONGLONG& lastDbgMs,
                                 bool isP2, VtableCallFn orig,
                                 uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    if (!hitFlag.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: %s (tid=%lu, a1=0x%llX, a2=0x%llX, a3=0x%llX, isP2=%d)",
            name, GetCurrentThreadId(),
            static_cast<unsigned long long>(a1),
            static_cast<unsigned long long>(a2),
            static_cast<unsigned long long>(a3),
            isP2 ? 1 : 0);
    }
    const bool mirrorWorld = isP2 && g_mirrorWorldLocs.load(std::memory_order_acquire);
    bool doDbg = false;
    if (mirrorWorld && dbgCount < 3) {
        ULONGLONG now = GetTickCount64();
        if (now - lastDbgMs >= 2000) {
            lastDbgMs = now;
            ++dbgCount;
            doDbg = true;
            char preTag[32]{};
            std::snprintf(preTag, sizeof(preTag), "%s-pre", name);
            coop::g_p2Puppet.DebugLogP2Bone4(preTag);
        }
    }
    uintptr_t r = orig(a1, a2, a3, a4, a5, a6, f0, f1);
    if (doDbg) {
        char postTag[32]{};
        std::snprintf(postTag, sizeof(postTag), "%s-post", name);
        coop::g_p2Puppet.DebugLogP2Bone4(postTag);
    }
    if (mirrorWorld) {
        coop::g_p2Puppet.MirrorDirectSkeletonFromP1(true);
    }
    return r;
}

static bool IsP2AnimCtrl(uintptr_t a1) {
    return coop::g_p2Puppet.IsActive() && coop::g_p2Puppet.GetCharCore() &&
           RefAt<uintptr_t>(coop::g_p2Puppet.GetCharCore(), offsets::CharCoreOff::NPC_ANIM_CONTROL) == a1;
}

static bool IsP2Proc(uintptr_t a1) {
    return coop::g_p2Puppet.IsActive() && coop::g_p2Puppet.GetProcessNpc() == a1;
}

static uintptr_t U1_SYSV_ABI HookedAnim38(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Anim38", g_hitAnim38, dbg, last, IsP2AnimCtrl(a1), o_Anim38, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedAnim40(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Anim40", g_hitAnim40, dbg, last, IsP2AnimCtrl(a1), o_Anim40, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedAnim48(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Anim48", g_hitAnim48, dbg, last, IsP2AnimCtrl(a1), o_Anim48, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedAnim50(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Anim50", g_hitAnim50, dbg, last, IsP2AnimCtrl(a1), o_Anim50, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedProc1E0(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Proc1E0", g_hitProc1E0, dbg, last, IsP2Proc(a1), o_Proc1E0, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedProc1E8(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Proc1E8", g_hitProc1E8, dbg, last, IsP2Proc(a1), o_Proc1E8, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedProc1F0(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Proc1F0", g_hitProc1F0, dbg, last, IsP2Proc(a1), o_Proc1F0, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedProc1F8(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Proc1F8", g_hitProc1F8, dbg, last, IsP2Proc(a1), o_Proc1F8, a1, a2, a3, a4, a5, a6, f0, f1);
}
static uintptr_t U1_SYSV_ABI HookedProc218(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, double f0, double f1) {
    static int dbg = 0; static ULONGLONG last = 0;
    return RunLatePoseHook("Proc218", g_hitProc218, dbg, last, IsP2Proc(a1), o_Proc218, a1, a2, a3, a4, a5, a6, f0, f1);
}

static void DumpGuestCodeHex(const char* label, uintptr_t rva, size_t len) {
    const uintptr_t base = offsets::g_guestBase + rva;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(base), &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT) {
        Log("[coop] Code[%s @ 0x%llX]: unreadable", label, static_cast<unsigned long long>(rva));
        return;
    }
    const uintptr_t regEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    const size_t avail = base < regEnd ? static_cast<size_t>(regEnd - base) : 0;
    const size_t count = len < avail ? len : avail;
    const auto* bytes = reinterpret_cast<const uint8_t*>(base);
    for (size_t off = 0; off < count; off += 32) {
        char hex[128]{};
        size_t pos = 0;
        const size_t chunk = (count - off) < 32 ? (count - off) : 32;
        for (size_t i = 0; i < chunk && pos + 4 < sizeof(hex); ++i) {
            pos += static_cast<size_t>(std::snprintf(hex + pos, sizeof(hex) - pos, "%02X ", bytes[off + i]));
        }
        Log("[coop] Code[%s+0x%03zX @ 0x%llX]: %s",
            label, off, static_cast<unsigned long long>(rva + off), hex);
    }
}

static bool IsAnyP2ChannelPtr(uintptr_t ptr) {
    if (!ptr || !coop::g_p2Puppet.IsActive() || !coop::g_p2Puppet.GetCharCore()) return false;
    const uintptr_t animCtrl = RefAt<uintptr_t>(coop::g_p2Puppet.GetCharCore(), offsets::CharCoreOff::NPC_ANIM_CONTROL);
    if (!animCtrl) return false;
    if (ptr == animCtrl) return true;
    for (int i = 0; i < 16; ++i) {
        if (RefAt<uintptr_t>(animCtrl, 0x30 + static_cast<uintptr_t>(i) * 8) == ptr) return true;
    }
    return false;
}

static uintptr_t U1_SYSV_ABI HookedPlayClip(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6,
                                           uintptr_t s1, uintptr_t s2, uintptr_t s3,
                                           __m128 x0, __m128 x1, __m128 x2, __m128 x3) {
    const bool p2Hit = IsAnyP2ChannelPtr(a1) || IsAnyP2ChannelPtr(a2) || IsAnyP2ChannelPtr(a3) || IsAnyP2ChannelPtr(a4);
    const int n = g_playClipLogs.fetch_add(1, std::memory_order_relaxed);
    if (n < 12 || (p2Hit && n < 40)) {
        float f0 = 0.0f, f1 = 0.0f;
        std::memcpy(&f0, &x0, sizeof(f0));
        std::memcpy(&f1, &x1, sizeof(f1));
        Log("[coop] HookPlayClip(p2=%d): rdi=%llX rsi=%llX rdx=%llX rcx=%llX r8=%llX r9=%llX s=(%llX,%llX,%llX) f=(%.3f,%.3f)",
            p2Hit ? 1 : 0,
            static_cast<unsigned long long>(a1), static_cast<unsigned long long>(a2),
            static_cast<unsigned long long>(a3), static_cast<unsigned long long>(a4),
            static_cast<unsigned long long>(a5), static_cast<unsigned long long>(a6),
            static_cast<unsigned long long>(s1), static_cast<unsigned long long>(s2),
            static_cast<unsigned long long>(s3), f0, f1);
    }
    return o_PlayClip(a1, a2, a3, a4, a5, a6, s1, s2, s3, x0, x1, x2, x3);
}

static uintptr_t U1_SYSV_ABI HookedSetWeight(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6,
                                            uintptr_t s1, uintptr_t s2, uintptr_t s3,
                                            __m128 x0, __m128 x1, __m128 x2, __m128 x3) {
    const bool p2Hit = IsAnyP2ChannelPtr(a1) || IsAnyP2ChannelPtr(a2) || IsAnyP2ChannelPtr(a3);
    const int n = g_setWeightLogs.fetch_add(1, std::memory_order_relaxed);
    if (n < 12 || (p2Hit && n < 40)) {
        float f0 = 0.0f, f1 = 0.0f;
        std::memcpy(&f0, &x0, sizeof(f0));
        std::memcpy(&f1, &x1, sizeof(f1));
        Log("[coop] HookSetWeight(p2=%d): rdi=%llX rsi=%llX rdx=%llX rcx=%llX f=(%.3f,%.3f)",
            p2Hit ? 1 : 0,
            static_cast<unsigned long long>(a1), static_cast<unsigned long long>(a2),
            static_cast<unsigned long long>(a3), static_cast<unsigned long long>(a4),
            f0, f1);
    }
    return o_SetWeight(a1, a2, a3, a4, a5, a6, s1, s2, s3, x0, x1, x2, x3);
}

static void FillP2BackgroundPadData(uint8_t* data) {
    uint32_t buttons = 0;
    uint8_t lx = 0x80, ly = 0x80, rx = 0x80, ry = 0x80;
    uint8_t l2 = 0, r2 = 0;

    EnsureXInputLoaded();
    CoopXInputState xi{};
    bool usedXInput = false;
    if (g_xinputGetState && g_xinputGetState(1, &xi) == ERROR_SUCCESS) {
        usedXInput = true;
        const auto& gp = xi.Gamepad;
        const uint16_t b = gp.wButtons;
        if (b & 0x0001) buttons |= PS4_BTN_UP;
        if (b & 0x0002) buttons |= PS4_BTN_DOWN;
        if (b & 0x0004) buttons |= PS4_BTN_LEFT;
        if (b & 0x0008) buttons |= PS4_BTN_RIGHT;
        if (b & 0x0010) buttons |= PS4_BTN_OPTIONS;   // Start
        if (b & 0x0020) buttons |= PS4_BTN_TOUCHPAD;  // Back
        if (b & 0x0040) buttons |= PS4_BTN_L3;
        if (b & 0x0080) buttons |= PS4_BTN_R3;
        if (b & 0x0100) buttons |= PS4_BTN_L1;
        if (b & 0x0200) buttons |= PS4_BTN_R1;
        if (b & 0x1000) buttons |= PS4_BTN_CROSS;     // A
        if (b & 0x2000) buttons |= PS4_BTN_CIRCLE;    // B
        if (b & 0x4000) buttons |= PS4_BTN_SQUARE;    // X
        if (b & 0x8000) buttons |= PS4_BTN_TRIANGLE;  // Y
        l2 = gp.bLeftTrigger;
        r2 = gp.bRightTrigger;
        if (l2 > 30) buttons |= PS4_BTN_L2;
        if (r2 > 30) buttons |= PS4_BTN_R2;
        lx = StickShortToByte(gp.sThumbLX, false);
        ly = StickShortToByte(gp.sThumbLY, true);
        rx = StickShortToByte(gp.sThumbRX, false);
        ry = StickShortToByte(gp.sThumbRY, true);
    } else {
        // Zero-conflict secondary keyboard bindings (works even when Instance 1 is focused!)
        auto keyDown = [](int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; };
        int mx = (keyDown(VK_RIGHT) ? 1 : 0) - (keyDown(VK_LEFT) ? 1 : 0);
        int my = (keyDown(VK_DOWN) ? 1 : 0) - (keyDown(VK_UP) ? 1 : 0);
        int cx = (keyDown('L') ? 1 : 0) - (keyDown('J') ? 1 : 0);
        int cy = (keyDown('K') ? 1 : 0) - (keyDown('I') ? 1 : 0);
        lx = mx < 0 ? 0 : (mx > 0 ? 255 : 0x80);
        ly = my < 0 ? 0 : (my > 0 ? 255 : 0x80);
        rx = cx < 0 ? 0 : (cx > 0 ? 255 : 0x80);
        ry = cy < 0 ? 0 : (cy > 0 ? 255 : 0x80);

        if (keyDown('U') || keyDown(VK_NUMPAD7)) { l2 = 255; buttons |= PS4_BTN_L2; }
        if (keyDown('O') || keyDown(VK_NUMPAD9)) { r2 = 255; buttons |= PS4_BTN_R2; }
        if (keyDown(VK_RCONTROL) || keyDown(VK_NUMPAD0)) buttons |= PS4_BTN_CROSS;
        if (keyDown(VK_OEM_1) || keyDown(VK_NUMPAD1))    buttons |= PS4_BTN_CIRCLE;
        if (keyDown('P') || keyDown(VK_NUMPAD2))         buttons |= PS4_BTN_SQUARE;
        if (keyDown('Y') || keyDown(VK_NUMPAD3))         buttons |= PS4_BTN_TRIANGLE;
        if (keyDown(VK_NUMPAD4))                         buttons |= PS4_BTN_L1;
        if (keyDown(VK_NUMPAD6))                         buttons |= PS4_BTN_R1;
        if (keyDown(VK_MULTIPLY))                        buttons |= PS4_BTN_OPTIONS;
    }

    const int kind = usedXInput ? 1 : 2;
    if (g_lastPad2SourceKind.exchange(kind, std::memory_order_relaxed) != kind) {
        Log("[coop] Instance 2 input source active: %s",
            usedXInput ? "Controller 2 (XInput Slot 1)" : "Secondary Keyboard (Arrows / IJKL / U,O / R-Ctrl,;,P,Y / Numpad)");
    }

    if (l2 > 30) {
        static std::atomic<bool> loggedAim{false};
        if (!loggedAim.exchange(true, std::memory_order_relaxed)) {
            Log("[coop] First hit: P2 L2/Aim pressed (l2=%u, buttons=0x%X, source=%s)",
                static_cast<unsigned>(l2), buttons, usedXInput ? "XInput1" : "SecKeyboard");
        }
    }

    std::memcpy(data + 0x00, &buttons, sizeof(buttons));
    data[0x04] = lx;
    data[0x05] = ly;
    data[0x06] = rx;
    data[0x07] = ry;
    data[0x08] = l2;
    data[0x09] = r2;
}

static bool IsLocalWindowFocused() {
    HWND fg = GetForegroundWindow();
    if (!fg) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    return pid == GetCurrentProcessId();
}

static bool HasXInputSlot1Connected() {
    EnsureXInputLoaded();
    if (!g_xinputGetState) return false;
    CoopXInputState xi{};
    return g_xinputGetState(1, &xi) == ERROR_SUCCESS;
}

static int32_t U1_SYSV_ABI HookedScePadGetInfo(int32_t handle, uint8_t* info) {
    int32_t res = o_ScePadGetInfo(handle, info);
    if (!g_loggedPadGetInfo.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: scePadGetControllerInformation(handle=%d) -> res=%d connected=%d",
            handle, res, info ? static_cast<int>(info[0x0C]) : -1);
    }
    if (IsGuestRole() && g_p2DedicatedInput.load(std::memory_order_acquire) && info) {
        // Only spoof connected state when Guest is unfocused or using Controller 2 (XInput Slot 1).
        if ((!IsLocalWindowFocused() || HasXInputSlot1Connected()) && res == 0) {
            info[0x0C] = 1;
        }
    }
    return res;
}

static int32_t U1_SYSV_ABI HookedScePadRead(int32_t handle, uint8_t* data, int32_t count) {
    int32_t res = o_ScePadRead(handle, data, count);
    if (!g_loggedPadRead.exchange(true, std::memory_order_relaxed)) {
        Log("[coop] First hit: scePadRead(handle=%d, count=%d) -> res=%d", handle, count, res);
    }
    if (IsGuestRole() && g_p2DedicatedInput.load(std::memory_order_acquire) && data && count >= 1) {
        const bool shouldOverride = !IsLocalWindowFocused() || HasXInputSlot1Connected();
        if (shouldOverride) {
            if (res <= 0) {
                std::memset(data, 0, 0x74);
                data[0x04] = 0x80;
                data[0x05] = 0x80;
                data[0x06] = 0x80;
                data[0x07] = 0x80;
                res = 1;
            }
            FillP2BackgroundPadData(data);
        }
    }
    if (data && count >= 1) {
        uint32_t btns = 0;
        std::memcpy(&btns, data, sizeof(btns));
        static std::atomic<bool> loggedBtn{false};
        if (btns != 0 && !loggedBtn.exchange(true, std::memory_order_relaxed)) {
            Log("[coop] Pad button verified live: role=%s handle=%d buttons=0x%X focused=%d",
                IsHostRole() ? "Host" : "Guest", handle, btns, IsLocalWindowFocused() ? 1 : 0);
        }
    }
    return res;
}

static const char* U1_SYSV_ABI HookedHeroSkinResolve(uintptr_t oldPlayer) {
    const char* res = o_HeroSkinResolve(oldPlayer);
    const int n = g_heroSkinLogs.fetch_add(1, std::memory_order_relaxed);
    if (n < 16) {
        uint32_t skinIdx = 0;
        if (oldPlayer >= 0x10000ULL && oldPlayer < 0x00007FFFFFFFFFFFULL) {
            std::memcpy(&skinIdx, reinterpret_cast<const void*>(oldPlayer + offsets::OldPlayerOff::HERO_SKIN_INDEX), sizeof(skinIdx));
        }
        const uintptr_t retAddr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
        const uintptr_t retRva = (retAddr >= offsets::g_guestBase) ? (retAddr - offsets::g_guestBase) : 0;
        Log("[coop] HookHeroSkinResolve(retRva=0x%llX, oldPlayer=0x%llX, idx=%u) -> \"%s\"",
            static_cast<unsigned long long>(retRva),
            static_cast<unsigned long long>(oldPlayer),
            skinIdx,
            res ? res : "(null)");
    }
    return res;
}

static std::mutex g_evLogMutex;
static uint32_t g_seenSendEvCrcs[128]{};
static int g_seenSendEvCount = 0;
static uint32_t g_seenPlayerEvCrcs[48]{};
static int g_seenPlayerEvCount = 0;
static uint64_t g_seenDmgTargets[32]{};
static int g_seenDmgCount = 0;
static uint32_t g_lastSentCrc[16]{};
static ULONGLONG g_lastSentCrcMs[16]{};
static int g_lastSentCrcIdx = 0;

static bool ShouldBroadcastEventCrc(uint32_t crc, ULONGLONG nowMs) {
    if (crc == 0 || crc == 0x0539335Eu) return false; // damage event synced via ObjectDamage
    if (IsNonReplayableLifecycleCrc(crc)) return false; // checkpoint/teardown handled separately
    // Skip high-frequency ambient/camera/HUD/footstep heartbeat events observed live on both instances
    if (crc == 0x5F23EEDFu || crc == 0xCDF761E6u || crc == 0x1A9688EEu ||
        crc == 0xFBC097F8u || crc == 0xC71C4F4Au || crc == 0x2032D185u ||
        crc == 0x2E7B2156u || crc == 0xE6900951u || crc == 0xD12B6D21u ||
        crc == 0x63B2A854u || crc == 0x538F5230u || crc == 0x37281745u ||
        crc == 0x9F893922u || crc == 0x5C294788u || crc == 0x1C480EA8u ||
        crc == 0xCF489DC4u || crc == 0x409CFF29u || crc == 0xAD0E2854u ||
        crc == 0x463230C3u ||
        crc == 0xB3B210B6u || crc == 0x8B8FE067u || crc == 0x5B7F8D46u ||
        crc == 0x0A605802u || crc == 0x271AF020u || crc == 0xBBCB7177u ||
        crc == 0x2F18B82Du || crc == 0xBF0A77BBu || crc == 0xB0F18F64u ||
        crc == 0x7643EFC8u || crc == 0xD344C092u || crc == 0xD524AEA1u ||
        crc == 0x29C9E722u || crc == 0x9AA19AA1u || crc == 0x27807427u ||
        crc == 0xB71CA7A3u || crc == 0x76E29B04u || crc == 0x9EFD5E94u ||
        crc == 0x1B827C31u || crc == 0x7C68B957u || crc == 0x4260F551u ||
        crc == 0xDECC2482u || crc == 0x45D52D96u) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_evLogMutex);
    for (int i = 0; i < 16; ++i) {
        if (g_lastSentCrc[i] == crc && (nowMs - g_lastSentCrcMs[i] < 600)) {
            return false;
        }
    }
    g_lastSentCrc[g_lastSentCrcIdx] = crc;
    g_lastSentCrcMs[g_lastSentCrcIdx] = nowMs;
    g_lastSentCrcIdx = (g_lastSentCrcIdx + 1) & 15;
    return true;
}

static uintptr_t U1_SYSV_ABI HookedSendEvent(uint32_t eventCrc, void* targetSlot, uint64_t targetId,
                                            void* arg3, void* arg4, void* arg5) {
    if (t_inSyncedEvent) {
        return o_SendEvent(eventCrc, targetSlot, targetId, arg3, arg4, arg5);
    }
    // Pause P2 puppet mutation immediately when a checkpoint/transition event fires (0x9C75F0E8 / 0xAE21CBBF)
    // so EnforceRemoteTransform / ApplySyncedJointPose cannot touch freed pointers during area teardown.
    if (eventCrc == 0x9C75F0E8u || eventCrc == 0xAE21CBBFu) {
        const ULONGLONG nowEv = GetTickCount64();
        g_transitionPauseUntilMs.store(nowEv + 600ULL, std::memory_order_release);
        static ULONGLONG s_lastPauseLogMs = 0;
        if (nowEv - s_lastPauseLogMs >= 3000) {
            s_lastPauseLogMs = nowEv;
            Log("[coop] Checkpoint/transition event 0x%08X -> pausing P2 mutations for 600ms", eventCrc);
        }
    }
    const bool prevInSendEvent = t_inSendEvent;
    t_inSendEvent = true;
    const uintptr_t res = o_SendEvent(eventCrc, targetSlot, targetId, arg3, arg4, arg5);
    t_inSendEvent = prevInSendEvent;
    if (g_localInGame.load(std::memory_order_acquire)) {
        const uint32_t id32 = static_cast<uint32_t>(targetId & 0xFFFFFFFFULL);
        float targetPos[3]{};
        uintptr_t resolvedCore = 0, resolvedOwnerSlot = 0;
        const uint32_t slotKind = ResolveTargetSlotPos(reinterpret_cast<uintptr_t>(targetSlot), id32,
                                                       targetPos, resolvedCore, resolvedOwnerSlot);
        bool hasTargetPos = (slotKind != 0);
        if (!hasTargetPos) {
            std::lock_guard<std::mutex> lock(g_localMutex);
            if (g_hasLatestLocalState) {
                targetPos[0] = g_latestLocalState.pos[0];
                targetPos[1] = g_latestLocalState.pos[1];
                targetPos[2] = g_latestLocalState.pos[2];
                hasTargetPos = true;
            }
        }
        bool logIt = false;
        {
            std::lock_guard<std::mutex> lock(g_evLogMutex);
            bool seen = false;
            for (int i = 0; i < g_seenSendEvCount; ++i) {
                if (g_seenSendEvCrcs[i] == eventCrc) { seen = true; break; }
            }
            if (!seen && g_seenSendEvCount < 128) {
                g_seenSendEvCrcs[g_seenSendEvCount++] = eventCrc;
                logIt = true;
            }
        }
        if (logIt) {
            const uintptr_t retAddr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
            const uintptr_t retRva = (retAddr >= offsets::g_guestBase) ? (retAddr - offsets::g_guestBase) : 0;
            uint32_t a3[4]{};
            SafeReadHookBytes(reinterpret_cast<uintptr_t>(arg3), a3, sizeof(a3));
            Log("[coop] SendEvent: crc=0x%08X retRva=0x%llX slotKind=%u a3Null=%d id=0x%llX core=0x%llX pos=(%.2f,%.2f,%.2f) res=%llu a3=%08X:%08X:%08X:%08X",
                eventCrc, static_cast<unsigned long long>(retRva), slotKind, arg3 == nullptr ? 1 : 0,
                static_cast<unsigned long long>(targetId),
                static_cast<unsigned long long>(resolvedCore),
                targetPos[0], targetPos[1], targetPos[2],
                static_cast<unsigned long long>(res & 0xFFULL),
                a3[0], a3[1], a3[2], a3[3]);
            // Diagnostic dump for first 12 unseen slotKind=0 events so we can decode door/lever/puzzle handles
            static std::atomic<int> s_slot0Dumps{0};
            if (slotKind == 0 && s_slot0Dumps.fetch_add(1, std::memory_order_relaxed) < 12) {
                const uintptr_t sAddr = reinterpret_cast<uintptr_t>(targetSlot);
                uint64_t sq[2]{};
                SafeReadHookBytes(sAddr, sq, sizeof(sq));
                uint32_t dId64 = 0;
                uintptr_t dSlot38 = 0, dCoreF0 = 0;
                if (IsValidUserPtrHook(static_cast<uintptr_t>(sq[0]))) {
                    SafeReadHookBytes(static_cast<uintptr_t>(sq[0]) + 0x38ULL, &dSlot38, sizeof(dSlot38));
                    SafeReadHookBytes(static_cast<uintptr_t>(sq[0]) + 0x64ULL, &dId64, sizeof(dId64));
                    SafeReadHookBytes(static_cast<uintptr_t>(sq[0]) + offsets::OldPlayerOff::CHARACTER_CORE, &dCoreF0, sizeof(dCoreF0));
                }
                uint32_t p1Id64 = 0;
                const uintptr_t p1 = u1::GetLocalOldPlayer();
                if (IsValidUserPtrHook(p1)) {
                    SafeReadHookBytes(p1 + offsets::OldPlayerOff::HANDLE_ID, &p1Id64, sizeof(p1Id64));
                }
                Log("[coop]   slot0 diag: slot=0x%llX [0]=0x%llX [8]=0x%llX | (*slot)+38=0x%llX +64=0x%X +F0=0x%llX | p1Id=0x%X",
                    static_cast<unsigned long long>(sAddr),
                    static_cast<unsigned long long>(sq[0]),
                    static_cast<unsigned long long>(sq[1]),
                    static_cast<unsigned long long>(dSlot38),
                    dId64,
                    static_cast<unsigned long long>(dCoreF0),
                    p1Id64);
            }
        }
        // Broadcast all genuine non-noise world triggers bidirectionally (even when res == 0!)
        if (ShouldBroadcastEventCrc(eventCrc, GetTickCount64())) {
            uint32_t a3Words[4]{};
            bool hasSafeA3 = false;
            if (arg3 != nullptr && SafeReadHookBytes(reinterpret_cast<uintptr_t>(arg3), a3Words, sizeof(a3Words))) {
                // Scrub uninitialized bb-probe upper stack dword (0x00007FF7) paired with low dword 0
                if (a3Words[2] == 0u && a3Words[3] == 0x00007FF7u) {
                    a3Words[3] = 0u;
                }
                // Match real guest pointer ranges under bb-probe (0x10_XXXXXXXX, 0x12_XXXXXXXX, guest binary 0x0B80..0x0D00)
                // instead of rejecting 0x00007FF7 stack garbage or float/integer constants.
                auto looksLikePtr = [](uint64_t q) -> bool {
                    const uint32_t lo = static_cast<uint32_t>(q & 0xFFFFFFFFULL);
                    const uint32_t hi = static_cast<uint32_t>(q >> 32);
                    if (lo == 0xDEADBEEFu || lo == 0xCCCCCCCCu) return true;
                    if (hi == 0x00000010u || hi == 0x00000012u) return true;
                    if (hi == 0u && lo >= 0x0B800000u && lo < 0x0D000000u) return true;
                    return false;
                };
                uint64_t q0 = 0, q1 = 0;
                std::memcpy(&q0, &a3Words[0], sizeof(q0));
                std::memcpy(&q1, &a3Words[2], sizeof(q1));
                hasSafeA3 = !looksLikePtr(q0) && !looksLikePtr(q1);
            }
            const bool canReplaySlot = (slotKind == 1u || slotKind == 4u) && (arg3 == nullptr || hasSafeA3);
            uint32_t paramU = canReplaySlot ? slotKind : 3u;
            if (canReplaySlot && hasSafeA3) {
                paramU |= 0x10u;
            }
            const uintptr_t p1Core = u1::GetPlayerCharCore(u1::GetLocalOldPlayer());
            if (canReplaySlot && p1Core && resolvedCore == p1Core) {
                paramU |= 0x20u; // retarget to peer's own OldPlayer/ownerSlot (fall/death-pit CRCs blocked in IsNonReplayableLifecycleCrc)
            } else if (canReplaySlot && resolvedCore) {
                uint32_t rFac = 0;
                SafeReadHookBytes(resolvedCore + offsets::CharCoreOff::FACTION, &rFac, sizeof(rFac));
                if (rFac == 6u) {
                    paramU |= 0x40u; // retarget to peer's scripted ally (Sullivan / Elena)
                }
            }
            QueueOutgoingGameEvent(net::GameEventKind::CutsceneOrTrigger, eventCrc, id32,
                                   hasTargetPos ? targetPos : nullptr, 0.0f, paramU,
                                   hasSafeA3 ? a3Words : nullptr);
        }
    }
    return res;
}

static void U1_SYSV_ABI HookedPlayerHandleEvent(uintptr_t oldPlayer, void* ev) {
    uint32_t evWords[6]{};
    const bool gotEv = SafeReadHookBytes(reinterpret_cast<uintptr_t>(ev), evWords, sizeof(evWords));
    const uint32_t evCrc = gotEv ? evWords[0] : 0;
    o_PlayerHandleEvent(oldPlayer, ev);
    if (!t_inSyncedEvent && gotEv && evCrc != 0 && g_localInGame.load(std::memory_order_acquire)) {
        bool logIt = false;
        {
            std::lock_guard<std::mutex> lock(g_evLogMutex);
            bool seen = false;
            for (int i = 0; i < g_seenPlayerEvCount; ++i) {
                if (g_seenPlayerEvCrcs[i] == evCrc) { seen = true; break; }
            }
            if (!seen && g_seenPlayerEvCount < 48) {
                g_seenPlayerEvCrcs[g_seenPlayerEvCount++] = evCrc;
                logIt = true;
            }
        }
        if (logIt) {
            const uintptr_t retAddr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
            const uintptr_t retRva = (retAddr >= offsets::g_guestBase) ? (retAddr - offsets::g_guestBase) : 0;
            Log("[coop] PlayerEvent: crc=0x%08X retRva=0x%llX w=%08X:%08X:%08X:%08X:%08X",
                evCrc, static_cast<unsigned long long>(retRva),
                evWords[1], evWords[2], evWords[3], evWords[4], evWords[5]);
        }
        // Only broadcast standalone PlayerEvents here; when invoked inside o_SendEvent (0xF749E),
        // let HookedSendEvent win the dedup slot so it sends the full target-resolved slotKind=4 packet.
        if (!t_inSendEvent && ShouldBroadcastEventCrc(evCrc, GetTickCount64())) {
            float posCopy[3]{};
            bool hasPos = false;
            {
                std::lock_guard<std::mutex> lock(g_localMutex);
                if (g_hasLatestLocalState) {
                    posCopy[0] = g_latestLocalState.pos[0];
                    posCopy[1] = g_latestLocalState.pos[1];
                    posCopy[2] = g_latestLocalState.pos[2];
                    hasPos = true;
                }
            }
            QueueOutgoingGameEvent(net::GameEventKind::CutsceneOrTrigger, evCrc, 0u,
                                   hasPos ? posCopy : nullptr, 0.0f, 2u);
        }
    }
}

static uintptr_t U1_SYSV_ABI HookedApplyDamageEvent(uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                                    uintptr_t a4, uintptr_t a5, uintptr_t a6) {
    if (t_inSyncedEvent) {
        return o_ApplyDamageEvent(a1, a2, a3, a4, a5, a6);
    }
    const uintptr_t res = o_ApplyDamageEvent(a1, a2, a3, a4, a5, a6);
    if (g_localInGame.load(std::memory_order_acquire)) {
        const uint64_t targetId = static_cast<uint64_t>(a3);
        const uint32_t id32 = static_cast<uint32_t>(targetId & 0xFFFFFFFFULL);
        const uintptr_t charCore = a2;
        float pos[3]{};
        bool hasPos = false;
        uint32_t coreId = 0, faction = 0;
        uintptr_t ownerSlot = 0, focusable = 0;
        uint8_t deadFlag = 0;
        if (IsValidUserPtrHook(charCore)) {
            hasPos = SafeReadHookBytes(charCore + offsets::CharCoreOff::POS, pos, sizeof(pos));
            SafeReadHookBytes(charCore + offsets::CharCoreOff::HANDLE_ID, &coreId, sizeof(coreId));
            SafeReadHookBytes(charCore + offsets::CharCoreOff::OWNER_SLOT, &ownerSlot, sizeof(ownerSlot));
            SafeReadHookBytes(charCore + offsets::CharCoreOff::FACTION, &faction, sizeof(faction));
            SafeReadHookBytes(charCore + offsets::CharCoreOff::FOCUSABLE, &focusable, sizeof(focusable));
            if (IsValidUserPtrHook(focusable)) {
                SafeReadHookBytes(focusable + 0x18ULL, &deadFlag, sizeof(deadFlag));
            }
            if (hasPos) {
                RecordWorldEntity(charCore, id32, pos, ownerSlot);
            }
        }
        bool logIt = false;
        {
            std::lock_guard<std::mutex> lock(g_evLogMutex);
            bool seen = false;
            for (int i = 0; i < g_seenDmgCount; ++i) {
                if (g_seenDmgTargets[i] == targetId) { seen = true; break; }
            }
            if (!seen && g_seenDmgCount < 32) {
                g_seenDmgTargets[g_seenDmgCount++] = targetId;
                logIt = true;
            }
        }
        if (logIt) {
            const uintptr_t retAddr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
            const uintptr_t retRva = (retAddr >= offsets::g_guestBase) ? (retAddr - offsets::g_guestBase) : 0;
            uint32_t pktW[12]{};
            SafeReadHookBytes(a1, pktW, sizeof(pktW));
            Log("[coop] ApplyDamageEv: res=%llu retRva=0x%llX id=0x%llX coreId=0x%X core=0x%llX slot=0x%llX fac=%u foc=0x%llX dead=%u pos=(%.2f,%.2f,%.2f) w=%08X:%08X:%08X:%08X:%08X:%08X:%08X:%08X",
                static_cast<unsigned long long>(res & 0xFFULL),
                static_cast<unsigned long long>(retRva),
                static_cast<unsigned long long>(targetId),
                coreId,
                static_cast<unsigned long long>(charCore),
                static_cast<unsigned long long>(ownerSlot),
                faction,
                static_cast<unsigned long long>(focusable),
                static_cast<unsigned>(deadFlag & 1u),
                pos[0], pos[1], pos[2],
                pktW[0], pktW[1], pktW[2], pktW[3], pktW[4], pktW[5], pktW[6], pktW[7]);
        }
        // Broadcast prop/barrel/pillar/enemy damage bidirectionally (both Host <-> Guest!)
        // Skip type=0 player/self contact damage (retRva=0x34A2E4, fac=1) which never breaks props.
        if (IsValidUserPtrHook(charCore) && hasPos) {
            uint32_t pktW[12]{};
            SafeReadHookBytes(a1, pktW, sizeof(pktW));
            if (pktW[0] != 0u && faction != 1u) {
                static uint64_t s_lastDmgTarget = 0;
                static ULONGLONG s_lastDmgMs = 0;
                const ULONGLONG nowDmg = GetTickCount64();
                if (targetId != s_lastDmgTarget || (nowDmg - s_lastDmgMs >= 50)) {
                    s_lastDmgTarget = targetId;
                    s_lastDmgMs = nowDmg;
                    float dmgVal = 0.0f, dmgAlt = 0.0f;
                    std::memcpy(&dmgVal, &pktW[5], sizeof(dmgVal));
                    std::memcpy(&dmgAlt, &pktW[6], sizeof(dmgAlt));
                    if (!std::isfinite(dmgVal) || dmgVal <= 0.0f) {
                        dmgVal = (std::isfinite(dmgAlt) && dmgAlt > 0.0f) ? dmgAlt : 100.0f;
                    }
                    const uint32_t dmgPayload[4] = {
                        pktW[1],
                        (pktW[4] >= 0x10000000u && pktW[4] < 0xF0000000u) ? 0u : pktW[4],
                        pktW[7],
                        IsValidUserPtrHook(focusable) ? 1u : 0u
                    };
                    QueueOutgoingGameEvent(net::GameEventKind::ObjectDamage,
                                           pktW[0], // verified damage type (1=melee, 3=bullet/explosion)
                                           id32,
                                           pos, dmgVal, 3u, dmgPayload);
                }
            }
        }
    }
    return res;
}

bool InstallAllHooks() {
    DumpGuestCodeHex("SendEventFn", 0x000F7320ULL, 256);
    DumpGuestCodeHex("ApplyDmgFn", 0x000F7D60ULL, 128);
    if (IsGuestRole()) {
        EnsureXInputLoaded();
    }

    MH_STATUS initSt = MH_Initialize();
    if (initSt != MH_OK) {
        Log("[coop] MH_Initialize failed: %d", static_cast<int>(initSt));
        return false;
    }

    // Only hook verified, ABI-exact core functions. Removing old diagnostic detours
    // (AnimV3/V4, Anim38..50, Proc1E0..218, PlayClip, SetWeight) eliminates argument
    // truncation crashes/aborts on Mission 1 (boat) where Proc1E0 & AnimV4 first fire.
    auto s0 = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_NPC_UPDATE),
                            reinterpret_cast<void*>(&HookedNpcUpdate),
                            reinterpret_cast<void**>(&o_NpcUpdate));
    auto s1 = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_NPC_THINK),
                            reinterpret_cast<void*>(&HookedNpcThink),
                            reinterpret_cast<void**>(&o_NpcThink));
    auto s2 = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_ANIM_CONTROL_UPDATE),
                            reinterpret_cast<void*>(&HookedAnimControlUpdate),
                            reinterpret_cast<void**>(&o_AnimControlUpdate));
    auto s3 = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_NPC_TAKE_DAMAGE),
                            reinterpret_cast<void*>(&HookedNpcTakeDamage),
                            reinterpret_cast<void**>(&o_NpcTakeDamage));
    auto s4 = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_LOCO_UPDATE),
                            reinterpret_cast<void*>(&HookedLocoUpdate),
                            reinterpret_cast<void**>(&o_LocoUpdate));

    auto se = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_SEND_EVENT),
                            reinterpret_cast<void*>(&HookedSendEvent),
                            reinterpret_cast<void**>(&o_SendEvent));
    auto pe = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_PLAYER_HANDLE_EVENT),
                            reinterpret_cast<void*>(&HookedPlayerHandleEvent),
                            reinterpret_cast<void**>(&o_PlayerHandleEvent));
    auto ad = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_APPLY_DAMAGE_EVENT),
                            reinterpret_cast<void*>(&HookedApplyDamageEvent),
                            reinterpret_cast<void**>(&o_ApplyDamageEvent));

    // Keep Host controller/keyboard input 100% native (never hook scePad on Host).
    MH_STATUS pi = MH_OK;
    MH_STATUS pr = MH_OK;
    MH_STATUS hs = MH_OK;
    if (IsGuestRole()) {
        pi = MH_CreateHook(offsets::GuestPtr<void*>(0x007713A0ULL), reinterpret_cast<void*>(&HookedScePadGetInfo), reinterpret_cast<void**>(&o_ScePadGetInfo));
        pr = MH_CreateHook(offsets::GuestPtr<void*>(0x007713B0ULL), reinterpret_cast<void*>(&HookedScePadRead), reinterpret_cast<void**>(&o_ScePadRead));
        hs = MH_CreateHook(offsets::GuestPtr<void*>(offsets::FN_HERO_SKIN_RESOLVE),
                           reinterpret_cast<void*>(&HookedHeroSkinResolve),
                           reinterpret_cast<void**>(&o_HeroSkinResolve));
    }

    auto en = MH_EnableHook(MH_ALL_HOOKS);
    Log("[coop] Hooks (lean/safe): NpcUpd=%d NpcThink=%d AnimCtrl=%d TakeDmg=%d Loco=%d SendEv=%d PlayerEv=%d ApplyDmg=%d PadInfo=%d PadRead=%d HeroSkin=%d En=%d",
        static_cast<int>(s0), static_cast<int>(s1), static_cast<int>(s2),
        static_cast<int>(s3), static_cast<int>(s4),
        static_cast<int>(se), static_cast<int>(pe), static_cast<int>(ad),
        static_cast<int>(pi), static_cast<int>(pr),
        static_cast<int>(hs),
        static_cast<int>(en));
    return en == MH_OK;
}

void RemoveAllHooks() {
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
}

void EmitLocalFireEvent(const float muzzlePos[3], const float aimDir[3], uint32_t weaponCrc) {
    net::FireEventPacket pkt{};
    pkt.magic = net::PACKET_MAGIC;
    pkt.type = net::PacketType::FireEvent;
    pkt.seq = ++g_seq;
    pkt.muzzlePos[0] = muzzlePos[0];
    pkt.muzzlePos[1] = muzzlePos[1];
    pkt.muzzlePos[2] = muzzlePos[2];
    pkt.aimDir[0] = aimDir[0];
    pkt.aimDir[1] = aimDir[1];
    pkt.aimDir[2] = aimDir[2];
    pkt.weaponCrc = weaponCrc;
    g_udp.SendFire(pkt);
}
void TickCoopNetwork() {
    net::PlayerStatePacket remoteState{};
    net::FireEventPacket remoteFire{};
    net::NpcSyncPacket remoteNpcSync{};
    net::NpcDamageReportPacket remoteNpcDmg{};
    net::PlayerPoseChunkPacket rxChunks[4]{};
    net::NpcPosePacket rxNpcPoses[8]{};
    net::TeleportPacket remoteTeleport{};
    net::GameEventPacket rxEvents[8]{};
    int rxChunkCount = 0;
    int rxNpcPoseCount = 0;
    int rxEventCount = 0;
    bool hasFire = false;
    bool hasNpcSync = false;
    bool hasNpcDmg = false;
    bool hasTeleport = false;
    const ULONGLONG now = GetTickCount64();
    g_udp.TickDiscovery(now);
    const bool gotState = g_udp.PollState(remoteState, hasFire, remoteFire, hasNpcSync, remoteNpcSync, hasNpcDmg, remoteNpcDmg,
                                          rxChunks, 4, rxChunkCount, rxNpcPoses, 8, rxNpcPoseCount,
                                          hasTeleport, remoteTeleport, rxEvents, 8, rxEventCount);
    {
        int newRole = 0;
        bool newDedicated = false;
        std::string peerDesc;
        if (g_udp.ConsumeRoleUpdate(newRole, newDedicated, peerDesc)) {
            const int prevRole = GetRuntimeRole();
            SetRuntimeRole(newRole, newDedicated);
            if (prevRole != newRole) {
                g_hasLastHostP1Pos = false;
            }
            Log("[coop] Peer negotiated: peer=%s role=%s remotePC=%d dedicatedP2Input=%d",
                peerDesc.c_str(),
                newRole == 1 ? "GUEST / Elena" : "HOST / Nate",
                g_udp.IsRemotePeer() ? 1 : 0,
                newDedicated ? 1 : 0);
        }
    }
    if (gotState) {
        if ((remoteState.flags & net::PLAYER_FLAG_IN_GAME) != 0) {
            g_lastRemoteInGameMs.store(now, std::memory_order_release);
            std::lock_guard<std::mutex> lock(g_remoteMutex);
            g_pendingRemoteState = remoteState;
            g_hasPendingRemoteState = true;
        } else {
            // Do not immediately zero g_lastRemoteInGameMs on a single transient non-in-game packet;
            // let the 5s peerInGame timeout handle genuine disconnects or menu returns.
            std::lock_guard<std::mutex> lock(g_remoteMutex);
            g_hasPendingRemoteState = false;
            g_pendingRemoteChunkCount = 0;
        }
    }
    if (hasFire) {
        coop::g_p2Puppet.NotifyRemoteShot(remoteFire);
    }
    if (hasTeleport && IsGuestRole()) {
        std::lock_guard<std::mutex> lock(g_gameActionMutex);
        g_pendingTeleport = remoteTeleport;
        g_hasPendingTeleport = true;
    }
    if (rxEventCount > 0) {
        std::lock_guard<std::mutex> lock(g_gameActionMutex);
        for (int i = 0; i < rxEventCount && g_pendingEventCount < 16; ++i) {
            g_pendingEvents[g_pendingEventCount++] = rxEvents[i];
        }
    }
    // Flush outgoing Teleport / GameEvent / FireEvent packets
    {
        net::TeleportPacket outTp{};
        bool sendTp = false;
        net::GameEventPacket outEvs[16]{};
        int outEvCnt = 0;
        net::FireEventPacket outFr{};
        bool sendFr = false;
        {
            std::lock_guard<std::mutex> lock(g_gameActionMutex);
            if (g_hasOutTeleport) {
                outTp = g_outTeleport;
                g_hasOutTeleport = false;
                sendTp = true;
            }
            outEvCnt = g_outEventCount;
            for (int i = 0; i < outEvCnt; ++i) outEvs[i] = g_outEvents[i];
            g_outEventCount = 0;
            if (g_hasOutFire) {
                outFr = g_outFire;
                g_hasOutFire = false;
                sendFr = true;
            }
        }
        if (sendTp) g_udp.SendTeleport(outTp);
        for (int i = 0; i < outEvCnt; ++i) g_udp.SendGameEvent(outEvs[i]);
        if (sendFr) g_udp.SendFire(outFr);
    }
    if (rxChunkCount > 0) {
        std::lock_guard<std::mutex> lock(g_remoteMutex);
        for (int i = 0; i < rxChunkCount && g_pendingRemoteChunkCount < 4; ++i) {
            g_pendingRemoteChunks[g_pendingRemoteChunkCount++] = rxChunks[i];
        }
    }
    if (hasNpcSync) {
        std::lock_guard<std::mutex> lock(g_npcSyncMutex);
        g_pendingNpcSync = remoteNpcSync;
        g_hasPendingNpcSync = true;
    }
    if (rxNpcPoseCount > 0) {
        std::lock_guard<std::mutex> lock(g_npcSyncMutex);
        for (int i = 0; i < rxNpcPoseCount && g_pendingNpcPoseCount < 8; ++i) {
            g_pendingNpcPoses[g_pendingNpcPoseCount++] = rxNpcPoses[i];
        }
    }
    if (hasNpcDmg) {
        std::lock_guard<std::mutex> lock(g_npcSyncMutex);
        if (g_pendingNpcDamageCount < 16) {
            g_pendingNpcDamages[g_pendingNpcDamageCount++] = remoteNpcDmg;
        }
    }

    if (now - g_lastSendMs >= net::TICK_INTERVAL_MS) {
        g_lastSendMs = now;
        net::PlayerStatePacket localPkt{};
        net::PlayerPoseChunkPacket localChunks[4]{};
        int localChunkCount = 0;
        bool hasPkt = false;
        {
            std::lock_guard<std::mutex> lock(g_localMutex);
            if (g_hasLatestLocalState) {
                localPkt = g_latestLocalState;
                localChunkCount = g_latestLocalPoseChunkCount;
                for (int i = 0; i < localChunkCount; ++i) {
                    localChunks[i] = g_latestLocalPoseChunks[i];
                }
                hasPkt = true;
            }
        }
        if (hasPkt) {
            g_udp.SendState(localPkt);
            for (int i = 0; i < localChunkCount; ++i) {
                g_udp.SendPoseChunk(localChunks[i]);
            }
        } else if (now - g_lastMenuHeartbeatMs >= 100) {
            // Notify peer immediately that this instance is in main menu / loading
            g_lastMenuHeartbeatMs = now;
            net::PlayerStatePacket hb{};
            hb.magic = net::PACKET_MAGIC;
            hb.type = net::PacketType::PlayerState;
            hb.flags = 0; // PLAYER_FLAG_IN_GAME cleared
            hb.seq = ++g_seq;
            g_udp.SendState(hb);
        }
    }

    // Host-authoritative NPC sync & pose sync at 50 Hz
    if (now - g_lastNpcSendMs >= 20) {
        g_lastNpcSendMs = now;
        net::NpcSyncPacket npcPkt{};
        bool hasNpc = false;
        net::NpcPosePacket npcPoses[4]{};
        int npcPoseCount = 0;
        {
            std::lock_guard<std::mutex> lock(g_npcSyncMutex);
            if (g_hasLatestHostNpcSync) {
                npcPkt = g_latestHostNpcSync;
                g_hasLatestHostNpcSync = false;
                hasNpc = true;
            }
            npcPoseCount = g_latestHostNpcPoseCount;
            for (int i = 0; i < npcPoseCount; ++i) {
                npcPoses[i] = g_latestHostNpcPoses[i];
            }
            g_latestHostNpcPoseCount = 0;
        }
        if (hasNpc) {
            g_udp.SendNpcSync(npcPkt);
        }
        for (int i = 0; i < npcPoseCount; ++i) {
            g_udp.SendNpcPose(npcPoses[i]);
        }
    }
}

} // namespace u1::hooks
