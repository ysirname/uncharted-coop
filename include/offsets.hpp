#pragma once
#include <cstdint>
#include <cstring>

namespace u1::offsets {

#if defined(__clang__) || defined(__GNUC__)
#define U1_SYSV_ABI __attribute__((sysv_abi))
#else
#error "Compile with Visual Studio Clang/LLVM toolset (-T ClangCL) so PS4 System V AMD64 ABI (__attribute__((sysv_abi))) is supported."
#endif

// Runtime guest image base resolver (bb-probe.exe maps u1_eboot.elf; e.g. 0x0BA00000).
// Set via exported symbol or pattern/config; fallback uses configured session base.
inline uintptr_t g_guestBase = 0x0BA00000ULL;

template <typename T>
inline T GuestPtr(uintptr_t rva) {
    return reinterpret_cast<T>(g_guestBase + rva);
}

// --- Verified Global Addresses (u1_eboot.elf RVAs) ---
constexpr uintptr_t DAT_PLAYER_SLOT        = 0x00AE2078; // OldPlayer** (HandleSlot*)
constexpr uintptr_t DAT_PLAYER_HANDLE_ID   = 0x00AE2080; // uint32_t generation token
constexpr uintptr_t DAT_CHARACTER_LIST     = 0x009BA5A0; // +0x00 count, +0x78 (009BA618) entries[32]
constexpr uintptr_t DAT_NPC_ARCHETYPES     = 0x009BDFB0; // Archetype registry
constexpr uintptr_t DAT_ASSET_REGISTRY     = 0x00AB6360; // ArtGroup/package registry
constexpr uintptr_t DAT_DELTA_TIME         = 0x00A88C10; // float frame dt
constexpr uintptr_t DAT_ALLY_INVULN        = 0x009BAEA5; // bool ally NPC invuln
constexpr uintptr_t DAT_PLAYER_GOD_0       = 0x00AE20F8; // bool player god mode
constexpr uintptr_t DAT_PLAYER_GOD_1       = 0x00AE20F9; // bool player god mode

// --- Verified Functions (u1_eboot.elf RVAs) ---
constexpr uintptr_t FN_SPAWN_NPC           = 0x0003DB30; // EntityHandle (SpawnTransform*, const char*)
constexpr uintptr_t FN_FIND_ARCHETYPE      = 0x00028EE0; // void* (void* reg, uint32_t crc)
constexpr uintptr_t FN_PRELOAD_ASSET       = 0x0011EDE0; // void (void* pkg, const char* name, int, int)
constexpr uintptr_t FN_IS_ASSET_LOADED     = 0x0011E340; // bool (void* pkg, uint32_t crc)
constexpr uintptr_t FN_NPC_UPDATE          = 0x00017330; // void (NPC*)
constexpr uintptr_t FN_NPC_THINK           = 0x00016D40; // void (NPC*)
constexpr uintptr_t FN_NPC_TAKE_DAMAGE     = 0x00007DA0; // void (float dmg, NPC*, bool)
constexpr uintptr_t FN_HEALTH_SUBTRACT     = 0x000274E0; // void (float dmg, HealthComponent*)
constexpr uintptr_t FN_HEALTH_IS_DEAD      = 0x000274D0; // bool (HealthComponent*)
constexpr uintptr_t FN_UPDATE_SPATIAL      = 0x000FCE50; // void (CharacterCore*, Transform*)
constexpr uintptr_t FN_SEND_EVENT          = 0x000F7320; // void (uint32_t crc, void* slot, uint64_t id, ...)
constexpr uintptr_t FN_APPLY_DAMAGE_EVENT  = 0x000F7D60; // bool (void* dmgPkt, CharacterCore*, uint64_t id)
constexpr uintptr_t FN_ANIM_CONTROL_UPDATE = 0x006530F0; // void (AnimControl*)
constexpr uintptr_t FN_ANIM_CONTROL_V3     = 0x006531A0; // AnimControl vtable +0x18
constexpr uintptr_t FN_ANIM_CONTROL_V4     = 0x00653250; // AnimControl vtable +0x20
constexpr uintptr_t FN_SKEL_UPDATE_WORLD   = 0x00372100; // Writes Skeleton + 0xB0 m_worldMatrix
constexpr uintptr_t FN_ANIM_FIND_CLIP      = 0x00083AD0; // void* (void* animActor, uint32_t crc)
constexpr uintptr_t FN_ANIM_PLAY_CLIP      = 0x000846B0; // void (int,int,int,void*,void*,int,int,int,int)
constexpr uintptr_t FN_ANIM_SET_WEIGHT     = 0x00085160; // void (float,int,void*,int)
constexpr uintptr_t FN_PLAYER_HANDLE_EVENT = 0x00260E90; // void (OldPlayer*, void* ev)
constexpr uintptr_t FN_HERO_SKIN_RESOLVE   = 0x002682C0; // Resolves OldPlayer + 0x134 m_heroSkinIndex
constexpr uintptr_t DAT_HERO_SKIN_TABLE    = 0x0097D720; // const char*[14] for m_heroSkinIndex 1..14
constexpr uintptr_t DAT_HERO_SKIN_DEFAULT  = 0x007C8CDE; // Default hero skin const char*
constexpr uintptr_t FN_LOCO_UPDATE         = 0x00075550; // void (LocoAnimControl*, void* motionOut)
constexpr uintptr_t FN_FIRE_SPAWN_SHOT     = 0x00254516; // Shot spawn callsite inside FireController

// --- Verified Event & Type CRCs ---
constexpr uint32_t CRC_EVENT_DAMAGE        = 0x0539335E;
constexpr uint32_t CRC_EVENT_KILL_PLAYER   = 0xC8887624;
constexpr uint32_t CRC_EVENT_DEATH_STATE   = 0x0797BFCA;
constexpr uint32_t CRC_TYPE_PROCESS_NPC    = 0x962C1DC4;

// --- Verified Struct Offsets ---
namespace OldPlayerOff {
    constexpr uintptr_t HANDLE_SLOT        = 0x0038;
    constexpr uintptr_t HANDLE_ID          = 0x0064;
    constexpr uintptr_t CHARACTER_CORE     = 0x00F0;
    constexpr uintptr_t HERO_SKIN_INDEX    = 0x0134; // uint32_t m_heroSkinIndex (FUN_002682c0)
    constexpr uintptr_t FIRE_CONTROLLER    = 0x0340;
    constexpr uintptr_t HEALTH             = 0x1428; // float [0.0f..1.0f]
    constexpr uintptr_t HEALTH_REGEN_TIMER = 0x142C; // float
    constexpr uintptr_t IS_INJURED         = 0x1430; // bool
}

namespace ProcessNpcOff {
    constexpr uintptr_t HANDLE_SLOT        = 0x0038;
    constexpr uintptr_t HANDLE_ID          = 0x0064;
    constexpr uintptr_t CHARACTER_CORE     = 0x00F0;
    constexpr uintptr_t EMBEDDED_NPC       = 0x0200; // 0x2D30 bytes
}

namespace NpcOff {
    constexpr uintptr_t CHARACTER_CORE     = 0x0008;
    constexpr uintptr_t HEALTH_COMPONENT   = 0x1DD0;
    constexpr uintptr_t HEALTH             = 0x1DEC; // HealthComponent + 0x1C
    constexpr uintptr_t CAN_DIE            = 0x1DF8; // HealthComponent + 0x28
    constexpr uintptr_t AI_STATE           = 0x2864; // 4 = skip NPC::Update AI
    constexpr uintptr_t BEHAVIOR_MASK      = 0x28C8; // 24-bit priority mask
    constexpr uintptr_t ACTIVE_BEHAVIOR    = 0x2C60;
    constexpr uintptr_t COMBAT_FLAGS       = 0x2C98; // bit 2: no FF, bit 3: invuln
}

namespace CharCoreOff {
    constexpr uintptr_t HANDLE_ID          = 0x0000;
    constexpr uintptr_t POS                = 0x0010; // vec4
    constexpr uintptr_t ROT                = 0x0020; // quat
    constexpr uintptr_t SCALE              = 0x0030; // vec3
    constexpr uintptr_t OWNER_SLOT         = 0x0050;
    constexpr uintptr_t FACTION            = 0x0060; // 1 = Player/Ally, 2 = Enemy
    constexpr uintptr_t FOCUSABLE          = 0x0078; // +0x18 bit 0 = Dead flag
    constexpr uintptr_t DRAW_CONTROL       = 0x0098;
    constexpr uintptr_t LOCO_ANIM_CONTROL  = 0x00A0; // OldPlayer only
    constexpr uintptr_t ANIM_STATE         = 0x00A8; // OldPlayer only
    constexpr uintptr_t NPC_ANIM_CONTROL   = 0x00B0; // ProcessNpc only (0xE8 bytes)
    constexpr uintptr_t SPATIAL_TRANSFORM  = 0x00B8;
    constexpr uintptr_t NPC_PTR            = 0x00D8; // ProcessNpc only
}

namespace SkeletonOff {
    constexpr uintptr_t HIERARCHY          = 0x0028; // +0x0C worldCount (u16), +0x0E localCount (u16)
    constexpr uintptr_t LOCAL_JOINTS       = 0x0030; // stride 0x30 (trans+rot+scale)
    constexpr uintptr_t WORLD_LOCS         = 0x0038; // stride 0x20 (pos+rot)
    constexpr uintptr_t WORLD_MATRIX       = 0x00B0; // mat4x4
}

} // namespace u1::offsets
