#pragma once
#include <cstdint>
#include "offsets.hpp"

namespace u1 {

struct alignas(16) Vec4 {
    float x, y, z, w;
};

struct alignas(16) Quat {
    float x, y, z, w;
};

struct alignas(16) LocalJoint {
    Vec4 scale;
    Quat rotation;
    Vec4 translation;
};
static_assert(sizeof(LocalJoint) == 0x30, "LocalJoint stride must match JointCache (0x30)");

struct alignas(16) WorldLoc {
    Vec4 pos;
    Quat rot;
};
static_assert(sizeof(WorldLoc) == 0x20, "WorldLoc stride must match Skeleton + 0x38 (0x20)");

struct alignas(16) SpawnTransform {
    Vec4 pos;
    Quat rot;
    float scale[3];
    uint32_t flags[4];
};

struct EntityHandle {
    void* slot;
    uint32_t id;
};

struct CharacterSlotEntry {
    void* coreOrSlot;
    uint32_t handleId;
    uint32_t pad;
};

inline uintptr_t ReadPtr(uintptr_t addr) {
    return *reinterpret_cast<const uintptr_t*>(addr);
}

template <typename T>
inline T& RefAt(uintptr_t base, uintptr_t offset) {
    return *reinterpret_cast<T*>(base + offset);
}

// Verified Naughty Dog String CRC32 (CRC32-MPEG2: poly 0x04C11DB7, MSB-first, init 0, xor 0).
// Confirmed live: "s_idle" -> 0x5D2424DC, "stairs-up" -> 0x99E85C1B, "s_camera-position" -> 0x0BD548C3.
inline uint32_t NdCrc32(const char* str) {
    if (!str) return 0;
    uint32_t c = 0;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(str); *p; ++p) {
        c ^= static_cast<uint32_t>(*p) << 24;
        for (int b = 0; b < 8; ++b) {
            c = (c & 0x80000000u) ? ((c << 1) ^ 0x04C11DB7u) : (c << 1);
        }
    }
    return c;
}

// Safe committed-memory readability check (implemented in p2_puppet.cpp)
bool IsReadableGuestMem(uintptr_t addr, size_t size);

// Resolves local OldPlayer* safely using the smart-handle generation check
inline uintptr_t GetLocalOldPlayer() {
    const uintptr_t slotAddrAddr = offsets::g_guestBase + offsets::DAT_PLAYER_SLOT;
    uintptr_t slotPtr = 0;
    if (!IsReadableGuestMem(slotAddrAddr, sizeof(slotPtr))) return 0;
    slotPtr = ReadPtr(slotAddrAddr);
    if (!slotPtr || !IsReadableGuestMem(slotPtr, sizeof(uintptr_t))) return 0;
    uintptr_t player = ReadPtr(slotPtr);
    if (!player || !IsReadableGuestMem(player + offsets::OldPlayerOff::HANDLE_ID, sizeof(uint32_t))) return 0;
    const uintptr_t idAddr = offsets::g_guestBase + offsets::DAT_PLAYER_HANDLE_ID;
    if (!IsReadableGuestMem(idAddr, sizeof(uint32_t))) return 0;
    uint32_t expectedId = *reinterpret_cast<const uint32_t*>(idAddr);
    if (expectedId == 0 || RefAt<uint32_t>(player, offsets::OldPlayerOff::HANDLE_ID) != expectedId) {
        return 0;
    }
    return player;
}

inline uintptr_t GetPlayerCharCore(uintptr_t oldPlayer) {
    if (!oldPlayer || !IsReadableGuestMem(oldPlayer + offsets::OldPlayerOff::CHARACTER_CORE, sizeof(uintptr_t))) {
        return 0;
    }
    uintptr_t core = ReadPtr(oldPlayer + offsets::OldPlayerOff::CHARACTER_CORE);
    if (!core || !IsReadableGuestMem(core, 0x100)) return 0;
    return core;
}

inline uintptr_t GetSkeletonFromCore(uintptr_t charCore) {
    if (!charCore || !IsReadableGuestMem(charCore + offsets::CharCoreOff::DRAW_CONTROL, sizeof(uintptr_t))) {
        return 0;
    }
    uintptr_t drawControl = ReadPtr(charCore + offsets::CharCoreOff::DRAW_CONTROL);
    if (!drawControl || !IsReadableGuestMem(drawControl, sizeof(uintptr_t))) return 0;
    uintptr_t skel = ReadPtr(drawControl); // *IDrawControl = Skeleton*
    if (!skel || !IsReadableGuestMem(skel, 0x100)) return 0;
    return skel;
}

} // namespace u1
