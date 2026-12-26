#pragma once
#include <cstdint>

namespace u1::net {

constexpr uint32_t PACKET_MAGIC       = 0x55433143; // "UC1C"
constexpr uint16_t DEFAULT_UDP_PORT   = 27015;
constexpr uint32_t TICK_INTERVAL_MS   = 33;
constexpr uint16_t MAX_SYNCED_JOINTS       = 64;
constexpr uint16_t POSE_CHUNK_JOINTS       = 64;
constexpr uint16_t MAX_TOTAL_SYNCED_JOINTS = 192;
constexpr uint16_t MAX_SYNCED_NPCS         = 24;

enum class PacketType : uint8_t {
    PlayerState     = 1,
    FireEvent       = 2,
    Ping            = 3,
    NpcSync         = 4,
    NpcDamageReport = 5,
    PlayerPoseChunk = 6,
    NpcPose         = 7,
    Teleport        = 8,
    GameEvent       = 9,
    PeerHello       = 10
};

enum class GameEventKind : uint8_t {
    CutsceneOrTrigger = 1,
    Checkpoint        = 2,
    PuzzleProgress    = 3,
    ObjectDamage      = 4,
    WorldShot         = 5,
    PlayerJump        = 6,
    PlayerLedge       = 7
};

#pragma pack(push, 1)

struct CompressedQuat {
    int16_t x, y, z, w; // Fixed-point Q15 (val * 32767.0f)
};

struct CompressedJoint {
    float tx, ty, tz;
    CompressedQuat rot;
};

constexpr uint8_t PLAYER_FLAG_ALIVE    = 0x01;
constexpr uint8_t PLAYER_FLAG_AIMING   = 0x02;
constexpr uint8_t PLAYER_FLAG_INJURED  = 0x04;
constexpr uint8_t PLAYER_FLAG_IN_GAME  = 0x08;
constexpr uint8_t PLAYER_FLAG_AIRBORNE = 0x10;
constexpr uint8_t PLAYER_FLAG_CROUCH   = 0x20;
constexpr uint8_t PLAYER_FLAG_HANGING  = 0x40;
constexpr uint8_t PLAYER_FLAG_ROLL     = 0x80;

struct PlayerStatePacket {
    uint32_t magic;
    PacketType type;
    uint8_t flags;        // bits 0..3: alive/aim/injured/inGame; bits 4..7: airborne/crouch/hanging/roll
    uint16_t seq;
    float pos[3];
    float rot[4];
    float health;         // OldPlayer + 0x1428 [0.0f..1.0f]
    uint32_t activeAnimCrc;
    uint16_t jointCount;  // 0 if clip-only mode
    CompressedJoint joints[MAX_SYNCED_JOINTS];
};

struct FireEventPacket {
    uint32_t magic;
    PacketType type;
    uint8_t reserved;
    uint16_t seq;
    float muzzlePos[3];
    float aimDir[3];
    uint32_t weaponCrc;
};

constexpr uint8_t NPC_FLAG_DEAD             = 0x01;
constexpr uint8_t NPC_FLAG_PUSHED_BY_SENDER = 0x02;
constexpr uint8_t NPC_FLAG_FROM_GUEST       = 0x04;

struct NpcSyncEntry {
    uint32_t handleId;    // CharCore + 0x00
    uint8_t  faction;     // CharCore + 0x60 (1/6 = Ally/Sully, 2 = Enemy)
    uint8_t  flags;       // bit 0: dead, bit 1: pushed by sender, bit 2: from guest
    int16_t  aiState;     // Npc + 0x2864
    float    pos[3];      // CharCore + 0x10
    float    rot[4];      // CharCore + 0x20
    float    health;      // Npc + 0x1DEC
    uint32_t animClipCrc; // Active Ch0 clip CRC (read-only)
};

struct NpcSyncPacket {
    uint32_t magic;
    PacketType type;
    uint8_t  count;       // <= MAX_SYNCED_NPCS
    uint16_t seq;
    NpcSyncEntry npcs[MAX_SYNCED_NPCS];
};

struct NpcDamageReportPacket {
    uint32_t magic;
    PacketType type;
    uint8_t  isExplosion;
    uint16_t seq;
    uint32_t handleId;
    float    pos[3];
    float    damage;
};

struct PlayerPoseChunkPacket {
    uint32_t magic;
    PacketType type;
    uint8_t  reserved;
    uint16_t seq;
    uint16_t jointOffset;
    uint16_t jointCount;  // <= POSE_CHUNK_JOINTS
    uint16_t totalJoints;
    CompressedJoint joints[POSE_CHUNK_JOINTS];
};

struct NpcPosePacket {
    uint32_t magic;
    PacketType type;
    uint8_t  faction;
    uint16_t seq;
    uint32_t handleId;
    uint16_t jointOffset;
    uint16_t jointCount;  // <= POSE_CHUNK_JOINTS
    uint16_t totalJoints;
    uint16_t reserved;
    CompressedJoint joints[POSE_CHUNK_JOINTS];
};

struct TeleportPacket {
    uint32_t magic;
    PacketType type;
    uint8_t  reason;      // 1 = host large jump/warp, 2 = cutscene exit, 3 = checkpoint align
    uint16_t seq;
    float    pos[3];
    float    rot[4];
    uint32_t animCrc;
};

struct GameEventPacket {
    uint32_t magic;
    PacketType type;
    GameEventKind kind;
    uint16_t seq;
    uint32_t eventCrc;
    uint32_t handleId;
    float    pos[3];
    float    paramF;
    uint32_t paramU;     // low nibble: slotKind (1=direct,4=slot,3=log); 0x10=hasSafePayload; 0x20=playerTarget
    uint32_t payload[4]; // copied safe non-pointer arg3 words for exact SendEvent replay
};

struct PeerHelloPacket {
    uint32_t magic;      // PACKET_MAGIC ("UC1C")
    PacketType type;     // PacketType::PeerHello
    uint8_t  version;    // protocol hello version (1)
    uint8_t  modeClaim;  // 0=auto, 1=host, 2=guest, 3=local
    uint8_t  reserved;
    uint16_t listenPort; // sender's bound UDP port (host byte order)
    uint16_t flags;      // bit0 = local loopback guest candidate
    uint64_t nodeId;     // unique per-instance tie-breaker ID
};

#pragma pack(pop)

inline CompressedQuat PackQuat(float x, float y, float z, float w) {
    auto clampQ15 = [](float v) -> int16_t {
        if (v > 1.0f) v = 1.0f;
        if (v < -1.0f) v = -1.0f;
        return static_cast<int16_t>(v * 32767.0f);
    };
    return { clampQ15(x), clampQ15(y), clampQ15(z), clampQ15(w) };
}

inline void UnpackQuat(const CompressedQuat& q, float& x, float& y, float& z, float& w) {
    constexpr float inv = 1.0f / 32767.0f;
    x = q.x * inv;
    y = q.y * inv;
    z = q.z * inv;
    w = q.w * inv;
}

} // namespace u1::net
