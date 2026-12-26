#pragma once
#include "engine_types.hpp"
#include "coop_protocol.hpp"

namespace u1::coop {

class P2PuppetManager {
public:
    bool SpawnPartner(const char* archetypeName = "elena");
    const char* DiscoverDrakeArchetype();
    void DumpHeroSkinDiagnostics();
    void Despawn();
    void OnWorldReset(const char* reason);

    bool IsActive() const;
    uintptr_t GetProcessNpc() const { return p2ProcessNpc_; }
    uintptr_t GetCharCore() const { return p2CharCore_; }
    uintptr_t GetNpc() const { return p2Npc_; }

    // Apply latest remote P2 packet onto local ProcessNpc puppet
    void ApplyRemoteState(const net::PlayerStatePacket& pkt, bool forceNativeClips = false);
    void ApplyRemotePoseChunk(const net::PlayerPoseChunkPacket& chunk);
    // Re-enforce lastRemoteState_ full 3D transform (especially Y) after o_NpcUpdate / before o_AnimControlUpdate
    void EnforceRemoteTransform(const char* stage);
    void SyncSkeletonWorldPosOnly();
    void UpdateLocomotionClipFromMotion(const float targetPos[3], uint32_t explicitClipCrc, uint8_t motionFlags);
    void ApplySyncedJointPose();
    void ApplyHiddenPose();
    void SetHidden(bool hidden);
    bool IsHidden() const { return hidden_; }
    void MirrorDirectSkeletonFromP1(bool syncWorldLocs);
    void DebugLogP2Bone4(const char* stage);
    void SetAiFrozen(bool frozen);
    void DumpAnimControlState(const char* tag, uintptr_t animCtrl);
    void DumpAnimActorAndChannels(const char* tag, uintptr_t animCtrl);
    void DumpP1AnimAndPoseState(const char* tag);

    // Capture local OldPlayer P1 state (+ extra pose chunks covering full skeleton) for transmission
    bool CaptureLocalP1State(net::PlayerStatePacket& outPkt, uint16_t seq,
                             net::PlayerPoseChunkPacket* outChunks = nullptr, int maxChunks = 0, int* outChunkCount = nullptr);

    // Refresh P2 ProcessNpc/CharacterCore pointers if the engine relocated the slot
    void RefreshHandle();
    int  GetCharacterListCount() const;
    bool TeleportLocalP1(const float pos[3], const float rot[4]);
    void NotifyRemoteShot(const net::FireEventPacket& fire);

    // Host-authoritative NPC sync (Sully AI/lever protected) + Enemy combat/HP/death sync
    using ApplyNpcDamageFn = void (*)(float dmg, uintptr_t npc, bool isExplosion);
    bool CaptureNpcSync(net::NpcSyncPacket& outPkt, uint16_t seq, bool isHost);
    void ApplyNpcSync(const net::NpcSyncPacket& pkt, ApplyNpcDamageFn applyDmg, bool isHost);
    void ApplyReportedNpcDamage(const net::NpcDamageReportPacket& dmg, ApplyNpcDamageFn applyDmg);
    bool GetNpcSyncInfo(uintptr_t npc, uint32_t& outHandleId, float outPos[3], uint8_t& outFaction) const;

    // Host -> Guest NPC full-skeleton pose sync (Sully + enemies)
    int  CaptureNextNpcPoseChunks(net::NpcPosePacket* outPkts, int maxPkts, uint16_t seq);
    void StoreIncomingNpcPose(const net::NpcPosePacket& pkt);
    void TryApplyNpcPoseForAnimCtrl(uintptr_t animCtrl);

private:
    void ResetCachedClips();

    EntityHandle p2Handle_{};
    uintptr_t p2ProcessNpc_ = 0;
    uintptr_t p2CharCore_   = 0;
    uintptr_t p2Npc_        = 0;
    int32_t   origAiState_  = 0;
    uint32_t  origBehMask_  = 0x00FFFFFFu;
    bool      aiFrozen_     = true;

    uintptr_t cachedAnimActor_ = 0;
    void*     clipIdle_        = nullptr;
    void*     clipWalk_        = nullptr;
    void*     clipJog_         = nullptr;
    void*     clipRun_         = nullptr;
    void*     clipReady_       = nullptr;
    void*     clipJump_        = nullptr;
    void*     clipFall_        = nullptr;
    void*     clipLand_        = nullptr;
    void*     clipHang_        = nullptr;
    void*     clipClimb_       = nullptr;
    void*     clipCrouch_      = nullptr;
    void*     clipStairs_      = nullptr;
    void*     clipRoll_        = nullptr;
    uint32_t  crcIdle_         = 0;
    uint32_t  crcWalk_         = 0;
    uint32_t  crcJog_          = 0;
    uint32_t  crcRun_          = 0;
    uint32_t  crcReady_        = 0;
    uint32_t  crcJump_         = 0;
    uint32_t  crcFall_         = 0;
    uint32_t  crcLand_         = 0;
    uint32_t  crcHang_         = 0;
    uint32_t  crcClimb_        = 0;
    uint32_t  crcCrouch_       = 0;
    uint32_t  crcStairs_       = 0;
    uint32_t  crcRoll_         = 0;

    void*     currentClip_       = nullptr;
    unsigned long long lastClipSwitchMs_  = 0;
    unsigned long long lastSpeedSampleMs_ = 0;
    bool      hasPrevSamplePos_  = false;
    float     prevSamplePos_[3]{};
    float     smoothedSpeed_     = 0.0f;
    float     smoothedVy_        = 0.0f;
    unsigned long long lastAirborneMs_ = 0;

    float     smoothedPos_[3]{};
    bool      hasSmoothedPos_    = false;
    float     smoothedRot_[4]{};
    bool      hasSmoothedRot_    = false;
    unsigned long long lastSmoothMs_ = 0;

    net::PlayerStatePacket lastRemoteState_{};
    bool hasRemoteState_ = false;
    net::CompressedJoint syncedJoints_[net::MAX_TOTAL_SYNCED_JOINTS]{};
    uint16_t syncedJointCount_ = 0;

    int16_t   retargetMap_[net::MAX_TOTAL_SYNCED_JOINTS]{};
    uint16_t  retargetMatched_ = 0;
    uint16_t  retargetP1Local_ = 0;
    uintptr_t retargetP1Hier_  = 0;
    uintptr_t retargetP2Hier_  = 0;

    float spawnPos_[3]{};
    bool  hasSpawnPos_ = false;
    bool  hidden_ = false;
    unsigned long long spawnedVisRefreshUntilMs_ = 0;
    uintptr_t lastSeenNpc_ = 0;
};

extern P2PuppetManager g_p2Puppet;

} // namespace u1::coop
