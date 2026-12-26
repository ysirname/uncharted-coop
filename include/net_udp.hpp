#pragma once
#include <cstdint>
#include <string>
#include "coop_protocol.hpp"

namespace u1::net {

enum class NetworkMode : uint8_t {
    Auto  = 0, // Same-PC loopback auto-role OR same-Wi-Fi LAN broadcast auto-discovery
    Host  = 1, // Force Host / Nate (accepts LAN broadcast or direct peer_ip)
    Guest = 2, // Force Guest / Elena (connects to peer_ip or LAN broadcast)
    Local = 3  // Same-PC loopback only (27015 Host / 27016 Guest)
};

struct LanConfig {
    NetworkMode mode = NetworkMode::Auto;
    std::string peerIp;   // Optional IPv4 or hostname for different Wi-Fi / VPN / direct LAN
    uint16_t port = DEFAULT_UDP_PORT;
    uint16_t peerPort = 0; // 0 = auto (same as port for remote PC, or 27016/27015 for local)
};

class UdpTransport {
public:
    bool Init(uint16_t listenPort, const std::string& peerIp, uint16_t peerPort, int* outWsaErr = nullptr);
    // Single-DLL auto-negotiation: same-PC loopback (27015 Host / 27016 Guest),
    // same-Wi-Fi UDP broadcast auto-discovery, and different-Wi-Fi direct peer_ip via coop_lan.ini.
    bool InitWithConfig(const LanConfig& cfg, int& outRole,
                        uint16_t& outListenPort, uint16_t& outPeerPort,
                        bool& outDedicatedInput, std::string& outPeerDesc);
    bool InitAutoRole(uint16_t basePort, const std::string& peerIp, int& outRole,
                      uint16_t& outListenPort, uint16_t& outPeerPort);
    void Shutdown();

    // Sends periodic PeerHello beacons (LAN broadcast while discovering, unicast keepalive when locked).
    void TickDiscovery(uint64_t nowMs);
    // Returns true once when peer connection / role negotiation updates.
    bool ConsumeRoleUpdate(int& outRole, bool& outDedicatedInput, std::string& outPeerDesc);
    bool IsPeerLocked() const { return peerLocked_; }
    bool IsRemotePeer() const { return isRemotePeer_; }
    int  GetBroadcastTargetCount() const { return broadcastCount_; }
    int  GetLocalInterfaceCount() const { return localAddrCount_; }
    std::string GetResolvedPeerDesc() const;

    bool SendState(const PlayerStatePacket& pkt);
    bool SendPoseChunk(const PlayerPoseChunkPacket& pkt);
    bool SendFire(const FireEventPacket& pkt);
    bool SendNpcSync(const NpcSyncPacket& pkt);
    bool SendNpcPose(const NpcPosePacket& pkt);
    bool SendNpcDamage(const NpcDamageReportPacket& pkt);
    bool SendTeleport(const TeleportPacket& pkt);
    bool SendGameEvent(const GameEventPacket& pkt);

    // Non-blocking poll; returns true if a PlayerStatePacket arrived
    bool PollState(PlayerStatePacket& outState, bool& outHasFire, FireEventPacket& outFire,
                   bool& outHasNpcSync, NpcSyncPacket& outNpcSync,
                   bool& outHasNpcDmg, NpcDamageReportPacket& outNpcDmg,
                   PlayerPoseChunkPacket* outChunks, int maxChunks, int& outChunkCount,
                   NpcPosePacket* outNpcPoses, int maxNpcPoses, int& outNpcPoseCount,
                   bool& outHasTeleport, TeleportPacket& outTeleport,
                   GameEventPacket* outEvents, int maxEvents, int& outEventCount);

private:
    void RefreshBroadcastTargets();
    void SendHelloTo(uint32_t addrNet, uint16_t portNet);
    void SendMulticastHello(uint16_t portNet);
    void HandlePeerHello(const PeerHelloPacket& hello, uint32_t fromAddrNet, uint16_t fromPortNet, uint64_t nowMs);
    static uint64_t GenerateNodeId();
    static bool IsLoopbackAddr(uint32_t addrNet);
    static bool ResolveIpv4Host(const std::string& host, uint32_t& outAddrNet);
    static std::string FormatAddr(uint32_t addrNet, uint16_t portNet);

    uintptr_t sock_ = ~uintptr_t(0);
    uint32_t peerAddr_ = 0;
    uint16_t peerPortNet_ = 0;
    uint16_t basePort_ = DEFAULT_UDP_PORT;
    uint16_t listenPort_ = DEFAULT_UDP_PORT;
    NetworkMode mode_ = NetworkMode::Auto;
    bool initialized_ = false;
    bool manualPeer_ = false;
    bool peerLocked_ = false;
    bool roleLocked_ = false;
    bool isRemotePeer_ = false;
    bool localGuestCandidate_ = false;
    int currentRole_ = 0;
    uint64_t selfNodeId_ = 0;
    uint64_t lastHelloSentMs_ = 0;
    uint64_t lastPeerPacketMs_ = 0;
    uint64_t lastIfRefreshMs_ = 0;
    uint32_t mcastAddrNet_ = 0;
    uint32_t localAddrs_[16]{};
    int localAddrCount_ = 0;
    uint32_t mcastJoinedAddrs_[16]{};
    int mcastJoinedCount_ = 0;
    uint32_t broadcastAddrs_[16]{};
    int broadcastCount_ = 0;
    bool hasRoleUpdate_ = false;
    int pendingRole_ = 0;
    bool pendingDedicatedInput_ = false;
    std::string pendingPeerDesc_;
};

} // namespace u1::net
