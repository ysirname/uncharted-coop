#define WIN32_LEAN_AND_MEAN
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "net_udp.hpp"

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

namespace u1::net {

uint64_t UdpTransport::GenerateNodeId() {
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    uint64_t x = static_cast<uint64_t>(qpc.QuadPart) ^
                 (static_cast<uint64_t>(GetCurrentProcessId()) << 32) ^
                 GetTickCount64() ^
                 reinterpret_cast<uintptr_t>(&qpc);
    // SplitMix64 avalanche so two PCs launched in the same millisecond still separate cleanly.
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31);
    return x == 0 ? 1ULL : x;
}

bool UdpTransport::IsLoopbackAddr(uint32_t addrNet) {
    const uint32_t host = ntohl(addrNet);
    return (host & 0xFF000000u) == 0x7F000000u;
}

bool UdpTransport::ResolveIpv4Host(const std::string& host, uint32_t& outAddrNet) {
    outAddrNet = 0;
    if (host.empty()) return false;
    in_addr direct{};
    if (inet_pton(AF_INET, host.c_str(), &direct) == 1) {
        outAddrNet = direct.s_addr;
        return true;
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
        for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
            if (cur->ai_family == AF_INET && cur->ai_addr) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(cur->ai_addr);
                outAddrNet = sin->sin_addr.s_addr;
                freeaddrinfo(res);
                return true;
            }
        }
        freeaddrinfo(res);
    }
    return false;
}

std::string UdpTransport::FormatAddr(uint32_t addrNet, uint16_t portNet) {
    if (addrNet == 0) return "(waiting)";
    char ipBuf[INET_ADDRSTRLEN]{};
    in_addr addr{};
    addr.s_addr = addrNet;
    if (!inet_ntop(AF_INET, &addr, ipBuf, sizeof(ipBuf))) {
        return "(invalid)";
    }
    char out[64]{};
    std::snprintf(out, sizeof(out), "%s:%u", ipBuf, static_cast<unsigned>(ntohs(portNet)));
    return out;
}

std::string UdpTransport::GetResolvedPeerDesc() const {
    return FormatAddr(peerAddr_, peerPortNet_);
}

void UdpTransport::RefreshBroadcastTargets() {
    broadcastCount_ = 0;
    localAddrCount_ = 0;
    auto addUniqueBcast = [&](uint32_t bcastNet) {
        if (bcastNet == 0) return;
        for (int i = 0; i < broadcastCount_; ++i) {
            if (broadcastAddrs_[i] == bcastNet) return;
        }
        if (broadcastCount_ < 16) {
            broadcastAddrs_[broadcastCount_++] = bcastNet;
        }
    };
    auto addUniqueLocal = [&](uint32_t ipNet) {
        if (ipNet == 0 || IsLoopbackAddr(ipNet)) return;
        for (int i = 0; i < localAddrCount_; ++i) {
            if (localAddrs_[i] == ipNet) return;
        }
        if (localAddrCount_ < 16) {
            localAddrs_[localAddrCount_++] = ipNet;
        }
    };
    auto ensureMcastJoined = [&](uint32_t ipNet) {
        if (mcastAddrNet_ == 0 || ipNet == 0) return;
        for (int i = 0; i < mcastJoinedCount_; ++i) {
            if (mcastJoinedAddrs_[i] == ipNet) return;
        }
        ip_mreq mreq{};
        mreq.imr_multiaddr.s_addr = mcastAddrNet_;
        mreq.imr_interface.s_addr = ipNet;
        setsockopt(static_cast<SOCKET>(sock_), IPPROTO_IP, IP_ADD_MEMBERSHIP,
                   reinterpret_cast<const char*>(&mreq), sizeof(mreq));
        if (mcastJoinedCount_ < 16) {
            mcastJoinedAddrs_[mcastJoinedCount_++] = ipNet;
        }
    };
    addUniqueBcast(INADDR_BROADCAST);
    if (!initialized_) return;
    if (mcastAddrNet_ == 0) {
        in_addr mc{};
        if (inet_pton(AF_INET, "239.255.47.15", &mc) == 1) {
            mcastAddrNet_ = mc.s_addr;
        }
    }
    INTERFACE_INFO ifaces[32]{};
    DWORD bytesReturned = 0;
    if (WSAIoctl(static_cast<SOCKET>(sock_), SIO_GET_INTERFACE_LIST,
                 nullptr, 0, ifaces, sizeof(ifaces), &bytesReturned, nullptr, nullptr) == 0) {
        const size_t count = bytesReturned / sizeof(INTERFACE_INFO);
        for (size_t i = 0; i < count; ++i) {
            const ULONG flags = ifaces[i].iiFlags;
            if ((flags & IFF_UP) == 0) continue;
            if ((flags & IFF_LOOPBACK) != 0) continue;
            const uint32_t ip = ifaces[i].iiAddress.AddressIn.sin_addr.s_addr;
            const uint32_t mask = ifaces[i].iiNetmask.AddressIn.sin_addr.s_addr;
            if (ip == 0 || mask == 0 || IsLoopbackAddr(ip)) continue;
            addUniqueLocal(ip);
            ensureMcastJoined(ip);
            const uint32_t bcast = (ip & mask) | (~mask);
            addUniqueBcast(bcast);
        }
    }
}

bool UdpTransport::Init(uint16_t listenPort, const std::string& peerIp, uint16_t peerPort, int* outWsaErr) {
    if (outWsaErr) *outWsaErr = 0;
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        if (outWsaErr) *outWsaErr = WSAGetLastError();
        return false;
    }

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        if (outWsaErr) *outWsaErr = WSAGetLastError();
        WSACleanup();
        return false;
    }

    // Explicitly disallow SO_REUSEADDR so the 2nd local instance deterministically gets WSAEADDRINUSE (10048).
    BOOL exclusive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));

    // Enable UDP broadcast + link-local multicast so two PCs on the same Wi-Fi/LAN auto-discover without config files.
    BOOL allowBcast = TRUE;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&allowBcast), sizeof(allowBcast));
    DWORD mcastTtl = 2;
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char*>(&mcastTtl), sizeof(mcastTtl));
    DWORD mcastLoop = 0;
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, reinterpret_cast<const char*>(&mcastLoop), sizeof(mcastLoop));

    // Prevent ICMP Port Unreachable from resetting recvfrom() when peer isn't bound yet.
    BOOL newBehavior = FALSE;
    DWORD bytesRet = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &newBehavior, sizeof(newBehavior), nullptr, 0, &bytesRet, nullptr, nullptr);

    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = INADDR_ANY;
    local.sin_port = htons(listenPort);
    if (bind(s, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR) {
        if (outWsaErr) *outWsaErr = WSAGetLastError();
        closesocket(s);
        WSACleanup();
        return false;
    }

    uint32_t resolved = 0;
    if (!peerIp.empty()) {
        ResolveIpv4Host(peerIp, resolved);
    }
    peerAddr_ = resolved;
    peerPortNet_ = htons(peerPort);
    listenPort_ = listenPort;
    sock_ = static_cast<uintptr_t>(s);
    initialized_ = true;
    mcastJoinedCount_ = 0;
    lastIfRefreshMs_ = GetTickCount64();
    selfNodeId_ = GenerateNodeId();
    RefreshBroadcastTargets();
    return true;
}

bool UdpTransport::InitWithConfig(const LanConfig& cfg, int& outRole,
                                  uint16_t& outListenPort, uint16_t& outPeerPort,
                                  bool& outDedicatedInput, std::string& outPeerDesc) {
    mode_ = cfg.mode;
    basePort_ = cfg.port == 0 ? DEFAULT_UDP_PORT : cfg.port;
    manualPeer_ = false;
    peerLocked_ = false;
    roleLocked_ = false;
    isRemotePeer_ = false;
    localGuestCandidate_ = false;
    hasRoleUpdate_ = false;
    lastHelloSentMs_ = 0;
    lastPeerPacketMs_ = 0;

    const bool hasPeerIp = !cfg.peerIp.empty();
    int err = 0;

    if (cfg.mode == NetworkMode::Local) {
        outListenPort = basePort_;
        outPeerPort = static_cast<uint16_t>(basePort_ + 1);
        if (Init(outListenPort, "127.0.0.1", outPeerPort, &err)) {
            outRole = 0;
        } else if (err == WSAEADDRINUSE || err == WSAEACCES) {
            outListenPort = static_cast<uint16_t>(basePort_ + 1);
            outPeerPort = basePort_;
            if (!Init(outListenPort, "127.0.0.1", outPeerPort, &err)) {
                outRole = 0;
                outDedicatedInput = false;
                outPeerDesc = "(bind failed)";
                return false;
            }
            outRole = 1;
            localGuestCandidate_ = true;
        } else {
            outRole = 0;
            outDedicatedInput = false;
            outPeerDesc = "(bind failed)";
            return false;
        }
        currentRole_ = outRole;
        peerLocked_ = true;
        roleLocked_ = true;
        isRemotePeer_ = false;
        outDedicatedInput = (outRole == 1);
        outPeerDesc = GetResolvedPeerDesc();
        SendHelloTo(peerAddr_, peerPortNet_);
        return true;
    }

    if (hasPeerIp) {
        const uint16_t targetPort = cfg.peerPort != 0 ? cfg.peerPort : basePort_;
        outListenPort = basePort_;
        outPeerPort = targetPort;
        if (!Init(outListenPort, cfg.peerIp, outPeerPort, &err)) {
            if (err == WSAEADDRINUSE || err == WSAEACCES) {
                outListenPort = static_cast<uint16_t>(basePort_ + 1);
                if (!Init(outListenPort, cfg.peerIp, outPeerPort, &err)) {
                    outRole = 0;
                    outDedicatedInput = false;
                    outPeerDesc = "(bind failed)";
                    return false;
                }
            } else {
                outRole = 0;
                outDedicatedInput = false;
                outPeerDesc = "(bind failed)";
                return false;
            }
        }
        if (peerAddr_ == 0) {
            outRole = (cfg.mode == NetworkMode::Guest) ? 1 : 0;
            currentRole_ = outRole;
            outDedicatedInput = false;
            outPeerDesc = "(DNS resolve failed: " + cfg.peerIp + ")";
            return false;
        }
        manualPeer_ = true;
        isRemotePeer_ = !IsLoopbackAddr(peerAddr_);
        peerLocked_ = true;
        if (cfg.mode == NetworkMode::Host) {
            outRole = 0;
            roleLocked_ = true;
        } else if (cfg.mode == NetworkMode::Guest) {
            outRole = 1;
            roleLocked_ = true;
        } else {
            outRole = (outListenPort == basePort_) ? 0 : 1;
            roleLocked_ = !isRemotePeer_;
        }
        currentRole_ = outRole;
        outDedicatedInput = (outRole == 1 && !isRemotePeer_);
        outPeerDesc = GetResolvedPeerDesc();
        SendHelloTo(peerAddr_, peerPortNet_);
        return true;
    }

    // No explicit peer_ip: supports BOTH same-PC loopback AND same-Wi-Fi LAN broadcast discovery
    // (and mode=host accepts incoming direct connections from a remote Guest across different Wi-Fi/NAT).
    outListenPort = basePort_;
    outPeerPort = (cfg.mode == NetworkMode::Host) ? basePort_ : static_cast<uint16_t>(basePort_ + 1);
    const std::string initialIp = (cfg.mode == NetworkMode::Host) ? std::string() : std::string("127.0.0.1");
    if (Init(outListenPort, initialIp, outPeerPort, &err)) {
        outRole = (cfg.mode == NetworkMode::Guest) ? 1 : 0;
    } else if (err == WSAEADDRINUSE || err == WSAEACCES) {
        outListenPort = static_cast<uint16_t>(basePort_ + 1);
        outPeerPort = basePort_;
        if (!Init(outListenPort, "127.0.0.1", outPeerPort, &err)) {
            outRole = 0;
            outDedicatedInput = false;
            outPeerDesc = "(bind failed)";
            return false;
        }
        outRole = 1;
        localGuestCandidate_ = true;
        // Do NOT hard-lock peerLocked_ in Auto mode before a real coop PeerHello arrives:
        // if 27015 belongs to our companion instance on the same PC, it replies immediately on loopback;
        // if 27015 belongs to an unrelated app, LAN discovery still finds a remote PC automatically.
    } else {
        outRole = 0;
        outDedicatedInput = false;
        outPeerDesc = "(bind failed)";
        return false;
    }
    currentRole_ = outRole;
    isRemotePeer_ = false;
    outDedicatedInput = (outRole == 1 && localGuestCandidate_);
    outPeerDesc = (cfg.mode == NetworkMode::Host && peerAddr_ == 0)
                      ? std::string("ANY (waiting for LAN/WAN peer)")
                      : (GetResolvedPeerDesc() + " + LAN auto-discovery (bcast + multicast 239.255.47.15)");
    TickDiscovery(GetTickCount64());
    return true;
}

bool UdpTransport::InitAutoRole(uint16_t basePort, const std::string& peerIp, int& outRole,
                                uint16_t& outListenPort, uint16_t& outPeerPort) {
    LanConfig cfg{};
    cfg.mode = peerIp == "127.0.0.1" ? NetworkMode::Auto : NetworkMode::Auto;
    cfg.port = basePort;
    cfg.peerIp = (peerIp == "127.0.0.1") ? std::string() : peerIp;
    bool dedicated = false;
    std::string desc;
    return InitWithConfig(cfg, outRole, outListenPort, outPeerPort, dedicated, desc);
}

void UdpTransport::SendHelloTo(uint32_t addrNet, uint16_t portNet) {
    if (!initialized_ || addrNet == 0 || portNet == 0) return;
    PeerHelloPacket hello{};
    hello.magic = PACKET_MAGIC;
    hello.type = PacketType::PeerHello;
    hello.version = 1;
    hello.modeClaim = static_cast<uint8_t>(mode_);
    hello.listenPort = listenPort_;
    hello.flags = localGuestCandidate_ ? 1u : 0u;
    hello.nodeId = selfNodeId_;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = addrNet;
    dest.sin_port = portNet;
    sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&hello),
           sizeof(hello), 0, reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
}

void UdpTransport::SendMulticastHello(uint16_t portNet) {
    if (!initialized_ || mcastAddrNet_ == 0 || portNet == 0) return;
    if (localAddrCount_ <= 0) {
        SendHelloTo(mcastAddrNet_, portNet);
        return;
    }
    for (int i = 0; i < localAddrCount_; ++i) {
        in_addr ifAddr{};
        ifAddr.s_addr = localAddrs_[i];
        setsockopt(static_cast<SOCKET>(sock_), IPPROTO_IP, IP_MULTICAST_IF,
                   reinterpret_cast<const char*>(&ifAddr), sizeof(ifAddr));
        SendHelloTo(mcastAddrNet_, portNet);
    }
}

void UdpTransport::TickDiscovery(uint64_t nowMs) {
    if (!initialized_) return;
    if (peerLocked_ && !manualPeer_ && isRemotePeer_ && lastPeerPacketMs_ != 0 &&
        (nowMs - lastPeerPacketMs_ >= 10000ULL)) {
        // Remote LAN peer vanished for 10s -> return to discovery mode cleanly.
        peerLocked_ = false;
        roleLocked_ = false;
        isRemotePeer_ = false;
        if (mode_ == NetworkMode::Auto && !localGuestCandidate_) {
            in_addr lo{};
            inet_pton(AF_INET, "127.0.0.1", &lo);
            peerAddr_ = lo.s_addr;
            peerPortNet_ = htons(static_cast<uint16_t>(basePort_ + 1));
            currentRole_ = 0;
            hasRoleUpdate_ = true;
            pendingRole_ = 0;
            pendingDedicatedInput_ = false;
            pendingPeerDesc_ = "(peer timed out -> scanning LAN)";
        } else if (mode_ == NetworkMode::Host) {
            peerAddr_ = 0;
            peerPortNet_ = 0;
        }
    }

    if (!peerLocked_ && mode_ != NetworkMode::Local && !manualPeer_ &&
        (nowMs - lastIfRefreshMs_ >= 3000ULL)) {
        lastIfRefreshMs_ = nowMs;
        RefreshBroadcastTargets();
    }

    const uint64_t interval = peerLocked_ ? 2000ULL : 350ULL;
    if (lastHelloSentMs_ != 0 && (nowMs - lastHelloSentMs_ < interval)) return;
    lastHelloSentMs_ = nowMs;

    if (peerLocked_ && peerAddr_ != 0 && peerPortNet_ != 0) {
        SendHelloTo(peerAddr_, peerPortNet_);
        return;
    }
    if (manualPeer_ && peerAddr_ != 0 && peerPortNet_ != 0) {
        SendHelloTo(peerAddr_, peerPortNet_);
        return;
    }
    if (mode_ == NetworkMode::Local) {
        SendHelloTo(peerAddr_, peerPortNet_);
        return;
    }
    // Auto / Host / Guest without peer_ip: send to local companion port + all subnet broadcasts + multicast.
    if (peerAddr_ != 0 && peerPortNet_ != 0 && IsLoopbackAddr(peerAddr_)) {
        SendHelloTo(peerAddr_, peerPortNet_);
    }
    const uint16_t bcastPortNet = htons(basePort_);
    for (int i = 0; i < broadcastCount_; ++i) {
        SendHelloTo(broadcastAddrs_[i], bcastPortNet);
    }
    SendMulticastHello(bcastPortNet);
}

void UdpTransport::HandlePeerHello(const PeerHelloPacket& hello, uint32_t fromAddrNet,
                                   uint16_t fromPortNet, uint64_t nowMs) {
    if (hello.version != 1 || hello.nodeId == 0 || hello.nodeId == selfNodeId_) return;
    if (manualPeer_ && fromAddrNet != peerAddr_) return;

    const bool fromLoopback = IsLoopbackAddr(fromAddrNet);
    const bool firstLock = !peerLocked_;
    if (firstLock) {
        peerAddr_ = fromAddrNet;
        peerPortNet_ = fromPortNet;
        peerLocked_ = true;
        isRemotePeer_ = !fromLoopback;
        // Immediate unicast reply so both peers lock in a single round-trip.
        SendHelloTo(fromAddrNet, fromPortNet);
    } else if (fromAddrNet == peerAddr_) {
        peerPortNet_ = fromPortNet; // Follow dynamic NAT source port remapping
    } else {
        return; // Already locked to a different peer
    }
    lastPeerPacketMs_ = nowMs;

    if (!roleLocked_ || firstLock) {
        int desiredRole = currentRole_;
        bool desiredDedicated = false;
        if (mode_ == NetworkMode::Host) {
            desiredRole = 0;
            desiredDedicated = false;
        } else if (mode_ == NetworkMode::Guest) {
            desiredRole = 1;
            desiredDedicated = !isRemotePeer_;
        } else if (fromLoopback) {
            desiredRole = (listenPort_ == basePort_) ? 0 : 1;
            desiredDedicated = (desiredRole == 1);
        } else {
            // Remote PC on LAN or WAN: honor explicit host/guest claim, else lower nodeId = Host.
            if (hello.modeClaim == static_cast<uint8_t>(NetworkMode::Host)) {
                desiredRole = 1;
            } else if (hello.modeClaim == static_cast<uint8_t>(NetworkMode::Guest)) {
                desiredRole = 0;
            } else {
                desiredRole = (selfNodeId_ < hello.nodeId) ? 0 : 1;
            }
            desiredDedicated = false; // Second PC always uses its own native controller/keyboard!
        }
        roleLocked_ = true;
        if (firstLock || desiredRole != currentRole_) {
            currentRole_ = desiredRole;
            hasRoleUpdate_ = true;
            pendingRole_ = desiredRole;
            pendingDedicatedInput_ = desiredDedicated;
            pendingPeerDesc_ = FormatAddr(peerAddr_, peerPortNet_);
        }
    }
}

bool UdpTransport::ConsumeRoleUpdate(int& outRole, bool& outDedicatedInput, std::string& outPeerDesc) {
    if (!hasRoleUpdate_) return false;
    hasRoleUpdate_ = false;
    outRole = pendingRole_;
    outDedicatedInput = pendingDedicatedInput_;
    outPeerDesc = pendingPeerDesc_;
    return true;
}

void UdpTransport::Shutdown() {
    if (initialized_) {
        closesocket(static_cast<SOCKET>(sock_));
        WSACleanup();
        initialized_ = false;
    }
}

bool UdpTransport::SendState(const PlayerStatePacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    const size_t sendSize =
        offsetof(PlayerStatePacket, joints) + pkt.jointCount * sizeof(CompressedJoint);
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  static_cast<int>(sendSize), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::SendPoseChunk(const PlayerPoseChunkPacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    const uint16_t cnt = pkt.jointCount <= POSE_CHUNK_JOINTS ? pkt.jointCount : POSE_CHUNK_JOINTS;
    const size_t sendSize = offsetof(PlayerPoseChunkPacket, joints) + static_cast<size_t>(cnt) * sizeof(CompressedJoint);
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  static_cast<int>(sendSize), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::SendFire(const FireEventPacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  sizeof(FireEventPacket), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::SendNpcSync(const NpcSyncPacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    const uint8_t cnt = pkt.count <= MAX_SYNCED_NPCS ? pkt.count : MAX_SYNCED_NPCS;
    const size_t sendSize = offsetof(NpcSyncPacket, npcs) + static_cast<size_t>(cnt) * sizeof(NpcSyncEntry);
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  static_cast<int>(sendSize), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::SendNpcPose(const NpcPosePacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    const uint16_t cnt = pkt.jointCount <= POSE_CHUNK_JOINTS ? pkt.jointCount : POSE_CHUNK_JOINTS;
    const size_t sendSize = offsetof(NpcPosePacket, joints) + static_cast<size_t>(cnt) * sizeof(CompressedJoint);
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  static_cast<int>(sendSize), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::SendNpcDamage(const NpcDamageReportPacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  sizeof(NpcDamageReportPacket), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::SendTeleport(const TeleportPacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  sizeof(TeleportPacket), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::SendGameEvent(const GameEventPacket& pkt) {
    if (!initialized_) return false;
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = peerAddr_;
    dest.sin_port = peerPortNet_;
    return sendto(static_cast<SOCKET>(sock_), reinterpret_cast<const char*>(&pkt),
                  sizeof(GameEventPacket), 0, reinterpret_cast<sockaddr*>(&dest),
                  sizeof(dest)) >= 0;
}

bool UdpTransport::PollState(PlayerStatePacket& outState, bool& outHasFire, FireEventPacket& outFire,
                             bool& outHasNpcSync, NpcSyncPacket& outNpcSync,
                             bool& outHasNpcDmg, NpcDamageReportPacket& outNpcDmg,
                             PlayerPoseChunkPacket* outChunks, int maxChunks, int& outChunkCount,
                             NpcPosePacket* outNpcPoses, int maxNpcPoses, int& outNpcPoseCount,
                             bool& outHasTeleport, TeleportPacket& outTeleport,
                             GameEventPacket* outEvents, int maxEvents, int& outEventCount) {
    if (!initialized_) return false;
    bool gotState = false;
    outHasFire = false;
    outHasNpcSync = false;
    outHasNpcDmg = false;
    outChunkCount = 0;
    outNpcPoseCount = 0;
    outHasTeleport = false;
    outEventCount = 0;
    uint8_t buf[4096]{};

    while (true) {
        sockaddr_in from{};
        int fromLen = sizeof(from);
        int bytes = recvfrom(static_cast<SOCKET>(sock_), reinterpret_cast<char*>(buf),
                             sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &fromLen);
        if (bytes < 8) break;

        uint32_t magic = *reinterpret_cast<uint32_t*>(buf);
        if (magic != PACKET_MAGIC) continue;
        auto type = static_cast<PacketType>(buf[4]);
        const uint64_t nowMs = GetTickCount64();

        if (type == PacketType::PeerHello && bytes >= static_cast<int>(sizeof(PeerHelloPacket))) {
            PeerHelloPacket hello{};
            std::memcpy(&hello, buf, sizeof(PeerHelloPacket));
            HandlePeerHello(hello, from.sin_addr.s_addr, from.sin_port, nowMs);
            continue;
        }

        // Ignore packets from unexpected sources when manually pinned to peer_ip or locked onto a peer.
        if (peerLocked_ && from.sin_addr.s_addr != peerAddr_) continue;
        if (manualPeer_ && from.sin_addr.s_addr != peerAddr_) continue;
        if (peerLocked_ && from.sin_addr.s_addr == peerAddr_) {
            peerPortNet_ = from.sin_port; // Keep NAT port mapping fresh
            lastPeerPacketMs_ = nowMs;
        } else if (!peerLocked_ && !manualPeer_ && mode_ == NetworkMode::Host) {
            peerAddr_ = from.sin_addr.s_addr;
            peerPortNet_ = from.sin_port;
            peerLocked_ = true;
            isRemotePeer_ = !IsLoopbackAddr(peerAddr_);
            lastPeerPacketMs_ = nowMs;
            hasRoleUpdate_ = true;
            pendingRole_ = 0;
            pendingDedicatedInput_ = false;
            pendingPeerDesc_ = FormatAddr(peerAddr_, peerPortNet_);
        }

        if (type == PacketType::PlayerState && bytes >= static_cast<int>(offsetof(PlayerStatePacket, joints))) {
            const size_t copyLen = static_cast<size_t>(bytes) < sizeof(PlayerStatePacket)
                                       ? static_cast<size_t>(bytes) : sizeof(PlayerStatePacket);
            std::memcpy(&outState, buf, copyLen);
            gotState = true;
        } else if (type == PacketType::PlayerPoseChunk && bytes >= static_cast<int>(offsetof(PlayerPoseChunkPacket, joints))) {
            if (outChunks && outChunkCount < maxChunks) {
                const size_t copyLen = static_cast<size_t>(bytes) < sizeof(PlayerPoseChunkPacket)
                                           ? static_cast<size_t>(bytes) : sizeof(PlayerPoseChunkPacket);
                std::memcpy(&outChunks[outChunkCount], buf, copyLen);
                if (outChunks[outChunkCount].jointCount > POSE_CHUNK_JOINTS) {
                    outChunks[outChunkCount].jointCount = POSE_CHUNK_JOINTS;
                }
                ++outChunkCount;
            }
        } else if (type == PacketType::FireEvent && bytes >= static_cast<int>(sizeof(FireEventPacket))) {
            std::memcpy(&outFire, buf, sizeof(FireEventPacket));
            outHasFire = true;
        } else if (type == PacketType::NpcSync && bytes >= static_cast<int>(offsetof(NpcSyncPacket, npcs))) {
            const size_t copyLen = static_cast<size_t>(bytes) < sizeof(NpcSyncPacket)
                                       ? static_cast<size_t>(bytes) : sizeof(NpcSyncPacket);
            std::memcpy(&outNpcSync, buf, copyLen);
            if (outNpcSync.count > MAX_SYNCED_NPCS) outNpcSync.count = MAX_SYNCED_NPCS;
            outHasNpcSync = true;
        } else if (type == PacketType::NpcPose && bytes >= static_cast<int>(offsetof(NpcPosePacket, joints))) {
            if (outNpcPoses && outNpcPoseCount < maxNpcPoses) {
                const size_t copyLen = static_cast<size_t>(bytes) < sizeof(NpcPosePacket)
                                           ? static_cast<size_t>(bytes) : sizeof(NpcPosePacket);
                std::memcpy(&outNpcPoses[outNpcPoseCount], buf, copyLen);
                if (outNpcPoses[outNpcPoseCount].jointCount > POSE_CHUNK_JOINTS) {
                    outNpcPoses[outNpcPoseCount].jointCount = POSE_CHUNK_JOINTS;
                }
                ++outNpcPoseCount;
            }
        } else if (type == PacketType::NpcDamageReport && bytes >= static_cast<int>(sizeof(NpcDamageReportPacket))) {
            std::memcpy(&outNpcDmg, buf, sizeof(NpcDamageReportPacket));
            outHasNpcDmg = true;
        } else if (type == PacketType::Teleport && bytes >= static_cast<int>(sizeof(TeleportPacket))) {
            std::memcpy(&outTeleport, buf, sizeof(TeleportPacket));
            outHasTeleport = true;
        } else if (type == PacketType::GameEvent && bytes >= static_cast<int>(sizeof(GameEventPacket))) {
            if (outEvents && outEventCount < maxEvents) {
                std::memcpy(&outEvents[outEventCount++], buf, sizeof(GameEventPacket));
            }
        }
    }
    return gotState;
}

} // namespace u1::net
