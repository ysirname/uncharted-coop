#pragma once
#include "net_udp.hpp"

namespace u1::hooks {

bool InstallAllHooks();
void RemoveAllHooks();
void TickCoopNetwork();
void RequestPartnerSpawn();
void RequestPadDump();
void ToggleP2DedicatedInput();
void ToggleMirrorTest();
void ToggleWorldLocMirror();
void ToggleP2AiFreeze();
void Log(const char* fmt, ...);
void SetCrashStage(const char* stage, uintptr_t arg = 0);
const char* GetCrashStage();
uintptr_t GetCrashArg();
void QueueOutgoingGameEvent(net::GameEventKind kind, uint32_t eventCrc, uint32_t handleId,
                            const float pos[3], float paramF = 0.0f, uint32_t paramU = 0,
                            const uint32_t payload[4] = nullptr);
bool IsTransitionPaused();
void SetRuntimeRole(int role, bool dedicatedP2Input = true);
int GetRuntimeRole();
bool IsHostRole();
bool IsGuestRole();

extern net::UdpTransport g_udp;

} // namespace u1::hooks
