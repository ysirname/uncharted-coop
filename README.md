## Uncharted: Drake's Fortune Remastered (PS4 Remaster / `u1_eboot.elf`) — 2-Player Co-op Prototype

Built a single-DLL (`uncharted_pc_coop.dll`, C++20 / ClangCL, `/MT` static CRT) co-op mod inspired by `coop-anything` for *Uncharted: Drake's Fortune Remastered* running under `bb-probe.exe`.

### What works
- **Zero-config networking (same PC, LAN, or WAN override):** Single DLL with UDP port `27015`, automatic host/guest election, multi-interface subnet broadcast + multicast (`239.255.47.15:27015`) discovery, and optional `coop_lan.ini` override for cross-network/WAN.
- **P2 puppet spawning & movement:** Automatic archetype selection (`elena` when scripted Sullivan is present so story allies stay intact), spawn visibility refresh, world-matrix position sync, and joint scale restoration.
- **Enemy / ally sync & protection:** Host-authoritative enemy HP/death sync with living-enemy ID mapping, consumed dead-ID tracking (prevents cross-wave / passing-boat double-kills), and ally death-flag protection so scripted NPCs (e.g. Sullivan in Ch2) aren't killed prematurely.
- **World events & checkpoints:** Bidirectional `SendEvent` / `ObjectDamage` replay with unsafe pointer scrubbing, explicit lifecycle/fall-pit CRC blocklist (`0x9C75F0E8`, `0xAE21CBBF`, `0xD8B09E0C`, `0xC8887624`, `0x09E6A697`, `0x17EE2AC8`), and checkpoint/teleport sync that supports underground temple zones.
- **Diagnostics:** Resilient logging next to the DLL with `%TEMP%` fallback and `OutputDebugStringA`, plus VEH crash staging.

### Known issues / still testing
- Occasional action/interaction prompt missing on one client in Chapter 2 underground sections (latest build removes a hardcoded `-4.0f` floor filter that was blocking underground checkpoint/event sync — retest pending).
- Chasing enemy boats on spline paths in Chapter 1 can briefly drift in world coordinates between instances.
- Latest dead-enemy ID consumption fix (prevents dead host pirates from fuzzy-matching passing alive guest boat pirates) is pending retest on two PCs.

### What is NOT included
- No copyrighted game binaries, assets, dumps, logs, or personal configuration files (`coop_lan.ini`). Source contains offsets/hooks and networking only.

### Showcase Video:
https://streama.in/WEulpzGOJNbNrAb/watch
