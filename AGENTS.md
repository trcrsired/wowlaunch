# Working on wowlaunch on Windows on ARM

This checkout is on the Windows-on-ARM machine, so the native ARM64 client can
be tested directly. Do not try to run the game from an SSH/session-0 shell; the
client exits before it finishes initializing there. OpenCode is running in the
interactive console session.

## Current state

- **Read [`docs/KEY_RECOVERY.md`](docs/KEY_RECOVERY.md) before recovering a
  key.** It records the proven procedure, the constant AuthCheckSeed, the stack
  offset, and the traps that wasted time. The one-command path is
  `tools/capture_key.sh` + `tools/recover_key.sh`.
- The WOA install has moved to **12.1.7.71319** (CN branch, build config
  `b4ffa2b837987b0fd448e0fcf2c1174b`). The `.build.info` now lists
  `Alternate Windows arm64 CN`, so the native ARM64 client may finally be the
  official CN ARM64 build. Try launching it directly from Battle.net first.
- The **71319 CN x64 key is now known**:
  `5fcc3bc1e9d94e70fd734df56b00f9ac`. It was recovered from full SIGALL stack
  dumps (`AUTHD_SIG=1 AUTHD_SIGALL=1 AUTHD_SIGFAST=0`, all RIP ranges), then
  `keyfind`; the key sits at stack offset `0x630` from the sampled `rsp` page.
  The saved capture `auth71319sig5` reproduces it with
  `tools/recover_key.sh`. `tools/authdump-71319.cfg` records the CN key; the
  default in `src/main.cc` is this 71319 key.
- `AuthCheckSeed` is constant:
  `de3a2a8e6b895266889d7e7a771d5d1f4ed90c239bcd0edcd2e8043a6864c7b0` (verified
  on 71263 and 71319). Only the 16-byte build key changes per build.
- `keyfind` now defaults to byte granularity and aligns its thread chunks. The
  old `chunk_start + k*step` scan missed keys that were present when `step` was
  greater than 1.
- The 71319 **global** key is known:
  `284b2643046b063cc7aba91c33e902e7`. It was recovered from the
  `global71319refresh` capture after fixing the diagnostic sampler's thread
  list: it was snapshotted once at the challenge, so a proof thread created
  later was never signalled. Refreshing every 1024 signals caught it. The key
  reproduces the digest in all seven independent global captures on this
  machine. The global `Wow.exe` can be fetched from the CDN (see below) and has
  PDB `Wow.pdb` (GUID `6d0c8cb09396eb439adebd9595032aa4`, age 1).
- End-to-end verified on 71319: the rebuilt launcher runs the 80,754,896-byte
  global `WowCN.exe`, the captured auth digest is the CN digest
  (`cn_match=1`), and the client reaches the CN character list with **Enter
  World** active. The post-auth receive sequence matches the CN client's
  (89-byte first frame, then the ~3.8 KB character-list stream).
- The launcher's stack scan is the same shape as the probe: enumerate threads,
  read the top 16 KiB of each stack, find the 16-byte global key, replace it
  with the CN key. The launcher already runs a refresh thread so threads created
  later are included; the diagnostic probe originally did not, which is why the
  global key appeared "missing" while the client was unchanged.
- Launcher source: `src/main.cc`.
- Product type is found at runtime: read the target PE sections and scan the
  writable `.data` section for `WoW\0` (`0x00576F57`), then write `WoWC`
  (`0x576F5743`). No ARM64 RVA is needed.
- The CN build key is per platform/arch/type. No Windows ARM64 CN key is
  published, so the launcher uses the x64 CN key by default. `--build-key HEX`
  overrides it.
- 71263 keys: CN `2bb9dfae49da4655087576b06f68eb91`, global
  `749ce9a4ec5a7f399b89fc03d53581ca`.
- `tools/ngdp.py` downloads builds/binaries straight from Blizzard's CDN
  without Battle.net. For 71319, `--tag US` selects the global `Wow.exe` and
  `--tag CN` the CN one; both come from the same build. The CN download is
  byte-identical to the Battle.net-installed client.
- The x64 product-type RVA reference is `0x6D51DE8`; the runtime scan finds it
  on x64 and finds the ARM64 address automatically.

## WOA paths

- Game directory:
  `C:\Program Files (x86)\World of Warcraft\_retail_`
- Native client: `Wow-ARM64.exe` (79,247,568 bytes, PE machine `0xAA64`).
- The machine has a stored CN `WEB_TOKEN` and launch options under
  `HKCU\Software\Blizzard Entertainment\Battle.net\Launch Options\WoW`.
- `WTF/Config.wtf` already has `SET portal "CN"`.
- fast_io checkout: `C:\Users\unlvs\libraries\fast_io`.
- Windows MSVC sysroot/toolchain:
  `C:\Users\unlvs\toolchains\windows-msvc-sysroot`.
- `herbceptions.dll` is in
  `C:\Users\unlvs\toolchains\windows-msvc-sysroot\bin\aarch64-unknown-windows-msvc`
  and may need to be copied next to a launcher/probe run from somewhere else.

## Build on WOA

The repo's `build.sh` is a POSIX script. On Windows use clang directly with the
ARM64 MSVC config from the local toolchain, or run the same command from Git
Bash. The exact config path depends on the toolchain layout; inspect
`C:\Users\unlvs\cfgs` (or wherever `aarch64-windows-msvc.cfg` lives) before
building.

## Test commands

Check the selected client without launching:

```bat
wowlaunch_arm64.exe --check --region CN --global-on-cn ^
  --exe Wow-ARM64.exe --cn-exe Wow-ARM64.exe
```

Launch the native ARM64 client on CN:

```bat
wowlaunch_arm64.exe --region CN --global-on-cn ^
  --exe Wow-ARM64.exe --cn-exe Wow-ARM64.exe
```

If a different CN build key is known:

```bat
wowlaunch_arm64.exe --region CN --global-on-cn ^
  --exe Wow-ARM64.exe --cn-exe Wow-ARM64.exe ^
  --build-key 00112233445566778899aabbccddeeff
```

Keep the launcher running until the character screen is reached. It patches
the product type and substitutes the world-auth key on the auth thread.

## What to verify

1. The launcher prints `CN product type located at <addr> (<n> candidate(s) in
   .data)` if the client reports `WoW`. If it prints "already reports the WoWC
   product type", only the key substitution is needed.
2. On the auth thread, the launcher prints how many stack slots were patched.
3. Reaching the character screen / world on a live CN realm confirms the key
   fallback works on native ARM64.

If the login still fails with `WOW51900243`, the x64 CN key is wrong for that
ARM64 build. Do not guess random keys; a different key can be supplied with
`--build-key` once it is extracted from a working client.

## macOS question

Public TrinityCore `build_auth_key` data for build 70961 has different keys for
`Mac A64 WoWC`, `Mac x64 WoWC`, and `Win x64 WoWC`, so the macOS ARM64 key is
not assumed to be the x64 key. For build 71263 the macOS key is not published
yet. If a macOS ARM64 `World of Warcraft` binary is available, extract the key
and compare it, or pass it with `--build-key`.

## Safety

This is data-only: no code pages, no breakpoints, no anti-cheat changes. Keep
the change data-only. The repository is GPL-3.0 and intentionally open source
so Blizzard/NetEase engineers can review it.
