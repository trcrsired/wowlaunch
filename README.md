# wowlaunch

`wowlaunch` lets the **official global World of Warcraft client** log in to
**China (CN) realms** without Battle.net's region launcher. It uses the official
Blizzard binary; it does not ship, replace, or patch the client on disk.

The interesting part is that the global and China clients are the same build
(`12.1.7.71263`). The CN world server accepts the global client once the client
is started under the CN program name and the CN per-build world-auth key is
substituted in memory. This is a data-only change: no code page is modified, and
the game's anti-cheat/protector is not disabled, faked, or bypassed.

**Status:** verified in-world on live CN realms with the global x64 client
(character loaded, world server accepted the auth session). The launcher also
builds for ARM64, but CN is x64-only today (see below).

## Why this exists

Battle.net normally refuses to start the global client on a CN realm, and the
China Release client is a separate distribution. Many players have a CN account
but prefer the global client (UI, language, addons, accessibility, or simply
because it is the client they already have installed).

This project makes the official global client present itself correctly to the
CN realm. It is interoperability work, not a private server, not a cheat, and not
an anti-cheat bypass.

## Quick start

1. Put `wowlaunch.exe` in your `_retail_` directory (or pass `--dir`).
2. Make sure `Wow.exe` (the global client) is there.
3. Run:

   ```bat
   wowlaunch.exe --region CN --global-on-cn
   ```

   The launcher:
   - starts `Wow.exe` through a temporary hardlink named `WowCN.exe`;
   - moves a real `WowCN.exe` to `WowCN.exe.wowlaunch-real` for the run;
   - patches the product type in memory;
   - substitutes the CN world-auth build key on the client's auth thread;
   - waits for the client to exit, then restores the original `WowCN.exe`.

4. Keep the launcher running until you reach the character screen / world. The
   launcher must be alive to patch the auth thread and to restore files on exit.

If the launcher is killed mid-run, the next `--global-on-cn` start detects the
`WowCN.exe.wowlaunch-link` marker and restores the original binary.

## Other regions

`wowlaunch --region US|EU|KR|TW` starts the global `Wow.exe` directly and does
not patch anything.

## Usage

```text
wowlaunch --region NAME [options]

--region NAME        portal value: US, EU, KR, TW, CN (default: CN)
--product NAME       Battle.net launch-options key (default: WoW)
--uid NAME           -uid value (default: wow)
--exe NAME           global client binary (default: Wow.exe)
--cn-exe NAME        CN alias name (default: WowCN.exe; must be WowCN.exe)
--global-on-cn       run the global client on CN
--dir PATH           client directory (default: current directory)
--launcher-login     always pass -launcherlogin
--no-launcher-login  never pass -launcherlogin
--check              print the selected client/token state and exit
--no-wait            do not wait for the game to exit
                     (ignored for --global-on-cn)
--dry-run            print what would be done and exit
```

Battle.net launch-option order is preserved: `-launcherlogin` before `-uid`.

## How it works

Three things have to line up for the CN server to accept the global client.

### 1. Program name selects the realm/world-auth variant

With the **same** global binary, running it as `WowCN.exe` makes Battle.net
issue a CN realm join ticket and CN `JoinSecret`; running it as `Wow.exe` does
not. The launcher therefore starts the global binary through a temporary
`WowCN.exe` hardlink. The CN binary is not required.

### 2. Product type

The client decides its 4CC product type in an initialized `.data` value:

| item | value |
| --- | --- |
| build | 12.1.7.71263 |
| product-type RVA | `0x6D51DE8` |
| global value | `0x00576F57` (`"WoW\0"`) |
| CN value | `0x576F5743` (`"WoWC"`) |

The launcher writes the CN value with `NtReadVirtualMemory` /
`NtWriteVirtualMemory` and keeps enforcing it until the client exits.

### 3. The per-build world-auth key

The world-auth proof is

```text
digestKey = SHA512(KeyData || buildKey)
digest    = HMAC-SHA512(digestKey,
                        localChallenge || serverChallenge || AuthCheckSeed)[0:24]
```

with `KeyData = clientSecret || JoinSecret` from the Battle.net realm join. The
two builds carry different 16-byte `buildKey` values:

```text
CN  (WoWC, 12.1.7.71263)   2bb9dfae49da4655087576b06f68eb91
global (WoW, 12.1.7.71263) 749ce9a4ec5a7f399b89fc03d53581ca
```

The key is not a static value in the image. The client decodes it into a stack
slot of the world-auth thread just before computing the proof. The launcher
scans the top 16 KiB of each thread stack (via `NtGetNextThread` / Toolhelp),
finds the global key, and overwrites it with the CN key. The client then
computes the CN digest itself. Session and encryption keys do not depend on the
build key, so nothing else needs to change.

The full protocol, offsets, and constants are documented in
[`docs/PROTOCOL.md`](docs/PROTOCOL.md).

## Why this is not cheating, and why the inconsistency is Blizzard's

This project does not:

- modify the client executable on disk, or patch code pages;
- use `int3`, hardware breakpoints, debuggers, or code injection;
- disable, fake, or bypass Warden / the protector / the anti-cheat;
- alter the game protocol, item data, movement, or combat;
- run a private server or forge server responses.

It only writes two data values in the client's own memory:

1. the initialized product-type 4CC;
2. the 16-byte per-build key that the client itself uses to authenticate.

The CN server then accepts the client normally. The client and server remain the
official Blizzard client and server.

The underlying inconsistency is on Blizzard's side:

- the global and China clients are the same build;
- Battle.net already hands out a CN realm ticket and CN `JoinSecret` when the
  same binary is named `WowCN.exe`;
- the CN world server validates the CN per-build key, not the CN executable;
- therefore the global client is capable of logging in to CN; only the
  launcher/name/key dance stands in the way.

If an account is actioned for using this, see
[`docs/REPORTING.md`](docs/REPORTING.md) for a factual report you can send to
Blizzard. The short version: this is a region/interoperability issue in
Blizzard's own client and authentication flow, not a cheat.

## Protector notes

The protector blocks code patching, `int3` traps and hardware breakpoints. This
launcher avoids all of them. It is a data-only modification. The constants and
the 16 KiB stack window are specific to build `12.1.7.71263`; a different build
needs new RVAs and keys.

## Windows on ARM

The launcher builds and runs natively on ARM64, but CN is x64-only today:

- the CN client is the official x64 binary;
- the product-type RVA and the per-build keys are architecture/build specific;
- the CN CDN's `Wow-ARM64.exe` is the generic ARM64 build, not a China Release
  build, and lacks the CN bits.

The ARM64 launcher works for non-CN regions.

## Build

Requirements: clang with the Windows MSVC sysroot, fast_io headers.

x86_64:

```sh
clang++ -fherbceptions -lherbceptions -fno-exceptions -fno-rtti \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident -flto=thin \
  --config="$HOME/cfgs/x86_64-windows-msvc.cfg" \
  -I"$HOME/libraries/fast_io/include" src/main.cc -o wowlaunch.exe
```

ARM64:

```sh
clang++ -fherbceptions -lherbceptions -fno-exceptions -fno-rtti \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident -flto=thin \
  --config="$HOME/cfgs/aarch64-windows-msvc.cfg" \
  -I"$HOME/libraries/fast_io/include" src/main.cc -o wowlaunch_arm64.exe
```

Or use `./build.sh` (see the script for the environment variables).

## Repository layout

```text
src/main.cc          launcher
docs/PROTOCOL.md     world-auth protocol, keys, offsets, mechanism
docs/REPORTING.md    what to send Blizzard if an account is actioned
docs/TOOLS.md        diagnostic tools and how they were used
tools/               Wine-side probes and reference implementations
```

## Diagnostics

The `tools/` directory contains the reverse-engineering and verification tools
used to derive the protocol. They are not needed to run the launcher. See
[`docs/TOOLS.md`](docs/TOOLS.md) and [`docs/PROTOCOL.md`](docs/PROTOCOL.md).

## License

GPL-3.0. See [`LICENSE`](LICENSE).

## Disclaimer

Not affiliated with or endorsed by Blizzard Entertainment. World of Warcraft
and Battle.net are trademarks of Blizzard Entertainment. Use at your own risk.
