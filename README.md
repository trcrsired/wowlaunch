# wowlaunch

`wowlaunch` lets the **official global World of Warcraft client** log in to
**China (CN) realms** without Battle.net's region launcher. It uses the official
Blizzard binary; it does not ship, replace, or patch the client on disk.

The interesting part is that the global and China clients are the same build
(`12.1.7.71263`, and again for `12.1.7.71319`). The CN world server accepts the
global client once the client is started under the CN program name and the CN
per-build world-auth key is substituted in memory. This is a data-only change:
no code page is modified, and the game's anti-cheat/protector is not disabled,
faked, or bypassed.

**Status:** verified in-world on live CN realms with the global x64 client
(character loaded, world server accepted the auth session). The same path is
verified on `12.1.7.71319`: the global client reaches the CN character list
with **Enter World** active, using the recovered 71319 global key. The launcher
also builds and runs natively on Windows on ARM and supports the native ARM64
client. Because no Windows ARM64 CN build key is published, the ARM64 path
reuses the x64 CN key by default; `--build-key` overrides it.

The per-build key procedure and the current registry are in
[`docs/KEY_RECOVERY.md`](docs/KEY_RECOVERY.md) and
[`docs/build-keys.tsv`](docs/build-keys.tsv). A new minor build normally needs
only `tools/capture_key.sh` + `tools/recover_key.sh`, not a new investigation.

## Why this exists

Battle.net normally refuses to start the global client on a CN realm, and the
China Release client is a separate distribution. Many players have a CN account
but prefer the global client (UI, language, addons, accessibility, or simply
because it is the client they already have installed).

This project makes the official global client present itself correctly to the
CN realm. It is interoperability work, not a private server, not a cheat, and not
an anti-cheat bypass.

## Background: one client became two

Before the CN service relaunch, World of Warcraft used a single client build
across regions. CN was not a separate executable distribution: the same client
connected to CN realms with localized data. There was one `Wow.exe` to install,
update, and support.

After the CN relaunch, Blizzard began shipping a separate China Release
`Wow.exe` alongside the global client. The two are the same game build but
different distributions: the global binary loads `Wow_loader.dll`; the CN binary
is monolithic and carries `NetEaseAntiCheatInterface`, `wowAccountID`, and
`realmCfgID`. Battle.net also ties the realm/auth variant to the program name,
so the two binaries are no longer interchangeable even though the game build is
the same.

This split creates problems that did not exist with the single-client model:

- **Windows on ARM:** the CN CDN ships a generic ARM64 build, not a China
  Release build. It lacks the CN bits and fails CN authentication
  (`WOW51900243` / result `243`). There is no official ARM64 way to play CN.
- **Linux / Wine / Steam Deck:** the CN client is a different monolithic
  executable with a different anti-cheat surface, so users cannot simply use the
  client they already run. Maintaining two binaries is extra work for every
  compatibility layer.
- **One install, multiple regions:** players with a CN account and a global
  account need two client copies and two launchers, even though the game build
  is identical.
- **Support and updates:** two distributions mean two failure modes, two
  download paths, and two sets of platform gaps.

The global client is technically capable of CN: as this project demonstrates,
the CN server accepts it once the CN name and CN per-build key are used. The
split is a packaging/launcher decision, not a protocol requirement.

### A request to Blizzard

Please restore the previous single-client behavior, or at least ship the China
Release variant for every supported platform and architecture:

- one official client that can select the region at login, instead of a
  separate executable per region;
- an official CN build for Windows on ARM (and, where supported, Linux/Wine);
- stop making the realm/auth variant depend on the executable's program name
  and a separate per-build key packaging.

This is not a request to remove anti-cheat or to weaken security. It is a
request to stop splitting one game build into incompatible distributions.
Windows on ARM, Linux, and users with a single install are paying for a
packaging decision that the protocol does not require.

The project is GPL-3.0 and intentionally open source. If this workaround causes
account or support issues, Blizzard/NetEase engineers can inspect the data-only
implementation here and provide an official fix; there is no hidden component.

## Quick start

1. Put `wowlaunch.exe` in your `_retail_` directory (or pass `--dir`).
2. Make sure `Wow.exe` (the global client) is there.
3. Optional: run `wowlaunch --fetch-token --region CN` once to store a website login
   token without the Battle.net app (see
   [`docs/WEB_TOKEN.md`](docs/WEB_TOKEN.md)). The tool defaults to US; pass
   `--region CN` for China. If you skip this, `wowlaunch` will use an existing
   Battle.net token or show the in-game login form.
4. Run:

   ```bat
   wowlaunch.exe --region CN --global-on-cn
   ```

   The launcher:
   - starts `Wow.exe` through a temporary hardlink named `WowCN.exe`;
   - moves a real `WowCN.exe` to `WowCN.exe.wowlaunch-real` for the run;
   - patches the product type in memory;
   - substitutes the CN world-auth build key on the client's auth thread;
   - waits for the client to exit, then restores the original `WowCN.exe`.

   On Windows on ARM with the native ARM64 client, use the ARM64 launcher and
   point it at `Wow-ARM64.exe`:

   ```bat
   wowlaunch_arm64.exe --region CN --global-on-cn ^
     --exe Wow-ARM64.exe --cn-exe Wow-ARM64.exe
   ```

5. Keep the launcher running until you reach the character screen / world. The
   launcher must be alive to patch the auth thread and to restore files on exit.

If the launcher is killed mid-run, the next `--global-on-cn` start detects the
`WowCN.exe.wowlaunch-link` marker and restores the original binary.

## Why Battle.net does not need to be running

The Battle.net desktop app is a launcher, updater, and credential handoff. It is
not a proxy for the game's network traffic. When it starts WoW it does two
relevant things:

1. writes the launch options to
   `HKCU\Software\Blizzard Entertainment\Battle.net\Launch Options\WoW`
   (`WEB_TOKEN`, `GAME_ACCOUNT`, `REGION`, `ACCOUNT_TS`, ...);
2. starts the game with the equivalent of
   `Wow.exe -launcherlogin -uid wow`.

`-launcherlogin` tells the client to use the stored token instead of showing the
login form. The client then opens its own TCP connections to the Battle.net
login/gateway and the world server. The desktop app is not in that path, so it
can be closed (or never started) once the token exists.

`wowlaunch` performs the same handoff itself:

- writes `SET portal "<region>"` to `WTF/Config.wtf` (last CVar wins);
- reads the same registry launch-options key;
- passes `-launcherlogin -uid <uid>` when `WEB_TOKEN` is present;
- otherwise starts the client without `-launcherlogin`, so the client's own
  login form appears;
- starts `Wow.exe` (or the temporary `WowCN.exe` alias) with
  `CreateProcessW`.

So there are three ways to use it:

- **Existing Battle.net session/token:** launch Battle.net once (or use the
  token it already left in the registry), close it, then run `wowlaunch`. The
  client authenticates with the stored token.
- **Website token (no Battle.net app):** run `wowlaunch --fetch-token --region CN` (the
  tool defaults to US). It opens the selected official login page
  (`externalChallenge=login&app=WoW`), waits for the `<REGION>-...` token on the
  clipboard, DPAPI-protects it exactly like Battle.net, writes
  `WEB_TOKEN`/`REGION`, verifies the value, and clears the clipboard. Full
  steps: [`docs/WEB_TOKEN.md`](docs/WEB_TOKEN.md). The manual
  [`tools/set_token.ps1`](tools/set_token.ps1) is still available.
- **In-game login:** run `wowlaunch --no-launcher-login` (or simply have no
  `WEB_TOKEN` in the registry) and type the account credentials into the
  client's own login form.

The desktop app is still the official installer/updater and one way to refresh
the token. It is not required to be running while you play.

`wowlaunch --check` reports whether it found a token (`token present` /
`token absent`) and which launch mode it will use.

## Other regions

`wowlaunch --region US|EU|KR|TW` starts the global `Wow.exe` directly and does
not patch anything.

## Usage

```text
wowlaunch --region NAME [options]

--region NAME        portal value: US (default), EU, KR, TW, CN
--product NAME       Battle.net launch-options key (default: WoW)
--uid NAME           -uid value (default: wow)
--exe NAME           global client binary (default: Wow.exe)
--cn-exe NAME        CN alias/name (default: WowCN.exe)
--global-on-cn       run the global client on CN
--build-key HEX      override the 16-byte CN build key (32 hex chars;
                     default: the x64 CN key)
--dir PATH           client directory (default: current directory)
--launcher-login     always pass -launcherlogin
--no-launcher-login  never pass -launcherlogin
--check              print the selected client/token state and exit
--no-wait            do not wait for the game to exit
                     (ignored for --global-on-cn)
--dry-run            print what would be done and exit
```

Battle.net launch-option order is preserved: `-launcherlogin` before `-uid`.

## Getting the binaries without Battle.net

`tools/ngdp.py` is a self-contained NGDP/TACT client (Python 3, no third-party
packages). It speaks to the same version service and CDN that the Battle.net app
uses. For `12.1.7.71319` every region resolves to the same build, and the install
manifest contains both executables:

| file | region tag | size |
| --- | --- | --- |
| `Wow.exe` (global x64) | `US` (also `EU/KR/TW`) | 80,754,896 |
| `Wow.exe` (CN x64) | `CN` | 104,280,784 |
| `Wow-ARM64.exe` | `CN` and `US` | 79,247,568 |

```sh
# global x64 client
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag US -o Wow.exe

# CN x64 client (byte-identical to the Battle.net-installed one)
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag CN -o WowCN.exe

# native Windows-on-ARM client
tools/ngdp.py download --name Wow-ARM64.exe --exact \
  --tag Windows --tag arm64 -o Wow-ARM64.exe
```

`tools/ngdp.py list --name Wow` prints every candidate and its tags. Every
download is checked against the content MD5 from the install manifest. Per-build
files (manifests, indexes, archives) are cached under
`~/.cache/wowlaunch-ngdp`. See [`docs/TOOLS.md`](docs/TOOLS.md).

## How it works

### The short version

The global and China clients are the same build. The CN server does not actually
require the China executable; it requires a CN **program name** (so Battle.net
issues the CN realm ticket and `JoinSecret`) and a CN **per-build world-auth
key** (so the world server accepts the auth proof). The launcher supplies both
without changing the client on disk:

1. it starts the official global `Wow.exe` through a temporary hardlink named
   `WowCN.exe`;
2. it writes the CN product-type 4CC into the client's initialized `.data`;
3. it replaces the 16-byte global build key on the auth thread's stack with the
   CN build key.

The client then computes the correct CN proof itself. Everything else — the
Battle.net login, the realm join, the session key, the encryption key, the
encrypted world stream — is the client's normal code path.

```text
wowlaunch                      Battle.net                 CN world server
    |                              |                             |
    | start Wow.exe as WowCN.exe   |                             |
    |----------------------------->|                             |
    |                              |                             |
    | bnet login + realm list      |                             |
    |<-----------------------------|                             |
    | realm join ticket (CN)       |                             |
    |<-----------------------------|                             |
    |                              |                             |
    | patch product type -> WoWC   |                             |
    | connect to world server ---------------------------------->|
    |                              |                             |
    |                              |  SMSG_AUTH_CHALLENGE (0x04)  |
    |<-----------------------------------------------------------|
    | auth thread decodes buildKey onto its stack                |
    | launcher swaps global key -> CN key                        |
    | CMSG_AUTH_SESSION with CN digest ------------------------->|
    |                              |     accepted; encrypted     |
    |<-----------------------------------------------------------|
```

### The longer walkthrough

#### 1. Start the global binary under the CN name

Battle.net chooses the realm/auth variant from the executable's program name.
With the **same** binary:

- named `Wow.exe`, Battle.net treats it as the global client;
- named `WowCN.exe`, Battle.net treats it as the CN client and issues a CN realm
  join ticket and CN `JoinSecret`.

The binary does not need to be the China distribution for this. The launcher
creates a hardlink named `WowCN.exe` to `Wow.exe` in the game directory and
starts that link. If a real `WowCN.exe` exists, it is moved to
`WowCN.exe.wowlaunch-real` for the run and restored when the client exits. A
marker file (`WowCN.exe.wowlaunch-link`) lets the next run recover if the
launcher is killed mid-session.

This step was the key discovery: patching only the `ClientInfo` `type` field to
`WoWC` is not enough, because the variant and the server-side session key are
chosen earlier, from the program name.

#### 2. Patch the product type

The client stores its 4CC product type in an initialized `.data` value. Global
builds write `WoW\0` (`0x00576F57`); China builds write `WoWC` (`0x576F5743`).
The launcher reads the target's PE section table and scans the writable
`.data` section for `WoW\0`, so it does not depend on a hard-coded RVA. On the
x64 build this finds exactly one value, at the previously known RVA.

| item | value |
| --- | --- |
| build | `12.1.7.71263` |
| x64 product-type RVA (reference) | `0x6D51DE8` |
| global value | `0x00576F57` (`"WoW\0"`) |
| CN value | `0x576F5743` (`"WoWC"`) |

The value is not a one-shot patch: the client can reset it during startup or
reconnects, so the launcher keeps enforcing it until the process exits. If the
client already reports `WoWC` (as some ARM64 builds do), the scan finds no
`WoW\0` and the launcher leaves the product type alone.

#### 3. Battle.net login and the realm join

The client connects to Battle.net normally and logs in with the launcher token
or the in-game form. Battle.net returns:

- the realm list for the account;
- a realm join ticket;
- the `JoinSecret` for that realm session.

Because the process is named `WowCN.exe`, this is the CN variant. Nothing in the
launcher touches this exchange; the client handles it as usual.

#### 4. The world connection and the auth challenge

The client connects to the CN world server (for example
`116.62.176.63:3724`). The server sends `SMSG_AUTH_CHALLENGE` (opcode `0x04`).
Its 65-byte payload contains:

```text
dosChallenge[32]     // ignored by the proof
serverChallenge[32]  // used by the proof
dosZeroBits = 1
```

The client also generates a 32-byte `localChallenge`.

#### 5. The build key lands on the auth thread's stack

The world-auth proof is:

```text
KeyData   = clientSecret[32] || JoinSecret[32]
digestKey = SHA512(KeyData || buildKey)
digest    = HMAC-SHA512(digestKey,
                        localChallenge || serverChallenge || AuthCheckSeed)[0:24]
```

`KeyData`, the challenges, and the seeds are all normal session values. The only
region-dependent input is the 16-byte `buildKey`:

```text
build   region  key
71263   CN      2bb9dfae49da4655087576b06f68eb91
71263   global  749ce9a4ec5a7f399b89fc03d53581ca
71319   CN      5fcc3bc1e9d94e70fd734df56b00f9ac
71319   global  284b2643046b063cc7aba91c33e902e7
```

The launcher's default keys are the `71319` ones; pass `--build-key` when
running an older build. The stack scan looks for the *global* key and replaces
it with the CN key, so both values must belong to the same build.

The key is not a plain constant in the image. The client decodes it at run time
and writes the 16 bytes into a stack slot of the world-auth thread just before
computing the proof. While the expensive proof is computed, the key remains in
that slot.

The launcher finds it like this:

- enumerate the client's threads (`NtGetNextThread`, or Toolhelp32);
- read each thread's TEB to get `StackBase` / `StackLimit`;
- read the top 16 KiB of each stack (the auth frame is near the current stack
  top);
- search for the 16-byte global key;
- overwrite every occurrence with the CN key (`NtWriteVirtualMemory`).

Timing matters, so the launcher runs a small refresh thread (to pick up threads
created later) and six scanner threads. The scan is cheap: only the top of each
stack is read, and the key sits about `0x15a0` bytes below the stack top. Once
the slot is changed, the client's own HMAC-SHA512 code produces the CN digest.

#### 6. Why only the digest needs the key

The other derived values do not depend on `buildKey`:

```text
sessionKey = SessionKeyGenerator_SHA512(
                 HMAC-SHA512(SHA512(KeyData),
                             serverChallenge || localChallenge || SessionKeySeed))[0:40]

encryptKey = HMAC-SHA512(sessionKey,
                         localChallenge || serverChallenge || EncryptionKeySeed)[0:32]
```

So the client's session key and encrypted world stream stay valid. Only the
24-byte digest changes, and that is exactly what the server validates against
the CN build key.

#### 7. The server accepts the session

The client sends `CMSG_AUTH_SESSION` with the CN digest. The CN server validates
it, accepts the session, and switches to the normal encrypted world stream. The
character list and the world then load as usual. The launcher does not touch any
of that traffic.

#### 8. Cleanup

When the client exits, the launcher stops the scanner, removes the temporary
`WowCN.exe` link, deletes the marker, and moves the real `WowCN.exe` back. If the
launcher itself is killed, the marker makes the next `--global-on-cn` run restore
the files before starting.

The full protocol, offsets, constants, and the capture/verification tools are in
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
launcher avoids all of them. It is a data-only modification. The build keys and
the 16 KiB stack window are specific to the build (`12.1.7.71263` and
`12.1.7.71319` are both known); a different build needs new keys (and may move
the stack slot). The product type is found by scanning `.data`, so it no longer
needs a hard-coded RVA.

## Windows on ARM

The launcher builds and runs natively on ARM64 and supports the native
`Wow-ARM64.exe` client. The ARM64 client already reports the `WoWC` product type
in some builds. If it reports `WoW`, the launcher locates the product-type 4CC
by reading the target's PE sections and scanning `.data`, so no ARM64 RVA is
required.

The world-auth key is per platform/arch/type. Blizzard has not published a
Windows ARM64 CN key, so the launcher reuses the x64 CN key by default. This is
the same data-only key substitution used on x64. If a build needs a different
key, pass `--build-key` with 32 hex characters.

For macOS, the China Release arm64 client has its own build key. Public
TrinityCore `build_auth_key` data for build 70961 shows different keys for
`Mac A64 WoWC`, `Mac x64 WoWC`, and `Win x64 WoWC`, so the macOS ARM64 key is
not assumed to be the x64 key. `--build-key` can be used once the macOS key is
known.

## Build

Requirements: clang with the Windows MSVC sysroot, fast_io headers.

x86_64:

```sh
clang++ -fherbceptions -lherbceptions -fno-exceptions -fno-rtti \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident -flto=thin \
  --config="$HOME/cfgs/x86_64-windows-msvc.cfg" \
  -I"$HOME/libraries/fast_io/include" src/main.cc -o wowlaunch.exe \
  -lcrypt32 -lshell32 -ladvapi32
```

ARM64:

```sh
clang++ -fherbceptions -lherbceptions -fno-exceptions -fno-rtti \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident -flto=thin \
  --config="$HOME/cfgs/aarch64-windows-msvc.cfg" \
  -I"$HOME/libraries/fast_io/include" src/main.cc -o wowlaunch_arm64.exe \
  -lcrypt32 -lshell32 -ladvapi32
```

Or use `./build.sh` (see the script for the environment variables).

## Repository layout

```text
src/main.cc          launcher and --fetch-token helper
docs/PROTOCOL.md     world-auth protocol, keys, offsets, mechanism
docs/WEB_TOKEN.md    get a token from the official web login, without the app
docs/REPORTING.md    what to send Blizzard if an account is actioned
docs/TOOLS.md        diagnostic tools and how they were used
tools/               Wine-side probes, token helper, reference implementations
```

Build outputs: `wowlaunch.exe` and `wowlaunch_arm64.exe`.

## Diagnostics

The `tools/` directory contains the reverse-engineering and verification tools
used to derive the protocol. They are not needed to run the launcher. See
[`docs/TOOLS.md`](docs/TOOLS.md) and [`docs/PROTOCOL.md`](docs/PROTOCOL.md).

## License

GPL-3.0. See [`LICENSE`](LICENSE).

## Disclaimer

Not affiliated with or endorsed by Blizzard Entertainment. World of Warcraft
and Battle.net are trademarks of Blizzard Entertainment. Use at your own risk.
