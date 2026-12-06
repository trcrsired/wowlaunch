# Protocol and mechanism

This document is the technical record behind `wowlaunch`. It covers retail
build `12.1.7.71263` (x64). Everything here was derived from the official
client and captured traffic.

For recovering the per-build key itself, the constant AuthCheckSeed, and the
one-command capture/search tools, see [`KEY_RECOVERY.md`](KEY_RECOVERY.md) and
[`build-keys.tsv`](build-keys.tsv).

## Summary

The CN world server accepts the global client when:

1. the client process is named `WowCN.exe` (Battle.net then issues a CN realm
   join ticket / CN `JoinSecret`);
2. the client's product-type 4CC is `WoWC`;
3. the world-auth digest is computed with the CN per-build key
   `2bb9dfae49da4655087576b06f68eb91`.

The launcher achieves (1) with a temporary hardlink, (2) with a data write to an
initialized `.data` value, and (3) by replacing the 16-byte global build key on
the auth thread's stack with the CN key. No code is patched.

## Observed client differences

The global and CN clients are the same build (both report `12.1.7.71263`), but
they are different distributions:

- global `Wow.exe` imports only `Wow_loader.dll` (the shared engine);
- CN `Wow.exe` imports only `USER32.dll` and is packed/monolithic. It carries
  `NetEaseAntiCheatInterface`, `wowAccountID`, and `realmCfgID`; the global
  binary does not.

Historically one client was used across regions. The separate CN distribution
appeared with the CN relaunch; see the README for the platform problems this
split creates.

`wow_loader.dll` and `libxell.dll` are byte-identical between the installs, so
the region differences are confined to `Wow.exe`.

A same-session probe (`tools/authdump.so` + `tools/gtls_pid.so`) captured
Battle.net and the world handshake for both clients. Apart from per-session
values, the two are identical:

| field | CN | global |
| --- | --- | --- |
| ClientInfo type | `WoWC` | `WoWC` |
| platform / buildVariant / versionDataBuild | same | same |
| gameAccountID / gameAccountRegion | 113968620 / 5 | 113968620 / 5 |
| BnetSessionKey | 64 B | 64 B |
| JoinSecret | 32 B | 32 B |
| RealmJoinTicket | 854 B | 848 B |
| world auth | u64=0, 32-byte localChallenge + 24-byte digest, ticket 854 | u64=2, same shape, ticket 848 |
| world reply | accepted | `0x800000E2` without key substitution |

Both clients are routed to the same CN world servers
(`116.62.176.63:3724`, `121.40.24.105:3724`).

## Program name and the realm join

Battle.net keys the realm/world-auth variant to the executable's program name.
The same global binary copied to `WowCN.exe` gets a CN realm join ticket and a
CN `JoinSecret`; renamed back to `Wow.exe` it does not. The program name appears
in telemetry (`User-Agent: wowcn/...` vs `wow/...`), and Battle.net's variant
selection follows it. The launcher does not need to patch any name string: it
starts the global binary through a hardlink named `WowCN.exe`.

This was the missing piece: patching only the `ClientInfo` `type` to `WoWC` is
not enough, because the server-side variant/session key is chosen earlier.

## Challenge layout

The 65-byte `SMSG_AUTH_CHALLENGE` payload is

```text
u8 dosChallenge[32]
u8 challenge[32]       // serverChallenge used by the proof
u8 dosZeroBits = 1
```

An earlier reading of `seed[16] || P-384 x[48] || 1` came from a chosen
challenge whose first 16 bytes happened to be the P-384 generator. It is not the
real layout.

The client accepts arbitrary challenge bytes as long as byte 64 is `1`, and it
processes any number of challenge frames queued in one read, emitting one auth
packet per frame. `tools/authdump.c` uses this as a chosen-challenge oracle.

## Auth packet

`CMSG_AUTH_SESSION` payload:

```text
u64  dosResponse
u32  region, u32 battlegroup, u32 realm
u8   localChallenge[32]
u8   digest[24]
u8   useIPv6  (bit)
u32  ticketLen
u8   ticket[ticketLen]
```

The serializer is at RVA `0x729ff0` (writes `0x00460001`); the builder is at
RVA `0x216777c`. The connection state lives in a per-connection object:

```text
+0x008   KeyData[64]          clientSecret || JoinSecret
+0x231   localChallenge[32]
+0x251   serverChallenge[32]
+0x048   sessionKey[40]
+0x271   encryptionKey[32]
stride   0x148
```

## Cryptography

The crypto is **SHA-512 / HMAC-SHA512**, not BLAKE2b:

- `0x54dfbe0` is the SHA-512 IV;
- `0x3a67660` is the HMAC keyed init;
- `0x3a681a0` / `0x3a681c0` are update/final;
- `0x36` / `0x5c` are the HMAC pads.

Let

```text
KeyData          = clientSecret[32] || JoinSecret[32]
buildKey         = 16-byte per-build/variant key
localChallenge   = 32 bytes sent in the packet
serverChallenge  = challenge payload bytes 32..64
```

Then:

```text
digestKey  = SHA512(KeyData || buildKey)
digest     = HMAC-SHA512(digestKey,
                         localChallenge || serverChallenge || AuthCheckSeed)[0:24]

sessionKey = SessionKeyGenerator_SHA512(
                 HMAC-SHA512(SHA512(KeyData),
                             serverChallenge || localChallenge || SessionKeySeed))[0:40]

encryptKey = HMAC-SHA512(sessionKey,
                         localChallenge || serverChallenge || EncryptionKeySeed)[0:32]
```

`SessionKeyGenerator_SHA512` is the TrinityCore generator:

```text
o1 = SHA512(in[0:32])
o2 = SHA512(in[32:64])
o0 = SHA512(o1 || 0[64] || o2)
output = o0 || SHA512(o1 || o0 || o2) || ...   (first 40 bytes)
```

Constants (client image at `0x44b0390`):

```text
AuthCheckSeed      = de3a2a8e6b895266889d7e7a771d5d1f4ed90c239bcd0edcd2e8043a6864c7b0
SessionKeySeed     = e81e8b5927621eaa861518eac0bf668c6dbf8393bcaa80525b1edc23a012b750
EncryptionKeySeed  = 71c9ed5aa70e4dff4c36a65a3e468a4a5da148c830474adef60d6cbe6fe45573
```

`tools/proofcalc.c` reproduces all three outputs from a capture.

## Build keys

The 16-byte `buildKey` is per build + platform/arch/type:

```text
CN  (WoWC, 12.1.7.71263)   2bb9dfae49da4655087576b06f68eb91
global (WoW, 12.1.7.71263) 749ce9a4ec5a7f399b89fc03d53581ca
CN  (WoWC, 12.1.7.71319)   5fcc3bc1e9d94e70fd734df56b00f9ac
global (WoW, 12.1.7.71319) 284b2643046b063cc7aba91c33e902e7
```

See [`build-keys.tsv`](build-keys.tsv) and [`KEY_RECOVERY.md`](KEY_RECOVERY.md)
for how each value was recovered.

The key is not present in the image's static data. It is decoded from an
obfuscated source into the handler context at run time. In the auth path the
client writes the 16 bytes into a stack slot and keeps them there while the
expensive proof is computed.

### Stack-slot substitution

`src/main.cc` does the following:

1. after `CreateProcessW`, resolve `NtGetNextThread` and the Toolhelp functions;
2. every ~50 ms, refresh the list of thread stacks (TEB `StackBase` / `StackLimit`
   read through `NtReadVirtualMemory`);
3. in six worker threads, read the top 16 KiB of every stack;
4. for every occurrence of the 16-byte global key, write the CN key with
   `NtWriteVirtualMemory`.

The client then produces the CN digest itself. The session and encryption keys do
not depend on `buildKey`, so they remain valid.

Measured on the live client, the key sits about `0x15a0` below the stack top, so
the 16 KiB window is sufficient. A different build may move it.

## Why the digest rewrite was not used

An alternative is to intercept `send` and rewrite the 24-byte wire digest. That
was the first proof (`tools/authdump.c` with `AUTHD_REWRITE_DIGEST=1`), but it
requires a send hook. The stack-slot substitution is cleaner: it needs no code
hook and the client's own crypto produces the correct proof.

The in-process version of the same idea is `AUTHD_STACKKEY=1` in
`tools/authdump.c`.

## Product type

The client decides its 4CC in an initialized `.data` value:

| item | value |
| --- | --- |
| build | 12.1.7.71263 |
| RVA | `0x6D51DE8` |
| global | `0x00576F57` (`"WoW\0"`) |
| CN | `0x576F5743` (`"WoWC"`) |

`src/main.cc` finds the image base via `NtQueryInformationProcess` (PEB) and
writes the CN value with `NtWriteVirtualMemory`, enforcing it until the client
exits.

## Protector

The protector blocks code patching, `int3`, and hardware breakpoints:

- an `int3` at a function entry makes the anti-tamper runtime abort with
  `ACCESS_VIOLATION` / `SECURITY-CODE<100>`;
- `perf_event_open` data/execute breakpoints return `ENOSPC` inside the game
  because the protector occupies the debug registers;
- the image `.text` is decrypted lazily, so the live mapping alternates between
  ciphertext and plaintext.

The launcher only touches data. It does not patch code, set breakpoints, disable
Warden, or fake any anti-cheat check. The game's checks run normally.

## ARM64 / Windows on ARM

The launcher supports the native Windows ARM64 client. It does not use an ARM64
product-type RVA: it reads the target's PE section table and scans the writable
`.data` section for the `WoW\0` 4CC, then patches every candidate to `WoWC`.
The same scan finds the known address on x64, so one code path covers both.

The build key is per platform/arch/type. There is no published Windows ARM64 CN
key, so the launcher uses the x64 CN key as a fallback (`--build-key` can
override it). A machine that already has an ARM64 CN client still needs the key
substitution; the product type may already be `WoWC`.

The macOS China Release arm64 client has its own key. Public TrinityCore
`build_auth_key` data for build 70961 lists different keys for `Mac A64 WoWC`,
`Mac x64 WoWC`, and `Win x64 WoWC`, so the macOS ARM64 key is not assumed to be
the x64 key. Extract the macOS key from the client (or supply it with
`--build-key`) if that platform is targeted.

## Reproducing the result

1. Build `tools/authdump.so` and `tools/gtls_pid.so`.
2. Run the CN client once with both preloaded to capture the plaintext
   Battle.net flow and the world auth packet.
3. Extract `KeyData = clientSecret || JoinSecret`, `localChallenge`,
   `serverChallenge`, and the 24-byte digest.
4. Verify with `tools/proofcalc`:

   ```sh
   tools/proofcalc <KeyData-hex> \
     2bb9dfae49da4655087576b06f68eb91 \
     <local-hex> <server-hex>
   ```

5. Run the global binary as `WowCN.exe` with `AUTHD_STACKKEY=1` (in-process) or
   the launcher (parent-process) and confirm the world challenge
   (`SMSG_AUTH_CHALLENGE`, opcode `0x04`) instead of `0x47 / 0x800000E2`.

The verified live result: the global client reaches the world and loads the
character on a CN realm.
