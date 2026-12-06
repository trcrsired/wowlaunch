# Diagnostic tools

These tools were used to reverse-engineer and verify the CN world-auth flow.
They are **not** required to run `wowlaunch`. They are kept so the result can be
reproduced and audited.

Most of them are Linux/Wine tools (`LD_PRELOAD` shims) built with `gcc`; the
reference implementations are plain C.

## Build

```sh
gcc -shared -fPIC -O2 -pthread -o tools/authdump.so tools/authdump.c -ldl
gcc -shared -fPIC -O2 -pthread -o tools/gtls_pid.so tools/gtls_pid.c -ldl -lgnutls
gcc -O3 -o tools/proofcalc tools/proofcalc.c -lcrypto
gcc -O3 -pthread -o tools/keyfind tools/keyfind.c -lcrypto
gcc -O3 -pthread -o tools/keyfind_dump tools/keyfind_dump.c -lcrypto
```

`gnutls` may not be needed on systems where `gtls_pid.c` is built against a
different TLS stack; check the source.

## `authdump.c`

`LD_PRELOAD` shim for the Wine process. It observes `send`/`recv` on the world
socket and records the auth packet, the server challenge, and the auth response.

Useful environment variables:

| variable | meaning |
| --- | --- |
| `AUTHD_OUT` | output directory |
| `AUTHD_MEM=1` | dump writable memory at the auth |
| `AUTHD_RECVLOG=1` | log/record received frames |
| `AUTHD_REWRITE_DIGEST=1` | rewrite the 24-byte wire digest with the CN key |
| `AUTHD_REWRITE_GLOBAL=1` | use the global key for the rewrite (control) |
| `AUTHD_STACKKEY=1` | scan thread stacks for the global key and replace it with the CN key (the mechanism the launcher uses) |
| `AUTHD_SIG=1` | sample the crypto routine with `SIGPROF` and dump its stack |
| `AUTHD_CHAL`, `AUTHD_CHAL2`, `AUTHD_CHALOFF`, `AUTHD_CHALTAIL`, `AUTHD_SEED16`, `AUTHD_CHALN` | chosen-challenge oracle |
| `AUTHD_ZERODIGEST=1` | zero the digest (control: server rejects) |
| `AUTHD_DOSVAL=N` | override the `dosResponse` field |

The first proof used `AUTHD_REWRITE_DIGEST=1` to rewrite the digest in `send`.
`AUTHD_STACKKEY=1` is the cleaner in-process version of the stack-slot
substitution.

## `ngdp.py`

A self-contained NGDP/TACT client. It asks Blizzard's version service for a
build, reads the build/CDN configs, decodes the install and encoding manifests,
and downloads files from the CDN. It needs no Battle.net account or install and
only uses the Python standard library.

```sh
# current builds per region
tools/ngdp.py versions

# install-manifest entries whose name contains "Wow", with their tags
tools/ngdp.py list --name Wow

# pick one variant by tag and download it (MD5-verified)
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag US -o Wow.exe
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag CN -o WowCN.exe

# everything the install manifest lists for a tag set
tools/ngdp.py download-all --tag Windows --tag x86_64 -o ./Warcraft
```

For `12.1.7.71319` the `us/eu/cn/kr/tw/sg` rows all point at the same build
config, and the install manifest carries separate `Wow.exe` entries tagged `CN`
and `US`. `--build-config HEX` pins a build, `--cdn HOST` adds a CDN, and
`--cache DIR` moves the cache. Files that are not stored loose are located in the
per-archive `.index` files (scanned in parallel and cached); this is the path
used by `download-all`.

## `gtls_pid.c`

Per-PID GnuTLS plaintext capture. Set `GTLS_DIR=dir`; the shim writes
`dir/gtls.<pid>.bin`. Used to capture Battle.net OAuth/gateway/realm messages and
the `ClientInfo` JSON for the global client running as `WowCN.exe`.

## `proofcalc.c`

Reference implementation of the world-auth digest, session key, and encryption
key:

```sh
tools/proofcalc <KeyData-hex> <buildKey-hex> <localChallenge-hex> <serverChallenge-hex>
```

For CN build `12.1.7.71263`, `buildKey` is
`2bb9dfae49da4655087576b06f68eb91`. The tool prints the 24-byte digest, the
40-byte session key, and the 32-byte encryption key.

## `keyfind.c` / `keyfind_dump.c`

Scan an image or an `authdump` for a 16-byte build key. The known keys are:

```text
build   region  key
71263   CN      2bb9dfae49da4655087576b06f68eb91
71263   global  749ce9a4ec5a7f399b89fc03d53581ca
71319   CN      5fcc3bc1e9d94e70fd734df56b00f9ac
71319   global  not recovered yet
```

`keyfind_dump` additionally checks the HMAC message length (96 bytes) and can
validate a digest from a capture.

## Other tools

- `authscan.c`, `authscan_kdf.c`, `keyscan.c`, `b2scan.c`, `ecdhscan.c` —
  earlier scanners for the auth/key material.
- `hooklib.c` — generic inline-hook/`LD_PRELOAD` helper used by some probes.
- `imgdump.c` — dump the decrypted image mapping.
- `rnglog.c` — log RNG calls.
- `worldprobe.c` — probe the world socket.
- `analyze_auth.py`, `unpack_analyze.py` — analysis helpers.
- `run_authdump.sh` — convenience wrapper.
- `parallel_scan.sh` — parallel key scan.

## Reproduction outline

1. Capture a CN session with `authdump.so` + `gtls_pid.so`.
2. Extract `KeyData`, `localChallenge`, `serverChallenge`, and the digest.
3. Run `proofcalc` with the CN key and compare.
4. Run the global binary as `WowCN.exe` with `AUTHD_STACKKEY=1` and confirm the
   server sends `SMSG_AUTH_CHALLENGE` (opcode `0x04`) instead of
   `0x47 / 0x800000E2`.
5. Run the launcher and confirm the same result from the parent process.
