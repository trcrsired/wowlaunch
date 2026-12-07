# Diagnostic tools

These tools were used to reverse-engineer and verify the CN world-auth flow.
They are **not** required to run `wowlaunch`. They are kept so the result can be
reproduced and audited.

Most of them are Linux/Wine tools (`LD_PRELOAD` shims) built with `gcc`; the
reference implementations are plain C.

The per-build key recovery procedure is in [`KEY_RECOVERY.md`](KEY_RECOVERY.md).
The two wrappers are `tools/capture_key.sh` (capture) and
`tools/recover_key.sh` (offline search).

## Build

```sh
gcc -shared -fPIC -O2 -pthread -o tools/authdump.so tools/authdump.c -ldl -lcrypto
gcc -shared -fPIC -O2 -pthread -o tools/gtls_pid.so tools/gtls_pid.c -ldl -lgnutls
gcc -O3 -o tools/proofcalc tools/proofcalc.c -lcrypto
gcc -O3 -pthread -o tools/keyfind tools/keyfind.c -lcrypto
gcc -O3 -pthread -o tools/keyfind_dump tools/keyfind_dump.c -lcrypto
```

`tools/build_tools.sh` does the same thing.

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
| `AUTHD_SIGALL=1` | sample all threads and keep every sample (bounded by `AUTHD_SIGBUDGET`) |
| `AUTHD_SIGFAST=0` | write a full `sigstack_<n>.bin` per sample (64-byte header, page, register buffers, XMM) instead of the one-page `sigstream.bin` |
| `AUTHD_SIG_RANGES` | RIP ranges for the sampler; use `0x0-0xffffffffffffffff` for key capture |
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

## `capture_key.sh` and `recover_key.sh`

One-command key recovery (see [`KEY_RECOVERY.md`](KEY_RECOVERY.md) for the full
runbook):

```sh
# capture the reference client, then search its stacks
tools/capture_key.sh --version 71319 \
  --gamedir "/path/to/_retail_" --exe Wow.exe --variant cn \
  -- -launcherlogin -uid wow

# or search an existing capture
tools/recover_key.sh --config tools/authdump-71319.cfg \
  --field cn_key /tmp/authdump-71319-cn
```

`capture_key.sh` sets `AUTHD_SIGALL=1` with an all-range RIP filter, enables the
read-only connection-object scan (`AUTHD_REWRITE_DIGEST=1`
`AUTHD_KEEP_DIGEST=1`) so `conn_*.bin` exists for verification, and clears
`AUTHD_STACKKEY`/`AUTHD_PATCHSTACK` so a previous substitution cannot
contaminate the capture. Pass `--full` for per-sample `sigstack_*.bin` files
instead of the faster `sigstream.bin`, and `--burst N` to make the client
compute up to 256 proofs per read. `recover_key.sh` tries every candidate image,
uses byte granularity by default, and refuses to record a key that is just the
configured `cn_key` from an injected capture.

## `keyfind.c` / `keyfind_dump.c`

Scan an image or an `authdump` for a 16-byte build key. A key can start at any
offset, so the default is byte granularity (`step=1`). The tool aligns its
per-thread chunks; older versions scanned `chunk_start + k*step` and could
report "not found" for a key that was present when `step` was greater than 1.

The key registry is [`build-keys.tsv`](build-keys.tsv):

```text
build   variant  key
71263   CN       2bb9dfae49da4655087576b06f68eb91
71263   global   749ce9a4ec5a7f399b89fc03d53581ca
71319   CN       5fcc3bc1e9d94e70fd734df56b00f9ac
71319   global   284b2643046b063cc7aba91c33e902e7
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

## `bridge/`

Two-machine harness: the Linux x86_64 box is the leader and drives an OpenCode
follower session on the Windows-on-ARM box, where the native ARM64 client and
toolchain live. The Windows side owns the OpenCode credentials; the Linux side
only gets a bridge key and an SSH tunnel.

```sh
python tools\bridge\install_linux.py   # Windows: start server, push client + skill
wowbridge health                        # Linux: check the link
wowbridge run "..."                     # Linux: delegate a task, wait for the reply
```

See [`../tools/bridge/README.md`](../tools/bridge/README.md) for the protocol,
security model, and flags.

## Reproduction outline

1. Capture a CN session with `authdump.so` + `gtls_pid.so`.
2. Extract `KeyData`, `localChallenge`, `serverChallenge`, and the digest.
3. Run `proofcalc` with the CN key and compare.
4. Run the global binary as `WowCN.exe` with `AUTHD_STACKKEY=1` and confirm the
   server sends `SMSG_AUTH_CHALLENGE` (opcode `0x04`) instead of
   `0x47 / 0x800000E2`.
5. Run the launcher and confirm the same result from the parent process.
