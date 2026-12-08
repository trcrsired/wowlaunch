# Build-key recovery runbook

This is the reproducible procedure for the per-build world-auth key. It exists
so a minor build update does **not** restart the reverse engineering from
scratch.

The procedure below is proven: it is exactly how the `12.1.7.71319` CN key
(`5fcc3bc1e9d94e70fd734df56b00f9ac`) was recovered, and it is re-verified by
`tools/recover_key.sh` against the saved capture in `auth71319sig5`.

Known values live in [`build-keys.tsv`](build-keys.tsv). The launcher defaults
are in `src/main.cc`; per-build capture values are in
`tools/authdump-<build>.cfg`.

## TL;DR

```sh
# 1. build the probe and helpers
tools/build_tools.sh

# 2. capture the reference (CN) client under SIGALL sampling
tools/capture_key.sh --version 71319 \
  --gamedir "/path/to/_retail_" --exe Wow.exe --variant cn \
  -- -launcherlogin -uid wow

# 3. capture_key.sh runs recover_key.sh automatically. To persist:
tools/recover_key.sh --config tools/authdump-71319.cfg \
  --field cn_key --update-config /tmp/authdump-71319-cn

# 4. global variant (see "Global key" below)
tools/capture_key.sh --version 71319 \
  --gamedir "/path/to/_retail_" --exe WowCN.exe --variant global \
  -- -launcherlogin -uid wow
```

## What never changes

These were identical on `12.1.7.71263` and `12.1.7.71319` and are the reason a
new build needs only a new key, not a new investigation.

### Formula

```text
KeyData  = clientSecret[32] || JoinSecret[32]           (64 bytes)
buildKey = per-build / per-variant 16-byte key
digestKey = SHA512(KeyData || buildKey)
digest    = HMAC-SHA512(digestKey,
                        localChallenge || serverChallenge || AuthCheckSeed)[0:24]
```

`KeyData` comes from the session ticket, not from the executable. Build keys are
16 bytes and are selected by build + region variant + platform + arch + type.

### AuthCheckSeed

```text
de3a2a8e6b895266889d7e7a771d5d1f4ed90c239bcd0edcd2e8043a6864c7b0
```

This is a client constant, not a per-build value. It reproduced the CN digest
on both 71263 and 71319. Do not spend time re-deriving it; if a captured CN
digest matches this seed and the CN key, both are correct.

### Wire and memory layout

`CMSG_AUTH_SESSION` (offsets are from the start of the packet as passed to
`send`):

```text
+0x00  header
+0x28  localChallenge[32]
+0x48  digest[24]          <-- the bytes recover_key.sh compares
```

Connection object (stride `0x148`):

```text
+0x008  KeyData[64] = clientSecret || JoinSecret
+0x231  localChallenge[32]
+0x251  serverChallenge[32]
+0x048  sessionKey[40]
+0x271  encryptionKey[32]
```

`authdump` writes exactly these values to `conn_keydata.bin`, `conn_lc.bin`, and
`conn_sc.bin`, so the offline search uses the same bytes the client used.

### Where the key appears

During the proof the 16-byte key is a local on the stack of the thread that
computes the proof. In the 71319 CN capture it is at **stack offset `0x630`
from the sampled `rsp` page**:

- full `sigstack_<n>.bin` (64-byte header): file offset `0x670`;
- fast `sigstream.bin` record (`rip` + `rsp` + page): offset `0x640`.

It is not present in a stack dump taken at `send` time: by then the proof is
finished. It must be captured *during* the proof, which is what SIGALL sampling
does. The fast stream is the default because it can take enough samples to hit
the short window; `--full` switches to the larger per-sample dumps.

A fresh 71319 CN re-capture with the defaults (fast stream, all threads,
`AUTHD_SIGSTOP=0`) produced 24,224 samples across 88 stack regions; the key was
present and `recover_key.sh` found it at `sigstream.bin` offset `0x3574db0`.
Pinning signals to the challenge/send thread (`--target`) produced 7,502 samples
and **no** key, so the proof is not reliably on that thread; leave the all-thread
default alone.

The launcher does not rely on the page at `rsp` at all: it reads the **top
16 KiB of every thread stack**, and the key sits about `0x15a0` bytes below the
stack top. The `rsp` page is a shortcut that happens to work when the auth frame
is shallow (the CN client). When the call stack is deep (the global client
through `Wow_loader.dll`/Wine), the key is not in that page. All-thread sampling
plus a **refreshed thread list** is the reliable part; see pitfall 13.

Measured on the `global71319refresh` capture: the key was at `rsp + 0x478`, and
`0x1a50` below the end of its `rw-p` stack mapping — squarely in the top 16 KiB
that the launcher scans. The sampler only found it after the proof thread
appeared in the refreshed `/proc/self/task` list.

## What changes per build

| item | how to get it |
| --- | --- |
| build number | `tools/ngdp.py versions` |
| CN/global binaries | `tools/ngdp.py download` with install-manifest tags (`CN`, `US`) |
| CN key | capture the **CN** client (below) |
| global key | capture the **global** client (below) |
| capture code ranges | only needed for the optional RIP filter; key capture uses all ranges |

Nothing else has needed to change so far. The proof is still SHA-512/HMAC-SHA512
with the same packet and connection-object layout.

## Step-by-step: CN key (proven)

### 1. Fetch the build

```sh
tools/ngdp.py versions
tools/ngdp.py list --name Wow
```

For 71319 all regions resolve to the same build and the install manifest carries
two `Wow.exe` entries: tag `CN` (the CN client) and tag `US` (the global
client). Download the variant you need:

```sh
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag CN -o WowCN.exe
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag US -o Wow-global.exe
```

On a working install, `_retail_/Wow.exe` is the CN client and the global copy is
whatever name you gave it. The CN client is monolithic (~104 MB for 71319); the
global client imports only `Wow_loader.dll` and is smaller (~81 MB).

### 2. Create the config

`tools/capture_key.sh` creates `tools/authdump-<build>.cfg` if it is missing.
The only values that matter for capture are:

```ini
build=71319
global_key=          # fill after recovery
cn_key=              # fill after recovery
auth_check_seed=de3a2a8e6b895266889d7e7a771d5d1f4ed90c239bcd0edcd2e8043a6864c7b0
sig_ranges=0x0-0xffffffffffffffff
```

Keys may be wrong or empty; they are not used to capture. They are used to warn
about injected captures and to update the file.

### 3. Capture the CN client

```sh
export DISPLAY=:0 XAUTHORITY=/path/to/Xauthority   # if not already set
tools/capture_key.sh --version 71319 \
  --gamedir "/run/media/.../World of Warcraft/_retail_" \
  --exe Wow.exe --variant cn --timeout 90 \
  -- -launcherlogin -uid wow
```

What it sets:

```text
AUTHD_SIG=1
AUTHD_SIGALL=1
AUTHD_SIGFAST=1                  # fast one-page sigstream; --full sets 0
AUTHD_SIG_TARGET=1               # signals go to the challenge/send thread
AUTHD_SIGSTOP=0                  # keep sampling after the first send
AUTHD_SIGBUDGET=100000
AUTHD_SIG_RANGES=0x0-0xffffffffffffffff
AUTHD_REWRITE_DIGEST=1           # read-only scan, saves conn_*.bin
AUTHD_KEEP_DIGEST=1              # do not modify the packet
AUTHD_JSONSCAN=1
AUTHD_CONFIG=tools/authdump-<build>.cfg
```

and it explicitly clears `AUTHD_STACKKEY`, `AUTHD_PATCHSTACK`,
`AUTHD_PATCHKEY`, and `AUTHD_REWRITE_GLOBAL` so a previous experiment cannot
contaminate the capture.

A successful run writes:

```text
auth.bin            the outgoing packet (original)
conn_keydata.bin    KeyData[64]
conn_lc.bin         localChallenge[32]
conn_sc.bin         serverChallenge[32]
sigstream.bin       rip + rsp + one stack page per sample
```

or `sigstack_0.bin ...` with `--full`.

The reference client computes its proof quickly but does not mask the sampling
signal, so the proof window is reachable. If the default capture misses, add
`--burst 128`: the probe appends challenge frames inside one `recv()`, so the
client computes 128 proofs back to back and the sampler has 128 chances to land
in the window instead of one.

### 4. Recover and verify

`capture_key.sh` calls this automatically; run it by hand to persist:

```sh
tools/recover_key.sh --config tools/authdump-71319.cfg \
  --field cn_key --update-config /tmp/authdump-71319-cn
```

Expected output (from the saved 71319 CN capture):

```text
recover: trying .../recover-sigstacks.img (10016032 bytes), step=1
HIT off=0x741980 rev=0 key=5fcc3bc1e9d94e70fd734df56b00f9ac
found
recover: build key = 5fcc3bc1e9d94e70fd734df56b00f9ac
```

The `HIT` means the key reproduced the digest in that capture's `auth.bin` for
that capture's `KeyData`, challenges, and seed. That is the verification; no
server round trip is needed.

### 5. Use it

Update the launcher default in `src/main.cc` and record the value in
`docs/build-keys.tsv`. `--build-key` still overrides at runtime.

## Global key

The global client is the one the launcher actually runs on CN, so its key is
needed for the launcher's stack substitution (it replaces the global key with
the CN key before the proof). The 71319 global key is
`284b2643046b063cc7aba91c33e902e7`.

Capture it the same way, under the CN program name so it gets a CN realm ticket:

```sh
tools/capture_key.sh --version 71319 \
  --gamedir "/run/media/.../World of Warcraft/_retail_" \
  --exe WowCN.exe --variant global --timeout 90 \
  -- -launcherlogin -uid wow
```

The first attempts failed, and the reason is the single most useful lesson in
this document: `authdump`'s signal sender collected `/proc/self/task` **once**,
at the challenge. The global client creates the proof thread after that, so the
sampler never signalled it. The CN client computes on an existing thread, which
is why the CN key was found immediately. `authdump` now refreshes the thread
list every 1024 signals; with that fix the ordinary fast capture
(`sigstream.bin`) returned the key, so `--full` is not required.

There was a second red herring. On the CN client the proof buffer is visible as
`KeyData || key` adjacent (263 of 271 `KeyData` copies). On the global capture
that adjacency was absent, which suggested a heap buffer. It was not: the proof
thread was simply never sampled. The launcher itself has always refreshed its
thread list (see README); it reads the top 16 KiB of every thread stack, and the
key sits about `0x15a0` bytes below the stack top. A sampler that only dumps the
page at `rsp` can miss it when the call stack is deep.

The recovered key reproduces the packet digest in all seven independent global
captures on this machine, so it is not a one-session fluke:

```text
global71319refresh  global71319runbook  global71319mem
global71319rewrite  global71319full2    global71319cap6  global71319cap7
```

End-to-end check: with `284b…` in `src/main.cc`, the rebuilt launcher started the
global client and `authdump` (preloaded into that client) examined the captured
`CMSG_AUTH_SESSION`. Its `rewrite:` diagnostic computes the digest with both
keys and reported `global_match=0 cn_match=1`: the packet the client actually
sent carries the **CN** digest. That is the launcher's stack scanner finding the
`284b…` slot and replacing it with `5fcc…` before the proof — the same
substitution that was verified in-world for 71263. Note that the `rewrite:` line
comes from `authdump`, not from `wowlaunch`; the launcher itself only reports
the number of patched slots.

On 12.1.7.71319 the launcher then reached the CN character list. The running
process was the 80,754,896-byte global `WowCN.exe` (not the 104,280,784-byte
CN client), the list showed CN realms, and the **Enter World** button was
active. The post-auth receive sequence matched the CN client's: an 89-byte
first frame, then the ~3.8 KB character-list stream. The launcher is working on
71319 with the global client.

The current launcher needs the global key only because it matches the 16-byte
value on the stack. A future launcher can instead find the 80-byte
`KeyData || key` SHA-512 input (KeyData is known at runtime) or hook the hash,
and then the global key is not needed at all.

## Deterministic fallback: hook the hash

Use this only when the client masks the sampling signal or computes the proof
somewhere the sampler cannot reach. It was not needed for 71319: the global key
fell out of a normal capture once the thread list was refreshed.

The 71319 global `Wow.exe` contains its own SHA-512 implementation: the K table
is at RVA `0x3b78490` (second copy `0x3f1da40`) and the IV at `0x3ec4780` /
`0x3f1da00`. `wow_loader.dll` imports only `BCryptCloseAlgorithmProvider` from
`bcrypt.dll` and has no `BCrypt*Hash*` strings, so hooking bcrypt is not
available on this build.

Approach:

1. Find the compression function by locating the code that loads the K-table
   address (RIP-relative `lea`/`mov`). For 71319 a naive scan found no reference,
   so disassemble around the `.rdata` consumers instead of relying on the K
   table being referenced directly; the table may be passed through a data
   pointer or an obfuscated dispatcher.
2. Set a breakpoint at the hash input site (or at the compression function) and
   dump the argument registers (RCX/RDX/RSI/RDI/R8/R9) plus 256 bytes at each.
   The SHA-512 input is 80 bytes: 64 bytes of `KeyData` followed by the 16-byte
   key.
3. Under Wine use `winedbg --gdb` or attach `gdb` to the Wine process. This is a
   diagnostic hook, not a launcher change; the launcher remains data-only.

Alternative for a build that moves the proof back to `bcrypt.dll`: patch the
loaded module's IAT entry for `BCryptHash` / `BCryptHashData` (a data write, no
code patch) and log the input buffer. That is the cleanest hook if it exists.

### Hardware watchpoint on KeyData

This is the most robust fallback and does not depend on timing, signal masks, or
knowing the key. It works on any build because `KeyData` is known at runtime.

1. Find the connection object exactly as `authdump` does: scan writable memory
   for the real `serverChallenge`, then require `localChallenge` at `+0x231`
   and `serverChallenge` at `+0x251`. `KeyData` is at `+0x008`.
2. After the challenge is stored, set a hardware **read** watchpoint (x86 debug
   register `DR0`..`DR3`) on the first 8 bytes of `KeyData`, for the auth
   thread. Use `ptrace` from a sibling process, or a read-only `mprotect` trap on
   the page containing `KeyData` if you prefer a signal-based trap.
3. The first read of `KeyData` by the proof code is the SHA-512 input. At the
   trap, read 80 bytes starting at `KeyData`; the last 16 bytes are the build
   key (`KeyData || key`). Verify the candidate with the same HMAC as
   `keyfind`; ignore other reads (session-key derivation also touches
   `KeyData`).
4. Restore the page / clear the watchpoint and let the client continue.

The send-time 1.2 GB memory dump does **not** help: by then the 80-byte buffer
has been wiped or reused, and only the four `KeyData` copies remain, none with
the key next to them.

## Pitfalls that cost a full day each

1. **`AUTHD_STACKKEY=1` contaminates a capture.** It overwrites the real key
   with `cn_key`. The `5fcc…` found at `0x9c0` in
   `global71319cap2/3/4/stackmem.bin` is the injected value, not a recovered
   global key. Always capture with the substitution variables unset.
2. **A `stackmem.bin` taken at send time has no key.** The CN reference
   `auth71319/stackmem.bin` does not contain `5fcc…`; the key only exists during
   the proof. Use sampled `sigstack_*.bin`, not the send-time stack dump.
3. **The fast stream and the full dump are different files.** The probe
   defaults to `AUTHD_SIGFAST=1`, which appends `rip + rsp + one page` to
   `sigstream.bin`. `--full` (or `AUTHD_SIGFAST=0`) writes a
   `sigstack_<n>.bin` per sample with the header, register-pointed buffers, and
   XMM state. Both contain the stack page; the fast stream can take far more
   samples, which is what the short proof window needs.
4. **`keyfind` step residue.** The old `keyfind` split the image into 16 chunks
   and each thread scanned `chunk_start + k*step`. With `step=8`, only one
   residue class per chunk was tested; a key that was present could be reported
   "not found". `keyfind` now aligns chunks and defaults to `step=1`. Keep
   `step=1` unless you know the capture is aligned.
5. **The old `recover_key.sh` stripped 24 bytes, but `sigstack_*.bin` has a
   64-byte header.** Harmless for a linear scan, wrong for anything that maps
   file offsets; fixed.
6. **RIP range filters leak modules.** The global `.text` r-x mapping is only
   32 MB, but `sig_ranges=0x1000-0x4400000` matched `wined3d.dll` at
   `base+0x3b970b2` (68 MB above the exe base). For key capture use
   `0x0-0xffffffffffffffff`.
7. **Never mix capture files.** `conn_keydata.bin`, `conn_lc.bin`,
   `conn_sc.bin`, and `auth.bin` must come from the same send. `recover_key.sh`
   reads them from one directory for that reason.
8. **The seed is constant; the key is not.** A digest match proves seed + key +
   KeyData + challenges together. If the CN reference capture matches with the
   configured seed, the seed is fine; do not re-derive it.
9. **Auth result codes are not success.** `0x800000F3` (WOW51900243) is the
   71319 global client's rejection before substitution. Rewriting the wire
   digest with the CN key changes it to `0x800000E2` (WOW51900226) — still a
   rejection, not a login. A successful response is the auth-OK shape, not
   either of these.
10. **Signal sampling is probabilistic and easy to dilute.** One sample rarely
    lands in a microsecond proof. The reference capture worked because it kept
    thousands of samples. The sampler round-robins across every process thread;
    that is the default because the proof is not reliably on the challenge/send
    thread (`--target` pins to that thread and missed the key in a 7,502-sample
    test). `AUTHD_SIGSTOP=0` keeps sampling after the first send, which matters
    for `--burst`. If you see zero samples, the auth did not run; if you see many
    but no key, the proof was masked or on another thread. Use `--burst 128` to
    make the client compute many proofs back to back (up to 256 frames per
    read).
11. **A full capture is tens of thousands of files.** `ls sigstack_*.bin` and
    shell globs hit the argument limit and look like an empty capture; use
    `find`. `recover_key.sh` does, and concatenates with `xargs cat`. This bug
    hid the entire first global full capture.
12. **Adjacency is not proof of the key's location.** The CN capture happened to
    show `KeyData || key` adjacent (263 of 271 copies); the global capture did
    not, which led to the wrong conclusion that the buffer was on the heap. The
    real cause was an unsampled proof thread. Check the thread list before
    inventing a new memory model.
13. **The thread list must be refreshed.** `authdump` originally collected
    `/proc/self/task` once, at the challenge. A thread created after that was
    never signalled. The global client creates the proof thread later; the CN
    client does not, which is exactly why the CN key was easy and the global one
    looked impossible. The sender now refreshes every 1024 signals, and the
    launcher has always run a refresh thread. If a new build again "loses" a
    key, check this first.

## Registry

See [`build-keys.tsv`](build-keys.tsv). The AuthCheckSeed is the same for every
row:

```text
de3a2a8e6b895266889d7e7a771d5d1f4ed90c239bcd0edcd2e8043a6864c7b0
```

## Next-build checklist

```sh
build=NNNNN
gamedir="/path/to/_retail_"

# 1. binaries
tools/ngdp.py versions
tools/ngdp.py list --name Wow
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag CN -o WowCN.exe
tools/ngdp.py download --name Wow.exe --exact \
  --tag Windows --tag x86_64 --tag US -o Wow-global.exe

# 2. CN reference capture (creates tools/authdump-$build.cfg if missing)
tools/capture_key.sh --version "$build" --gamedir "$gamedir" \
  --exe Wow.exe --variant cn -- -launcherlogin -uid wow

# 3. persist the CN key
tools/recover_key.sh --config "tools/authdump-$build.cfg" \
  --field cn_key --update-config "${TMPDIR:-/tmp}/authdump-$build-cn"

# 4. global capture
tools/capture_key.sh --version "$build" --gamedir "$gamedir" \
  --exe WowCN.exe --variant global -- -launcherlogin -uid wow
# if keyfind fails: add --burst 256, then use the hash hook

# 5. persist the global key (if found)
tools/recover_key.sh --config "tools/authdump-$build.cfg" \
  --field global_key --update-config "${TMPDIR:-/tmp}/authdump-$build-global"

# 6. commit
$EDITOR src/main.cc docs/build-keys.tsv AGENTS.md
```

Do not guess keys or reuse the previous build's key. A wrong key fails
identically to a missing one, and the failure code does not tell them apart.

## Native ARM64 (Windows on ARM) client

The 71319 install ships one ARM64 binary for every region (`Wow-ARM64.exe`,
79,247,568 bytes; the install manifest tags it `CN EU KR TW US`), while x64 has
separate CN and global binaries. Its 16-byte global build key is

```text
a3006020e183d208c986c904c882cc09
```

It is not the x64 key `284b2643046b063cc7aba91c33e902e7`; the x64 value does not
occur anywhere in the ARM64 process. The ARM64 key is not a literal in the
binary and is **not present in an idle client at all** — a full 4.78 GB scan of
the login screen finds zero copies. It is materialised per auth attempt and then
appears in many thread stacks; the launcher matches and rewrites 80 slots per
login.

Recovered with `tools/stackdump` plus the ranking step described below: dump the
changed pages of the top 96 KiB of every thread at 100 Hz, then keep 16-byte
values that are present in *two independent runs* (a process constant) and are
not pointer shaped. The key showed up 51 and 43 times respectively; per-process
noise did not. `tools/memfind` (80-byte `KeyData` + key shape scan) and
`tools/anchorfind` (`AuthCheckSeed` or arbitrary 16-byte anchor with context)
are the other two probes; `tools/keyscan` takes any hex needle of up to 64 bytes
and, with `--loops N`, prints only addresses it has not seen before, so a value
that appears at connection time can be caught and its allocation/offset/context
printed. The ARM64 client feeds SHA-512 in pieces, so the x64
`KeyData || key` adjacency does not exist there.

Status on CN: the product 4CC patch is required (without it the world answers
`WOW51900243`), and with it the world answers `WOW51900226` (`0x800000E2`) both
with the client's own key and with the x64 CN key `5fcc3bc1...` substituted, at 64
KiB and at 512 KiB scan windows. The substitution is early enough (in a captured
corpus the substituted key appears at offset 143056, the auth string at
4217456), so the remaining candidates are a heap copy the stack scan never
reaches, or a CN-specific ARM64 key that this binary does not carry. Spoofing
the reported architecture (`arm64` -> `x86_64` in the arch name table at
`0x40e3e54`) makes the client report `Windows 11 (...) x86_64` but does not change
the reply.

The launcher therefore matches **either** global key; `--build-key` still
overrides the CN key it substitutes.

### Why the ARM64 substitution cannot work client-side

TrinityCore's `WorldSocket::HandleAuthSession` shows how the server picks the
key, and it explains both error codes we see:

```text
buildVariant = (joinTicket->platform(), joinTicket->clientarch(), joinTicket->type())
key = buildInfo->AuthKeys.find(buildVariant)
  not found      -> ERROR_BAD_VERSION   -> WOW51900243
  digest differs -> ERROR_DENIED        -> WOW51900226
```

Measured on the native ARM64 client against CN:

| configuration | reply |
| --- | --- |
| no patches | `WOW51900243` = no key for the variant |
| product 4CC patched to `WoWC` | `WOW51900226` = key exists, digest wrong |

So the CN key table does have an entry for the variant our ticket names; the
failure is that the client signs with a different key. That key cannot be
replaced from outside the process:

- the launcher rewrites 80 stack slots per login, and the substitution is in
  place long before the proof (in a captured corpus the CN key first appears at
  offset 143056, the auth build-info string at 4217456), yet the digest does not
  change;
- widening the stack window from 64 KiB to 512 KiB changes nothing;
- the launcher also sweeps every writable region (heap, writable image data,
  stacks) in a dedicated thread — still `ERROR_DENIED`;
- the key is absent from an idle client (0 hits in 4.78 GB), so it is
  materialised at proof time and never lives long enough to be caught.

Product/architecture spoofing is complete and verified but cannot help by
itself: `arm64` -> `x86_64` in the arch name table at `0x40e3e54` makes the
client build `Windows 11 (...) x86_64`, and the two `.rdata` product strings are
login-side, not the world 4CC:

- `0x3bad490` selects the `Launch Options\<product>` token (patching it shows the
  login form; a copied `WoWC` token entry makes it log in again);
- `0x3eb7bb0` is the Battle.net web-login product (patching it gives
  `BLZ51900077`).

The world 4CC the launcher patches lives in `.data` and is built at runtime from
a source that is not a `WoW\0` literal and not a `0x00576F57` immediate, so the
client still selects its key before that patch lands. Making it *start* as
`WoWC` is the only remaining client-side route, and that needs the 4CC writer,
which a debugger watchpoint would find but `cdb` could not run against this
client (it stops immediately on an illegal instruction in
`ntdll!NtWaitForWorkViaWorkerFactory+0x4` and sits at 0 CPU).

### The substitution mechanism itself does not work on ARM64

Proof: run the launcher on **US** with `--force-patch --build-key
00000000000000000000000000000000`, i.e. overwrite every stack copy of the global
key with zeros while the realm is one that accepts the client.  The login
**succeeds**.  If the patched copies were the ones the proof hashes, the digest
would be garbage and the realm would answer `ERROR_DENIED`.

So on ARM64 the client takes the build key from something outside the writable
memory we can reach (a register/immediate or a value derived at proof time).
On x64 the same launcher trick works because the key really does sit in a
patchable stack frame, which is why `proofcalc` could reproduce the captured
digest there.

Everything seen on CN follows from that:

- ticket says `WoW` (no patch) -> no key for `Win/A64/WoW` -> `WOW51900243`;
- ticket says `WoWC` (runtime `.data` patch) -> the server *has* that key but the
  client still signs with its own key -> `WOW51900226`.

`--force-patch` enables the stack and heap key scanners without the CN product
patch, so the mechanism can be tested against a realm that accepts the client.

### What the client reports, and the verdict for native ARM64 on CN

The realm-list `ClientInfo` is JSON; its field names sit in `.rdata` at
`0x3c88c60`..`0x3c88d08`:

```text
0x3c88c60 platform      0x3c88c80 clientArch    0x3c88ca0 buildVariant
0x3c88ca8 currentTime   0x3c88cf0 platformType  0x3c88d00 systemArch
0x3c88cd8 systemPlatformType
```

so the variant in the join ticket (`platform`, `clientarch`, `type`) is chosen
from what the client fills in there at realm-list time. The `x86_32/x86_64/
arm32/arm64/WAsm_32` name table at `0x40e3e54` is *not* that input: patching it
to `x86_64` leaves a US login working, and nothing about the CN reply changes.

The CDN ships exactly one `Wow-ARM64.exe`, tagged CN/EU/KR/TW/US, and it reports
product `WoW`; there is no CN `WowCN` ARM64 binary. So no shipped ARM64 binary
carries a `Win/A64/WoWC` key, and none is published. Two readings of the
`WOW51900226` reply to the `WoWC` patch remain, and both block a data-only fix:

- the CN key list has a `Win/A64/WoWC` entry and the digest is wrong, because
  the 16 bytes the client hashes are materialised at proof time and cannot be
  substituted from outside (the `--force-patch --build-key 000...` US run
  proves the substitution never reaches the digest);
- the key list has no such entry and `226` is the generic rejection (a nonsense
  product 4CC also yields `226`).

In neither case can the launcher supply the missing input. Native ARM64 on CN is
blocked on Blizzard shipping a CN ARM64 build (or a CN ARM64 auth key), not on
anything this launcher can patch.

### Wire-side digest rewrite with the client's own ticket (tested)

Process-side key substitution never reaches the proof, but the proof can be
replaced on the wire instead. `tools/wowrelay.cc` accepts the client's world
socket, finds its `KeyData` by matching the `sessionKey` / `encryptionKey` slots
those bytes derive (these depend only on `KeyData`, `localChallenge` and
`serverChallenge`, never on the build key), recomputes the digest with the CN
x64 key `5fcc3bc1...` and forwards it. The client keeps its own genuine
`Win/A64/WoWC` join ticket; nothing is transplanted and only one session exists.

Result on 71319, product 4CC patched to `WoWC`, one clean attempt:

```text
LAYOUT MATCH lc_copy=1 kd_rel=-553 sk_rel=-489 ek_rel=+64
rewrite from client KeyData key=layout cn=d5bbee0b...
s2c 24 0800...4700e2000080          -> 0x800000E2 (denied)
```

So the rejection is not a substitutable client-side key: given the correct
`KeyData` and a digest the server can verify, `5fcc` is still refused. The CN
`AuthKeys` entry for `Win/A64/WoWC` therefore uses a **different 16-byte key**
than the x64 CN key. Combined with the earlier `WOW51900243` for
`Win/A64/WoW`, this pins the failure to one missing value that no shipped
binary contains.

(A crash in the relay's non-donor log path — `names[-1]` when the fast
`KeyData` layout matches — was fixed while producing this result; it had been
killing the relay before the packet was forwarded.)

### The session-transplant route and why it is a dead end

The remaining idea is to take an accepted session from an x64 CN client. That
requires two logins on the same account, and the CN world server allows exactly
one world session per account:

- a freshly joined x64 CN client's own ticket + `KeyData` replays successfully
  only in a narrow window after join (measured: denied at 0 s and 11 s,
  accepted at 22 s, then `0x800000E1`/`0x800000E2` afterwards);
- the ARM64 client's own Battle.net join supersedes the donor session, so the
  donor ticket is bound to a session that is no longer current and is refused;
- both clients end up alternating between "logging in to game server" and
  Reconnect/Log Out with no `WOWxxxxx` error, because they are kicking each
  other off the single world session.

Holding the ARM64 auth packet, capturing a donor at the right age and releasing
the packet does not remove the structural race, and it means repeated failed
auth bursts for one account. This is not a data-only fix and it is not
recommended against a live account.

### Working baseline: the global x64 client on CN

The launcher's `--global-on-cn` path is verified end to end on 71319: the global
x64 binary is started under the CN name, the portal is set to `CN`, the world
product 4CC is patched to `WoWC`, and the CN key `5fcc3bc1...` is substituted
on the auth thread. The world replies with the 89-byte success frame
(`49 00`, size 73), the client signs with `5fcc` (the global `284b` candidate
does not match), and character select is reached. This is configuration plus
in-memory key selection, not a binary patch.

### The arch-spoof route (attempted)

If the realm-list `ClientInfo` reports `clientArch` as `x86_64` while running the
ARM64 binary, the join ticket would name `Win/x86_64/WoWC`, whose CN key is the
known `5fcc`, and the wire-side digest rewrite above would become verifiable.
This was the last route that does not require Blizzard to ship a CN ARM64 build
or key, so it was implemented and tested. Three independent attempts all left
the reply at `WOW51900226`:

1. **Arch display table.** The launcher's `--spoof-x86-64` rewrites the
   `arm64` slot in the arch name table (file offset `0x40e3e54`, memory RVA
   `0x40e4c54`) to `x86_64`. The client then renders
   `Windows 11 (...) x86_64`, but the world reply does not change. The slot is
   only the display/title string; no code in the image references it via
   `ADRP`/`ADR`/`movz`, and no pointer to it exists in `.data`.

2. **WinHTTP request hook.** The realm-list `ClientInfo` is JSON, so an injected
   ARM64 DLL (`wowarchhook.dll`) inline-hooked `WinHttpSendRequest` and
   `WinHttpWriteData` to rewrite `"clientArch":"arm64"` to `x86_64` and to log
   the body. `WINHTTP.dll` is loaded in the client, but neither hook ever fires:
   the Battle.net request does not go through WinHTTP, so this is not the path.

3. **System-architecture APIs.** The same DLL hooked `GetSystemInfo`,
   `GetNativeSystemInfo` and `IsWow64Process2` in `kernelbase.dll`, reporting
   `PROCESSOR_ARCHITECTURE_AMD64` / `IMAGE_FILE_MACHINE_AMD64`. `GetSystemInfo`
   is called by the client, but the join-ticket variant and the world reply do
   not change. The `clientArch` value is therefore not derived from these APIs
   (it is produced inside the packed/decrypted client code).

Also confirmed while testing: the ARM64 build's real stack key is `a300`
(twelve decoded copies are visible on the auth threads), the launcher replaces
them with `5fcc`, and the client's own digest still does not match
`HMAC(SHA512(KeyData||5fcc), lc||sc||AuthCheckSeed)` — i.e. the ARM64 proof is
not the x64 formula over a patchable key, consistent with the
`--force-patch --build-key 000...` US result above.

The remaining implementation would have to modify the plaintext `ClientInfo`
inside the client's own TLS request (the client uses its own BoringSSL stack,
not WinHTTP) or the packed JSON builder itself. That is code interception inside
a protected binary rather than data configuration, and it carries the same ToS
exposure as any third-party auth intermediary. It is recorded here as the only
remaining path; the launcher cannot do it with the data-only tools in this
repository.
