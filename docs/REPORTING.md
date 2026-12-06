# If your account is actioned

This is not legal advice. It is a factual, technical template for a support
ticket or appeal. Adapt it to your own situation; do not claim anything you did
not do.

## The core point

`wowlaunch` does not use a private server, a cheat, a bot, or a modified game
client. It starts the **official global client** and changes two values in the
client's own memory:

1. the initialized product-type 4CC (`WoW` → `WoWC`);
2. the 16-byte per-build world-auth key on the auth thread's stack
   (global → CN).

It does not disable, fake, or bypass Warden, the protector, or any anti-cheat
check. It does not patch code pages or inject code.

The global and China clients are the same build (`12.1.7.71263`). Battle.net
itself issues a CN realm join ticket and CN `JoinSecret` when the same binary is
started under the name `WowCN.exe`. The CN world server validates the CN
per-build key, not the CN executable. In other words, the official global client
is already capable of logging in to CN; the launcher only supplies the CN key
that the client itself would have used if it were the CN distribution.

## Historical context

Before the CN service relaunch, one client build was used across regions; CN was
not a separate executable distribution. After the relaunch, Blizzard began
shipping a separate China Release `Wow.exe` next to the global client. The two
are the same game build but different distributions, and Battle.net ties the
realm/auth variant to the executable's program name.

That split is what makes Windows on ARM, Linux/Wine, and single-install users
fall through the cracks: the CN CDN has no China Release ARM64 build, and each
compatibility layer has to deal with a different monolithic executable and
anti-cheat surface.

A reasonable resolution is to restore the previous single-client behavior, or to
ship the China Release variant for every supported platform/architecture. This
does not require removing anti-cheat or weakening security; it only requires not
splitting one game build into incompatible distributions.

## What to include

- Your account name / battletag and the action date.
- The exact launcher command, e.g. `wowlaunch.exe --region CN --global-on-cn`.
- The client build (`12.1.7.71263`).
- The launcher source (`src/main.cc`) or a link to this repository.
- If available: the captured `CMSG_AUTH_SESSION` and the server's
  `SMSG_AUTH_CHALLENGE` (the world server accepted the session), plus the
  `proofcalc` output showing the CN key.
- A screenshot of the character in-world, if relevant.

## Template

> Hello,
>
> My account was actioned on <date>. I would like a review because I believe
> this was not cheating and I did not use a private server, bot, or modified
> game client.
>
> I used the official global World of Warcraft client, build 12.1.7.71263. I
> started it with a small launcher that does two things in memory:
>
> 1. It changes the client's initialized product-type value from `WoW` to
>    `WoWC`.
> 2. It replaces the 16-byte per-build world-auth key on the client's auth
>    thread with the CN key `2bb9dfae49da4655087576b06f68eb91`.
>
> The launcher does not modify files on disk, does not patch code pages, does
> not use a debugger, and does not disable or fake the anti-cheat. The official
> client and the official server do all of the game logic.
>
> The reason I believe this is a client/region issue rather than cheating is:
>
> - The global and China clients are the same build.
> - Battle.net issues a CN realm join ticket and CN `JoinSecret` when the same
>   binary is started under the name `WowCN.exe`; the variant selection follows
>   the program name.
> - The CN world server accepts the official global client once the CN
>   per-build key is used. The client then reaches the character screen and the
>   world normally.
> - The session and encryption keys do not depend on the build key, so the
>   client's normal encrypted world stream is used.
>
> This was an interoperability/region-access attempt, not a gameplay advantage.
> I did not alter movement, combat, items, currency, or any server response.
>
> I would also ask you to reconsider the separate China Release distribution.
> Before the CN relaunch, the game used one client across regions. After the
> relaunch, the CN client became a separate executable, and the realm/auth
> variant is tied to the program name. This split is why Windows on ARM has no
> China Release build, why Linux/Wine users cannot use the client they already
> run, and why a single install cannot cover both a CN and a global account.
> The global client is technically accepted by the CN server once the CN name
> and CN key are used, so the split is a packaging decision, not a protocol
> requirement. Please restore the single-client behavior, or ship the CN
> variant for all supported platforms and architectures, without weakening
> anti-cheat.
>
> Could you please review the action and confirm whether using the official
> global client on a CN realm this way is considered a violation? If it is,
> please clarify the specific rule, because the client and the authentication
> flow are Blizzard's own and the global client is accepted by the CN server.
>
> Thank you.

## What not to say

- Do not claim you did not modify memory if you did; the launcher does modify two
  data values.
- Do not claim Blizzard authorized it; the point is that the technical behavior
  is Blizzard's own and is not a gameplay cheat.
- Do not include unrelated account-history issues in the same ticket.

## Repository evidence

- `src/main.cc` — the complete launcher.
- `docs/PROTOCOL.md` — the auth protocol, the two keys, and the stack-slot
  substitution.
- `tools/authdump.c` — the capture/proof tools; `AUTHD_STACKKEY=1` reproduces
  the key substitution in-process.
- `tools/proofcalc.c` — reproduces the CN digest, session key, and encryption
  key from a capture.
