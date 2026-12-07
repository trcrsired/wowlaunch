# WOA bridge

Two-machine setup for this project: the Linux x86_64 box leads, and the
Windows-on-ARM box runs the native ARM64 client.

```
Linux x86_64 (leader)                      Windows on ARM (follower)
┌───────────────────────────┐              ┌──────────────────────────────────┐
│ OpenCode agent            │              │ OpenCode server 127.0.0.1:28894  │
│   $ wowbridge run "..."   │              │        ▲                         │
│        │                  │   SSH -L     │        │ Basic auth              │
│        ▼                  │ ┌──────────► │ ┌──────┴───────────────┐         │
│ bridge_client.py ─────────┼─┘            │ │ bridge_server.py     │         │
│                           │              │ │ 127.0.0.1:8790       │         │
└───────────────────────────┘              │ └──────┬───────────────┘         │
                                           │        ▼                         │
                                           │ follower session in              │
                                           │ C:\...\libraries\wowlaunch       │
                                           └──────────────────────────────────┘
```

The leader decides what to do; the follower has the ARM64 client, the game
install and the toolchain. The follower keeps its session between calls, so
follow-ups build on earlier work.

## Setup

On the Windows machine, from the repo root:

```powershell
python tools\bridge\install_linux.py
```

That starts the server, generates a bridge key, pushes the client plus an
OpenCode skill to the Linux box, and verifies the round trip. Useful flags:

```
--linux user@host     SSH target of the Linux machine (default cqwrteur@desktop-9b705lh)
--ssh-host ADDR       address of this Windows machine (default: detected LAN IP)
--ssh-user NAME       Windows SSH user (default unlvs)
--port N              bridge port (default 8790)
--no-skill            do not install the OpenCode skill
--no-check            do not run the round trip check
```

Manual control of the server on Windows:

```powershell
powershell -ExecutionPolicy Bypass -File tools\bridge\bridge.ps1 start
powershell -ExecutionPolicy Bypass -File tools\bridge\bridge.ps1 status
powershell -ExecutionPolicy Bypass -File tools\bridge\bridge.ps1 stop
```

## Use from the leader

```sh
wowbridge health
wowbridge run "In the wowlaunch checkout, run git status and report the branch."
wowbridge run -f task.md
wowbridge run --fresh "start over: summarize docs/KEY_RECOVERY.md"
wowbridge run --queue "..."        # wait instead of failing when busy
wowbridge status
wowbridge messages -n 5
wowbridge interrupt
wowbridge reset                    # new follower session
wowbridge tunnel status|start|stop
```

`run` prints the follower's reply and exits 0. Exit codes: `1` error, `2`
timeout, `3` busy.

The client lives at `~/.local/bin/wowbridge`; add that directory to `PATH` to
use the short name.

## Protocol

The server exposes a small JSON API on `127.0.0.1:8790`. Every request needs
`X-Bridge-Key: <key>` (or `Authorization: Bearer <key>`).

| Method | Path        | Body / query                              | Result |
| ------ | ----------- | ----------------------------------------- | ------ |
| GET    | `/health`   |                                           | server, OpenCode version, session, key fingerprint |
| GET    | `/status`   |                                           | follower session, busy, outcome, last reply |
| GET    | `/sessions` |                                           | sessions in this checkout |
| GET    | `/messages` | `session`, `limit`, `type`                | message history |
| POST   | `/task`     | `text`, `session?`, `fresh?`, `queue?`, `timeout?` | reply, message id, outcome |
| POST   | `/interrupt`| `session?`                                | stops the current run |
| POST   | `/reset`    |                                           | creates a clean follower session |

`/task` queues the prompt, waits for the session to go idle, and returns the
newest assistant message. If a task is already running it returns `409` with
`{"error": "busy"}` unless `queue` is true.

## Security

- The OpenCode service password never leaves the Windows machine; the server
  reads it from `~/.local/state/opencode/service.json`.
- The bridge binds `127.0.0.1` only and is reached through the existing SSH
  connection, so no firewall rule is needed.
- The bridge key lives in `tools/bridge/run/bridge.key` on Windows and in
  `~/.config/wowbridge/config.json` (mode 600) on Linux. Both are gitignored.
- The follower session runs with the same permissions as a local OpenCode
  session in this checkout. Keep the game-client work data-only.

## Files

```
tools/bridge/
  bridge_server.py    Windows-side server (owns the OpenCode credentials)
  bridge_client.py    leader-side CLI (also runs on Windows for testing)
  install_linux.py    one-shot installer for the Linux machine
  bridge.ps1          start/stop/status for the Windows server
  run/                generated: key, pid, logs, state (gitignored)
```

## Troubleshooting

- `wowbridge health` fails: run `bridge.ps1 status` on Windows, then
  `wowbridge tunnel status`.
- Tunnel fails: check `ssh unlvs@<windows-ip> echo ok` from Linux and look at
  `~/.cache/wowbridge/tunnel-8790.err`.
- `busy`: a task is still running; use `wowbridge status` or `--queue`.
- `timeout`: the follower is still working; `wowbridge interrupt` stops it.
- Server log: `tools/bridge/run/server.err.log`.
