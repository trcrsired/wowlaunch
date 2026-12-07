#!/usr/bin/env python3
"""Install the wowbridge client on the Linux leader machine.

Run this on the Windows-on-ARM machine (the bridge server host). It:

  1. makes sure the bridge server is running,
  2. writes a config for the Linux client (bridge key + SSH target),
  3. pushes the client, its config and an OpenCode skill over SSH,
  4. checks the round trip from the Linux side.

The Linux machine is the leader: its agent calls `wowbridge run "..."` and the
follower agent in this checkout does the work.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib import error as urlerror
from urllib import request as urlrequest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
RUN_DIR = HERE / "run"
CLIENT = HERE / "bridge_client.py"

SKILL = """---
name: WOA Bridge
description: Drive the Windows-on-ARM wowlaunch agent from this Linux machine. Use when a task needs the native ARM64 client, the WOA checkout, or anything only the Windows machine can do.
---

# WOA bridge

`~/.local/bin/wowbridge` sends a task to a persistent OpenCode follower session
on the Windows-on-ARM machine (`C:\\Users\\unlvs\\libraries\\wowlaunch`) and returns
its final reply. This Linux machine is the leader: decide what to do, delegate
the WOA-only steps, and verify the result.

## Commands

```sh
~/.local/bin/wowbridge health
~/.local/bin/wowbridge run "In the wowlaunch checkout, run git status and report the branch."
~/.local/bin/wowbridge run -f /tmp/task.md          # long task from a file
~/.local/bin/wowbridge run --fresh "..."            # start a clean follower session
~/.local/bin/wowbridge status
~/.local/bin/wowbridge messages -n 5
~/.local/bin/wowbridge interrupt
~/.local/bin/wowbridge reset
```

If `~/.local/bin` is on PATH, the short name `wowbridge` works too.

The follower keeps context between calls, so send follow-ups as new tasks. Each
call blocks until the follower finishes; pass `--timeout` for long jobs.

## Notes

- The follower runs in `C:\\Users\\unlvs\\libraries\\wowlaunch` with full tool access.
- Keep the game-client work data-only: no code pages, no breakpoints, no
  anti-cheat changes.
- If a call reports `busy`, retry with `--queue`.
- Tunnel problems: `~/.local/bin/wowbridge tunnel status`, then `... tunnel start`.
- Exit codes: 0 ok, 1 error, 2 timeout, 3 busy.
"""


def log(message: str) -> None:
    print(f"[install] {message}", flush=True)


def die(message: str) -> None:
    print(f"[install] error: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def read_or_create_key() -> str:
    path = RUN_DIR / "bridge.key"
    try:
        key = path.read_text("utf-8").strip()
        if key:
            return key
    except OSError:
        pass
    import secrets

    key = secrets.token_hex(32)
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(key + "\n", "utf-8")
    return key


def health(url: str, key: str, timeout: float = 4.0):
    request = urlrequest.Request(url.rstrip("/") + "/health")
    request.add_header("X-Bridge-Key", key)
    try:
        with urlrequest.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read())
    except (urlerror.URLError, ValueError, OSError):
        return None


def ensure_server(url: str, key: str) -> None:
    if health(url, key):
        return
    script = HERE / "bridge.ps1"
    if not script.exists():
        die(f"server is not running and {script} is missing")
    log("starting the bridge server")
    subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            "start",
        ],
        check=False,
    )
    for _ in range(40):
        if health(url, key):
            return
        time.sleep(0.5)
    die(f"server did not come up at {url}; see {RUN_DIR / 'server.err.log'}")


def ssh_run(target: str, script: str, timeout=120):
    # Feed the script on stdin: ssh joins argv and the remote login shell would
    # otherwise re-parse quotes and expand $(...) a second time.
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        target,
        "bash",
        "-s",
    ]
    return subprocess.run(
        command,
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=timeout,
    )


def write_remote(target: str, path: str, content: bytes, mode: str) -> None:
    import base64

    payload = base64.encodebytes(content).decode("ascii")
    script = (
        f'mkdir -p "$(dirname "{path}")"\n'
        f'base64 -d > "{path}" <<\'WOWBRIDGE_PAYLOAD\'\n'
        f"{payload}"
        "WOWBRIDGE_PAYLOAD\n"
        f'chmod {mode} "{path}"\n'
    )
    result = ssh_run(target, script)
    if result.returncode != 0:
        die(
            f"failed to write {path} on {target}: "
            f"{result.stderr.decode('utf-8', 'replace').strip()}"
        )
    log(f"wrote {path}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="install the wowbridge client on Linux")
    parser.add_argument(
        "--linux", default="cqwrteur@desktop-9b705lh", help="SSH target of the Linux leader"
    )
    parser.add_argument("--ssh-host", default=None, help="address of this Windows machine")
    parser.add_argument("--ssh-user", default="unlvs", help="Windows SSH user")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--url", default=None, help="bridge URL (default 127.0.0.1:port)")
    parser.add_argument("--no-skill", action="store_true")
    parser.add_argument("--no-check", action="store_true")
    args = parser.parse_args(argv)

    url = args.url or f"http://127.0.0.1:{args.port}"
    key = read_or_create_key()
    ensure_server(url, key)

    ssh_host = args.ssh_host or lan_ip()
    config = {
        "url": url,
        "key": key,
        "timeout": 3600,
        "ssh": {
            "host": ssh_host,
            "user": args.ssh_user,
            "port": args.ssh_port,
            "local_port": args.port,
            "remote_port": args.port,
        },
    }

    client_bytes = CLIENT.read_bytes()
    config_bytes = json.dumps(config, indent=2).encode("utf-8")

    log(f"target {args.linux}, server {url}, windows {args.ssh_user}@{ssh_host}")
    write_remote(args.linux, "$HOME/.local/bin/wowbridge", client_bytes, "755")
    write_remote(
        args.linux, "$HOME/.config/wowbridge/config.json", config_bytes, "600"
    )
    if not args.no_skill:
        write_remote(
            args.linux,
            "$HOME/.config/opencode/skills/wowbridge/SKILL.md",
            SKILL.encode("utf-8"),
            "644",
        )

    if not args.no_check:
        log("checking the round trip from Linux")
        result = ssh_run(
            args.linux,
            '"$HOME/.local/bin/wowbridge" health',
            timeout=120,
        )
        output = result.stdout.decode("utf-8", "replace").strip()
        error = result.stderr.decode("utf-8", "replace").strip()
        if result.returncode != 0:
            print(output)
            print(error, file=sys.stderr)
            die("round trip failed; check the SSH tunnel and server logs")
        print(output)
        path_check = ssh_run(
            args.linux, 'command -v wowbridge || echo "not-on-PATH"', timeout=30
        )
        where = path_check.stdout.decode("utf-8", "replace").strip()
        if "not-on-PATH" in where:
            log("wowbridge is not on PATH; use ~/.local/bin/wowbridge or add it")

    log("done; the Linux leader can now run: wowbridge run \"...\"")
    return 0


if __name__ == "__main__":
    sys.exit(main())
