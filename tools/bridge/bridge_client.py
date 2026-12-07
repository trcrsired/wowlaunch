#!/usr/bin/env python3
"""wowbridge client.

Runs on the leader machine (Linux x86_64) and drives the follower agent on the
Windows-on-ARM machine through the wowlaunch bridge server. It can bring up the
SSH tunnel itself, so the only thing it needs is a config file with the bridge
key and the SSH target.

Usage:

  wowbridge health
  wowbridge run "git status in the wowlaunch checkout"
  wowbridge run -f task.md
  wowbridge status
  wowbridge messages -n 5
  wowbridge interrupt
  wowbridge reset
  wowbridge tunnel status|start|stop

`run` prints the follower's reply on stdout and returns 0. Errors go to stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

DEFAULT_CONFIG = Path(
    os.environ.get("WOWBRIDGE_CONFIG")
    or (Path.home() / ".config" / "wowbridge" / "config.json")
)
CACHE_DIR = Path.home() / ".cache" / "wowbridge"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_TIMEOUT = 2
EXIT_BUSY = 3


def die(message: str, code: int = EXIT_ERROR) -> None:
    print(f"wowbridge: {message}", file=sys.stderr)
    raise SystemExit(code)


def load_config(explicit=None) -> dict:
    path = Path(explicit).expanduser() if explicit else DEFAULT_CONFIG
    if not path.exists():
        die(
            f"no config at {path}; on the WOA machine run "
            "tools/bridge/install_linux.py"
        )
    try:
        config = json.loads(path.read_text("utf-8-sig"))
    except ValueError as exc:
        die(f"{path} is not valid JSON: {exc}")
    config.setdefault("timeout", 3600)
    config["_path"] = str(path)
    if not config.get("url"):
        die(f"{path} has no url")
    if not config.get("key"):
        die(f"{path} has no key")
    return config


def port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tunnel_pid_path(port: int) -> Path:
    return CACHE_DIR / f"tunnel-{port}.pid"


def read_pid(port: int):
    path = tunnel_pid_path(port)
    try:
        return int(path.read_text("utf-8").strip())
    except (OSError, ValueError):
        return None


def process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        result = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
        )
        return str(pid) in (result.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def tunnel_ready(config: dict) -> bool:
    url = urlparse.urlsplit(config["url"])
    return port_open(url.hostname or "127.0.0.1", url.port or 80)


def start_tunnel(config: dict, quiet: bool = False) -> None:
    ssh = config.get("ssh")
    if not ssh:
        return
    if tunnel_ready(config):
        return

    url = urlparse.urlsplit(config["url"])
    local_port = int(ssh.get("local_port") or url.port or 8790)
    remote_port = int(ssh.get("remote_port") or local_port)
    target = ssh.get("target") or f"{ssh.get('user', '')}@{ssh['host']}"

    command = [
        "ssh",
        "-N",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-L",
        f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}",
    ]
    if ssh.get("identity"):
        command += ["-i", str(Path(ssh["identity"]).expanduser())]
    if ssh.get("port"):
        command += ["-p", str(ssh["port"])]
    command.append(target)

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    stderr_path = CACHE_DIR / f"tunnel-{local_port}.err"
    stderr_file = open(stderr_path, "wb")
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=stderr_file,
        start_new_session=(os.name != "nt"),
    )
    tunnel_pid_path(local_port).write_text(str(process.pid), "utf-8")

    deadline = time.time() + 15
    while time.time() < deadline:
        if port_open("127.0.0.1", local_port):
            if not quiet:
                print(f"tunnel up: 127.0.0.1:{local_port} -> {target}", file=sys.stderr)
            return
        if process.poll() is not None:
            break
        time.sleep(0.2)

    stderr_file.close()
    detail = ""
    try:
        detail = stderr_path.read_text("utf-8", "replace").strip()
    except OSError:
        pass
    die(f"ssh tunnel failed ({target}){': ' + detail if detail else ''}")


def stop_tunnel(config: dict) -> None:
    ssh = config.get("ssh") or {}
    url = urlparse.urlsplit(config["url"])
    port = int(ssh.get("local_port") or url.port or 8790)
    pid = read_pid(port)
    if not pid or not process_alive(pid):
        tunnel_pid_path(port).unlink(missing_ok=True)
        print(f"no tunnel on port {port}")
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    tunnel_pid_path(port).unlink(missing_ok=True)
    print(f"tunnel stopped (pid {pid})")


def call(config: dict, method: str, path: str, body=None, timeout=None) -> dict:
    ensure_tunnel(config)
    url = config["url"].rstrip("/") + path
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urlrequest.Request(url, data=data, method=method)
    request.add_header("X-Bridge-Key", config["key"])
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urlrequest.urlopen(
            request, timeout=timeout or float(config.get("timeout", 3600))
        ) as response:
            return json.loads(response.read() or b"{}")
    except urlerror.HTTPError as exc:
        raw = exc.read()
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {"ok": False, "error": raw.decode("utf-8", "replace")}
        payload["_http"] = exc.code
        return payload
    except urlerror.URLError as exc:
        die(f"cannot reach {url}: {exc.reason}")


def ensure_tunnel(config: dict) -> None:
    if not config.get("ssh"):
        return
    url = urlparse.urlsplit(config["url"])
    if (url.hostname or "") not in ("127.0.0.1", "localhost"):
        return
    if tunnel_ready(config):
        return
    start_tunnel(config, quiet=True)


def print_json(value) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def cmd_health(config, args) -> int:
    result = call(config, "GET", "/health", timeout=15)
    if args.json:
        print_json(result)
    elif result.get("ok"):
        print(f"server   {result.get('server')} {result.get('version')}")
        print(f"dir      {result.get('dir')}")
        print(f"session  {result.get('session')} (busy={result.get('busy')})")
        print(f"opencode {result.get('opencode', {}).get('version')} "
              f"{result.get('opencode', {}).get('url')}")
        print(f"key      {result.get('key_fingerprint')}")
    else:
        print_json(result)
        return EXIT_ERROR
    return EXIT_OK


def cmd_status(config, args) -> int:
    result = call(config, "GET", "/status", timeout=30)
    if args.json:
        print_json(result)
    elif result.get("ok"):
        print(f"session  {result.get('session')}")
        print(f"title    {result.get('title')}")
        print(f"busy     {result.get('busy')}  outcome={result.get('outcome')}")
        last = result.get("last")
        if last:
            preview = (last.get("text") or "").replace("\n", " ")[:160]
            print(f"last     {last.get('id')}  {preview}")
    else:
        print_json(result)
        return EXIT_ERROR
    return EXIT_OK


def cmd_run(config, args) -> int:
    text = args.text
    if args.file:
        try:
            text = Path(args.file).expanduser().read_text("utf-8")
        except OSError as exc:
            die(f"cannot read {args.file}: {exc}")
    if not text or not text.strip():
        die("empty task")

    body = {
        "text": text,
        "fresh": args.fresh,
        "queue": args.queue,
        "timeout": args.timeout,
    }
    if args.session:
        body["session"] = args.session
    result = call(
        config, "POST", "/task", body, timeout=float(args.timeout) + 120
    )
    status = result.get("_http", 200)

    if args.json:
        print_json(result)
    elif result.get("ok"):
        reply = result.get("reply") or ""
        if reply:
            print(reply)
        else:
            print(f"(no text reply; message {result.get('message')})", file=sys.stderr)
    else:
        print(f"wowbridge: {result.get('error')}", file=sys.stderr)
        if result.get("hint"):
            print(f"hint: {result['hint']}", file=sys.stderr)

    if result.get("ok"):
        return EXIT_OK
    if status == 409:
        return EXIT_BUSY
    if status == 504:
        return EXIT_TIMEOUT
    return EXIT_ERROR


def cmd_messages(config, args) -> int:
    query = f"?limit={args.number}"
    if args.session:
        query += f"&session={urlparse.quote(args.session)}"
    if args.type:
        query += f"&type={urlparse.quote(args.type)}"
    result = call(config, "GET", "/messages" + query, timeout=60)
    if args.json:
        print_json(result)
        return EXIT_OK if result.get("ok") else EXIT_ERROR
    if not result.get("ok"):
        print_json(result)
        return EXIT_ERROR
    for message in reversed(result.get("messages") or []):
        text = (message.get("text") or "").replace("\n", " ")
        print(f"{message.get('type'):<10} {message.get('id')}  {text[:200]}")
    return EXIT_OK


def cmd_interrupt(config, args) -> int:
    body = {"session": args.session} if args.session else {}
    result = call(config, "POST", "/interrupt", body, timeout=30)
    print_json(result)
    return EXIT_OK if result.get("ok") else EXIT_ERROR


def cmd_reset(config, args) -> int:
    result = call(config, "POST", "/reset", {}, timeout=30)
    print_json(result)
    return EXIT_OK if result.get("ok") else EXIT_ERROR


def cmd_tunnel(config, args) -> int:
    if args.tunnel_action == "start":
        start_tunnel(config)
        return EXIT_OK
    if args.tunnel_action == "stop":
        stop_tunnel(config)
        return EXIT_OK
    url = urlparse.urlsplit(config["url"])
    port = int((config.get("ssh") or {}).get("local_port") or url.port or 8790)
    ready = tunnel_ready(config)
    pid = read_pid(port)
    print(f"port {port}: {'up' if ready else 'down'}"
          f"{f' (pid {pid})' if pid else ''}")
    return EXIT_OK if ready else EXIT_ERROR


def cmd_config(config, args) -> int:
    redacted = dict(config)
    key = redacted.get("key") or ""
    redacted["key"] = key[:6] + "..." if key else ""
    print(f"config {config['_path']}")
    print_json(redacted)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wowbridge",
        description="Drive the WOA wowlaunch agent from the leader machine",
    )
    parser.add_argument("--config", help="config file (default ~/.config/wowbridge/config.json)")

    sub = parser.add_subparsers(dest="command", required=True)

    health = sub.add_parser("health", help="check the bridge and OpenCode")
    health.add_argument("--json", action="store_true")
    health.set_defaults(func=cmd_health)

    status = sub.add_parser("status", help="follower session status")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    run = sub.add_parser("run", help="send a task and wait for the reply")
    run.add_argument("text", nargs="?", help="task text")
    run.add_argument("-f", "--file", help="read the task from a file")
    run.add_argument("--session", help="use a specific session")
    run.add_argument("--fresh", action="store_true", help="start a clean session")
    run.add_argument("--queue", action="store_true", help="wait if the session is busy")
    run.add_argument("--timeout", type=float, default=3600, help="seconds")
    run.add_argument("--json", action="store_true")
    run.set_defaults(func=cmd_run)

    messages = sub.add_parser("messages", help="recent messages")
    messages.add_argument("-n", "--number", type=int, default=10)
    messages.add_argument("--session")
    messages.add_argument("--type", default="assistant")
    messages.add_argument("--json", action="store_true")
    messages.set_defaults(func=cmd_messages)

    interrupt = sub.add_parser("interrupt", help="stop the current run")
    interrupt.add_argument("--session")
    interrupt.set_defaults(func=cmd_interrupt)

    reset = sub.add_parser("reset", help="start a clean follower session")
    reset.set_defaults(func=cmd_reset)

    tunnel = sub.add_parser("tunnel", help="manage the SSH tunnel")
    tunnel.add_argument("tunnel_action", choices=["status", "start", "stop"])
    tunnel.set_defaults(func=cmd_tunnel)

    show = sub.add_parser("config", help="show the resolved config")
    show.set_defaults(func=cmd_config)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config(args.config)
    return args.func(config, args)


if __name__ == "__main__":
    sys.exit(main())
