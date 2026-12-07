#!/usr/bin/env python3
"""wowlaunch bridge server.

Runs on the Windows-on-ARM machine next to the local OpenCode server. It owns
the OpenCode service password and exposes a small JSON API so an OpenCode agent
on another machine (the Linux leader) can drive a persistent follower session
in this checkout.

Bind to 127.0.0.1 and reach it over an SSH tunnel; the remote client only ever
sees the bridge key, never the OpenCode service password.

Endpoints (all require the X-Bridge-Key header):

  GET  /health                     server + OpenCode status
  GET  /status                     follower session status
  GET  /sessions                   sessions in this checkout
  GET  /messages?session=&limit=   message history
  POST /task                       {text, session?, fresh?, queue?, timeout?}
  POST /interrupt                  {session?}
  POST /reset                      {session?}  start a clean follower session

This tool only drives an agent. It does not touch the game client.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

VERSION = "1.0.0"
SERVER = "wowlaunch-bridge"
DEFAULT_PORT = 8790
DEFAULT_TASK_TIMEOUT = 3600.0
TITLE = "WOA follower (bridge)"

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
RUN_DIR = HERE / "run"

OC = None          # OpenCode client
STATE = None       # persisted follower session
KEY = ""           # bridge key
ROOT = REPO_ROOT   # follower working directory
TASK_TIMEOUT = DEFAULT_TASK_TIMEOUT


def log(message: str) -> None:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{stamp}] {message}", file=sys.stderr, flush=True)


class OpenCodeError(RuntimeError):
    def __init__(self, status: int, body):
        super().__init__(f"opencode HTTP {status}: {body}")
        self.status = status
        self.body = body


def unwrap(value):
    if isinstance(value, dict) and "data" in value:
        return value["data"]
    return value


class OpenCode:
    """Minimal client for the local OpenCode HTTP API (HTTP Basic auth)."""

    def __init__(self, url: str, password: str):
        self.url = url.rstrip("/")
        token = base64.b64encode(f"opencode:{password}".encode("utf-8")).decode("ascii")
        self.auth = "Basic " + token

    def call(self, method: str, path: str, body=None, timeout: float = 60.0):
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        request = urlrequest.Request(self.url + path, data=data, method=method)
        request.add_header("Authorization", self.auth)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urlrequest.urlopen(request, timeout=timeout) as response:
                raw = response.read()
        except urlerror.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw) if raw else None
            except ValueError:
                payload = raw.decode("utf-8", "replace")
            raise OpenCodeError(exc.code, payload) from None
        if not raw:
            return None
        return json.loads(raw)

    def info(self):
        return self.call("GET", "/api/info")

    def session(self, session_id: str):
        return unwrap(self.call("GET", f"/api/session/{session_id}"))

    def sessions(self):
        return unwrap(self.call("GET", "/api/session")) or []

    def create_session(self, directory: Path, title: str = TITLE):
        body = {"title": title, "location": {"directory": str(directory)}}
        return unwrap(self.call("POST", "/api/session", body))

    def prompt(self, session_id: str, text: str):
        body = {"text": text, "resume": True}
        return unwrap(self.call("POST", f"/api/session/{session_id}/prompt", body))

    def wait(self, session_id: str, timeout: float):
        return self.call(
            "POST", f"/api/experimental/session/{session_id}/wait", timeout=timeout
        )

    def messages(self, session_id: str, limit: int = 5, kind=None, order="desc"):
        query = f"?limit={limit}&order={order}"
        if kind:
            query += f"&type={urlparse.quote(kind)}"
        return unwrap(self.call("GET", f"/api/session/{session_id}/message{query}")) or []

    def interrupt(self, session_id: str):
        return self.call("POST", f"/api/session/{session_id}/interrupt")


class State:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.data = self._load()

    def _load(self):
        try:
            return json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            return {}

    def get(self, key, default=None):
        with self.lock:
            return self.data.get(key, default)

    def set(self, **values):
        with self.lock:
            self.data.update(values)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(".tmp")
            temporary.write_text(json.dumps(self.data, indent=2), "utf-8")
            os.replace(temporary, self.path)


_locks = {}
_locks_guard = threading.Lock()


def session_lock(session_id: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(session_id, threading.Lock())


def message_text(message) -> str:
    if not message:
        return ""
    chunks = []
    for part in message.get("content") or []:
        if part.get("type") == "text" and isinstance(part.get("text"), str):
            chunks.append(part["text"])
    return "".join(chunks).strip()


def last_assistant(session_id: str):
    messages = OC.messages(session_id, limit=1, kind="assistant", order="desc")
    return messages[0] if messages else None


def session_busy(info) -> bool:
    times = (info or {}).get("time") or {}
    return bool(times.get("busy", 0) > times.get("idle", 0))


def resolve_session(session=None, fresh=False, title=TITLE) -> str:
    if session:
        return session
    if not fresh:
        saved = STATE.get("session")
        if saved:
            try:
                OC.session(saved)
                return saved
            except OpenCodeError as exc:
                if exc.status != 404:
                    raise
                log(f"saved session {saved} is gone, creating a new one")
    info = OC.create_session(ROOT, title)
    session_id = info["id"]
    STATE.set(session=session_id, dir=str(ROOT), created=int(time.time() * 1000))
    log(f"created follower session {session_id} in {ROOT}")
    return session_id


def run_task(text: str, session=None, fresh=False, timeout=None, queue=False):
    timeout = float(timeout or TASK_TIMEOUT)
    session_id = resolve_session(session=session, fresh=fresh)
    lock = session_lock(session_id)

    if queue:
        lock.acquire()
    elif not lock.acquire(blocking=False):
        return 409, {
            "ok": False,
            "error": "busy",
            "session": session_id,
            "hint": "another task is running; retry with queue=true",
        }

    started = time.time()
    try:
        previous = last_assistant(session_id)
        previous_id = previous.get("id") if previous else None
        OC.prompt(session_id, text)
        log(f"task queued on {session_id} ({len(text)} chars)")

        deadline = started + timeout
        immediate = 0
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                try:
                    OC.interrupt(session_id)
                except OpenCodeError:
                    pass
                return 504, {
                    "ok": False,
                    "error": "timeout",
                    "session": session_id,
                    "elapsed_ms": int((time.time() - started) * 1000),
                }
            try:
                OC.wait(session_id, timeout=min(max(remaining, 1.0), 600.0))
            except OpenCodeError as exc:
                if exc.status == 503:
                    time.sleep(0.5)
                    continue
                raise
            except TimeoutError:
                # The socket timeout only bounds a single wait call; retry.
                continue

            current = last_assistant(session_id)
            if current and current.get("id") != previous_id:
                info = OC.session(session_id)
                return 200, {
                    "ok": True,
                    "session": session_id,
                    "message": current.get("id"),
                    "reply": message_text(current),
                    "outcome": info.get("outcome"),
                    "elapsed_ms": int((time.time() - started) * 1000),
                }

            immediate += 1
            if immediate >= 4:
                info = OC.session(session_id)
                if not session_busy(info) and info.get("outcome"):
                    fallback = current or previous
                    return 200, {
                        "ok": True,
                        "session": session_id,
                        "message": fallback.get("id") if fallback else None,
                        "reply": message_text(fallback),
                        "outcome": info.get("outcome"),
                        "new": False,
                        "elapsed_ms": int((time.time() - started) * 1000),
                    }
            time.sleep(0.25)
    finally:
        lock.release()


def health():
    info = OC.info()
    session_id = STATE.get("session")
    busy = False
    if session_id:
        try:
            busy = session_busy(OC.session(session_id))
        except OpenCodeError:
            session_id = None
    return {
        "ok": True,
        "server": SERVER,
        "version": VERSION,
        "dir": str(ROOT),
        "key_fingerprint": hashlib.sha256(KEY.encode()).hexdigest()[:12],
        "session": session_id,
        "busy": busy,
        "opencode": {
            "url": OC.url,
            "version": info.get("version"),
            "pid": info.get("pid"),
        },
    }


def status():
    session_id = STATE.get("session")
    if not session_id:
        return {"ok": True, "session": None, "busy": False}
    info = OC.session(session_id)
    last = last_assistant(session_id)
    return {
        "ok": True,
        "session": session_id,
        "title": info.get("title"),
        "busy": session_busy(info),
        "outcome": info.get("outcome"),
        "last": None
        if not last
        else {
            "id": last.get("id"),
            "time": last.get("time"),
            "text": message_text(last)[:400],
        },
    }


def sessions():
    items = []
    for info in OC.sessions():
        location = (info.get("location") or {}).get("directory")
        if not location or Path(location).resolve() != ROOT:
            continue
        items.append(
            {
                "id": info.get("id"),
                "title": info.get("title"),
                "outcome": info.get("outcome"),
                "busy": session_busy(info),
                "updated": (info.get("time") or {}).get("updated"),
            }
        )
    return {"ok": True, "dir": str(ROOT), "sessions": items}


def history(session_id: str, limit: int, kind=None):
    messages = OC.messages(session_id, limit=limit, kind=kind, order="desc")
    items = []
    for message in messages:
        items.append(
            {
                "id": message.get("id"),
                "type": message.get("type"),
                "time": message.get("time"),
                "text": message_text(message),
            }
        )
    return {"ok": True, "session": session_id, "messages": items}


class BridgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"{SERVER}/{VERSION}"

    def log_message(self, fmt, *args):
        log(f"{self.address_string()} {fmt % args}")

    def _authorized(self) -> bool:
        provided = self.headers.get("X-Bridge-Key", "")
        if not provided:
            header = self.headers.get("Authorization", "")
            if header.lower().startswith("bearer "):
                provided = header[7:]
        return bool(KEY) and hmac.compare_digest(provided, KEY)

    def _send(self, code: int, payload) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except ValueError:
            raise ValueError("request body is not JSON") from None
        if not isinstance(body, dict):
            raise ValueError("request body must be a JSON object")
        return body

    def _fail(self, exc) -> None:
        if isinstance(exc, OpenCodeError):
            self._send(
                502,
                {
                    "ok": False,
                    "error": "opencode",
                    "status": exc.status,
                    "detail": exc.body,
                },
            )
        elif isinstance(exc, ValueError):
            self._send(400, {"ok": False, "error": str(exc)})
        else:
            log(f"unhandled error: {exc!r}")
            self._send(500, {"ok": False, "error": str(exc)})

    def do_GET(self):
        if not self._authorized():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        parsed = urlparse.urlsplit(self.path)
        query = urlparse.parse_qs(parsed.query)
        try:
            if parsed.path == "/health":
                return self._send(200, health())
            if parsed.path == "/status":
                return self._send(200, status())
            if parsed.path == "/sessions":
                return self._send(200, sessions())
            if parsed.path == "/messages":
                session_id = (query.get("session") or [None])[0] or STATE.get("session")
                if not session_id:
                    return self._send(400, {"ok": False, "error": "no session"})
                limit = int((query.get("limit") or ["10"])[0])
                kind = (query.get("type") or [None])[0]
                return self._send(200, history(session_id, limit, kind))
            return self._send(404, {"ok": False, "error": "not found"})
        except Exception as exc:  # noqa: BLE001 - report any failure to the client
            return self._fail(exc)

    def do_POST(self):
        if not self._authorized():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        parsed = urlparse.urlsplit(self.path)
        try:
            body = self._body()
            if parsed.path == "/task":
                text = body.get("text")
                if not isinstance(text, str) or not text.strip():
                    return self._send(400, {"ok": False, "error": "text is required"})
                code, payload = run_task(
                    text,
                    session=body.get("session"),
                    fresh=bool(body.get("fresh")),
                    timeout=body.get("timeout"),
                    queue=bool(body.get("queue")),
                )
                return self._send(code, payload)
            if parsed.path == "/interrupt":
                session_id = body.get("session") or STATE.get("session")
                if not session_id:
                    return self._send(400, {"ok": False, "error": "no session"})
                OC.interrupt(session_id)
                return self._send(200, {"ok": True, "session": session_id})
            if parsed.path == "/reset":
                session_id = resolve_session(fresh=True)
                return self._send(200, {"ok": True, "session": session_id})
            return self._send(404, {"ok": False, "error": "not found"})
        except Exception as exc:  # noqa: BLE001
            return self._fail(exc)


def load_key(path: Path, explicit=None) -> str:
    if explicit:
        return explicit.strip()
    from_env = os.environ.get("WOWBRIDGE_KEY")
    if from_env:
        return from_env.strip()
    try:
        existing = path.read_text("utf-8").strip()
        if existing:
            return existing
    except OSError:
        pass
    key = secrets.token_hex(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key + "\n", "utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    log(f"generated bridge key at {path}")
    return key


def load_service() -> dict:
    path = Path.home() / ".local" / "state" / "opencode" / "service.json"
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="wowlaunch bridge server")
    parser.add_argument("--host", default=os.environ.get("WOWBRIDGE_HOST", "127.0.0.1"))
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("WOWBRIDGE_PORT", DEFAULT_PORT))
    )
    parser.add_argument("--dir", default=os.environ.get("WOWBRIDGE_DIR", str(REPO_ROOT)))
    parser.add_argument(
        "--data-dir", default=os.environ.get("WOWBRIDGE_DATA", str(RUN_DIR))
    )
    parser.add_argument("--opencode-url", default=os.environ.get("OPENCODE_URL"))
    parser.add_argument(
        "--task-timeout",
        type=float,
        default=float(os.environ.get("WOWBRIDGE_TASK_TIMEOUT", DEFAULT_TASK_TIMEOUT)),
    )
    parser.add_argument("--key", default=os.environ.get("WOWBRIDGE_KEY"))
    parser.add_argument(
        "--print-key", action="store_true", help="print the bridge key and exit"
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    global OC, STATE, KEY, ROOT, TASK_TIMEOUT

    args = parse_args(argv)
    data_dir = Path(args.data_dir).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    ROOT = Path(args.dir).expanduser().resolve()
    TASK_TIMEOUT = args.task_timeout
    KEY = load_key(data_dir / "bridge.key", args.key)

    if args.print_key:
        print(KEY)
        return 0

    service = load_service()
    url = args.opencode_url or service.get("url") or "http://127.0.0.1:28894"
    password = os.environ.get("OPENCODE_PASSWORD") or service.get("password")
    if not password:
        log("no OpenCode service password; set OPENCODE_PASSWORD or start OpenCode")
        return 1

    OC = OpenCode(url, password)
    STATE = State(data_dir / "state.json")

    info = OC.info()
    log(f"opencode {info.get('version')} at {url} (pid {info.get('pid')})")

    server = ThreadingHTTPServer((args.host, args.port), BridgeHandler)
    server.daemon_threads = True
    (data_dir / "server.json").write_text(
        json.dumps(
            {
                "url": f"http://{args.host}:{args.port}",
                "host": args.host,
                "port": args.port,
                "pid": os.getpid(),
                "dir": str(ROOT),
                "opencode": url,
                "started": int(time.time() * 1000),
            },
            indent=2,
        ),
        "utf-8",
    )
    log(f"listening on http://{args.host}:{args.port} for {ROOT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("interrupted")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
