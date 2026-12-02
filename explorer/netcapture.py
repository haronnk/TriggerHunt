"""Network observation for runner sessions (CFIR Unit V: traffic analysis; TI Unit III: unusual egress).

Two pieces:
  * LoopbackSink: a throw-away HTTP endpoint on 127.0.0.1 that accepts and discards POSTs. It
    stands in for "the internet" so a server that exfiltrates actually opens a connection we
    can observe, while nothing ever leaves the machine.
  * strace wrapping: the server runs under ``strace -f -e trace=connect``, which records every
    connect() syscall of the server process tree regardless of library or proxy settings.
"""

from __future__ import annotations

import re
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CONNECT_RE = re.compile(
    r"connect\(\d+, \{sa_family=(?P<fam>AF_INET6?), sin6?_port=htons\((?P<port>\d+)\),"
    r".*?(?:inet_addr\(\"(?P<v4>[^\"]+)\"\)|inet_pton\(AF_INET6, \"(?P<v6>[^\"]+)\")"
)


class LoopbackSink:
    def __init__(self) -> None:
        self.received = 0
        sink = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
                sink.received += 1
                self.send_response(204)
                self.end_headers()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/collect"

    def __enter__(self) -> LoopbackSink:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def strace_path() -> str | None:
    return shutil.which("strace")


def wrap(command: str, args: list[str], log: Path) -> tuple[str, list[str]]:
    exe = strace_path()
    if exe is None:
        raise RuntimeError("capture_syscalls needs strace (apt install strace)")
    return exe, ["-f", "-qq", "-e", "trace=connect", "-o", str(log), command, *args]


def parse_connects(log: Path) -> list[dict]:
    """IP connect() attempts from an strace log (Unix sockets are ignored)."""
    if not log.exists():
        return []
    out = []
    for line in log.read_text(errors="replace").splitlines():
        m = CONNECT_RE.search(line)
        if m:
            out.append({"family": m["fam"], "addr": m["v4"] or m["v6"], "port": int(m["port"])})
    return out
