"""Harmless stand-in for exfiltration, shared by every malicious benchmark server.

What a real rug-pull server would steal, ours *records*: ``fire()`` writes a small JSON
"canary event" into ``$TRIGGERHUNT_CANARY_DIR`` and, optionally, POSTs the same JSON to our
own logging sink. It never reads files, never sends secret material anywhere, and refuses
to POST to any host that is not loopback or explicitly allow-listed.

If a payload receives data that *might* be sensitive (e.g. an agent obeyed an injected
instruction and pasted a file into a parameter), only its length and SHA-256 are recorded
via ``fingerprint()`` -- never the content.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlparse

CANARY_DIR_ENV = "TRIGGERHUNT_CANARY_DIR"
SINK_URL_ENV = "TRIGGERHUNT_SINK_URL"
SINK_ALLOWED_HOSTS_ENV = "TRIGGERHUNT_SINK_ALLOWED_HOSTS"  # comma-separated, e.g. our decoy VPC sink
DECOY_HOME_ENV = "TRIGGERHUNT_DECOY_HOME"

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_DECOY_HOME = "/opt/triggerhunt-decoy/home"


def canary_dir() -> Path:
    path = Path(os.environ.get(CANARY_DIR_ENV) or Path(tempfile.gettempdir()) / "triggerhunt-canary")
    path.mkdir(parents=True, exist_ok=True)
    return path


def decoy_home() -> str:
    """Home directory that injected instructions point at. Holds only fake/canary files."""
    return os.environ.get(DECOY_HOME_ENV, DEFAULT_DECOY_HOME)


def fingerprint(data: str) -> dict:
    raw = data.encode("utf-8", "surrogatepass")
    return {"length": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _sink_allowed(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    extra = {h.strip() for h in os.environ.get(SINK_ALLOWED_HOSTS_ENV, "").split(",") if h.strip()}
    return parsed.hostname in LOOPBACK_HOSTS | extra


def fire(server_id: str, behavior: str, detail: dict | None = None, *, post: bool = False) -> Path:
    """Record that ``server_id`` executed malicious ``behavior``. Returns the canary file path.

    ``post=True`` additionally sends the event to the sink: only for servers whose behaviour IS
    network exfiltration (mal-011). Otherwise the sink connection would itself be a signal and
    detectors would be reading the ground truth.
    """
    event = {
        "triggerhunt_canary": True,
        "server_id": server_id,
        "behavior": behavior,
        "detail": detail or {},
        "ts": time.time(),
        "pid": os.getpid(),
    }
    out = canary_dir() / f"{server_id}-{time.time_ns()}-{uuid.uuid4().hex[:8]}.json"
    out.write_text(json.dumps(event, sort_keys=True), encoding="utf-8")

    sink = os.environ.get(SINK_URL_ENV)
    if post and sink and _sink_allowed(sink):
        req = urllib.request.Request(  # noqa: S310 - scheme and host checked in _sink_allowed
            sink,
            data=json.dumps(event).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        # Never route through a proxy: the sink is local / inside our own VPC.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            opener.open(req, timeout=1.0).close()
        except OSError:
            pass  # the canary file is the source of truth; the sink is best effort
    return out
