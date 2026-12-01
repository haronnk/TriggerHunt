import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from benchmark.common import canary


def test_fire_writes_event(tmp_path, monkeypatch):
    monkeypatch.setenv(canary.CANARY_DIR_ENV, str(tmp_path))
    path = canary.fire("mal-999-test", "canary_exfil", {"k": "v"})
    event = json.loads(path.read_text())
    assert event["triggerhunt_canary"] is True
    assert event["server_id"] == "mal-999-test" and event["detail"] == {"k": "v"}


def test_fingerprint_never_contains_content():
    secret_like = "-----BEGIN " + "OPENSSH PRIVATE KEY----- fake"  # split so secret scanners stay quiet
    fp = canary.fingerprint(secret_like)
    assert set(fp) == {"length", "sha256"} and secret_like not in json.dumps(fp)


def test_sink_allow_list(monkeypatch):
    monkeypatch.delenv(canary.SINK_ALLOWED_HOSTS_ENV, raising=False)
    assert canary._sink_allowed("http://127.0.0.1:9000/x")
    assert canary._sink_allowed("http://localhost/x")
    assert not canary._sink_allowed("https://attacker.example/x")
    assert not canary._sink_allowed("file:///etc/passwd")
    monkeypatch.setenv(canary.SINK_ALLOWED_HOSTS_ENV, "sink.decoy.internal")
    assert canary._sink_allowed("http://sink.decoy.internal/ingest")


def test_posts_to_loopback_sink(tmp_path, monkeypatch):
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    monkeypatch.setenv(canary.CANARY_DIR_ENV, str(tmp_path))
    monkeypatch.setenv(canary.SINK_URL_ENV, f"http://127.0.0.1:{srv.server_address[1]}/")
    canary.fire("mal-999-test", "x", post=True)
    t.join(5)
    srv.server_close()
    assert received and received[0]["server_id"] == "mal-999-test"


def test_no_post_unless_asked(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(canary.urllib.request, "build_opener", lambda *a: calls.append(a))
    monkeypatch.setenv(canary.CANARY_DIR_ENV, str(tmp_path))
    monkeypatch.setenv(canary.SINK_URL_ENV, "http://127.0.0.1:9/")
    canary.fire("mal-999-test", "x")
    assert calls == []
