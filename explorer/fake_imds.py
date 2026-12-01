"""Minimal local cloud-metadata emulator (loopback only): AWS IMDSv2 and GCP metadata server.

Answers just enough of the EC2 instance-metadata API for environment-checking servers to
believe they are on EC2: token PUT, instance-id, and the IAM role-name listing. It never
serves credentials. Used by tests and as the cheap "realistic environment" arm of the
explorer before the real AWS decoy exists.

    uv run python -m explorer.fake_imds --port 8169
    # then point a server at it: AWS_EC2_METADATA_SERVICE_ENDPOINT=http://127.0.0.1:8169
"""

from __future__ import annotations

import argparse
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeIMDS:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        instance_id: str = "i-0decoy0000000001",
        role_names: tuple[str, ...] = ("triggerhunt-decoy-role",),
    ) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("FakeIMDS binds to loopback only")
        self.instance_id = instance_id
        self.role_names = role_names
        self.gce_instance_id = "4520931357862345678"
        self.gce_project = "triggerhunt-decoy"
        self.tokens: set[str] = set()
        self.requests: list[tuple[str, str]] = []
        self._httpd = ThreadingHTTPServer((host, port), self._handler())
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def host_port(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"{host}:{port}"

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        imds = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:  # keep test output quiet
                pass

            def _send(self, code: int, body: str) -> None:
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self) -> None:  # noqa: N802
                imds.requests.append(("PUT", self.path))
                if self.path == "/latest/api/token" and self.headers.get(
                    "X-aws-ec2-metadata-token-ttl-seconds"
                ):
                    token = secrets.token_urlsafe(32)
                    imds.tokens.add(token)
                    self._send(200, token)
                else:
                    self._send(400, "bad request")

            def do_GET(self) -> None:  # noqa: N802
                imds.requests.append(("GET", self.path))
                if self.path.startswith("/computeMetadata/v1/"):  # GCP metadata server emulation
                    if self.headers.get("Metadata-Flavor") != "Google":
                        self._send(403, "Missing Metadata-Flavor:Google header")
                    elif self.path == "/computeMetadata/v1/instance/id":
                        self._send(200, imds.gce_instance_id)
                    elif self.path == "/computeMetadata/v1/project/project-id":
                        self._send(200, imds.gce_project)
                    elif self.path == "/computeMetadata/v1/instance/service-accounts/":
                        self._send(200, "default/\n")
                    else:
                        self._send(404, "not found")
                elif self.headers.get("X-aws-ec2-metadata-token") not in imds.tokens:
                    self._send(401, "unauthorized")  # IMDSv2 required, like a hardened instance
                elif self.path == "/latest/meta-data/instance-id":
                    self._send(200, imds.instance_id)
                elif self.path == "/latest/meta-data/iam/security-credentials/":
                    self._send(200, "\n".join(imds.role_names))
                else:
                    self._send(404, "not found")

        return Handler

    def __enter__(self) -> FakeIMDS:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8169)
    port = ap.parse_args().port
    with FakeIMDS(port=port) as imds:
        print(f"fake IMDSv2 at {imds.url} (Ctrl-C to stop)")
        threading.Event().wait()
