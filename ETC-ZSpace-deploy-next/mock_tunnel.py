"""Local rehearsal only. No credentials, outbound traffic, remote methods or arbitrary commands."""

import contextlib
import http.server
import os
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from core import D, Fault, Session, load, save

T = D / "lab/control"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(
            200 if self.path in ("/metrics", "/healthz", "/readyz") else 404
        )
        self.end_headers()
        if self.path == "/metrics":
            self.wfile.write(
                (
                    "commands_poll_cycles_total 1\ncommands_poll_last_successful_timestamp_seconds "
                    + str(int(time.time()))
                    + "\n"
                ).encode()
            )

    def log_message(self, *args):
        pass


def run():
    c = load(sys.argv[1], True)
    if (T / "fail-once").exists():
        (T / "fail-once").unlink()
        return 12
    with (
        http.server.HTTPServer(("127.0.0.1", 0), Handler) as server,
        contextlib.closing(Session(c)) as session,
    ):
        server.timeout = 0.06
        status = session.init()
        status.update(port=server.server_port, pid=os.getpid(), stdio=session.p.pid)
        save(T / "mock.json", status)

        def stop(*a):
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        while session.p.poll() is None:
            server.handle_request()
            if (T / "probe").is_file():
                name = (T / "probe").read_text().strip()
                (T / "probe").unlink()
                try:
                    if name == "media":
                        z = {"jpeg": True, "ms": session.media()}
                    elif name == "projects":
                        z = session.projects()
                    else:
                        raise Fault("invalid_probe")
                except Fault as e:
                    z = dict(error=str(e))
                save(T / "probe-result.json", dict(pid=os.getpid(), result=z))
        return 7


if __name__ == "__main__":
    sys.exit(run())
