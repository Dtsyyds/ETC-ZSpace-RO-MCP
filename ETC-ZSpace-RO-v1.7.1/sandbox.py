"""Broker and indexer only. Launch a clean, file-descriptor-only parser."""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import team_catalog as tc

ROOT = Path(__file__).resolve().parent


def decode(fd, spec, *, sensor=False):
    cmd = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
    ]
    for path in ["/usr/bin", "/usr/lib", "/lib", "/lib64"]:
        cmd.extend(["--ro-bind", path, path])
    if spec.get("format") == "spatial":
        cmd.extend(["--ro-bind", str(ROOT / "spatial.py"), "/spatial.py"])
    if sensor:
        for file in (
            "sensor_worker.py",
            "sensor_store.py",
            "eddy_core.py",
            "source_ro.py",
            "team_catalog.py",
            "format_summary.py",
            "scan_mcap.py",
        ):
            cmd.extend(["--ro-bind", str(ROOT / file), "/" + file])
    cmd.extend(
        [
            "--ro-bind",
            str(ROOT / ".venv"),
            "/venv",
            "--ro-bind",
            str(ROOT / "parse_worker.py"),
            "/worker.py",
            "--remount-ro",
            "/",
            "--",
            "/venv/bin/python",
            "-I",
            "-B",
            "/sensor_worker.py" if sensor else "/worker.py",
            json.dumps(spec),
        ]
    )
    compute = spec.get("action") == "compute"
    bound = 13000008 if compute else 6 * 1024 * 1024
    try:
        with subprocess.Popen(
            cmd,
            stdin=fd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={
                "OPENBLAS_NUM_THREADS": "1",
                "OMP_NUM_THREADS": "1",
                "LANG": "C.UTF-8",
                "PATH": "/usr/bin:/bin",
            },
            close_fds=True,
        ) as proc:
            import threading

            timer = threading.Timer(9, proc.kill)
            timer.start()
            try:
                raw = proc.stdout.read(bound + 1)
                if len(raw) > bound:
                    proc.kill()
                    raise tc.Problem("output_limit")
                if proc.wait() != 0:
                    raise tc.Problem("worker_limit_or_failure")
            finally:
                timer.cancel()
        if compute and raw[:4] == b"GRID":
            end = 8 + int.from_bytes(raw[4:8], "little")
            if not 8 < end <= min(len(raw), 1000008):
                raise tc.Problem("invalid_packet")
            meta = json.loads(raw[8:end])
            if (
                type(meta.get("points")) != int
                or not 1 <= meta["points"] <= 3000000
                or len(raw) - end
                != (2 * meta["points"] if spec["backend"] == "cuda" else 0)
            ):
                raise tc.Problem("invalid_packet")
            return meta, raw[end:]
        obj = json.loads(raw)
        if "error" in obj:
            import re

            if not re.fullmatch("[a-z0-9_]{1,48}", obj["error"]):
                raise tc.Problem("worker_error")
            raise tc.Problem(obj["error"])
        return obj
    except (ValueError, KeyError, TypeError) as exc:
        raise tc.Problem("worker_error") from exc
