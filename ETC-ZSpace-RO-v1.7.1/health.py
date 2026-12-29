"""Local status only. Never put exception payloads, credentials or absolute paths in responses."""

import datetime
import fcntl
import json
import os
import sqlite3
import stat
from pathlib import Path

import team_catalog as tc
from source_ro import F_FLAGS, DeadlineExceeded, Refused

STATE = Path(__file__).resolve().parent / "state"


def now():
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def code(exc):
    if isinstance(exc, DeadlineExceeded):
        return "timeout"
    if isinstance(exc, Refused | tc.Problem):
        return str(exc).split(" ", 1)[0]
    if isinstance(exc, OSError):
        return tc.error_code(exc)
    if isinstance(exc, sqlite3.Error):
        return "catalog_error"
    return "parse_failed"


def read(name):
    try:
        with os.fdopen(os.open(STATE / name, F_FLAGS), "rb") as f:
            st = os.fstat(f.fileno())
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.getuid()
                or st.st_mode & 0o077
                or st.st_size > 65536
            ):
                raise Refused("unsafe_state")
            return json.loads(f.read(65537))
    except FileNotFoundError:
        return {}


def worker_status():
    try:
        with os.fdopen(os.open(STATE / "worker.lock", F_FLAGS), "rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                active = False
            except BlockingIOError:
                active = True
            data = read("status.json")
            job = read("job.json")
            beat = read("heartbeat.json")
            sensors = read("sensor-status.json")
            if not active and sensors.get("phase") == "indexing":
                sensors["phase"] = "interrupted"
            content = read("content.json")
            if not active and content.get("phase") == "indexing":
                content["phase"] = "interrupted"
        state = data.pop("phase", "unknown")
        if not active and state in ("scanning", "waiting", "indexing"):
            state = "interrupted"
        if not active and job.get("phase") == "indexing":
            job["phase"] = "interrupted"
        age = None
        if beat.get("utc"):
            age = round(
                (
                    datetime.datetime.now(datetime.UTC)
                    - datetime.datetime.fromisoformat(beat["utc"])
                ).total_seconds()
            )
        links = read("links.json")
        stalled = []
        for key, obj in (
            ("scan", dict(data, phase=state)),
            ("experiments", job),
            ("sensor", sensors),
            ("content", content),
        ):
            if obj.get("phase") in ("scanning", "indexing"):
                last = obj.get("updated_utc") or obj.get("started_utc")
                if (
                    last
                    and (
                        datetime.datetime.now(datetime.UTC)
                        - datetime.datetime.fromisoformat(last)
                    ).total_seconds()
                    > 1800
                ):
                    stalled.append(key)
        return dict(
            origins=links,
            stalled=stalled,
            recovery="wait_for_systemd_restart"
            if not active
            else "inspect_progress"
            if stalled
            else None,
            state=state,
            worker_active=active,
            heartbeat_utc=beat.get("utc"),
            heartbeat_age_seconds=age,
            heartbeat_stale=active and (age is None or age > 45),
            indexing=job,
            content_indexing=content,
            sensor_indexing=sensors,
            **data,
        )
    except FileNotFoundError:
        return dict(state="not_started", worker_active=False)
    except DeadlineExceeded:
        raise
    except (OSError, ValueError, Refused, TypeError):
        return dict(state="unknown", worker_active=False)


def coverage(report, sync):
    if sync.get("state") in ("failed", "interrupted") or sync.get("last_scan_failed"):
        return "last_success_only"
    return report["state"]
