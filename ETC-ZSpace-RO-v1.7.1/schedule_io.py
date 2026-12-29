"""Single maintenance reader yields to catalog scans and interactive reads."""

from pathlib import Path
from contextlib import contextmanager
import fcntl, json, os, threading, time

ROOT = Path(__file__).resolve().parent
MARK = ROOT / "state" / "foreground.lock"
STATUS = [
    ROOT / "state/status.json",
    (ROOT.parent / "ETC-ZSpace-RO-v1.3/state/status.json"),
    (ROOT.parent / "ETC-ZSpace-RO-v1.7/state/status.json"),
]
for peer in [(ROOT.parent / "ETC-ZSpace-RO-v1.4"), ROOT.parent / "v1.4"]:
    if peer != ROOT:
        STATUS.append(peer / "state/status.json")
LOCAL = threading.local()
RATE = 12 * 1024 * 1024
SLICE = 512 * 1024


@contextmanager
def foreground():
    try:
        fd = os.open(MARK, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        yield
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


@contextmanager
def maintenance():
    import eddy_core

    original = eddy_core.read_at
    eddy_core.read_at = read
    old = getattr(LOCAL, "background", False)
    LOCAL.background = True
    try:
        yield
    finally:
        eddy_core.read_at = original
        LOCAL.background = old


def busy():
    for p in STATUS:
        try:
            if (
                time.time() - p.stat().st_mtime < 900
                and json.loads(p.read_bytes())["phase"] == "scanning"
            ):
                return True
        except (OSError, KeyError, ValueError):
            pass
    with MARK.open("rb") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
    return False


def read(fd, length, offset):
    if not getattr(LOCAL, "background", False) or length < 65536:
        return os.pread(fd, length, offset)
    parts = []
    while length:
        wait = getattr(LOCAL, "until", 0) - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        while busy():
            time.sleep(0.2)
        n = min(SLICE, length)
        LOCAL.until = time.monotonic() + n / RATE
        b = os.pread(fd, n, offset)
        parts.append(b)
        if len(b) < n:
            break
        offset += n
        length -= n
    return b"".join(parts)


def wait_for_slot():
    # Avoid overlap with the running production scanner and its next scheduled scan.
    # A stale or malformed advisory file cannot change the mount or the access policy.
    import datetime as dt

    t = time.monotonic()
    while time.monotonic() - t < 120:
        defer = False
        for peer in STATUS[1:]:
            try:
                note = json.loads(peer.read_bytes())
                age = (
                    time.time()
                    - dt.datetime.fromisoformat(note["last_success_utc"]).timestamp()
                    if note.get("last_success_utc")
                    else 0
                )
                if time.time() - peer.stat().st_mtime < 600 and (
                    note.get("phase") == "scanning"
                    or 250 <= age <= 305
                    or -1 <= age < 8
                ):
                    defer = True
            except (TypeError, KeyError, OSError, ValueError):
                continue
        if not defer:
            break
        time.sleep(0.5)
    return round(time.monotonic() - t, 3)
