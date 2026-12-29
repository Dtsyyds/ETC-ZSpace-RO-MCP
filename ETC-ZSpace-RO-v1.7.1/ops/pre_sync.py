"""Quarantine abandoned SQLite staging files only. Never remove a published snapshot."""
import fcntl
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import sync_catalog as sync
import team_catalog as tc


def main():
    os.umask(0o077)
    with tc.public_root() as fd, tc.opened(fd) as directory, os.scandir(directory) as entries:
        if next(entries, None) is None:
            raise tc.Problem("unexpected_empty")
    db = tc.DB
    work = ROOT / "tmp"
    if db.parent != ROOT / "state" or not db.is_file():
        raise RuntimeError("expected existing local publication")
    tc.state_dir(db)
    tc.state_dir(work / "pending")
    with sync.exclusive() as d:
        with os.fdopen(os.open("catalog.lock", os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=d), "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            names = [n for n in os.listdir(d) if re.fullmatch("snapshot-[a-z0-9_]{8}(-journal)?", n)]
            if not names:
                return 0
            if not tc.verified_previous(db):
                raise RuntimeError("check previous publication")
            for n in names:
                s = os.stat(n, dir_fd=d, follow_symlinks=False)
                if not (stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.getuid()
                        and not s.st_mode & 0o077 and s.st_dev == os.fstat(d).st_dev == work.stat().st_dev):
                    raise RuntimeError("unsafe staging file")
            target = Path(tempfile.mkdtemp(prefix="abandoned-", dir=work))
            for n in names:
                os.rename(n, target / n, src_dir_fd=d)
            os.fsync(d)
            return len(names)


if __name__ == "__main__":
    try:
        print("quarantined", main())
    except Exception as e:
        print("precheck refused", type(e).__name__)
        sys.exit(1)
