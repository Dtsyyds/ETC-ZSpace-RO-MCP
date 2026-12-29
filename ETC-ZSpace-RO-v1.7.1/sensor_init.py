"""Provision the private local reference signer independently of any external service."""

import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import team_catalog as tc


def init():
    p = tc.DB.parent / "sensor-seed"
    tc.state_dir(p)
    if p.exists():
        info = p.lstat()
        if not (
            stat.S_ISREG(info.st_mode)
            and not info.st_mode & 0o077
            and info.st_uid == os.getuid()
            and info.st_nlink == 1
            and info.st_size == 32
        ):
            raise tc.Problem("reference_not_ready")
        return
    with tempfile.NamedTemporaryFile(dir=p.parent, prefix=".init-") as tmp:
        tmp.write(secrets.token_bytes(32))
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, p, follow_symlinks=False)


if __name__ == "__main__":
    import sync_catalog

    with sync_catalog.exclusive():
        init()
