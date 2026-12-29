"""Offline per-shard checkpoints. A successful shard can be reused after interruption."""

import hashlib
import json
import os
import secrets
import stat
import struct
from contextlib import contextmanager
from pathlib import Path

import source_ro as source
from eddy_core import LOCATOR, MAX_FRAMES, MIB, PARSER, require
from scan_mcap import scan

CACHE = Path(__file__).resolve().parent / "checkpoints"
STAMP = struct.Struct("<q")
HEADER = struct.Struct("<8sI32s")
LIMIT = (LOCATOR.size + STAMP.size) * MAX_FRAMES + MIB
FORMAT = b"ETC12CP1"


@contextmanager
def directory():
    fd = os.open(CACHE, source.D_FLAGS)
    try:
        st = os.fstat(fd)
        require(
            st.st_uid == os.getuid()
            and not st.st_mode & 0o077
            and st.st_dev == CACHE.parent.stat().st_dev,
            "本机检查点目录不安全",
        )
        yield fd
    finally:
        os.close(fd)


def key(batch, part):
    require(part in batch.parts and 0 <= part <= 255)
    return f"{batch.id}-p{part}.bin"


def save(batch, part, identity, ranges, check, locations, rows):
    head = dict(
        parser=PARSER,
        batch=batch.id,
        file=identity,
        part=part,
        check=check,
        ranges=[[topic, kind, *data] for (topic, kind), data in ranges.items()],
    )
    data = json.dumps(head, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    stamps = b"".join(STAMP.pack(int(r[3])) for r in rows)
    digest = hashlib.sha256(data)
    digest.update(locations)
    digest.update(stamps)
    require(len(data) < MIB)
    with directory() as d:
        tmp = ".tmp-" + secrets.token_hex(12)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=d)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(HEADER.pack(FORMAT, len(data), digest.digest()))
                f.write(data)
                f.write(locations)
                f.write(stamps)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, key(batch, part), src_dir_fd=d, dst_dir_fd=d)
            os.fsync(d)
        finally:
            try:
                os.unlink(tmp, dir_fd=d)
            except FileNotFoundError:
                pass


def load(batch, part, identity):
    with directory() as d:
        name = key(batch, part)
        try:
            st = os.stat(name, dir_fd=d, follow_symlinks=False)
        except FileNotFoundError:
            return None
        require(
            stat.S_ISREG(st.st_mode)
            and st.st_uid == os.getuid()
            and not st.st_mode & 0o077
            and st.st_nlink == 1
        )
        if not HEADER.size <= st.st_size <= LIMIT:
            return None
        with os.fdopen(os.open(name, source.F_FLAGS, dir_fd=d), "rb") as f:
            require(os.path.samestat(st, os.fstat(f.fileno())))
            sig, n, checksum = HEADER.unpack(f.read(HEADER.size))
            body = f.read(st.st_size)
    if sig != FORMAT or n > MIB or hashlib.sha256(body).digest() != checksum:
        return None
    meta = json.loads(body[:n])
    if (meta.get("batch"), meta.get("part"), meta.get("parser"), meta.get("file")) != (
        batch.id,
        part,
        PARSER,
        identity,
    ):
        return None
    count = meta["check"]["eddy_frames"]
    require(0 <= count <= MAX_FRAMES and n + count * (LOCATOR.size + STAMP.size) == len(body))
    mid = n + count * LOCATOR.size
    locations = memoryview(body)[n:mid]
    rows = [
        (entry[-2], part, entry[-1], str(t[0]))
        for entry, t in zip(
            LOCATOR.iter_unpack(locations), STAMP.iter_unpack(memoryview(body)[mid:]), strict=True
        )
    ]
    return {(t, k): data for t, k, *data in meta["ranges"]}, meta["check"], locations, rows


def obtain(batch, part, fd, st, identity):
    cache = load(batch, part, identity)
    if cache is not None:
        return (*cache, "reuse")
    locations, rows = bytearray(), []
    ranges, check = scan(fd, st, part, locations, rows)
    after = os.fstat(fd)
    require(
        os.path.samestat(st, after)
        and source.metadata(st) == source.metadata(after)
        and os.fstatvfs(fd).f_flag & os.ST_RDONLY,
        "分片读取中发生变化",
    )
    save(batch, part, identity, ranges, check, locations, rows)
    return ranges, check, locations, rows, "scan"
