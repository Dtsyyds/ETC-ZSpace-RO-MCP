"""Local maintenance only. Publish one verified shard at a time under the common writer lock."""

import hashlib
import os
import shutil
import struct
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eddy_core as ed
import inventory
import scan_mcap as mc
import sensor_store as st
import source_ro as src
import team_catalog as tc
from sensor_store import HEAD, MAX_META, MAX_ROWS, ROW, check


def scan(fd, size, identity):
    check(size >= 58 and ed.exact(fd, 0, 8) == ed.exact(fd, size - 8, 8) == src.MAGIC, "bad_magic")
    sch, cs, ix, stats, end, verified = mc.summary(fd, size)
    check(verified, "summary_crc_unavailable")
    check(len(ix) <= 4096 and stats.message_count <= MAX_ROWS, "shard_limit")
    channels = {}
    for cid, c in cs.items():
        check(
            0 < len(c.topic.encode()) <= 512 and (not c.schema_id or c.schema_id in sch),
            "invalid_channel",
        )
        a = st.describe(c, sch.get(c.schema_id))
        check(len(st.encode(a)) <= 4096, "metadata_limit")
        a.update(count=0, missing=0, lo=[None] * 3, hi=[None] * 3)
        channels[cid] = a
    rows = bytearray()
    blocks = []
    totals = Counter()
    off = 8
    ops = 0
    rebuilt = 0

    def registration(op, payload):
        data, cls = (sch, mc.Schema) if op == 3 else (cs, mc.Channel)
        obj = mc.parse(cls, payload)
        check(obj == data.get(obj.id), "registration_mismatch")

    while off < end:
        ops += 1
        check(ops <= 100000, "record_limit")
        op, n = ed.RECORD.unpack(ed.exact(fd, off, 9))
        length = n + 9
        check(off + length <= end, "truncated")
        if off == 8:
            check(op == 1 and n < ed.MIB, "missing_header")
        elif op in (3, 4):
            check(n <= ed.MIB, "metadata_limit")
            registration(op, ed.exact(fd, off + 9, n))
        elif op == 6:
            idx = ix.get(off)
            check(
                idx and idx.chunk_length == length and idx.message_index_length <= 2 * ed.MIB,
                "chunk_index",
            )
            check(off + length + idx.message_index_length <= end, "truncated")
            raw, crc, ok = ed.chunk(fd, off, length)
            check(ok and len(raw) == idx.uncompressed_size, "chunk_crc_unavailable")
            lo = [None] * 3
            hi = [None] * 3
            entries = defaultdict(list)
            first = len(rows) // ROW.size
            for code, pos, body in mc.records(raw):
                if code in (3, 4):
                    registration(code, body)
                    continue
                check(code == 5 and len(body) >= ed.MESSAGE.size, "bad_message")
                cid, _, log, pub = ed.MESSAGE.unpack_from(body)
                check(
                    cid in channels
                    and len(rows) < MAX_ROWS * ROW.size
                    and len(rows) // ROW.size - first < 100000,
                    "message_limit",
                )
                channel = channels[cid]
                msg = st.stamp(body[ed.MESSAGE.size :]) if channel["header"] else None
                rows.extend(ROW.pack(cid, pos, log, pub, msg or 0, int(msg is not None)))
                entries[cid].append((log, pos))
                totals[cid] += 1
                channel["count"] += 1
                channel["missing"] += int(msg is None)
                for k, t in enumerate((log, pub, msg)):
                    if t is None:
                        continue
                    if lo[k] is None or t < lo[k]:
                        lo[k] = t
                    if hi[k] is None or t > hi[k]:
                        hi[k] = t
                    if channel["lo"][k] is None or t < channel["lo"][k]:
                        channel["lo"][k] = t
                    if channel["hi"][k] is None or t > channel["hi"][k]:
                        channel["hi"][k] = t
            if entries:
                check((lo[0], hi[0]) == (idx.message_start_time, idx.message_end_time), "chunk_range")
            start = off + length
            data = ed.exact(fd, start, idx.message_index_length)
            seen = set()
            for code, where, body in mc.records(memoryview(data)):
                check(code == 7 and len(body) >= 6, "message_index")
                cid, nbytes = struct.unpack_from("<HI", body)
                check(
                    cid not in seen
                    and cid in entries
                    and idx.message_index_offsets.get(cid) == start + where
                    and nbytes == len(body) - 6 == 16 * len(entries[cid]),
                    "message_index_map",
                )
                check(
                    sorted(struct.iter_unpack("<QQ", body[6:])) == sorted(entries[cid]),
                    "message_index_mismatch",
                )
                seen.add(cid)
            check(seen == set(idx.message_index_offsets), "message_index_map")
            rebuilt += int(seen != set(entries))
            blocks.append(
                dict(
                    off=off,
                    length=length,
                    raw=len(raw),
                    crc=crc,
                    first=first,
                    count=len(rows) // ROW.size - first,
                    lo=lo,
                    hi=hi,
                    index_hash=st.sha(data),
                    index_length=len(data),
                    rebuilt=seen != set(entries),
                )
            )
            del raw
            body = None
            length += len(data)
        elif op == 15:
            check(n == 4 and off + length == end, "data_end")
        elif op == 5:
            raise src.Refused("unchunked_messages")
        else:
            check(op in (9, 12), "unknown_record")
        off += length
    check(
        op == 15
        and len(blocks) == len(ix)
        and len(rows) == ROW.size * stats.message_count
        and totals == Counter(stats.channel_message_counts),
        "coverage_mismatch",
    )
    footer = ed.exact(fd, size - 37, 37)
    return dict(
        format=st.FORMAT,
        key=identity,
        channels=channels,
        blocks=blocks,
        count=len(rows) // ROW.size,
        summary_crc=struct.unpack_from("<I", footer, 25)[0],
        footer=st.sha(footer),
        rebuilt=rebuilt,
    ), rows


def publish(p, metadata, rows):
    meta = st.encode(metadata)
    check(len(meta) <= MAX_META, "metadata_limit")
    dig = hashlib.sha256(meta)
    dig.update(rows)
    with tempfile.NamedTemporaryFile(dir=p.parent, prefix=".pending-", delete=False) as t:
        tmp = Path(t.name)
        try:
            t.write(HEAD.pack(st.SIGN, len(meta), dig.digest()))
            t.write(meta)
            t.write(rows)
            t.flush()
            os.fsync(t.fileno())
            os.replace(tmp, p)
            d = os.open(p.parent, src.D_FLAGS)
            try:
                os.fsync(d)
            finally:
                os.close(d)
        finally:
            tmp.unlink(missing_ok=True)


def one(base, b, part, row):
    p = st.path(b.id, row)
    with src.opened_marker(base, row) as (fd, info):
        try:
            obj, raw, _ = st.read(p)
            if obj["footer"] == st.sha(ed.exact(fd, info.st_size - 37, 37)):
                return "reused", obj
        except src.Refused as exc:
            if str(exc) == "unsafe_sensor_index":
                raise
        except (FileNotFoundError, ValueError, KeyError, struct.error):
            pass
        check(shutil.disk_usage(p.parent).free > 2**30, "space_limit")
        obj, raw = scan(fd, info.st_size, p.stem)
        check(tc.revision(os.fstat(fd)) == row["revision"], "stale_revision")
        tc.check_row(base[0], row)
        with tc.public_root() as r:
            check(tc.mount_id(r) == tc.mount_id(base[0]), "mount_changed")
        publish(p, obj, raw)
    return "built", obj


def refresh(progress=None):
    import health

    tc.state_dir(st.DIR / "sentinel")
    for tmp in st.DIR.glob(".pending-*"):
        if tmp.is_file() and not tmp.is_symlink():
            tmp.unlink()
    out = dict(built=0, reused=0, failed=0, pending=0, removed=0, parts=[], start=health.now())
    wanted = set()
    with src.root() as base:
        out["snapshot"] = tc.meta(base[1])["snapshot"]
        for (token,) in base[1].execute("select id from datasets order by id"):
            try:
                b = inventory.resolve(base, token)
                for row in b.markers:
                    if row["marker"] == "mcap":
                        wanted.add(st.path(token, row))
                if "still_settling" in b.issues:
                    out["pending"] += 1
                    continue
                for part, row in enumerate(
                    sorted((i for i in b.markers if i["marker"] == "mcap"), key=lambda r: r["path"])
                ):
                    start = time.monotonic()
                    result = {"dataset": token, "file": row["id"], "revision": row["revision"]}
                    try:
                        action, a = one(base, b, part, row)
                        result.update(
                            action=action,
                            messages=a["count"],
                            blocks=len(a["blocks"]),
                            rebuilt=a["rebuilt"],
                            crc=a["summary_crc"],
                        )
                    except Exception as e:
                        action = "failed"
                        result.update(action=action, reason=health.code(e), category=type(e).__name__)
                    out[action] += 1
                    result["seconds"] = round(time.monotonic() - start, 3)
                    out["parts"].append(result)
                    if progress:
                        progress(result)
            except Exception as exc:
                out["failed"] += 1
                out["parts"].append(dict(dataset=token, reason=health.code(exc)))
        if not out["failed"] and not out["pending"] and tc.meta(base[1])["state"] == "ok":
            from contextlib import closing

            with closing(tc.reader(tc.DB)) as current:
                check(tc.meta(current)["snapshot"] == out["snapshot"], "stale_revision")
            for p in st.DIR.glob("*.s14"):
                if p not in wanted and len(p.stem) == 64 and not p.is_symlink():
                    p.unlink()
                    out["removed"] += 1
    out["end"] = health.now()
    return out


if __name__ == "__main__":
    import json

    import sync_catalog as sync

    os.umask(0o077)
    with sync.exclusive() as d:
        import sensor_init

        sensor_init.init()
        result = refresh(lambda row: print(json.dumps(row, ensure_ascii=False), flush=True))
        sync.atomic(d, "sensors.json", result)
        print({k: v for k, v in result.items() if k != "parts"})
        sys.exit(bool(result["failed"]))
