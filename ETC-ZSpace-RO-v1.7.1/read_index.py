"""Read-only query path. Does not import the offline builder or open any writable file."""

import hashlib
import json
import os
import signal
import stat
import struct
from contextlib import ExitStack, contextmanager
from pathlib import Path

import source_ro as source
import team_catalog as tc
from eddy_core import LOCATOR, MAX_FRAMES, PARSER, exact, read_window
from inventory import resolve, verify_parts
from source_ro import MAGIC, Refused

INDEX = Path(__file__).resolve().parent / "index"
PREAMBLE = struct.Struct("<8sI32s")
SIGNATURE = b"ETCIDX11"
MAX_META = 256 * 1024
MAX_INDEX = PREAMBLE.size + MAX_META + MAX_FRAMES * LOCATOR.size


@contextmanager
def deadline(seconds):
    # Each stdio request runs in the main thread. No background or network worker.
    def stop(*_):
        raise source.DeadlineExceeded("timeout 已超过本地处理时限。")

    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def filename(batch):
    return f"batch-{batch.id}.idx"


@contextmanager
def index_dir():
    fd = os.open(INDEX, source.D_FLAGS)
    try:
        info = os.fstat(fd)
        if (
            info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_dev != INDEX.parent.stat().st_dev
        ):
            raise Refused("index_unsafe 索引目录必须是同设备的私有目录。")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def source_set(base, batch):
    with ExitStack() as stack:
        verify_parts(base, batch)
        run = stack.enter_context(source.opened_marker(base, batch.header))
        files = [run] + [stack.enter_context(source.data_file(base, batch, i)) for i in batch.parts]
        record = source.validate_header(batch, files)
        manifest = None
        if batch.manifest:
            mf = stack.enter_context(source.opened_marker(base, batch.manifest)) if batch.run else run
            manifest = source.bag_manifest(*mf)
            names = [r["name"] for r in batch.parts.values()]
            if manifest.get("relative_file_paths") != names:
                raise Refused("manifest_shard_mismatch")
            if "files" in manifest and [r.get("path") for r in manifest["files"]] != names:
                raise Refused("manifest_order_mismatch")
        identifiers = []
        previous = None
        for i, (fd, st) in enumerate(files):
            row = batch.header if not i else batch.parts[i - 1]
            path = row["path"]
            if i and (
                st.st_size < 58
                or os.pread(fd, 8, 0) != MAGIC
                or os.pread(fd, 8, st.st_size - 8) != MAGIC
            ):
                raise Refused(f"parse_failed 分片 {i - 1} 的 MCAP 首尾标记异常。")
            # Compare identity even when a replacement retained both size and mtime.
            # For MCAP use the footer (including Summary CRC), never hash the entire bag online.
            if i == 0 and st.st_size > source.MAX_JSON:
                raise Refused("parse_failed run.json 超限。")
            sample = exact(fd, st.st_size - 37, 37) if i else exact(fd, 0, st.st_size)
            identifiers.append(
                dict(
                    relative_path=path,
                    revision=tc.revision(st),
                    inode=str(st.st_ino),
                    identity_sha256=hashlib.sha256(sample).hexdigest(),
                    hash_scope="footer_and_magic" if i else row["name"],
                    **source.metadata(st),
                )
            )
            if i == 0:
                identifiers[0]["run_id"] = record.get("run_id")
                if manifest is not None:
                    identifiers[0]["manifest_revision"] = batch.manifest["revision"]
                    identifiers[0]["manifest_sha256"] = hashlib.sha256(
                        exact(mf[0], 0, mf[1].st_size)
                    ).hexdigest()
            else:
                from scan_mcap import summary

                _, _, chunks, stats, _, ok = summary(fd, st.st_size)
                if stats.message_count and (
                    stats.message_start_time > stats.message_end_time
                    or (previous is not None and previous > stats.message_start_time)
                ):
                    raise Refused("out_of_order_parts")
                if stats.message_count:
                    previous = stats.message_end_time
                identifiers[-1].update(
                    summary_messages=stats.message_count, summary_crc=ok, chunk_count=len(chunks)
                )
        if manifest is not None:
            if manifest.get("message_count") != sum(i["summary_messages"] for i in identifiers[1:]):
                raise Refused("manifest_count_mismatch")
            for i, r in enumerate(manifest.get("files", [])):
                if r.get("message_count") != identifiers[i + 1]["summary_messages"]:
                    raise Refused("manifest_part_mismatch")
        yield files, identifiers
        verify_parts(base, batch)


@contextmanager
def index_file(batch):
    with index_dir() as d:
        name = filename(batch)
        try:
            before = os.stat(name, dir_fd=d, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise Refused("index_not_ready 该批次尚无索引，请离线构建。") from exc
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or before.st_mode & 0o077
            or before.st_nlink != 1
            or before.st_size > MAX_INDEX
        ):
            raise Refused("index_unsafe 索引类型、大小或权限异常。")
        if before.st_size < PREAMBLE.size:
            raise Refused("index_invalid 索引截断。")
        fd = os.open(name, source.F_FLAGS, dir_fd=d)
        try:
            st = os.fstat(fd)
            if source.mount_id(fd) != source.mount_id(d):
                raise Refused("index_unsafe 拒绝跨挂载索引。")
            if not os.path.samestat(before, st) or source.metadata(before) != source.metadata(st):
                raise Refused("index_stale 索引已更换。")
            buf = os.pread(fd, st.st_size, 0)
            if len(buf) != st.st_size:
                raise Refused("index_invalid 索引截断。")
            sig, n, digest = PREAMBLE.unpack_from(buf)
            data = memoryview(buf)[PREAMBLE.size :]
            if sig != SIGNATURE or n > MAX_META or hashlib.sha256(data).digest() != digest:
                raise Refused("index_invalid 索引完整性校验失败。")
            meta = json.loads(bytes(data[:n]))
            if meta.get("error"):
                raise Refused("parse_failed 离线解析失败，需核验分片并重建索引。")
            if (
                meta.get("parser") != PARSER
                or meta.get("batch") != batch.id
                or meta.get("parts") != list(batch.parts)
                or len(data) - n != meta["frames"] * LOCATOR.size
            ):
                raise Refused("index_stale 索引范围、版本或长度不匹配。")
            yield meta, data[n:]
            for after in (os.fstat(fd), os.stat(name, dir_fd=d, follow_symlinks=False)):
                if not os.path.samestat(st, after) or source.metadata(after) != source.metadata(st):
                    raise Refused("index_stale 查询过程中索引发生变化。")
        finally:
            os.close(fd)


def indexed_query(base, name, args, out):
    batch = resolve(base, args["batch"])
    batch.require_ready()
    with index_file(batch) as (meta, entries), source_set(base, batch) as (files, ids):
        validate_live(batch, meta, ids)
        out.update(
            batch=batch.name,
            dataset_id=batch.id,
            source="MCAP + " + batch.header["name"],
            files=ids,
            checked_parts=meta["parts"],
            parser=PARSER,
            indexed_utc=meta["indexed_utc"],
            eddy_frames=meta["frames"],
            anomalies=list(meta["anomalies"]),
            frame_order="part_then_record_offset",
            run_id=meta["run_id"],
        )
        if name == "eddy_window":
            rows, n = read_window(
                [f for f, _ in files[1:]], entries, args["start_frame"], args["count"]
            )
            out.update(
                source="MCAP /eddy/data",
                check_scope="requested_chunks_crc_and_cdr",
                start_frame=args["start_frame"],
                count=args["count"],
                chunk_bytes=n,
                sample_layout="samples_mv[channel 0..7][sample 0..19]",
                frames=rows,
            )
        else:
            out.update(
                check_scope="all_indexed_parts_offline_plus_live_file_identity",
                count_source="MCAP Message records checked against channel, chunk and message indexes",
                message_count=meta["message_count"],
                part_checks=meta["part_checks"],
            )
            if name == "topic_summary":
                out.update(topics=meta["topics"], expected_source="run.json topic names only")
            else:
                out.update(
                    interruptions=meta["interruptions"],
                    eddy_sequence=meta["sequence"],
                    mcap_counts=[
                        {k: r[k] for k in ("topic", "type", "count", "state")} for r in meta["topics"]
                    ],
                )
        return out


def validate_live(batch, meta, ids):
    """Reject inconsistent coverage, not just stale file stamps."""
    if meta["files"] != ids:
        raise Refused("index_stale 文件标识变化，需离线重建。")
    if meta["run_id"] != ids[0].get("run_id"):
        raise Refused("run_mismatch 索引实验编号不符")
    checks = meta["part_checks"]
    topics = meta["topics"]
    expected = list(batch.parts)

    def count(n):
        return type(n) is int and n >= 0

    def ensure(ok):
        if not ok:
            raise Refused("index_inconsistent 索引分片、话题或记录统计不一致")

    ensure([c["part"] for c in checks] == expected and bool(topics))
    ensure(
        count(meta["message_count"])
        and count(meta["frames"])
        and (
            meta["interruptions"]["recorded_count"] is None
            or count(meta["interruptions"]["recorded_count"])
        )
    )
    ensure(
        all(
            c["messages"] == i["summary_messages"]
            and c["chunks"] == i["chunk_count"]
            and c["summary_crc_verified"] == i["summary_crc"]
            for c, i in zip(checks, ids[1:], strict=True)
        )
    )
    ensure(all(count(c["messages"]) and count(c["eddy_frames"]) for c in checks))
    ensure(sum(c["messages"] for c in checks) == meta["message_count"])
    ensure(len({(t["topic"], t["type"]) for t in topics}) == len(topics))
    totals = [0] * len(checks)
    for t in topics:
        ensure([row["part"] for row in t["coverage"]] == expected)
        for row in (t, *t["coverage"]):
            n = row["count"]
            ensure(
                (n is None and row["state"] == "unregistered")
                or (count(n) and row["state"] == ("observed" if n else "registered_empty"))
            )
        ensure(sum(row["count"] or 0 for row in t["coverage"]) == (t["count"] or 0))
        for i, row in enumerate(t["coverage"]):
            totals[i] += row["count"] or 0
    ensure(totals == [c["messages"] for c in checks])
    cursor = 0
    for c in checks:
        ensure(c["frame_start"] == cursor)
        cursor += c["eddy_frames"]
        ensure(c["frame_end_exclusive"] == cursor)
    ensure(
        cursor == meta["frames"] == sum(t["count"] or 0 for t in topics if t["topic"] == "/eddy/data")
    )
