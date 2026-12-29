"""Offline incremental dataset builder, called only by sync_catalog."""

import datetime
import hashlib
import json
import math
import os
import re
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import read_index as index
import source_ro as source
from eddy_core import MAX_FRAMES, PARSER, TOPIC, require
from part_store import obtain
from sequence import assess


def interruptions(obj):
    raw = obj.get("stream_interruptions")
    events = []
    require(raw is None or isinstance(raw, list) and len(raw) <= 64, "中断列表异常")
    for ev in raw or []:
        require(isinstance(ev, dict))
        row = {}
        for key in (
            "id",
            "device",
            "started_at",
            "detected_at",
            "ended_at",
            "observed_until",
            "duration_seconds",
            "recovered",
            "missing_frames",
            "evidence",
        ):
            if key not in ev:
                continue
            v = ev[key]
            require(
                v is None
                or type(v) in (int, bool)
                or type(v) is float
                and math.isfinite(v)
                or type(v) is str
                and len(v) <= 120
                and v.isprintable()
            )
            row[key] = str(v) if type(v) is int and abs(v) >= 2**53 else v
        topics = ev.get("topics", [])
        require(
            isinstance(topics, list)
            and len(topics) <= 32
            and all(type(t) is str and re.fullmatch(r"/[a-zA-Z0-9_/]{1,150}", t) for t in topics)
        )
        row["topics"] = topics
        events.append(row)
    count = obj.get("interruption_count")
    require(count is None or type(count) is int and 0 <= count < 2**53)
    return dict(
        source="run.json stream_interruptions",
        recorded_count=count,
        events=events if raw is not None else None,
    )


def aggregate(parts, expected):
    rows = []
    registered = set().union(*(set(p) for p in parts))
    keys = sorted(registered) + [(t, None) for t in sorted(expected - {t for t, _ in registered})]
    require(len(keys) <= 256, "通道列表过长")
    for topic, typ in keys:
        coverage = []
        for i, part in enumerate(parts):
            info = part.get((topic, typ))
            n, first, last = info if info else (None, None, None)
            state = "unregistered" if info is None else "registered_empty" if n == 0 else "observed"
            coverage.append(dict(part=i, state=state, count=n, first_log_ns=first, last_log_ns=last))
        nonempty = [r for r in coverage if r["count"]]
        count = sum(r["count"] for r in nonempty) if typ is not None else None
        rows.append(
            dict(
                topic=topic,
                type=typ,
                count=count,
                state="unregistered" if typ is None else "observed" if nonempty else "registered_empty",
                first_log_ns=nonempty[0]["first_log_ns"] if nonempty else None,
                last_log_ns=nonempty[-1]["last_log_ns"] if nonempty else None,
                coverage=coverage,
            )
        )
    return rows


def collect(base, batch, progress=None):
    locations, seq_rows, ranges, checks = bytearray(), [], [], []
    with index.source_set(base, batch) as (files, ids):
        obj = source.validate_header(batch, files)
        run_id = obj.get("run_id")

        events = interruptions(obj)
        expected = {TOPIC} if batch.run else set()
        for key in ("record_topics", "required_topics", "missing_topics"):
            names = obj.get(key, [])
            require(isinstance(names, list) and len(names) <= 256)
            for name in names:
                require(type(name) is str and re.fullmatch(r"/[a-zA-Z0-9_/]{1,150}", name))
                expected.add(name)
        for event in events["events"] or []:
            expected.update(event["topics"])
        for part, (fd, st) in enumerate(files[1:]):
            try:
                part_ranges, check, part_locations, part_rows, action = obtain(
                    batch, part, fd, st, ids[part + 1]
                )
                start = len(seq_rows)
                require(start + len(part_rows) <= MAX_FRAMES, "离线帧数超限")
                locations.extend(part_locations)
                seq_rows.extend(part_rows)
                check = dict(check, frame_start=start, frame_end_exclusive=len(seq_rows))
                if progress:
                    progress(part, action)
                del part_locations, part_rows
            except source.Refused as exc:
                raise source.Refused(f"parse_failed 分片 {part} {exc}") from exc
            ranges.append(part_ranges)
            checks.append(check)
    topics = aggregate(ranges, expected)
    anomalies = []
    if events["events"] is None or len(events["events"]) != events["recorded_count"]:
        anomalies.append("interruption_records_incomplete")
    if events["recorded_count"]:
        anomalies.append("recorded_interruptions")
    if any(c["max_channel_mean_error_mv"] and c["max_channel_mean_error_mv"] > 1e-9 for c in checks):
        anomalies.append("channel_mean_mismatch")
    if any(c["chunks"] != c["chunks_crc_verified"] for c in checks):
        anomalies.append("optional_chunk_crc_absent")
    seq = assess(seq_rows)
    for key in (
        "gap_count",
        "duplicate_count",
        "backward_count",
        "suspected_resets",
        "wraps",
        "reordered_count",
        "ambiguous_count",
    ):
        if seq.get(key):
            anomalies.append(key)
    if not seq_rows:
        anomalies.append("no_eddy_observations")
    meta = dict(
        batch=batch.id,
        run_id=run_id,
        parser=PARSER,
        files=ids,
        parts=list(range(len(ranges))),
        indexed_utc=datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        frames=len(seq_rows),
        message_count=sum(x["messages"] for x in checks),
        topics=topics,
        part_checks=checks,
        interruptions=events,
        sequence=seq,
        anomalies=anomalies,
    )
    return meta, locations


def publish(batch, meta, entries):
    data = json.dumps(meta, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    require(len(data) <= index.MAX_META, "索引头超限")
    digest = hashlib.sha256(data)
    digest.update(entries)
    prefix = index.PREAMBLE.pack(index.SIGNATURE, len(data), digest.digest())
    with index.index_dir() as folder:
        tmp = ".build-" + secrets.token_hex(12)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(prefix)
                f.write(data)
                f.write(entries)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, index.filename(batch), src_dir_fd=folder, dst_dir_fd=folder)
            os.fsync(folder)
        finally:
            try:
                os.unlink(tmp, dir_fd=folder)
            except FileNotFoundError:
                pass


def build(base, batch, progress=None):
    meta, entries = collect(base, batch, progress)
    index.validate_live(batch, meta, meta["files"])
    with index.source_set(base, batch) as (_, ids):
        index.validate_live(batch, meta, ids)
    publish(batch, meta, entries)
    return meta
