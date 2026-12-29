"""Offline-only exact count and location pass. No query dispatch or file writes."""

import io
import re
import struct
import zlib
from collections import Counter, defaultdict

from mcap.data_stream import ReadDataStream
from mcap.records import Channel, ChunkIndex, Schema, Statistics

from eddy_core import (
    LOCATOR,
    MAX_FRAMES,
    MESSAGE,
    MIB,
    RECORD,
    TOPIC,
    chunk,
    decode,
    exact,
    require,
    validate_schema,
)

MAX_SUMMARY = 16 * MIB
MAX_MESSAGES = 5_000_000


def records(buf):
    pos = 0
    while pos < len(buf):
        require(pos + 9 <= len(buf))
        op, n = RECORD.unpack_from(buf, pos)
        require(op and pos + 9 + n <= len(buf))
        yield op, pos, buf[pos + 9 : pos + 9 + n]
        pos += 9 + n


def parse(cls, payload):
    require(len(payload) <= MIB, "MCAP 元数据记录过大")
    return cls.read(ReadDataStream(io.BytesIO(payload)))


def summary(fd, size):
    footer = exact(fd, size - 37, 37)
    kind, n, start, offsets, crc = struct.unpack_from("<BQQQI", footer)
    require(
        kind == 2
        and n == 20
        and 0 < size - 37 - start <= MAX_SUMMARY
        and 21 < start
        and (not offsets or start <= offsets < size - 37),
        "缺少有效的 MCAP Summary",
    )
    buf = exact(fd, start, size - 37 - start)
    require(not crc or zlib.crc32(footer[:25], zlib.crc32(buf)) == crc, "Summary CRC 不匹配")
    schemas, channels, chunks, stats = {}, {}, {}, None
    for op, _, body in records(memoryview(buf)):
        if op in (3, 4):
            target, cls = (schemas, Schema) if op == 3 else (channels, Channel)
            obj = parse(cls, body)
            require(obj.id not in target and len(target) < 128, "重复或过多通道或类型")
            target[obj.id] = obj
        elif op == 8:
            obj = parse(ChunkIndex, body)
            require(obj.chunk_start_offset not in chunks and len(chunks) < 4096)
            chunks[obj.chunk_start_offset] = obj
        elif op == 11:
            require(stats is None)
            stats = parse(Statistics, body)
        else:
            require(op in (10, 13, 14), "未知 Summary 记录")
    require(
        stats is not None and stats.chunk_count == len(chunks) and stats.message_count <= MAX_MESSAGES,
        "缺少 Statistics 或 ChunkIndex 不一致",
    )
    return schemas, channels, chunks, stats, start, bool(crc)


def scan(fd, st, part, positions, seq_rows):
    schemas, channels, chunks, stats, end, summary_checked = summary(fd, st.st_size)
    totals = Counter()
    types = {}
    ranges = {}
    for cid, channel in channels.items():
        require(channel.schema_id in schemas, "通道无类型定义")
        schema = schemas[channel.schema_id]
        require(
            re.fullmatch(r"/[a-zA-Z0-9_/]{1,150}", channel.topic)
            and re.fullmatch(r"[a-zA-Z0-9_/]{1,150}", schema.name),
            "通道或类型名称无效",
        )
        if channel.topic == TOPIC:
            validate_schema(channel, schema)
        types[cid] = (channel.topic, schema.name)
        ranges[types[cid]] = [0, None, None]

    def registration(op, buf):
        target, cls = (schemas, Schema) if op == 3 else (channels, Channel)
        obj = parse(cls, buf)
        require(obj == target.get(obj.id), "通道或 Schema 定义与 Summary 不一致")

    offset = 8
    checked_chunks = crc_chunks = msg_indexes = messages = 0
    max_error = 0.0
    frame_start = len(seq_rows)
    while offset < end:
        op, n = RECORD.unpack(exact(fd, offset, 9))
        require(offset + 9 + n <= end)
        if offset == 8:
            require(op == 1 and n < MIB, "缺少 Header")
        elif op == 6:
            idx = chunks.get(offset)
            require(
                idx and idx.chunk_length == 9 + n and idx.message_index_length <= MAX_SUMMARY,
                "块偏移与索引不一致",
            )
            raw, crc, verified = chunk(fd, offset, 9 + n)
            require(len(raw) == idx.uncompressed_size, "块大小与索引不一致")
            checked_chunks += 1
            crc_chunks += int(verified)
            entries = defaultdict(list)
            for code, where, body in records(raw):
                if code in (3, 4):
                    registration(code, body)
                    continue
                require(code == 5 and len(body) >= MESSAGE.size, "无效的块内记录")
                cid, _, log, _ = MESSAGE.unpack_from(body)
                require(cid in types and messages < MAX_MESSAGES, "未知通道或消息数超限")
                entries[cid].append((log, where))
                totals[cid] += 1
                messages += 1
                row = ranges[types[cid]]
                row[0] += 1
                if row[1] is None:
                    row[1] = str(log)
                row[2] = str(log)
                if types[cid][0] == TOPIC:
                    require(len(seq_rows) < MAX_FRAMES, "离线帧数超限")
                    frame = decode(body[MESSAGE.size :])
                    seq = frame["sequence"]
                    seq_rows.append((seq, part, log, frame["message_time_ns"]))
                    positions.extend(LOCATOR.pack(part, cid, offset, 9 + n, where, crc, seq, log))
                    max_error = max(
                        max_error,
                        *(
                            abs(a - b)
                            for a, b in zip(
                                frame["channel_mean_mv"], frame["recomputed_mean_mv"], strict=True
                            )
                        ),
                    )
            del raw
            ix = offset + 9 + n
            indexes = exact(fd, ix, idx.message_index_length)
            seen = set()
            for code, where, body in records(memoryview(indexes)):
                require(code == 7 and len(body) >= 6, "缺少 MessageIndex")
                cid, length = struct.unpack_from("<HI", body)
                require(
                    cid in entries
                    and cid not in seen
                    and length == len(body) - 6
                    and length == len(entries[cid]) * 16
                    and idx.message_index_offsets.get(cid) == ix + where,
                    "消息索引范围错误",
                )
                seen.add(cid)
                actual = struct.iter_unpack("<QQ", body[6:])
                require(sorted(actual) == sorted(entries[cid]), "消息索引与原始记录不符")
                msg_indexes += 1
            require(set(entries) == seen == set(idx.message_index_offsets), "消息索引覆盖不全")
            offset += idx.message_index_length
        elif op in (3, 4):
            require(n <= MIB)
            registration(op, exact(fd, offset + 9, n))
        elif op == 15:
            require(n == 4 and offset + 13 == end)
        else:
            require(op in (9, 12), "存在未知或未分块消息，拒绝部分计数")
        offset += 9 + n
    require(
        op == 15
        and checked_chunks == len(chunks)
        and messages == stats.message_count
        and totals == Counter(stats.channel_message_counts),
        "实测消息计数与 Statistics 不一致",
    )
    return ranges, dict(
        part=part,
        messages=messages,
        eddy_frames=len(seq_rows) - frame_start,
        frame_start=frame_start,
        frame_end_exclusive=len(seq_rows),
        chunks=checked_chunks,
        chunks_crc_verified=crc_chunks,
        summary_crc_verified=summary_checked,
        message_indexes=msg_indexes,
        max_channel_mean_error_mv=max_error if len(seq_rows) > frame_start else None,
    )
