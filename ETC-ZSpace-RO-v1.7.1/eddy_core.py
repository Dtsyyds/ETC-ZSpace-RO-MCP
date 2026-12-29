"""Bounded readers for indexed ROS2 MCAP and the validated EddyFrame layout."""

import math
import os
import struct
import zlib

import zstandard as zstd

from source_ro import Refused

MIB = 1024**2
MAX_CHUNK = 128 * MIB
# The compressed chunk limit accommodates large records in multi-part bags.
MAX_COMPRESSED = 68 * MIB
MAX_FRAMES = 2_000_000
MAX_RESPONSE = 128 * 1024
TOPIC = "/eddy/data"
PARSER = "eddy-cdr1/1.1.0-r2"
# Part, channel id, chunk offset/length, message offset, raw CRC, sequence, log time
LOCATOR = struct.Struct("<BHQIIIIQ")
RECORD = struct.Struct("<BQ")
MESSAGE = struct.Struct("<HIQQ")
FIELDS = (
    (
        "std_msgs/Header header",
        "uint32 sequence",
        "uint16 samples_per_channel",
        "uint16 channel_count",
        "int16[160] data",
        "float64[8] channel_mean",
        "uint32 excitation_amplitude",
        "uint32 excitation_frequency",
        "uint64 dropped_frames",
    ),
    ("builtin_interfaces/Time stamp", "string frame_id"),
    ("int32 sec", "uint32 nanosec"),
)


def require(ok, detail="MCAP 记录结构异常"):
    if not ok:
        raise Refused("parse_failed " + detail)


def validate_schema(channel, schema):
    require(
        channel.message_encoding == "cdr"
        and schema.encoding == "ros2msg"
        and schema.name == "eddy_driver/msg/EddyFrame",
        "不支持的涡流消息类型或编码",
    )
    text = schema.data.decode("utf8")
    lines = [" ".join(x.split("#", 1)[0].split()) for x in text.splitlines()]
    lines = [x for x in lines if x and not x.startswith("===")]
    require(
        lines
        == [*FIELDS[0], "MSG: std_msgs/Header", *FIELDS[1], "MSG: builtin_interfaces/Time", *FIELDS[2]]
        and all(
            token in text
            for token in ("sample0_ch0", "sample0_ch7", "sample1_ch0", "sample19_ch7", "mV")
        ),
        "涡流 Schema 或通道顺序未经确认",
    )


def decode(data):
    # XCDR1 alignment starts immediately after the 4-byte encapsulation.
    require(412 <= len(data) <= 1024 and bytes(data[:2]) in (b"\0\1", b"\0\0"), "不支持的 CDR 帧")
    order = "<" if data[1] else ">"
    body = data[4:]
    sec, ns, length = struct.unpack_from(order + "iII", body)
    require(ns < 10**9 and 1 <= length <= 256 and body[11 + length] == 0, "Header 异常")
    offset = (12 + length + 3) & ~3
    means_at = (offset + 8 + 320 + 7) & ~7
    require(len(body) == means_at + 80, "CDR 帧长不符")
    sequence, n, c = struct.unpack_from(order + "IHH", body, offset)
    require((n, c) == (20, 8), "采样结构并非 8×20")
    values = struct.unpack_from(order + "160h", body, offset + 8)
    saved = struct.unpack_from(order + "8d", body, means_at)
    require(all(map(math.isfinite, saved)), "帧内均值无效")
    channels = [values[i::8] for i in range(8)]
    computed = [sum(ch) / 20 for ch in channels]
    return dict(
        sequence=sequence,
        message_time_ns=str(sec * 10**9 + ns),
        samples_mv=channels,
        channel_mean_mv=saved,
        recomputed_mean_mv=computed,
    )


read_at = os.pread


def exact(fd, offset, length):
    require(0 <= length <= MAX_CHUNK and offset >= 0, "请求块大小或位置异常")
    data = read_at(fd, length, offset)
    require(len(data) == length, "分片截断")
    return data


def chunk(fd, offset, length):
    require(49 <= length <= MAX_COMPRESSED + 64, "压缩块超限")
    buf = exact(fd, offset, length)
    kind, size, _, _, raw_size, expected, n = struct.unpack_from("<BQQQQII", buf)
    require(
        kind == 6 and size == length - 9 and 0 < raw_size <= MAX_CHUNK and n in (0, 4),
        "块头异常或解压大小超限",
    )
    compressed_size = struct.unpack_from("<Q", buf, 41 + n)[0]
    require(compressed_size == length - 49 - n and compressed_size <= MAX_COMPRESSED)
    payload = memoryview(buf)[49 + n :]
    if buf[41 : 41 + n] == b"zstd":
        try:
            declared = zstd.frame_content_size(payload)
            require(declared in (-1, raw_size), "Zstd 声明长度不符")
            require(zstd.get_frame_parameters(payload).window_size <= MAX_CHUNK, "Zstd 窗口超限")
            raw = zstd.ZstdDecompressor(max_window_size=MAX_CHUNK // 1024).decompress(
                payload, max_output_size=raw_size, allow_extra_data=False
            )
        except zstd.ZstdError as exc:
            raise Refused("parse_failed Zstd 解压失败") from exc
    else:
        require(n == 0, "不支持的压缩格式")
        raw = payload
    require(len(raw) == raw_size)
    crc = zlib.crc32(raw)
    require(not expected or expected == crc, "块 CRC 不匹配")
    return memoryview(raw), crc, bool(expected)


def read_window(fds, entries, start, count):
    if start + count > len(entries) // LOCATOR.size:
        raise Refused("window_out_of_range 请求窗口超出实测帧范围。")
    previous = None
    total = 0
    frames = []
    for pos in range(start, start + count):
        part, cid, addr, size, off, expected, seq, log = LOCATOR.unpack_from(
            entries, pos * LOCATOR.size
        )
        key = part, addr, size
        if key != previous:
            total += size
            require(total <= 192 * MIB and part < len(fds), "窗口读取预算超限")
            raw, crc, _ = chunk(fds[part], addr, size)
            previous = key
        require(expected == crc and off + 31 <= len(raw), "索引块校验失败")
        opcode, n = RECORD.unpack_from(raw, off)
        ch, rec_seq, stamp, pub = MESSAGE.unpack_from(raw, off + 9)
        require(opcode == 5 and ch == cid and stamp == log and off + 9 + n <= len(raw))
        decoded = decode(raw[off + 31 : off + 9 + n])
        require(decoded["sequence"] == seq, "序号与索引不符")
        frames.append(
            dict(
                frame_index=pos,
                part=part,
                log_time_ns=str(log),
                publish_time_ns=str(pub),
                mcap_sequence=rec_seq,
                **decoded,
            )
        )
    return frames, total
