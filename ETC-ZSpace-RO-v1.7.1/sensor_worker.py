"""Single-use CDR reader inside the existing networkless, read-only Bubblewrap sandbox."""

import base64
import fcntl
import io
import json
import math
import os
import stat
import struct
import sys

sys.path.insert(0, "/")
from PIL import Image
from worker import restrict

import eddy_core as ed
import scan_mcap as mc
import sensor_store as st
from sensor_store import check
from source_ro import Refused


class Cdr:
    def __init__(self, payload):
        check(len(payload) >= 16 and bytes(payload[:2]) in (b"\0\x01", b"\0\0"), "unsupported_cdr")
        self.buf = payload[4:]
        self.endian = "<" if payload[1] else ">"
        self.pos = 0

    def take(self, n, align=1):
        start = (self.pos + align - 1) & -align
        check(0 <= n <= len(self.buf) - start, "truncated_cdr")
        self.pos = start + n
        return self.buf[start : self.pos]

    def unpack(self, fmt, align):
        return struct.unpack(self.endian + fmt, self.take(struct.calcsize(self.endian + fmt), align))

    def u32(self):
        return self.unpack("I", 4)[0]

    def string(self, limit=1024):
        n = self.u32()
        check(1 <= n <= limit, "string_limit")
        b = self.take(n)
        check(b[-1] == 0, "invalid_string")
        return bytes(b[:-1]).decode("utf8")

    def doubles(self, n):
        return [finite(v) for v in self.unpack(str(n) + "d", 8)]

    def finish(self):
        check(0 <= len(self.buf) - self.pos <= 3, "unexpected_cdr_layout")


def finite(v):
    if math.isfinite(v):
        return v
    return "NaN" if math.isnan(v) else ("-Inf" if v < 0 else "+Inf")


def image(r, args):
    h, w = r.unpack("II", 4)
    encoding = r.string(80)
    big = r.take(1)[0]
    step, n = r.unpack("II", 4)
    check(
        0 < h <= 32768 and 0 < w <= 32768 and w * h <= 32000000 and n == step * h and big in (0, 1),
        "image_layout",
    )
    pixels = r.take(n)
    r.finish()
    info = dict(width=w, height=h, encoding=encoding, step=step, is_bigendian=bool(big), data_bytes=n)
    if args.get("view") == "metadata":
        return info
    mapping = {
        "bgr8": ("BGR", 3, "B"),
        "rgb8": ("RGB", 3, "B"),
        "mono8": ("L", 1, "B"),
        "8UC1": ("L", 1, "B"),
        "16UC1": (None, 1, "H"),
        "mono16": (None, 1, "H"),
        "32FC1": (None, 1, "f"),
        "rgba8": ("RGBA", 4, "B"),
        "bgra8": ("BGRA", 4, "B"),
    }
    if encoding not in mapping:
        return dict(**info, reason="unsupported_image_encoding")
    mode, channels, fmt = mapping[encoding]
    stride = struct.calcsize(fmt) * channels
    check(step >= w * stride, "image_stride")
    if args.get("view") == "thumbnail":
        check(not any(k in args for k in ("width", "height", "x", "y")), "invalid_selector")
        if not mode:
            return dict(**info, reason="raw_values_only")
        target = "L" if mode == "L" else "RGBA" if channels == 4 else "RGB"
        im = Image.frombytes(target, (w, h), bytes(pixels), "raw", mode, step, 1)
        im.thumbnail((256, 256))
        out = io.BytesIO()
        im.convert("RGB").save(out, format="JPEG", quality=72)
        check(out.tell() <= 65536, "output_limit")
        return dict(**info, preview_size=im.size, image=base64.b64encode(out.getvalue()).decode())
    x, y = args.get("x", 0), args.get("y", 0)
    width = args.get("width", min(4, w - x))
    height = args.get("height", min(4, h - y))
    check(
        0 <= x < w and 0 <= y < h and 0 < width <= min(16, w - x) and 0 < height <= min(16, h - y),
        "region_out_of_range",
    )
    form = struct.Struct((">" if big else "<") + str(channels) + fmt)
    values = []
    for j in range(y, y + height):
        row = []
        for i in range(x, x + width):
            v = form.unpack_from(pixels, j * step + i * stride)
            row.append(list(v) if channels > 1 else finite(v[0]))
        values.append(row)
    return dict(
        **info,
        region=dict(x=x, y=y, width=width, height=height),
        raw=values,
        scale=None,
        invalid_values="preserved_no_inference",
    )


def cloud(r, args):
    t = r.unpack("Q", 8)[0]
    n = r.u32()
    device = r.take(1)[0]
    r.take(3)
    count = r.u32()
    check(n == count and n <= 2000000, "point_count")
    base = r.pos
    if n:
        r.take((n - 1) * 20 + 19)
    r.finish()
    begin = args.get("point_start", 0)
    num = args.get("point_count", 8)
    check(0 <= begin < max(1, n) and 1 <= num <= 64, "region_out_of_range")
    obj = dict(timebase_ns=str(t), point_num=n, lidar_id=device)
    if args.get("view") == "metadata":
        return obj
    pts = []
    for j in range(begin, min(n, begin + num)):
        offset, x, y, z, refl, tag, line = struct.unpack_from(
            r.endian + "IfffBBB", r.buf, base + j * 20
        )
        pts.append(
            dict(
                index=j,
                offset_time_ns=str(offset),
                x=finite(x),
                y=finite(y),
                z=finite(z),
                reflectivity=refl,
                tag=tag,
                line=line,
            )
        )
    return dict(**obj, points=pts, point_start=begin, truncated=begin > 0 or len(pts) < n)


def decode(payload, channel, args):
    name = channel["decoder"]
    if not name:
        return dict(state="unsupported_schema")
    check(
        not any(k in args for k in ("point_start", "point_count")) or name == st.CLOUD,
        "invalid_selector",
    )
    check(
        not any(k in args for k in ("x", "y", "width", "height")) or name == st.IMAGE,
        "invalid_selector",
    )
    check(args.get("view") != "thumbnail" or name == st.IMAGE, "unsupported_view")
    r = Cdr(payload)
    sec, nsec = r.unpack("iI", 4)
    frame = r.string()
    check(nsec < 10**9, "invalid_stamp")
    result = dict(
        frame_id=frame,
        header_sec=sec,
        header_nanosec=str(nsec),
        cdr="little" if r.endian == "<" else "big",
    )
    if name == st.IMAGE:
        data = image(r, args)
    elif name == st.CLOUD:
        data = cloud(r, args)
    elif args.get("view") == "metadata":
        data = {}
    elif name == st.IMU:
        data = dict(
            orientation_xyzw=r.doubles(4),
            orientation_covariance=r.doubles(9),
            angular_velocity_xyz=r.doubles(3),
            angular_velocity_covariance=r.doubles(9),
            linear_acceleration_xyz=r.doubles(3),
            linear_acceleration_covariance=r.doubles(9),
        )
        r.finish()
    elif name == st.ODOM:
        data = dict(
            child_frame_id=r.string(),
            position_xyz=r.doubles(3),
            orientation_xyzw=r.doubles(4),
            pose_covariance=r.doubles(36),
            linear_xyz=r.doubles(3),
            angular_xyz=r.doubles(3),
            twist_covariance=r.doubles(36),
        )
        r.finish()
    elif name == st.EDDY:
        data = ed.decode(payload)
        data["mean_match"] = all(
            abs(a - b) <= 1e-9
            for a, b in zip(data["channel_mean_mv"], data["recomputed_mean_mv"], strict=True)
        )
        data.update(
            excitation_amplitude=struct.unpack_from(r.endian + "I", payload, len(payload) - 16)[0],
            excitation_frequency=struct.unpack_from(r.endian + "I", payload, len(payload) - 12)[0],
            dropped_frames=str(struct.unpack_from(r.endian + "Q", payload, len(payload) - 8)[0]),
        )
    elif name == st.MEAN:
        data = dict(channel_mean=r.doubles(8))
        r.finish()
    else:
        return dict(state="unsupported_schema")
    result.update(data)
    result["state"] = (
        "metadata_only" if args.get("view") == "metadata" or "reason" in data else "decoded"
    )
    return result


def read_sample(fd, s):
    info = os.fstat(fd)
    check(
        stat.S_ISREG(info.st_mode) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
        "not_read_only",
    )
    check(
        info.st_size == s["size"]
        and ed.exact(fd, 0, 8) == b"\x89MCAP0\r\n"
        and st.sha(ed.exact(fd, info.st_size - 37, 37)) == s["footer"],
        "stale_revision",
    )
    sch, ch, blocks, _, _, crc_ok = mc.summary(fd, info.st_size)
    b = s["block"]
    ix = blocks.get(b["off"])
    check(
        crc_ok
        and ix
        and ix.chunk_length == b["length"]
        and ix.uncompressed_size == b["raw"]
        and ix.message_index_length == b["index_length"] <= 2 * ed.MIB,
        "summary_mismatch",
    )
    data = ed.exact(fd, b["off"] + b["length"], ix.message_index_length)
    check(st.sha(data) == b["index_hash"], "index_changed")
    raw, crc, ok = ed.chunk(fd, b["off"], b["length"])
    check(ok and b["crc"] == crc and len(raw) == b["raw"], "chunk_crc_mismatch")
    pos = s["pos"]
    check(0 <= pos <= len(raw) - 31, "bad_location")
    code, n = ed.RECORD.unpack_from(raw, pos)
    check(code == 5 and n >= ed.MESSAGE.size and pos + 9 + n <= len(raw), "bad_record")
    cid, seq, log, pub = ed.MESSAGE.unpack_from(raw, pos + 9)
    check(cid == s["cid"] and cid in ch and s["times"][:2] == [log, pub], "message_mismatch")
    a = st.describe(ch[cid], sch.get(ch[cid].schema_id))
    check(all(a[k] == s["channel"][k] for k in a), "schema_mismatch")
    payload = raw[pos + 31 : pos + 9 + n]
    check((st.stamp(payload) if a["header"] else None) == s["times"][2], "header_mismatch")
    result = decode(payload, a, s["args"])
    return dict(
        **result,
        mcap_sequence=seq,
        message_bytes=len(payload),
        chunk_crc32=crc,
        check_scope="live_summary_crc+message_index_digest+chunk_crc+message_identity",
        readonly_fd=True,
    )


if __name__ == "__main__":
    try:
        restrict()
        result = read_sample(0, json.loads(sys.argv[1]))
        buf = json.dumps(
            dict(data=result), allow_nan=False, ensure_ascii=False, separators=(",", ":")
        ).encode()
        check(len(buf) <= 96000, "output_limit")
    except Refused as e:
        buf = json.dumps({"error": str(e).split()[0]}).encode()
    except Exception:
        buf = b'{"error":"invalid_sensor_payload"}'
    sys.stdout.buffer.write(buf)
