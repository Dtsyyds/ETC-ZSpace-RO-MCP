"""Read-only, bounded sidecars. No sensor payloads stored. Times are uint64."""

import hashlib
import json
import os
import stat
import struct
from pathlib import Path

import eddy_core as ed
from source_ro import F_FLAGS, Refused

DIR = Path(__file__).resolve().parent / "sensors"
FORMAT = "time14.1"
ROW = struct.Struct("<HIQQQB")  # channel, record position, log, publish, ROS stamp, stamp present
HEAD = struct.Struct("<8sI32s")
SIGN = b"ETCTIM14"
MAX_META = 8 << 20
MAX_ROWS = 5000000
CLOCKS = ("log_time_ns", "publish_time_ns", "message_time_ns")
IMAGE = "sensor_msgs/msg/Image"
IMU = "sensor_msgs/msg/Imu"
CLOUD = "livox_ros_driver2/msg/CustomMsg"
ODOM = "nav_msgs/msg/Odometry"
EDDY = "eddy_driver/msg/EddyFrame"
MEAN = "eddy_driver/msg/EddyChannelMean"


def check(ok, reason="sensor_index_invalid"):
    if not ok:
        raise Refused(reason)


def sha(x):
    return hashlib.sha256(x).hexdigest()


def encode(obj):
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def key(dataset, row):
    return sha(encode([FORMAT, dataset, row["id"], row["revision"]]))


def path(dataset, row):
    return DIR / (key(dataset, row) + ".s14")


def read(p):
    with os.fdopen(os.open(p, F_FLAGS), "rb") as f:
        st = os.fstat(f.fileno())
        parent = p.parent.stat()
        for info in (st, parent):
            check(info.st_uid == os.getuid() and not info.st_mode & 0o077, "unsafe_sensor_index")
        check(
            p.resolve() == p
            and stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1
            and st.st_dev == parent.st_dev == DIR.parent.stat().st_dev,
            "unsafe_sensor_index",
        )
        check(HEAD.size <= st.st_size <= HEAD.size + MAX_META + MAX_ROWS * ROW.size)
        sig, n, d = HEAD.unpack(f.read(HEAD.size))
        check(sig == SIGN and n <= MAX_META and n + HEAD.size <= st.st_size)
        meta = f.read(n)
        raw = f.read(st.st_size - HEAD.size - n)
        h = hashlib.sha256(meta)
        h.update(raw)
        check(h.digest() == d and st.st_size == HEAD.size + n + len(raw))
        obj = json.loads(meta)
        check(obj["key"] == p.stem and obj["format"] == FORMAT and len(raw) == obj["count"] * ROW.size)
        return obj, raw, d.hex()


def stamp(payload):
    if len(payload) < 17 or bytes(payload[:2]) not in (b"\0\1", b"\0\0"):
        return None
    sec, ns, n = struct.unpack_from(("<" if payload[1] else ">") + "iII", payload, 4)
    if sec < 0 or ns >= 10**9 or not 0 < n <= 1024 or 16 + n > len(payload) or payload[15 + n] != 0:
        return None
    return sec * 10**9 + ns


def fields(schema):
    d = {"": []}
    sec = ""
    for line in schema.data.decode("utf8").splitlines():
        t = line.split("#", 1)[0].split()
        if not t or t[0].startswith("==="):
            continue
        if t[0] == "MSG:":
            check(len(t) == 2 and t[1] not in d, "unsupported_schema")
            sec = t[1]
            d[sec] = []
        else:
            d[sec].append(" ".join(t[:2]))
    return d


def describe(ch, schema):
    name = schema.name if schema else None
    a = dict(
        topic=ch.topic,
        schema=name,
        schema_id=ch.schema_id,
        encoding=ch.message_encoding,
        schema_encoding=schema.encoding if schema else None,
        schema_sha256=sha(schema.data) if schema else None,
        header=False,
        decoder=None,
    )
    if not schema or ch.message_encoding != "cdr" or schema.encoding != "ros2msg":
        return a
    try:
        f = fields(schema)
        if (
            f[""][:1] != ["std_msgs/Header header"]
            or f.get("std_msgs/Header") != ["builtin_interfaces/Time stamp", "string frame_id"]
            or f.get("builtin_interfaces/Time") != ["int32 sec", "uint32 nanosec"]
        ):
            return a
        a["header"] = True
        layout = {
            k: ", ".join(v)
            for k, v in f.items()
            if k not in ("std_msgs/Header", "builtin_interfaces/Time")
        }
        xyz = "float64 x, float64 y, float64 z"
        expected = {
            IMAGE: {
                "": "std_msgs/Header header, uint32 height, uint32 width, string encoding, uint8 is_bigendian, uint32 step, uint8[] data"
            },
            CLOUD: {
                "": "std_msgs/Header header, uint64 timebase, uint32 point_num, uint8 lidar_id, uint8[3] rsvd, CustomPoint[] points",
                "livox_ros_driver2/CustomPoint": "uint32 offset_time, float32 x, float32 y, float32 z, uint8 reflectivity, uint8 tag, uint8 line",
            },
            IMU: {
                "": "std_msgs/Header header, geometry_msgs/Quaternion orientation, float64[9] orientation_covariance, geometry_msgs/Vector3 angular_velocity, float64[9] angular_velocity_covariance, geometry_msgs/Vector3 linear_acceleration, float64[9] linear_acceleration_covariance",
                "geometry_msgs/Quaternion": xyz + ", float64 w",
                "geometry_msgs/Vector3": xyz,
            },
            ODOM: {
                "": "std_msgs/Header header, string child_frame_id, geometry_msgs/PoseWithCovariance pose, geometry_msgs/TwistWithCovariance twist",
                "geometry_msgs/PoseWithCovariance": "Pose pose, float64[36] covariance",
                "geometry_msgs/Pose": "Point position, Quaternion orientation",
                "geometry_msgs/Point": xyz,
                "geometry_msgs/Quaternion": xyz + ", float64 w",
                "geometry_msgs/TwistWithCovariance": "Twist twist, float64[36] covariance",
                "geometry_msgs/Twist": "Vector3 linear, Vector3 angular",
                "geometry_msgs/Vector3": xyz,
            },
            MEAN: {"": "std_msgs/Header header, float64[8] channel_mean"},
        }
        if name == EDDY:
            ed.validate_schema(ch, schema)
        elif layout != expected.get(name):
            return a
        a["decoder"] = name
    except (UnicodeError, Refused):
        pass
    return a
