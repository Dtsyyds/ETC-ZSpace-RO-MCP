"""Common read-only source boundary. All NAS file opens go through data_file."""

import contextlib
import json
import math
import os
from contextlib import closing

import team_catalog as tc

mount_id = tc.mount_id
MAX_JSON = 2 * 1024 * 1024
MAGIC = b"\x89MCAP0\r\n"
D_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
F_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW


class Refused(Exception):
    pass


class DeadlineExceeded(Refused):
    pass


@contextlib.contextmanager
def root():
    with tc.public_root() as fd, closing(tc.reader(tc.DB)) as con:
        if tc.mount_id(fd) != tc.meta(con)["mount_id"]:
            raise Refused("remounted_rescan_required")
        yield fd, con


@contextlib.contextmanager
def opened_marker(base, row):
    if not row:
        raise Refused("missing_or_duplicate_marker")
    if not row["stable"]:
        raise Refused("still_settling")
    with tc.opened(base[0], row["path"], False) as fd:
        info = os.fstat(fd)
        if tc.revision(info) != row["revision"]:
            raise Refused("index_stale")
        yield fd, info
        if tc.revision(os.fstat(fd)) != row["revision"]:
            raise Refused("index_stale")
    tc.check_row(base[0], row)


def data_file(base, batch, part=None):
    return opened_marker(base, batch.run if part is None else batch.parts.get(part))


def metadata(info):
    return {
        "bytes": str(info.st_size) if info.st_size >= 2**53 else info.st_size,
        "mtime_ns": str(info.st_mtime_ns),
    }


def read_run(fd, info):
    if info.st_size > MAX_JSON:
        raise Refused("run.json 超出 2 MiB 读取上限。")
    raw = os.pread(fd, MAX_JSON + 1, 0)
    if len(raw) > MAX_JSON or len(raw) != info.st_size:
        raise Refused("run.json 大小异常或读取不完整。")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise Refused("run.json 顶层不是对象。")
    return obj


def summary(fd, info):
    obj = read_run(fd, info)
    out = {}
    for key in (
        "run_id",
        "status",
        "started_at",
        "elapsed_seconds",
        "complete",
        "interruption_count",
        "mcap_valid",
        "data_continuity",
    ):
        if key not in obj:
            continue
        value = obj[key]
        if (
            type(value) is str
            and len(value) <= 120
            and value.isprintable()
            or type(value) is bool
            or type(value) is int
            and abs(value) < 10**18
            or type(value) is float
            and math.isfinite(value)
        ):
            out[key] = str(value) if type(value) is int and abs(value) >= 2**53 else value
    return out


def bag_manifest(fd, st):
    import yaml

    if not 0 < st.st_size <= MAX_JSON:
        raise Refused("invalid_manifest_size")
    raw = os.pread(fd, MAX_JSON + 1, 0)
    if len(raw) != st.st_size:
        raise Refused("manifest_changed")
    try:
        for i, event in enumerate(yaml.parse(raw, Loader=yaml.SafeLoader)):
            if i > 80000 or isinstance(event, yaml.events.AliasEvent):
                raise Refused("unsafe_manifest")
        obj = yaml.safe_load(raw)
        info = obj["rosbag2_bagfile_information"]
        if info.get("storage_identifier") != "mcap":
            raise Refused("unsupported_storage")
        return info
    except (yaml.YAMLError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise Refused("invalid_manifest") from exc


def validate_header(b, files):
    if b.run:
        record = read_run(*files[0])
        rid = record.get("run_id")
        if not isinstance(rid, str) or not rid.strip() or len(rid) > 120 or not rid.isprintable():
            raise Refused("invalid_run_id")
        if record.get("writer_closed") is False:
            raise Refused("writer_not_closed")
        if record.get("mcap_valid") is False:
            raise Refused("recorded_invalid_mcap")
    else:
        record = {}
    return record
