"""Dataset-bound, revision-specific reads. Time and location values never come from the caller."""

import base64
import hmac
import os
import re
import stat
import struct
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace

import eddy_core as ed
import inventory
import sensor_store as st
import source_ro as src
import team_catalog as tc
from sensor_store import CLOCKS, ROW, check, encode, sha

MAX_PARTS = 32
MAX_LOCAL = 224 << 20
REF = struct.Struct(">32s16sBHI")


def secret():
    p = tc.DB.parent / "sensor-seed"
    with os.fdopen(os.open(p, src.F_FLAGS), "rb") as f:
        x = os.fstat(f.fileno())
        check(
            stat.S_ISREG(x.st_mode)
            and x.st_uid == os.getuid()
            and x.st_nlink == 1
            and not x.st_mode & 0o077
            and x.st_size == 32
            and p.resolve() == p,
            "reference_not_ready",
        )
        import grants
        return hmac.digest(f.read(32),grants.ro().encode(),"sha256")


def seal(key, what, raw):
    return (
        base64.urlsafe_b64encode(raw + hmac.digest(key, what + raw, "sha256")[:20]).decode().rstrip("=")
    )


def unseal(key, what, token, n):
    check(type(token) is str and re.fullmatch("[A-Za-z0-9_-]{1,160}", token), "invalid_reference")
    try:
        raw = base64.urlsafe_b64decode(token + "===")
    except ValueError:
        raise src.Refused("invalid_reference") from None
    check(
        len(raw) == n + 20 and hmac.compare_digest(seal(key, what, raw[:-20]), token),
        "invalid_reference",
    )
    return raw[:-20]


def address(key, token):
    dataset, view, part, block, row = REF.unpack(unseal(key, b"sample", token, REF.size))
    return dataset.hex(), view, part, block, row


def point(ref):
    x, part, k, j = ref
    s = x["shards"][part]
    block = s["meta"]["blocks"][k]
    check(0 <= j < block["count"], "invalid_reference")
    i = block["first"] + j
    cid, off, log, pub, msg, has = ROW.unpack_from(s["raw"], i * ROW.size)
    a = s["meta"]["channels"][str(cid)]
    return s, block, a, cid, off, (log, pub, msg if has else None)


def resolve(x, addr):
    dataset, view, p, k, j = addr
    check(x["dataset_id"] == dataset and x["stamp"] == view and x["complete"], "stale_revision")
    check(p in x["shards"] and k < len(x["shards"][p]["meta"]["blocks"]), "invalid_reference")
    ref = (x, p, k, j)
    point(ref)
    return ref


def public(ref):
    x, p, k, j = ref
    s, b, a, cid, off, times = point(ref)
    token = seal(x["secret"], b"sample", REF.pack(bytes.fromhex(x["dataset_id"]), x["stamp"], p, k, j))
    return dict(
        sample_id=token,
        topic=a["topic"],
        part=p,
        chunk=k,
        channel_id=cid,
        **{c: str(t) if t is not None else None for c, t in zip(CLOCKS, times, strict=True)},
    )


def members(b):
    rows = [r for r in b.markers if r["marker"] == "mcap"]
    issues = [i for i in b.issues if i != "unsupported_orphan_mcap"]
    if len(rows) == 1 and "unsupported_part_name" in issues:
        issues = [i for i in issues if i not in ("unsupported_part_name", "missing_part")]
        if "missing_part" in b.issues and b.parts:
            issues.append("missing_part")
        parts = {0: rows[0]}
    else:
        parts = {p: r for p, r in b.parts.items() if r}
    check(len(rows) <= MAX_PARTS and len(b.markers) <= MAX_PARTS + 2, "too_many_parts")
    if not rows:
        issues.append("no_mcap")
    return parts, issues


def view_of(base, token):
    b = inventory.resolve(base, token)
    parts, issues = members(b)
    check("still_settling" not in issues, "still_settling")
    inventory.verify_parts(base, replace(b, issues=[]))
    if b.run:
        try:
            with src.opened_marker(base, b.run) as f:
                run = src.read_run(*f)
                if run.get("writer_closed") is False:
                    issues.append("writer_not_closed")
                if run.get("mcap_valid") is False:
                    issues.append("recorded_invalid_mcap")
        except src.DeadlineExceeded:
            raise
        except (ValueError, src.Refused, RecursionError):
            issues.append("metadata_invalid")
    if b.manifest:
        try:
            with src.opened_marker(base, b.manifest) as f:
                manifest = src.bag_manifest(*f)
            if manifest.get("relative_file_paths") != [r["name"] for r in parts.values()]:
                issues.append("manifest_shard_mismatch")
        except src.DeadlineExceeded:
            raise
        except (ValueError, src.Refused):
            issues.append("metadata_invalid")
    return b, parts, issues


def load_part(base, b, p, row, stack, budget):
    fd, info = stack.enter_context(src.opened_marker(base, row))
    path = st.path(b.id, row)
    try:
        budget[0] -= path.lstat().st_size
        check(budget[0] >= 0, "sensor_budget")
        meta, raw, digest = st.read(path)
    except FileNotFoundError:
        raise src.Refused("sensor_index_pending") from None
    except (KeyError, ValueError, struct.error):
        raise src.Refused("sensor_index_invalid") from None
    check(
        info.st_size >= 58
        and ed.exact(fd, 0, 8) == src.MAGIC
        and ed.exact(fd, info.st_size - 8, 8) == src.MAGIC,
        "stale_revision",
    )
    check(meta["footer"] == sha(ed.exact(fd, info.st_size - 37, 37)), "stale_revision")
    return dict(fd=fd, file=row, meta=meta, raw=raw, digest=digest)


def metadata_reason(b, row):
    # Only a short status code from the maintenance pass is exposed.
    import health

    try:
        data = health.read("sensors.json")
        for r in data.get("parts", []):
            if (
                r.get("file") == row["id"]
                and r.get("revision") == row["revision"]
                and r.get("action") == "failed"
            ):
                code = r.get("reason", "parse_failed")
                return code if re.fullmatch("[a-z_]{1,48}", code) else "parse_failed"
    except src.DeadlineExceeded:
        raise
    except (src.Refused, ValueError, OSError):
        pass
    return "sensor_index_pending"


@contextmanager
def dataset(token, key, referenced=False):
    try:
        with src.root() as base, ExitStack() as stack:
            b, parts, issues = view_of(base, token)
            report = tc.meta(base[1])
            if report["state"] != "ok":
                issues.append("catalog_partial")
            if referenced and issues:
                raise src.Refused("stale_revision")
            budget = [MAX_LOCAL]
            shards = {}
            unavailable = []
            for p, row in parts.items():
                try:
                    shards[p] = load_part(base, b, p, row, stack, budget)
                except src.Refused as e:
                    reason = str(e).split()[0]
                    if reason not in ("sensor_index_invalid", "sensor_index_pending"):
                        raise
                    if reason == "sensor_index_pending":
                        reason = metadata_reason(b, row)
                    unavailable.append(dict(part=p, revision=row["revision"], reason=reason))
            markers = [(i["id"], i["revision"]) for i in b.markers]
            snapshot = report["snapshot"]
            signature = sha(
                encode(
                    [
                        tc.SHARE,
                        report["mount_id"],
                        snapshot,
                        b.id,
                        markers,
                        [(p, s["digest"]) for p, s in shards.items()],
                    ]
                )
            )
            x = dict(
                dataset_id=b.id,
                batch=b.name,
                issues=issues,
                unavailable=unavailable,
                shards=shards,
                secret=key,
                complete=bool(shards) and not issues and not unavailable,
                stamp=bytes.fromhex(signature[:32]),
                snapshot=snapshot,
                run_json=bool(b.run),
                parts=len(parts),
            )
            yield x
            inventory.verify_parts(base, replace(b, issues=[]))
            with tc.public_root() as current:
                check(tc.mount_id(current) == report["mount_id"], "stale_revision")
            with closing(tc.reader(tc.DB)) as con:
                end = tc.meta(con)
                check(
                    (end["snapshot"], end["mount_id"]) == (snapshot, report["mount_id"]),
                    "stale_revision",
                )
    except (FileNotFoundError, PermissionError) as e:
        raise src.Refused("stale_revision" if referenced else "source_unavailable") from e
    except (src.Refused, tc.Problem) as e:
        if isinstance(e, src.DeadlineExceeded):
            raise
        if (
            str(e).split()[0]
            in (
                "index_stale",
                "catalog_stale",
                "inventory_changed",
                "mount_changed",
                "remounted_rescan_required",
            )
            or referenced
            and str(e).split()[0] in ("unknown_batch", "still_settling", "foreign_mount", "mount_gone")
        ):
            raise src.Refused("stale_revision") from e
        raise


def summary_view(x):
    return dict(
        dataset_id=x["dataset_id"],
        batch=x["batch"],
        snapshot=x["snapshot"],
        has_run_json=x["run_json"],
        coverage=dict(
            state="complete" if x["complete"] else "partial",
            parts=x["parts"],
            indexed_parts=list(x["shards"]),
            unavailable=x["unavailable"],
            issues=x["issues"],
        ),
        physical_sync_verified=False,
    )


def ranges(channel):
    return {
        clock: dict(first_ns=str(channel["lo"][i]), last_ns=str(channel["hi"][i]))
        for i, clock in enumerate(CLOCKS)
        if channel["lo"][i] is not None
    }


def semantics(name, schema):
    if name == "/tf_static" or schema in (
        "sensor_msgs/msg/CameraInfo",
        "realsense2_camera_msgs/msg/Extrinsics",
    ):
        return "static_or_calibration_no_cadence_inference"
    return "observations_only"


def topic_map(x, requested=None):
    result = {}
    for p, s in x["shards"].items():
        for cid, a in s["meta"]["channels"].items():
            t = a["topic"]
            if requested and t not in requested:
                continue
            item = result.setdefault(
                t,
                dict(count=0, missing_message_time=0, channels=[], semantics=semantics(t, a["schema"])),
            )
            item["count"] += a["count"]
            item["missing_message_time"] += a["missing"]
            item["channels"].append(
                dict(
                    part=p,
                    channel_id=int(cid),
                    schema=a["schema"],
                    schema_id=a["schema_id"],
                    encoding=a["encoding"],
                    schema_encoding=a["schema_encoding"],
                    schema_sha256=a["schema_sha256"],
                    count=a["count"],
                    missing_message_time=a["missing"],
                    ranges=ranges(a),
                    decode="supported" if a["decoder"] else "unsupported_schema",
                )
            )
    for t in requested or []:
        result.setdefault(t, dict(count=None, channels=[], missing_message_time=0))
    for d in result.values():
        d["state"] = (
            "partial"
            if not x["complete"]
            else "unregistered"
            if d["count"] is None
            else "observed"
            if d["count"]
            else "registered_empty"
        )
        d["count_exact"] = x["complete"] and d["count"] is not None
    return result


def overview(x, args):
    topics = topic_map(x, args.get("topics"))
    parts = []
    for p, s in x["shards"].items():
        m = s["meta"]
        channels = [a for a in m["channels"].values() if a["count"]]
        times = {}
        for i, c in enumerate(CLOCKS):
            v = [a for a in channels if a["lo"][i] is not None]
            if v:
                times[c] = [str(min(a["lo"][i] for a in v)), str(max(a["hi"][i] for a in v))]
        parts.append(
            dict(
                part=p,
                revision=s["file"]["revision"],
                file_id=s["file"]["id"],
                messages=m["count"],
                chunks=len(m["blocks"]),
                summary_crc32=m["summary_crc"],
                recovered_message_indexes=m["rebuilt"],
                ranges=times,
            )
        )
    # Whole topics per page. Avoid silently losing channels in a large new project.
    limit = args.get("limit", 128)
    scope = x["stamp"] + bytes.fromhex(sha(encode([args.get("topics"), limit])))
    first = 0
    if "cursor" in args:
        raw = unseal(x["secret"], b"overview", args["cursor"], len(scope) + 4)
        check(raw[:-4] == scope, "stale_revision")
        first = struct.unpack(">I", raw[-4:])[0]
        check(0 < first < len(topics), "invalid_cursor")
    page = {}
    size = len(encode(parts)) + len(encode(summary_view(x))) + 2048
    for t in sorted(topics)[first : first + limit]:
        size += len(encode({t: topics[t]}))
        if size > 126 * 1024:
            check(page, "sensor_topic_response_limit")
            break
        page[t] = topics[t]
    stop = first + len(page)
    cursor = (
        seal(x["secret"], b"overview", scope + struct.pack(">I", stop)) if stop < len(topics) else None
    )
    return dict(
        **summary_view(x),
        parts=parts,
        topics=page,
        total_topics=len(topics),
        truncated=bool(cursor),
        next_cursor=cursor,
        clock_source=dict(
            log_time_ns="MCAP record",
            publish_time_ns="MCAP publish field; may equal log time",
            message_time_ns="verified ROS Header.stamp only",
        ),
        check_scope="indexed CRC and message map, live revision and footer",
    )


def sample(args):
    import sandbox

    seed = secret()
    addr = address(seed, args["sample_id"])
    with dataset(addr[0], seed, True) as x:
        ref = resolve(x, addr)
        s, b, a, cid, off, ts = point(ref)
        spec = dict(
            block=b,
            channel=a,
            cid=cid,
            pos=off,
            times=ts,
            footer=s["meta"]["footer"],
            size=s["file"]["bytes"],
            args={k: v for k, v in args.items() if k != "sample_id"},
        )
        reply = sandbox.decode(s["fd"], spec, sensor=True)["data"]
        return {
            **summary_view(x),
            **reply,
            **public(ref),
            "schema": a["schema"],
            "message_encoding": a["encoding"],
            "file_id": s["file"]["id"],
            "revision": s["file"]["revision"],
            "summary_crc32": s["meta"]["summary_crc"],
        }
