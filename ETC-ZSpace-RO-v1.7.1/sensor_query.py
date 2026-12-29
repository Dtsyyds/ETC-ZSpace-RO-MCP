"""Protocol surface for four bounded, read-only multi-sensor operations."""

import struct

import content_query
import sensor_access as access
import sensor_store as st
from sensor_store import CLOCKS, ROW, check

NAMES = ("sensor_overview", "sensor_window", "sensor_sample", "aligned_samples")
NS = dict(type="string", pattern="^(0|[1-9][0-9]{0,19})$", description="无符号十进制纳秒，禁止浮点数")
TOKEN = dict(type="string", pattern="^[A-Za-z0-9_-]{1,160}$")
MAX_DELTA = 10_000_000_000


def definitions(tool):
    def make(name, desc, fields, required):
        obj = tool(name, desc, fields)
        obj["inputSchema"]["required"] = required.split()
        return obj

    def num(low, high):
        return dict(type="integer", minimum=low, maximum=high)

    target = dict(
        dataset_id=dict(
            type="string",
            minLength=1,
            maxLength=1024,
            description="list_batches 的目录 ID 或不重名的短名称",
        ),
        topics=dict(
            type="array",
            minItems=1,
            maxItems=16,
            uniqueItems=True,
            items=dict(type="string", minLength=1, maxLength=512),
        ),
    )
    window = dict(**target, clock=dict(type="string", enum=list(CLOCKS)), start_ns=NS, end_ns=NS)
    needed = "dataset_id topics clock start_ns end_ns"
    return [
        make(
            NAMES[0],
            "枚举实验的动态通道、编码、分片、时间轴可用性及覆盖。支持 topics 过滤，可用 cursor 续页。",
            dict(**target, cursor=TOKEN, limit=num(1, 128)),
            "dataset_id",
        ),
        make(
            NAMES[1],
            "指定时间轴，查询左闭右开窗口，最多10秒。返回精确计数和按时间稳定分页的样本 ID。游标续页须保留窗口参数。",
            dict(**window, limit=num(1, 100), cursor=TOKEN),
            needed,
        ),
        make(
            NAMES[2],
            "只读回访服务签发的 sample_id。图像原值区域 x/y/width/height，点云从 point_start 取 point_count 个原始点。thumbnail 仅支持原彩色或单色图。",
            dict(
                sample_id=TOKEN,
                view=dict(type="string", enum=["decoded", "metadata", "thumbnail"]),
                x=num(0, 65535),
                y=num(0, 65535),
                width=num(1, 16),
                height=num(1, 16),
                point_start=num(0, 1999999),
                point_count=num(1, 64),
            ),
            "sample_id",
        ),
        make(
            NAMES[3],
            "在指定窗口内按 reference_ns 或 reference_sample_id 二选一关联，容差含边界。仅按可比较的记录时间跨设备关联，不能推断硬件同步。",
            dict(**window, tolerance_ns=NS, reference_ns=NS, reference_sample_id=TOKEN),
            needed + " tolerance_ns",
        ),
    ]


def ns(s):
    check(
        type(s) is str
        and s.isascii()
        and s.isdigit()
        and 0 < len(s) <= 20
        and str(int(s)) == s
        and int(s) < 1 << 64,
        "invalid_ns",
    )
    return int(s)


def select(x, topics, i, start, end):
    # Each axis has separate extrema. A log-time candidate filter would lose ROS matches.
    blocks = []
    scanned = 0
    hits = {name: [] for name in topics}
    for p, s in x["shards"].items():
        channels = s["meta"]["channels"]
        wanted = {int(k): v["topic"] for k, v in channels.items() if v["topic"] in hits}
        if not wanted:
            continue
        for k, b in enumerate(s["meta"]["blocks"]):
            if b["lo"][i] is None or b["lo"][i] >= end or b["hi"][i] < start:
                continue
            blocks.append((p, k))
            scanned += b["count"]
            check(len(blocks) <= 128 and scanned <= 100000, "sensor_budget_narrow_window")
            pos = b["first"] * ROW.size
            buf = memoryview(s["raw"])[pos : pos + b["count"] * ROW.size]
            for j, (cid, off, log, pub, msg, has) in enumerate(ROW.iter_unpack(buf)):
                if cid not in wanted or i == 2 and not has:
                    continue
                t = (log, pub, msg)[i]
                if start <= t < end:
                    hits[wanted[cid]].append((t, p, k, off, j))
    for v in hits.values():
        v.sort()
    return hits, blocks, scanned


def when(x, hit):
    _, p, k, _, j = hit
    return access.public((x, p, k, j))


def nearest(items, anchor, tol):
    check(items, "empty_window")
    hit = min(items, key=lambda a: (abs(a[0] - anchor), *a[:4]))
    delta = hit[0] - anchor
    return dict(
        state="matched" if abs(delta) <= tol else "out_of_tolerance",
        delta_ns=str(delta),
        time_ns=str(hit[0]),
        nearest=None,
    ), hit


def query_window(x, args, align):
    topics = args["topics"]
    start, end = ns(args["start_ns"]), ns(args["end_ns"])
    check(start < end and end - start <= MAX_DELTA, "invalid_window")
    clock = args["clock"]
    i = CLOCKS.index(clock)
    anchor = None
    source = None
    if align:
        check(("reference_ns" in args) != ("reference_sample_id" in args), "one_reference_required")
        tol = ns(args["tolerance_ns"])
        check(tol <= MAX_DELTA, "invalid_tolerance")
        if "reference_sample_id" in args:
            ref = access.resolve(x, access.address(x["secret"], args["reference_sample_id"]))
            _, _, a, _, _, ts = access.point(ref)
            anchor = ts[i]
            source = a["topic"]
            check(anchor is not None, "clock_unavailable")
        else:
            anchor = ns(args["reference_ns"])
        check(start <= anchor < end, "anchor_outside_window")
    stats = access.topic_map(x, topics)
    hits, blocks, scanned = select(x, topics, i, start, end)
    result = {
        **access.summary_view(x),
        "clock": clock,
        "start_inclusive_ns": str(start),
        "end_exclusive_ns": str(end),
        "topics": {},
        "intersecting_blocks": blocks,
        "index_rows_checked": scanned,
        "clock_comparability": "recorder_timeline_only"
        if i == 0
        else "publisher_clock_domains_unverified",
    }
    if align:
        result.update(reference_ns=str(anchor), reference_topic=source, tolerance_ns=str(tol))
    for name, a in stats.items():
        missing = a["missing_message_time"] if i == 2 else 0
        items = hits[name]
        state = a["state"]
        if state == "observed":
            if missing:
                state = "clock_unavailable" if missing == a["count"] else "partial"
            elif not items:
                state = "empty_window"
        z = dict(
            state=state,
            count=None if state in ("unregistered", "clock_unavailable") else len(items),
            count_exact=state not in ("partial", "clock_unavailable", "unregistered"),
            missing_clock_rows=missing,
            semantics=a.get("semantics"),
            range_ns=[str(items[0][0]), str(items[-1][0])] if items else None,
        )
        if align:
            z["nearest"] = None
            if state == "observed":
                best, hit = nearest(items, anchor, tol)
                if i and ((source and name != source) or (not source and len(topics) > 1)):
                    z.update(
                        state="clock_unavailable",
                        reason="cross_publisher_clock_not_verified",
                        candidate_time_ns=best["time_ns"],
                    )
                else:
                    z.update(best)
                    if z["state"] == "matched":
                        z["nearest"] = when(x, hit)
        result["topics"][name] = z
    result["total_observed"] = sum(map(len, hits.values()))
    result["complete"] = x["complete"] and not any(
        a["state"] in ("partial", "clock_unavailable") for a in result["topics"].values()
    )
    if align:
        return result
    # An incomplete dataset must not issue replayable sample IDs.
    if not x["complete"]:
        check("cursor" not in args, "stale_revision")
        result.update(samples=[], truncated=True, next_cursor=None)
        return result
    ordered = sorted(item for v in hits.values() for item in v)
    limit = args.get("limit", 32)
    start_at = 0
    scope = x["stamp"] + bytes.fromhex(st.sha(st.encode([topics, clock, start, end, limit])))
    if "cursor" in args:
        raw = access.unseal(x["secret"], b"page", args["cursor"], len(scope) + 4)
        check(raw[:-4] == scope, "stale_revision")
        start_at = struct.unpack(">I", raw[-4:])[0]
        check(0 < start_at < len(ordered), "invalid_cursor")
    stop = min(start_at + limit, len(ordered))
    result.update(
        samples=[when(x, h) for h in ordered[start_at:stop]],
        truncated=stop < len(ordered),
        next_cursor=None,
    )
    if result["truncated"]:
        result["next_cursor"] = access.seal(x["secret"], b"page", scope + struct.pack(">I", stop))
    return result


def query(name, args):
    check(len(st.encode(args)) <= 16384, "request_limit")
    if name == "sensor_sample":
        return content_query.broker(name, args)
    key = access.secret()
    with access.dataset(
        args["dataset_id"], key, "cursor" in args or "reference_sample_id" in args
    ) as x:
        if name == "sensor_overview":
            return access.overview(x, args)
        return query_window(x, args, name == "aligned_samples")
