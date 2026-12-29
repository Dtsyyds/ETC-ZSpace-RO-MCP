"""Read-only endpoint for explicitly shared, bounded local results."""

import json, sqlite3, time, os, hashlib, stat, contextlib
from pathlib import Path
import source_ro as src, team_catalog as tc, content_types as ct
from research import string, integer

ROOT = Path(__file__).resolve().parent / "compute"
DB = ROOT / "queue.sqlite3"
JOB = dict(job_id=string(32, "[a-f0-9]{32}"))
SPECS = {
    "result_info": ("已明确发布的本机任务结果与来源、版本、性能摘要。", JOB, {}),
    "result_window": (
        "已明确发布的计数网格子窗口。坐标由低到高。",
        dict(**JOB, x=integer(0, 255), y=integer(0, 255)),
        dict(width=integer(1, 32), height=integer(1, 32)),
    ),
}


def definitions(tool):
    for name, (desc, req, opt) in SPECS.items():
        a = tool(name, desc, dict(**req, **opt))
        a["inputSchema"]["required"] = list(req)
        yield a


def guard(path, folder=False):
    st = path.lstat()
    if (
        path.resolve() != path
        or st.st_uid != os.getuid()
        or st.st_mode & 0o077
        or not (
            stat.S_ISDIR(st.st_mode)
            if folder
            else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        )
    ):
        raise tc.Problem("unsafe_compute_store")


def verify_source(a):
    with src.root() as base:
        r = ct.file_row(base[1], a)
        with src.opened_marker(base, r):
            pass
        return r


def read(method, a, private=False):
    import workflows as wf, grants

    if private:
        if not DB.exists():
            raise tc.Problem("result_unavailable")
        guard(ROOT, True)
        guard(DB)
        with contextlib.closing(
            sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=2)
        ) as db:
            db.execute("pragma query_only=on")
            db.execute("pragma trusted_schema=off")
            row = db.execute(
                "select params,output,digest,finished from jobs where id=? and status='completed' and length(output)<=1000000 and owner=?",
                (a["job_id"], private),
            ).fetchone()
    else:
        path = SHARED / (a["job_id"] + ".json")
        guard(SHARED, True)
        if not path.is_file():
            raise tc.Problem("result_unavailable")
        guard(path)
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as f:
            record = json.loads(f.read(1200000))
        if record["id"] != a["job_id"]:
            raise tc.Problem("result_corrupt")
        row = record["record"]
        grants.grant(json.loads(row[0])["_owner"], "publish")
    if not row or row[3] < time.time() - 7 * 86400:
        raise tc.Problem("result_unavailable")
    if hashlib.sha256(row[1].encode()).hexdigest() != row[2]:
        raise tc.Problem("result_corrupt")
    spec = json.loads(row[0])
    wf.verify(spec, private)
    if not private and spec["task"] in ("sensor_extract", "batch_quality"):
        grants.grant("reader", "sensor")
    result = json.loads(row[1])
    samples = result.pop("samples", None)
    if method == "result_page":
        if samples is None:
            raise tc.Problem("not_sample_result")
        i = a.get("offset", 0)
        n = i + a.get("limit", 32)
        if i > len(samples):
            raise tc.Problem("out_of_range")
        result = dict(
            total=len(samples),
            items=samples[i:n],
            next_offset=n if n < len(samples) else None,
        )
    counts = result.pop("counts", None)
    if method == "result_window":
        if counts is None:
            raise tc.Problem("result_not_grid")
        n = spec["resolution"]
        x = a["x"]
        y = a["y"]
        w = a.get("width", min(8, n - x))
        h = a.get("height", min(8, n - y))
        if not 0 < w <= n - x or not 0 < h <= n - y:
            raise tc.Problem("out_of_range")
        result = dict(
            x=x,
            y=y,
            width=w,
            height=h,
            counts=[counts[i * n + x : i * n + x + w] for i in range(y, y + h)],
            minimum=result["minimum"],
            maximum=result["maximum"],
        )
    return dict(
        job_id=a["job_id"],
        request=wf.public(spec),
        revision=spec["_build"],
        source_count=len(spec["_source"]["files"]),
        source_sha256=hashlib.sha256(
            json.dumps(spec["_source"], sort_keys=True).encode()
        ).hexdigest(),
        sources=spec["_source"]["files"],
        expires_unix=row[3] + 604800,
        result=result,
        sha256=row[2],
        finished_unix=row[3],
    )


SHARED = ROOT.parent / "shared"
