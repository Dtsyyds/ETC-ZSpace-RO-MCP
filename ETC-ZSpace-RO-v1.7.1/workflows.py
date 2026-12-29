"""Fixed jobs and their input closures. No user path, executable or imported model."""

import os, hashlib, json, re, time
from pathlib import Path
import sensor_query as sq, source_ro as src, team_catalog as tc, content_types as ct, research as rs, sandbox, grants
from research import choice, integer, ID, FILE

TASKS = {
    "point_statistics": ("cpu",),
    "projection_grid": ("cpu", "cuda", "auto"),
    "sensor_extract": ("cpu",),
    "bev_roi": ("cpu",),
    "batch_quality": ("cpu",),
}
SUBMIT = dict(task=choice(*TASKS))
ARRAY = dict(
    type="array", minItems=1, maxItems=16, uniqueItems=True, items=rs.string(512)
)
ROI = dict(
    x=integer(0, 999999),
    y=integer(0, 999999),
    width=integer(1, 24),
    height=integer(1, 24),
    layer=choice("hits", "zmax_m"),
    asset_id=ID,
)
WINDOW = dict(
    dataset_id=ID,
    topics=ARRAY,
    clock=choice(*sq.CLOCKS),
    start_ns=sq.NS,
    end_ns=sq.NS,
    reference_ns=sq.NS,
    tolerance_ns=sq.NS,
)
OPTIONS = dict(
    **FILE,
    **rs.FILTER,
    **ROI,
    **WINDOW,
    dataset_ids=dict(ARRAY, maxItems=8, items=ID),
    backend=choice("cpu", "cuda", "auto"),
    axes=rs.AXES,
    resolution=dict(**integer(16, 256), enum=[16, 32, 64, 128, 256]),
    publish=dict(type="boolean"),
)


def build():
    d = hashlib.sha256()
    for p in sorted(Path(__file__).resolve().parent.glob("*.py")):
        d.update(p.name.encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return d.hexdigest()


BUILD = build()


def need(x, reason="invalid_task_argument"):
    if not x:
        raise tc.Problem(reason)


def normalize(a):
    s = dict(a)
    task = s["task"]
    need(task in TASKS)
    req = set(FILE)
    opt = set()
    if task == "projection_grid":
        opt = set(rs.FILTER) | {"resolution", "axes"}
        s.setdefault("axes", "xy")
        s.setdefault("resolution", 64)
    elif task == "bev_roi":
        req.update(ROI)
    elif task == "sensor_extract":
        req = set(WINDOW)
        if req <= s.keys():
            lo, hi, ref, tol = [
                sq.ns(s[k])
                for k in ("start_ns", "end_ns", "reference_ns", "tolerance_ns")
            ]
            need(
                lo <= ref < hi and hi - lo <= 10**10 and tol <= 10**10, "invalid_window"
            )
    elif task == "batch_quality":
        req = {"dataset_ids"}
        need(all(re.fullmatch("[0-9a-f]{64}", v) for v in s.get("dataset_ids", [])))
    need(
        req <= s.keys() and not (s.keys() - req - opt - {"task", "backend", "publish"})
    )
    s.setdefault("publish", False)
    s.setdefault("backend", "auto" if task == "projection_grid" else "cpu")
    need(s["backend"] in TASKS[task], "unsupported_backend")
    return s


def source(s):
    with src.root() as base:
        db = base[1]
        rows = []
        if "file_id" in s:
            r = ct.file_row(db, s)
            rows = [r]
            family = rs.classify(r["name"])[0]
            need(
                family == "bev"
                if s["task"] == "bev_roi"
                else family == "geometry" and 0 < r["bytes"] <= 128 << 20,
                "unsupported_input",
            )
        else:
            for dataset in s.get("dataset_ids") or [s["dataset_id"]]:
                seq = list(
                    db.execute(
                        "select * from items where dataset=? and marker is not null order by id limit 36",
                        (dataset,),
                    )
                )
                need(
                    0 < len(seq) < 36 and any(r["marker"] == "mcap" for r in seq),
                    "unknown_dataset",
                )
                rows += seq
        refs = []
        for r in rows:
            with src.opened_marker(base, r):
                pass
            refs.append([r["id"], r["revision"]])
        return dict(mount=tc.meta(db)["mount_id"], files=refs)


def bind(a, principal):
    s = normalize(a)
    grant = grants.grant(principal, "submit")
    grants.grant(
        principal,
        "sensor" if s["task"] in ("batch_quality", "sensor_extract") else "derived",
    )
    if s["publish"]:
        grants.grant(principal, "publish")
    return dict(
        **s,
        _owner=principal,
        _grant=grant,
        _reader=grants.ro(),
        _build=BUILD,
        _source=source(s),
    )


def public(s):
    return {k: v for k, v in s.items() if not k.startswith("_")}


def verify(s, owner=None):
    if owner:
        need(s["_owner"] == owner, "result_unavailable")
    need(
        s["_grant"] == grants.grant(s["_owner"], "submit")
        and s["_reader"] == grants.ro(),
        "permission_denied",
    )
    need(s["_build"] == BUILD, "program_changed")
    need(s["_source"] == source(s), "source_changed")


def special(s):
    if s["task"] == "batch_quality":
        import etc_zspace_mcp as api

        rows = []
        for k in s["dataset_ids"]:
            r = api._query("quality_summary", dict(batch=k))
            seq = r["eddy_sequence"]
            rows.append(
                dict(
                    dataset_id=k,
                    interruptions=r["interruptions"]["recorded_count"],
                    sequence={
                        i: v for i, v in seq.items() if type(v) in (int, bool, str)
                    },
                    availability=r.get("availability"),
                )
            )
        return dict(
            datasets=rows,
            total=len(rows),
            interruptions=sum(v["interruptions"] for v in rows),
            scope="indexed_acquisition_no_inference",
        )
    if s["task"] == "bev_roi":
        with src.root() as base:
            r = ct.file_row(base[1], s)
            with src.opened_marker(base, r) as (fd, _):
                return sandbox.decode(
                    fd,
                    dict(
                        format="spatial",
                        action="roi",
                        ext="bev.zip",
                        **{k: s[k] for k in ROI},
                    ),
                )["data"]
    if s["task"] == "sensor_extract":
        q = {k: s[k] for k in WINDOW}
        a = sq.query("aligned_samples", q)
        samples = []
        for k in ("tolerance_ns", "reference_ns"):
            q.pop(k)
        q["limit"] = 100
        while True:
            w = sq.query("sensor_window", q)
            need(
                w["total_observed"] <= 1024
                and w["total_observed"] == a["total_observed"],
                "window_limit_or_changed",
            )
            samples.extend(w["samples"])
            if not w["next_cursor"]:
                break
            q["cursor"] = w["next_cursor"]
        need(len(samples) == w["total_observed"], "incomplete_index")
        return dict(
            samples=samples,
            total=len(samples),
            matched=sum(r["state"] == "matched" for r in a["topics"].values()),
            topics=a["topics"],
            clock=a["clock"],
            reference_ns=a["reference_ns"],
            scope="timestamped_sample_references",
        )
    raise tc.Problem("unknown_task")
