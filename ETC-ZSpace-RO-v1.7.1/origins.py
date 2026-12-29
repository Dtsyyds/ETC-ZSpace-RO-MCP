"""Revision-scoped manifest graph. No path or link in a manifest is ever opened."""

import hashlib, json, re, os, time
import source_ro as src, team_catalog as tc, content_types as ct, sandbox
from pathlib import Path

CACHE = Path(__file__).resolve().parent / "state" / "origins.json"


def cache():
    try:
        with os.fdopen(os.open(CACHE, src.F_FLAGS), "rb") as f:
            if os.fstat(f.fileno()).st_size <= 32 << 20:
                return json.load(f)
    except (OSError, ValueError):
        pass
    return {}


def identity(r):
    return dict(file_id=r["id"], expected_revision=r["revision"])


def collect(r, base):
    ref = identity(r)
    with src.opened_marker(base, r) as (fd, st):
        if r["marker"] == "run":
            run = src.summary(fd, st)
            return dict(
                **ref,
                dataset_id=r["dataset"],
                run_id=run.get("run_id"),
                sha256=hashlib.sha256(os.pread(fd, st.st_size, 0)).hexdigest(),
            )
        if r["name"].lower().endswith(".bev.zip"):
            return dict(
                **ref,
                assets=sandbox.decode(
                    fd, dict(format="spatial", ext="bev.zip", action="bev_overview")
                )["data"]["assets"],
            )
        return dict(
            **ref,
            **sandbox.decode(fd, dict(format="spatial", action="sidecar", ext="json"))[
                "data"
            ],
        )


def match(asset, runs):
    exact = [r for r in runs if r.get("run_id") and r["run_id"] == asset.get("run_id")]
    matches = [
        r
        for r in exact
        if r.get("sha256") == asset.get("run_json_sha256") and r.get("sha256")
    ]
    if len(matches) == 1:
        return "manifest_run_sha256", matches
    if len(matches) > 1 or len(exact) > 1:
        return "ambiguous", matches or exact
    if exact:
        return "hash_mismatch" if asset.get("run_json_sha256") else "run_id_only", exact
    return "no_verified_source", []


def refresh(d, atomic):
    start = time.monotonic()
    old = cache()
    rows = {}
    built = reused = failed = 0
    with src.root() as base:
        meta = tc.meta(base[1])
        mid = meta["mount_id"]
        prev = (
            old.get("rows", {})
            if old.get("mount_id") == mid and old.get("parser") == 2
            else {}
        )
        for r in base[1].execute(
            "select * from items where kind='file' and stable=1 and (marker='run' or lower(name) like '%.bev.zip' or lower(name) like '%.origin.json') order by id"
        ):
            i = r["id"]
            x = prev.get(i, {})
            try:
                if x.get("expected_revision") == r["revision"]:
                    tc.check_row(base[0], r)
                    rows[i] = x
                    reused += 1
                else:
                    rows[i] = collect(r, base)
                    built += 1
            except (src.Refused, tc.Problem, ValueError, OSError):
                failed += 1
        out = dict(snapshot=meta["snapshot"], mount_id=mid, parser=2, rows=rows)
        if len(json.dumps(out).encode()) > 32 << 20:
            raise tc.Problem("origin_limit")
        atomic(d, "origins.json", out)
    return dict(
        built=built,
        reused=reused,
        failed=failed,
        snapshot=meta["snapshot"],
        elapsed_ms=round(1000 * (time.monotonic() - start), 3),
    )


def trace(a):
    import sensor_access as sa

    if sum(k in a for k in ("file_id", "dataset_id", "sample_id")) != 1 or (
        "expected_revision" in a
    ) != ("file_id" in a):
        raise tc.Problem("one_reference_required")
    dataset = a.get("dataset_id")
    sample = None
    if "sample_id" in a:
        k = sa.secret()
        addr = sa.address(k, a["sample_id"])
        dataset = addr[0]
        with sa.dataset(dataset, k, True) as view:
            sample = sa.public(sa.resolve(view, addr))
    with src.root() as base:
        db = base[1]
        m = tc.meta(db)
        g = cache()
        if (
            g.get("snapshot") != m["snapshot"]
            or g.get("mount_id") != m["mount_id"]
            or g.get("parser") != 2
        ):
            raise tc.Problem("origin_index_stale")
        if (
            dataset
            and not db.execute(
                "select 1 from datasets where id=?", (dataset,)
            ).fetchone()
        ):
            raise tc.Problem("unknown_dataset")
        if "file_id" in a:
            r = ct.file_row(db, a)
            tc.check_row(base[0], r)
            dataset = r["dataset"]
        rows = list(g["rows"].values())
        runs = [v for v in rows if v.get("dataset_id")]
        facts = []
        checked = set()

        def verify(x):
            if x["file_id"] not in checked:
                rr = ct.file_row(db, x)
                with src.opened_marker(base, rr):
                    pass
                checked.add(x["file_id"])

        for obj in rows:
            for asset in obj.get("assets", []):
                if a.get("asset_id", asset["id"]) != asset["id"]:
                    continue
                status, links = match(asset, runs)
                if dataset:
                    if not any(d["dataset_id"] == dataset for d in links):
                        continue
                elif a["file_id"] not in (
                    obj["file_id"],
                    asset.get("target", {}).get("file_id"),
                ):
                    continue
                facts.append((obj, asset, status, links))
        out = []
        offset = a.get("offset", 0)
        for obj, asset, status, links in facts[offset : offset + a.get("limit", 5)]:
            verify(obj)
            if "target" in asset:
                verify(asset["target"])
            sources = []
            for r in links[:4]:
                verify(r)
                parts = []
                for row in db.execute(
                    "select * from items where dataset=? and marker='mcap' order by name limit 33",
                    (r["dataset_id"],),
                ):
                    tc.check_row(base[0], row)
                    parts.append(identity(row))
                sources.append(dict(**r, shards=parts[:32], truncated=len(parts) > 32))
            item = dict(
                manifest={k: obj[k] for k in ("file_id", "expected_revision")},
                asset=asset,
                relation=status,
                source_count=len(links),
                sources=sources,
                sample_relation="dataset_only_no_pixel_correspondence",
            )
            if sample:
                clock = sample.get("message_time_ns")
                if (
                    clock
                    and asset.get("time_basis") == "ros_header"
                    and asset.get("time_range_ns")
                ):
                    lo, hi = map(int, asset["time_range_ns"])
                    item["header_in_declared_range"] = lo <= int(clock) <= hi
                item["topic"] = sample["topic"]
            out.append(item)
        end = offset + len(out)
        return dict(
            snapshot=m["snapshot"],
            matches=out,
            total=len(facts),
            next_offset=end if end < len(facts) else None,
            reason=None if facts else "no_explicit_manifest_or_source",
            scope="declared_derivation_not_independent_mcap_rehash",
        )
