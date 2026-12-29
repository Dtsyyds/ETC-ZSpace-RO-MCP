"""Dynamic dataset pages with snapshot totals and per-row live validation."""

import datetime
import json
import re
import time
from collections import Counter

import format_summary
import health
import inventory
import read_index as index
import source_ro as src
import team_catalog as tc
from source_ro import DeadlineExceeded, Refused


def inspect_batch(base, b, light=False):
    row = dict(
        batch=b.name,
        id=b.id,
        path=b.path,
        run_id=None,
        expected_parts=len(b.parts),
        actual_parts=list(b.parts),
        metadata_available=False,
        summary_ready=False,
        index_state="unchecked",
        issues={},
        pending=sum(not i["stable"] for i in b.markers),
        candidate=True,
        stable_parts=[k for k, v in b.parts.items() if v and v["stable"]],
        format="run.json" if b.run else "rosbag2" if b.manifest else "unsupported",
    )
    if b.header:
        try:
            with src.opened_marker(base, b.header) as (fd, st):
                stamp = src.metadata(st)
                if b.run:
                    record = src.summary(fd, st)
                    row.update(run_id=record.get("run_id"), collection=record, run_file=stamp)
                else:
                    src.bag_manifest(fd, st)
                row.update(metadata_available=True, **stamp)
        except DeadlineExceeded:
            raise
        except Exception as exc:
            row["issues"]["metadata"] = health.code(exc)
    if b.issues:
        row["issues"]["layout"] = b.issues
        row["index_state"] = b.issues[0]
    else:
        try:
            with index.source_set(base, b) as (_, ids), index.index_file(b) as (meta, _):
                index.validate_live(b, meta, ids)
                checked = [
                    dict(
                        part=i,
                        relative_path=x["relative_path"],
                        bytes=x["bytes"],
                        mtime_ns=x["mtime_ns"],
                        **{
                            k: c[k]
                            for k in (
                                "messages",
                                "chunks",
                                "chunks_crc_verified",
                                "summary_crc_verified",
                                "eddy_frames",
                                "frame_start",
                                "frame_end_exclusive",
                            )
                        },
                    )
                    for i, (x, c) in enumerate(zip(ids[1:], meta["part_checks"], strict=True))
                ]
                if b.run and row["run_id"] != meta["run_id"]:
                    raise Refused("run_mismatch")
                age = (
                    datetime.datetime.now(datetime.UTC)
                    - datetime.datetime.fromisoformat(meta["indexed_utc"])
                ).total_seconds()
            if not row["metadata_available"]:
                raise Refused("metadata_unavailable")
            row.update(
                summary_ready=True,
                index_state="fresh",
                indexed_utc=meta["indexed_utc"],
                message_count=meta["message_count"],
                eddy_frames=meta["frames"],
                index_age_seconds=int(age),
                recorded_interruptions=meta["interruptions"]["recorded_count"],
                anomalies=meta["anomalies"],
            )
            if not light:
                row.update(
                    parts=checked,
                    parser=meta["parser"],
                    topic_states=dict(Counter(t["state"] for t in meta["topics"])),
                )
        except DeadlineExceeded:
            raise
        except Exception as exc:
            reason = health.code(exc)
            row.update(index_state=reason, summary_ready=False)
            row["issues"].update(topic_summary=reason, quality_summary=reason)
    row["availability"] = (
        "ready"
        if row["summary_ready"]
        else "partial"
        if row["stable_parts"] or row["metadata_available"]
        else "unavailable"
    )
    return row


def subtree(base, args):
    root, con = base
    prefix = args.get("path_prefix", "")
    project = args.get("project")
    obj = args.get("object")
    if project == "示例项目(ETC)":
        project = "示例项目资料"
    if obj == "示例场地示例对象":
        obj = "示例场地/示例对象"
    if project:
        tc.component(project)
        if not prefix:
            prefix = project
        if prefix.split("/")[0] != project:
            raise Refused("filter_conflict")
    if obj:
        for name in obj.split("/"):
            tc.component(name)
        rows = con.execute(
            """select path from items where kind='dir' and
          (path=? or substr(path,-length(?)-1)='/'||?) and
          (?='' or path=? or substr(path,1,length(?)+1)=?||'/') limit 2""",
            (obj, obj, obj, prefix, prefix, prefix, prefix),
        ).fetchall()
        if len(rows) != 1:
            raise Refused("ambiguous_or_unknown_object 请用 path_prefix")
        prefix = rows[0]["path"]
    if prefix:
        for name in prefix.split("/"):
            tc.component(name)
        item = con.execute("select * from items where path=? and kind='dir'", (prefix,)).fetchone()
        if not item:
            raise Refused("unknown_directory")
        tc.check_row(root, item)
    return prefix


def page(args, version, light=False):
    start = time.monotonic()
    with src.root() as base:
        root, con = base
        report = tc.meta(con)
        prefix = subtree(base, args)
        batch = tc.resolve_dataset(con, root, args["batch"])["id"] if "batch" in args else None
        limit = args.get("limit", 10)
        stamp = tc.key(json.dumps([__import__("grants").ro(), report["snapshot"], light, prefix, batch, args.get("run_id")]))
        token = args.get("cursor")
        if token is not None and not re.fullmatch(stamp + r":[0-9a-f]{64}", token):
            raise Refused("restart_pagination 快照、权限或查询范围已变化，或游标无效")
        after = token.split(":")[1] if token else ""
        where = "(?='' OR path=? OR substr(path,1,length(?)+1)=?||'/')"
        params = (prefix,) * 4
        summary = con.execute(
            "SELECT count(*) FILTER(WHERE kind='file') files,count(*) FILTER(WHERE kind='dir' AND parent IS NOT NULL) dirs,coalesce(sum(bytes),0) bytes,count(*) FILTER(WHERE marker='mcap') mcap_files,count(*) FILTER(WHERE stable=0) pending FROM items WHERE "
            + where,
            params,
        ).fetchone()
        sql = " FROM items n JOIN datasets d ON d.id=n.id WHERE " + where + " AND (? IS NULL OR n.id=?)"
        params = (*params, batch, batch)
        counts = con.execute(
            "SELECT count(*) candidates,coalesce(sum(shards),0) shards" + sql, params
        ).fetchone()
        data = con.execute(
            "SELECT n.id,n.path,n.name,d.shards" + sql + " AND n.id>? ORDER BY n.id LIMIT ?",
            (*params, after, limit + 1),
        ).fetchall()
        rows = []
        budget = 96000
        next_cursor = None
        last = after
        for x in data:
            if x == data[-1] and len(data) > limit:
                next_cursor = stamp + ":" + last
                break
            try:
                row = inspect_batch(base, inventory.resolve(base, x["id"]), light)
            except DeadlineExceeded:
                raise
            except Exception as exc:
                row = dict(
                    batch=x["name"],
                    id=x["id"],
                    index_state=health.code(exc),
                    issues={"catalog": health.code(exc)},
                    summary_ready=False,
                    metadata_available=False,
                    expected_parts=x["shards"],
                )
            if "run_id" not in args or row.get("run_id") == args["run_id"]:
                cost = len(json.dumps(row, ensure_ascii=False).encode())
                if cost > budget and rows:
                    next_cursor = stamp + ":" + last
                    break
                if cost > budget:
                    raise Refused("record_too_large")
                rows.append(row)
                budget -= cost
            last = x["id"]
        sync = health.worker_status()
        coverage = health.coverage(report, sync)
        out = dict(
            scope="团队公共资源",
            project=args.get("project"),
            object=args.get("object"),
            path_prefix=prefix,
            version=version,
            service="responding",
            mount="verified_read_only_cifs",
            mode="local",
            snapshot=report["snapshot"],
            catalog_as_of=report["finished_utc"],
            coverage=coverage,
            subtree=dict(**dict(summary), **dict(counts)),
            sync=sync,
            next_cursor=next_cursor,
            totals_scope="page",
            checked_utc=health.now(),
            elapsed_ms=round((time.monotonic() - start) * 1000, 1),
        )
        if args.get("include_types"):
            out["type_summary"] = format_summary.aggregate(
                con.execute("SELECT path,kind,bytes FROM items WHERE " + where, (prefix,) * 4)
            )
        ready = [r for r in rows if r["summary_ready"]]
        metadata = sum(r["metadata_available"] for r in rows)
        if light:
            return dict(out, runs=rows, accessible=metadata, recognized=len(ready))
        complete = bool(rows) and len(ready) == len(rows) and coverage == "ok"
        out.update(
            batches=rows,
            batches_ready=len(ready),
            batches_expected=len(rows),
            metadata_available=metadata,
            parts_expected=sum(r["expected_parts"] for r in rows),
            parts_covered=sum(len(r["parts"]) for r in ready),
            indexed_messages=sum(r["message_count"] for r in ready) if ready else None,
            recorded_incomplete=sum(r.get("collection", {}).get("complete") is False for r in rows),
            ready=complete,
            availability="ready"
            if complete
            else "partial"
            if any(r.get("availability") in ("ready", "partial") for r in rows)
            else "unavailable"
            if rows
            else "no_matching_dataset_on_page",
        )
        return out
