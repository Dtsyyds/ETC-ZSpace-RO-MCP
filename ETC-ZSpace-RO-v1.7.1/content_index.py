"""Incremental, private SQLite index. Only one writer under sync_catalog.exclusive."""

import json
import os
import shutil
import sqlite3
import time
import uuid
from collections import Counter
from contextlib import closing

import content_types as ct
import health
import sandbox
import source_ro as src
import team_catalog as tc

DDL = """
CREATE TABLE info(value TEXT);
CREATE TABLE docs(id TEXT PRIMARY KEY,revision TEXT,parser TEXT,status TEXT,reason TEXT,metadata TEXT,stamp TEXT,segments INTEGER);
CREATE TABLE chunks(doc TEXT,seq INTEGER,body TEXT,loc TEXT,fold TEXT,PRIMARY KEY(doc,seq));
CREATE VIRTUAL TABLE grams USING fts5(fold,content='chunks',content_rowid='rowid',tokenize='trigram');
CREATE TRIGGER add_gram AFTER INSERT ON chunks BEGIN INSERT INTO grams(rowid,fold) VALUES(new.rowid,new.fold); END;
CREATE TRIGGER drop_gram AFTER DELETE ON chunks BEGIN INSERT INTO grams(grams,rowid,fold) VALUES('delete',old.rowid,old.fold); END;
"""


def init(path, mid):
    con = sqlite3.connect(path)
    try:
        if con.execute("pragma quick_check").fetchone()[0] != "ok":
            raise ValueError
        con.execute("pragma temp_store=memory")
        if con.execute("select count(*) from sqlite_master where name='docs'").fetchone()[0]:
            info = tc.meta(con)
            if info["mount_id"] != mid:
                raise ValueError
            # Only PDF decoding changed in v1.3-4. This connection points to the
            # private work copy. Invalidations and version migration are atomic.
            if info["version"] == "v1.3-3" and ct.VERSION == "v1.3-4":
                with con:
                    ids = con.execute("select id from docs where parser='pdf'").fetchall()
                    for (ident,) in ids:
                        drop(con, ident)
                    info.update(version=ct.VERSION, generation=uuid.uuid4().hex)
                    con.execute("update info set value=?", (json.dumps(info),))
            elif info["version"] != ct.VERSION:
                raise ValueError
        else:
            con.executescript(DDL)
            con.execute(
                "insert into info values (?)", (json.dumps(dict(version=ct.VERSION, mount_id=mid)),)
            )
            con.commit()
        return con
    except BaseException:
        con.close()
        raise


def drop(db, ident):
    db.execute("DELETE FROM chunks WHERE doc=?", (ident,))
    db.execute("DELETE FROM docs WHERE id=?", (ident,))


def parse(base, row):
    with src.opened_marker(base, row) as (fd, _):
        data = sandbox.decode(fd, ct.spec(row))
    meta = data["data"]
    records = data["records"]
    why = (
        "needs_ocr"
        if meta.get("needs_ocr_pages")
        else "unindexed_members"
        if meta.get("unindexed_members")
        else "prefix_only"
        if meta.get("prefix_only")
        else "binary_stream"
        if meta.get("binary_stream")
        else None
    )
    return ("partial" if why else "ok"), why, meta, records


def cached(path, report, selection):
    # Reopen the immutable publication. No DB copy or checkpoint writes on a quiet poll.
    try:
        with closing(tc.reader(path)) as db:
            m = tc.meta(db)
            if (
                m["version"] != ct.VERSION
                or m["mount_id"] != report["mount_id"]
                or m["snapshot"] != report["snapshot"]
                or m.get("selection") != selection
                or m["counts"].get("retry")
            ):
                return None
            if db.execute("pragma quick_check").fetchone()[0] != "ok":
                return None
            counts = {
                k: v
                for k, v in m["counts"].items()
                if k in ("outside_sample", "unsupported", "settling", "rejected", "partial", "ok")
            }
            counts["reused"] = sum(counts.get(k, 0) for k in ("rejected", "partial", "ok"))
            m.update(counts=counts, checked_utc=tc.utc(), publication_unchanged=True)
            return m
    except (sqlite3.DatabaseError, ValueError, TypeError, KeyError, tc.Problem):
        return None


def refresh(selected=None, progress=None):
    start = time.monotonic()
    path = ct.store()
    tc.state_dir(path)
    work = path.with_suffix(".building")
    os.umask(0o077)
    tc.state_dir(work)
    stats = Counter()
    reasons = Counter()
    with src.root() as base:
        root, cat = base
        report = tc.meta(cat)
        mid = report["mount_id"]
        selection = tc.key(json.dumps(sorted(selected))) if selected is not None else "auto"
        if path.exists() and not work.exists():
            same = cached(path, report, selection)
            if same:
                return dict(
                    **same, elapsed_s=round(time.monotonic() - start, 3), bytes=path.stat().st_size
                )
        rows = {
            row["id"]: row for row in cat.execute("SELECT * FROM items WHERE kind='file' ORDER BY id")
        }
        if work.exists():
            stats["resumed"] = 1
        elif path.exists():
            shutil.copyfile(path, work)
        try:
            db = init(work, mid)
        except (ValueError, KeyError, TypeError, sqlite3.DatabaseError):
            work.unlink(missing_ok=True)
            work.with_name(work.name + "-journal").unlink(missing_ok=True)
            stats["recovered"] = 1
            db = init(work, mid)
        with closing(db):
            prior = {r[0]: r[1:] for r in db.execute("SELECT id,revision,status,reason FROM docs")}
            with db:
                for key, (rev, _, _) in prior.items():
                    if (
                        key not in rows
                        or not rows[key]["stable"]
                        or rows[key]["revision"] != rev
                        or not ct.kind(rows[key])
                    ):
                        drop(db, key)
                        stats["purged"] += 1
            for key, row in rows.items():
                fmt = ct.kind(row)
                if not fmt:
                    stats["unsupported"] += 1
                    continue
                if not row["stable"]:
                    stats["settling"] += 1
                    continue
                if selected is not None and key not in selected:
                    stats["outside_sample"] += 1
                    continue
                old = prior.get(key)
                if old and old[0] == row["revision"] and old[1] in ("ok", "partial", "rejected"):
                    stats["reused"] += 1
                    continue
                if shutil.disk_usage(path.parent).free < 1024**3:
                    raise tc.Problem("insufficient_space")
                try:
                    status, why, metadata, records = parse(base, row)
                except Exception as exc:
                    why = health.code(exc)
                    status = (
                        "rejected"
                        if isinstance(exc, tc.Problem)
                        and why
                        not in (
                            "worker_limit_or_failure",
                            "worker_error",
                            "index_stale",
                            "catalog_stale",
                            "mount_changed",
                            "foreign_mount",
                            "sandbox_error",
                        )
                        else "retry"
                    )
                    metadata = {}
                    records = []
                with db:
                    drop(db, key)
                    db.execute(
                        "INSERT INTO docs VALUES (?,?,?,?,?,?,?,?)",
                        (
                            key,
                            row["revision"],
                            fmt,
                            status,
                            why,
                            json.dumps(metadata, ensure_ascii=False),
                            tc.utc(),
                            sum(bool(r["text"].strip()) for r in records),
                        ),
                    )
                    for i, rec in enumerate(records):
                        text = rec.pop("text")
                        # A query can cross the internal split of a long logical record.
                        tail = (
                            records[i + 1]["text"][:128]
                            if i + 1 < len(records) and records[i + 1]["start_char"]
                            else ""
                        )
                        db.execute(
                            "INSERT INTO chunks VALUES (?,?,?,?,?)",
                            (
                                key,
                                i,
                                text,
                                json.dumps(rec, ensure_ascii=False),
                                (text + tail).casefold(),
                            ),
                        )
                stats["processed"] += 1
                if progress:
                    progress(dict(stats))
            with closing(tc.reader(tc.DB)) as current:
                if tc.meta(current)["snapshot"] != report["snapshot"]:
                    raise tc.Problem("catalog_changed_retry")
            for status, why, n in db.execute(
                "SELECT status,reason,count(*) FROM docs GROUP BY status,reason"
            ):
                stats[status] += n
                if why:
                    reasons[why] += n
            generation = tc.meta(db).get("generation")
            if not generation or stats["processed"] or stats["purged"] or stats["resumed"]:
                generation = uuid.uuid4().hex
            info = dict(
                selection=selection,
                generation=generation,
                version=ct.VERSION,
                mount_id=mid,
                snapshot=report["snapshot"],
                finished_utc=tc.utc(),
                mode="sample" if selected is not None else "auto",
                counts=dict(stats),
                reasons=dict(reasons),
                segments=db.execute("select count(*) from chunks").fetchone()[0],
            )
            with db:
                db.execute("UPDATE info SET value=?", (json.dumps(info),))
            if db.execute("pragma quick_check").fetchone()[0] != "ok":
                raise tc.Problem("content_corrupt")
    os.replace(work, path)
    fd = os.open(path.parent, tc.DIR_FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return dict(**info, elapsed_s=round(time.monotonic() - start, 3), bytes=path.stat().st_size)
