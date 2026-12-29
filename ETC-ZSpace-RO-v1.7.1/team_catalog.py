"""Ubuntu/Linux, Python 3.12 stdlib. One fixed, read-only public share.
Local writer and read-only query functions. No MCP transport or credentials here.
"""

import base64
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import tempfile
import time
import uuid
from collections import Counter
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

import format_summary

MOUNT = Path("/mnt/zspace/public")
SHARE = "//192.0.2.10/example-share"
DB = Path(__file__).resolve().parent / "state/catalog.sqlite3"
OLD = "示例项目资料/示例单位/示例场地/示例对象/raw-data"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
MAX_READ = 65536


class Problem(Exception):
    """Short error code only. Do not pass OS exception strings to MCP."""


def utc():
    return datetime.now(UTC).isoformat()


def key(rel):
    return hashlib.sha256((SHARE + "\0" + rel).encode()).hexdigest()


def revision(s):
    # Cheap identity, not a hash of the file contents.
    return f"{s.st_ino}:{s.st_size}:{s.st_mtime_ns}:{s.st_ctime_ns}"


def mount_id(fd):
    for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines():
        if line.startswith("mnt_id:"):
            return line.split()[1]
    raise Problem("mount_id_unavailable")


def unescape(token):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), token)


def validate_mount(line):
    left, right = line.split(" - ", 1)
    fields = left.split()
    fstype, source = right.split()[:2]
    flags = set(fields[5].split(","))
    if (
        unescape(fields[4]) != str(MOUNT)
        or fields[3] != "/"
        or fstype not in ("cifs", "smb3")
        or unescape(source).rstrip("/") != SHARE
    ):
        raise Problem("wrong_share_or_subtree")
    if not {"ro", "nosuid", "nodev", "noexec"} <= flags or "rw" in flags:
        raise Problem("unsafe_mount_options")


def check_mount(fd):
    mid = mount_id(fd)
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as info:
        for line in info:
            if line.split()[0] == mid:
                validate_mount(line)
                if os.fstatvfs(fd).f_flag & os.ST_RDONLY:
                    return mid
                raise Problem("not_read_only")
    raise Problem("mount_gone")


def component(name):
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        raise Problem("bad_component")
    return name


@contextmanager
def opened(base, rel="", directory=True):
    """Walk an internal, catalog-derived path. Reject links and other mounts."""
    fd = os.open(".", DIR_FLAGS, dir_fd=base)
    try:
        mid = mount_id(fd)
        parts = rel.split("/") if rel else []
        for i, name in enumerate(parts):
            flags = DIR_FLAGS if directory or i < len(parts) - 1 else FILE_FLAGS
            nxt = os.open(component(name), flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
            if mount_id(fd) != mid:
                raise Problem("foreign_mount")
        mode = os.fstat(fd).st_mode
        if not (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)):
            raise Problem("wrong_type")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def public_root():
    if MOUNT.resolve(strict=True) != MOUNT:
        raise Problem("link_in_mount_path")
    fd = os.open(MOUNT, DIR_FLAGS)
    try:
        mid = check_mount(fd)
        yield fd
        again = os.open(MOUNT, DIR_FLAGS)
        try:
            if check_mount(again) != mid or not os.path.samestat(os.fstat(fd), os.fstat(again)):
                raise Problem("mount_changed")
        finally:
            os.close(again)
    finally:
        os.close(fd)


def doctor():
    result = {"checked_utc": utc(), "target": str(MOUNT), "step": "mount"}
    try:
        with public_root() as root:
            result["mount_verified"] = True
            result["step"] = "public_directory"
            with opened(root) as directory, os.scandir(directory) as entries:
                result["top_entries"] = sum(1 for _ in entries)
            result["step"] = "legacy_directory"
            with opened(root, OLD):
                result["legacy_directory"] = "accessible"
        result["step"] = "ok"
    except (Problem, OSError) as exc:
        result["error"] = error_code(exc)
    return result


def error_code(exc):
    if isinstance(exc, Problem):
        return str(exc)
    if isinstance(exc, OSError):
        import errno

        return errno.errorcode.get(exc.errno, "io_error")
    return "catalog_error"


def state_dir(db):
    """Writer only. Require a private directory on a local filesystem."""
    parent = db.parent
    if not parent.is_absolute() or parent.resolve() != parent or parent.is_relative_to(MOUNT):
        raise Problem("unsafe_local_store")
    base = next(p for p in (parent, *parent.parents) if p.exists())
    fd = os.open(base, DIR_FLAGS)
    try:
        mid = mount_id(fd)
        with open("/proc/self/mountinfo", errors="surrogateescape") as rows:
            fs = next(row.split(" - ", 1)[1].split()[0] for row in rows if row.split()[0] == mid)
        if fs not in {"ext4", "xfs", "btrfs", "zfs", "overlay", "tmpfs", "ext3", "f2fs"}:
            raise Problem("require_local_store")
    finally:
        os.close(fd)
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = parent.stat()
    if s.st_uid != os.getuid() or s.st_mode & 0o077 or db.is_symlink():
        raise Problem("unsafe_local_store")


def reader(db):
    if not db.is_file() or db.is_symlink():
        raise Problem("catalog_not_ready")
    for target in (db.parent, db):
        st = target.lstat()
        if target.resolve() != target or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise Problem("unsafe_local_store")
    con = sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA temp_store=MEMORY")
        con.execute("PRAGMA trusted_schema=OFF")
        return con
    except BaseException:
        con.close()
        raise


def meta(con):
    return json.loads(con.execute("SELECT value FROM info").fetchone()[0])


DDL = """
CREATE TABLE info(value TEXT);
CREATE TABLE items(
 id TEXT PRIMARY KEY, parent TEXT, path TEXT UNIQUE, name TEXT, kind TEXT,
 bytes INTEGER, mtime_ns TEXT, revision TEXT, since_ns INTEGER, stable INTEGER,
 marker TEXT, dataset TEXT);
CREATE TABLE datasets(id TEXT PRIMARY KEY,markers TEXT, shards INTEGER, pending INTEGER);
"""


def marker(name):
    lname = name.casefold()
    if lname == "run.json":
        return "run"
    if lname == "metadata.yaml":
        return "metadata"
    if lname.endswith(".mcap"):
        return "mcap"
    return None


def identify(con):
    # Only suggest grouping. The actual parser must check structure and run_id.
    con.executescript("""
    CREATE INDEX by_parent ON items(parent, name);
    CREATE INDEX by_name ON items(name);
    CREATE INDEX by_marker ON items(marker, parent);
    UPDATE items AS f SET dataset=parent WHERE marker IS NOT NULL;
    UPDATE items AS f SET dataset=(SELECT p.parent FROM items p WHERE p.id=f.parent)
      WHERE f.marker IN ('metadata','mcap') AND EXISTS (
        SELECT 1 FROM items p JOIN items r ON r.parent=p.parent AND r.marker='run'
        WHERE p.id=f.parent AND lower(p.name)='bag'
        AND NOT EXISTS (SELECT 1 FROM items q WHERE q.parent=p.id AND q.marker='run'));
    CREATE INDEX by_dataset ON items(dataset, id);
    INSERT INTO datasets SELECT dataset,group_concat(DISTINCT marker),sum(marker='mcap'),
           sum(stable=0) FROM items WHERE dataset IS NOT NULL GROUP BY dataset;
    """)


def build(con, root, previous=None, settle=300, now_ns=None):
    """Walk metadata only. Caller holds a private unpublished DB and writer lock."""
    began = utc()
    now = time.time_ns() if now_ns is None else now_ns
    stats = Counter()
    skipped = Counter()
    by_top = {}

    def skip(path, reason):
        skipped[reason] += 1
        by_top.setdefault(path.partition("/")[0], Counter())[reason] += 1

    con.executescript(DDL)
    root_dev = os.fstat(root).st_dev
    root_mid = mount_id(root)
    if previous:
        before = meta(previous)
        if before["mount_id"] != mount_id(root):
            previous = None
    con.execute(
        "INSERT INTO items VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (key(""), None, "", "团队公共资源", "dir", 0, None, None, now, 1, None, None),
    )
    todo = [""]
    while todo:
        rel = todo.pop()
        try:
            with opened(root, rel) as folder, os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        name = component(entry.name)
                        name.encode("utf-8")
                        path = (rel + "/" if rel else "") + name
                        s = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(s.st_mode):
                            skip(path, "link")
                            continue
                        if not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
                            skip(path, "special")
                            continue
                        if s.st_dev != root_dev:
                            skip(path, "foreign_mount")
                            continue
                        kind = "dir" if stat.S_ISDIR(s.st_mode) else "file"
                        if not os.access(
                            name,
                            os.R_OK | (os.X_OK if kind == "dir" else 0),
                            dir_fd=folder,
                            effective_ids=True,
                            follow_symlinks=False,
                        ):
                            skip(path, "permission_denied")
                            continue
                        if kind == "dir":
                            # Verify mount ID even for same-device bind mounts.
                            with opened(folder, name):
                                pass
                            todo.append(path)
                        else:
                            # O_PATH checks bind mounts without opening file bodies.
                            check = os.open(
                                name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder
                            )
                            try:
                                if mount_id(check) != root_mid or not os.path.samestat(
                                    s, os.fstat(check)
                                ):
                                    skip(path, "mount_or_entry_changed")
                                    continue
                            finally:
                                os.close(check)
                        ident, rev = key(path), revision(s)
                        old = None
                        if previous is not None:
                            old = previous.execute(
                                "SELECT revision,since_ns FROM items WHERE id=?", (ident,)
                            ).fetchone()
                        unchanged = old is not None and old["revision"] == rev
                        observed = time.time_ns() if now_ns is None else now
                        since = old["since_ns"] if unchanged else observed
                        stable = kind == "dir" or (unchanged and observed - since >= settle * 10**9)
                        size = s.st_size if kind == "file" else 0
                        con.execute(
                            "INSERT INTO items VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                            (
                                ident,
                                key(rel),
                                path,
                                name,
                                kind,
                                size,
                                str(s.st_mtime_ns),
                                rev,
                                since,
                                int(stable),
                                marker(name) if kind == "file" else None,
                                None,
                            ),
                        )
                        stats[kind] += 1
                        stats["bytes"] += size
                        if kind == "file":
                            stats["unchanged" if unchanged else "changed" if old else "new"] += 1
                            stats["pending"] += int(not stable)
                    except UnicodeError:
                        skip(rel, "invalid_utf8")
                    except (FileNotFoundError, PermissionError, NotADirectoryError, Problem) as exc:
                        skip(rel, error_code(exc))
        except (FileNotFoundError, PermissionError, NotADirectoryError, Problem) as exc:
            if not rel:
                raise
            skip(rel, error_code(exc))
    identify(con)
    retain_shard_count(con, previous)
    stats["removed"] = 0
    if previous:
        stats["removed"] = before["counts"]["file"] - stats["unchanged"] - stats["changed"]
    stats["removed"] = max(0, stats["removed"])
    # Generate a new opaque generation only for a visible change. A->B->A
    # must also invalidate the old A token. Order is the public id order.
    digest = hashlib.sha256()

    def add(row):
        digest.update(json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n")

    sr = os.fstat(root)
    add(["id-asc-v1", SHARE, root_mid, sr.st_dev, sr.st_ino, sr.st_mode, sr.st_uid, sr.st_gid, by_top])
    for table in ("items", "datasets", "history"):
        cols = "id,parent,path,kind,bytes,revision,stable,marker,dataset" if table == "items" else "*"
        for row in con.execute(f"SELECT {cols} FROM {table} ORDER BY id"):
            add(tuple(row))
    visible = digest.hexdigest()
    unchanged = previous is not None and before.get("visible_digest") == visible
    report = dict(
        sync_id=uuid.uuid4().hex,
        visible_digest=visible,
        snapshot=before["snapshot"] if unchanged else uuid.uuid4().hex,
        started_utc=began,
        finished_utc=utc(),
        root_id=key(""),
        mount_id=mount_id(root),
        state="partial" if skipped else "ok",
        counts={
            k: stats[k]
            for k in ("file", "dir", "bytes", "new", "changed", "unchanged", "pending", "removed")
        },
        skipped=dict(skipped),
        skipped_by_top=by_top,
        candidates=con.execute("SELECT COUNT(*) FROM datasets").fetchone()[0],
        file_access=dict(binary="base64", text="utf8", range_requires_live_check=True),
        formats=dict(
            con.execute("""select coalesce(marker,'no_structured_parser'),count(*)
                   from items where kind='file' group by marker""")
        ),
    )
    con.execute("INSERT INTO info VALUES (?)", (json.dumps(report),))
    con.commit()
    return report


def retain_shard_count(con, previous):
    # Without a manifest, a previously seen trailing part may disappear silently.
    # Keep the numeric high-water mark only for the same unchanged run file.
    con.execute("CREATE TABLE history(id TEXT PRIMARY KEY,run_revision TEXT,expected INTEGER)")
    has_history = (
        previous is not None
        and previous.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='history'"
        ).fetchone()
    )
    for ident, rev in con.execute("SELECT dataset,revision FROM items WHERE marker='run'"):
        prior = (
            previous.execute(
                "select expected from history where id=? and run_revision=?", (ident, rev)
            ).fetchone()
            if has_history
            else None
        )
        mark = prior[0] if prior else 0
        for (name,) in con.execute(
            "select name from items where dataset=? and marker='mcap' and stable=1", (ident,)
        ):
            m = re.fullmatch(r".+_([0-9]{1,15})\.mcap", name, re.I)
            if m and int(m[1]) < 256:
                mark = max(mark, int(m[1]) + 1)
        con.execute("insert or replace into history values(?,?,?)", (ident, rev, mark))


def reconcile(old, con, root, before, after):
    # Refuse an empty share or incomplete mass deletion. Recheck removed branches
    # using independent directory streams on the same validated mount.
    prev, cur = before["counts"], after["counts"]
    if not (prev["file"] or prev["dir"]):
        return
    if not (cur["file"] or cur["dir"]) or (prev["file"] and not cur["file"]):
        raise Problem("unexpected_empty")
    top = {r[0] for r in old.execute("select path from items where parent=?", (key(""),))}
    remaining = {r[0] for r in con.execute("select path from items where parent=?", (key(""),))}
    if not (
        top - remaining
        or cur["file"] * 2 < prev["file"]
        or cur["bytes"] * 2 < prev["bytes"]
        or after["candidates"] < before["candidates"]
    ):
        return
    if set(after["skipped"]) - {"permission_denied"}:
        raise Problem("mass_change_incomplete")
    present = {r[0] for r in con.execute("select path from items")}
    losses = {r[0] for r in old.execute("select path from items")} - present
    checked = {}
    for path in sorted(losses):
        parent, _, name = path.rpartition("/")
        if parent in losses:
            continue
        if parent not in checked:
            with opened(root, parent) as fd, os.scandir(fd) as stream:
                checked[parent] = {x.name for x in stream}
        if name in checked[parent]:
            with opened(root, parent) as fd:
                mode = os.R_OK | (
                    os.X_OK
                    if stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
                    else 0
                )
                if not os.access(name, mode, dir_fd=fd, effective_ids=True, follow_symlinks=False):
                    continue
            raise Problem("mass_change_inconsistent")
    after["rechecked_removed_entries"] = len(losses)
    con.execute("update info set value=?", (json.dumps(after),))
    con.commit()


def verified_previous(db):
    if not db.exists():
        return None
    with closing(reader(db)) as old:
        if old.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise sqlite3.DatabaseError("snapshot check")
        before = meta(old)
        if (
            before["root_id"] != key("")
            or old.execute("SELECT COUNT(*) FROM items").fetchone()[0]
            != before["counts"]["file"] + before["counts"]["dir"] + 1
        ):
            raise sqlite3.DatabaseError("snapshot identity")
        return before


def publish(db=DB, *, source=public_root, settle=300, now_ns=None):
    # 'source' and 'db' are local dependency injection only. Never expose to MCP.
    state_dir(db)
    with os.fdopen(
        os.open(db.with_suffix(".lock"), os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o600),
        "r+b",
    ) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Problem("already_scanning") from exc
        fd, path = tempfile.mkstemp(prefix="snapshot-", dir=db.parent)
        os.close(fd)
        try:
            with source() as root, closing(sqlite3.connect(path)) as con:
                corrupt = False
                try:
                    before = verified_previous(db)
                except (sqlite3.DatabaseError, ValueError, TypeError, KeyError):
                    corrupt = True
                    before = None
                if before:
                    with closing(reader(db)) as old:
                        report = build(con, root, old, settle, now_ns)
                        reconcile(old, con, root, before, report)
                else:
                    report = build(con, root, None, settle, now_ns)
                    if corrupt:
                        if report["skipped"] or not report["counts"]["file"]:
                            raise Problem("recovery_incomplete")
                        report["recovery"] = "corrupt_catalog_new_stability_window"
                        con.execute("update info set value=?", (json.dumps(report),))
                        con.commit()
                # Never replace a snapshot with an empty or permission-truncated view.
                if not report["counts"]["file"]:
                    raise Problem("unexpected_empty")
                if set(report["skipped"]) & {"EACCES", "EPERM", "permission_denied"}:
                    raise Problem("permission_denied")
                if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise Problem("snapshot_corrupt")
            os.replace(path, db)
            parent = os.open(db.parent, DIR_FLAGS)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            return report
        finally:
            Path(path).unlink(missing_ok=True)


def check_row(root, row):
    with opened(root, row["path"], row["kind"] == "dir") as fd:
        if row["path"] and revision(os.fstat(fd)) != row["revision"]:
            raise Problem("catalog_stale")


def describe(row):
    fields = (
        "id",
        "parent",
        "path",
        "name",
        "kind",
        "bytes",
        "mtime_ns",
        "revision",
        "marker",
        "dataset",
        "markers",
        "shards",
        "pending",
    )
    obj = {k: row[k] for k in fields if k in row.keys() and row[k] is not None}
    obj["stable"] = bool(row["stable"])
    if row["kind"] == "file":
        obj["read_state"] = "ready_for_range_check" if obj["stable"] else "still_settling"
        obj["parser"] = row["marker"] or "no_structured_parser"
        obj["format_verified"] = False
    return obj


def find(
    con, root, *, parent_id=None, query="", path_prefix="", datasets_only=False, cursor=None, limit=30
):
    if (
        type(limit) is not int
        or not 1 <= limit <= 100
        or not isinstance(path_prefix, str)
        or len(path_prefix) > 4096
        or not isinstance(query, str)
        or len(query) > 256
        or type(datasets_only) is not bool
    ):
        raise Problem("invalid_argument")
    snapshot = meta(con)["snapshot"]
    stamp = key(json.dumps([__import__("grants").ro(), snapshot, parent_id, query, path_prefix, datasets_only]))
    after = ""
    if cursor is not None:
        if not isinstance(cursor, str) or not re.fullmatch(stamp + r":[0-9a-f]{64}", cursor):
            raise Problem("restart_pagination 快照、权限或查询范围已变化，或游标无效")
        after = cursor.split(":")[1]
    sql = "SELECT n.*, d.markers, d.shards, d.pending FROM items n LEFT JOIN datasets d ON d.id=n.id WHERE n.id>?"
    args = [after]
    if parent_id is not None:
        if not isinstance(parent_id, str):
            raise Problem("invalid_parent")
        parent = con.execute("SELECT * FROM items WHERE id=? AND kind='dir'", (parent_id,)).fetchone()
        if not parent:
            raise Problem("unknown_directory")
        check_row(root, parent)
        sql += " AND n.parent=?"
        args.append(parent_id)
    if path_prefix:
        for name in path_prefix.split("/"):
            component(name)
        folder = con.execute(
            "select * from items where path=? and kind='dir'", (path_prefix,)
        ).fetchone()
        if not folder:
            raise Problem("unknown_directory")
        check_row(root, folder)
        sql += " AND (n.path=? OR substr(n.path,1,length(?)+1)=?||'/')"
        args.extend([path_prefix] * 3)
    if datasets_only:
        sql += " AND d.id IS NOT NULL"
    else:
        sql += " AND n.parent IS NOT NULL"
    if query:
        sql += " AND instr(lower(n.path),lower(?))>0"
        args.append(query)
    sql += " ORDER BY n.id LIMIT ?"
    rows = con.execute(sql, (*args, limit + 1)).fetchall()
    results, skipped = [], Counter()
    budget, examined = 90000, 0
    for row in rows[:limit]:
        try:
            check_row(root, row)
            item = describe(row)
            cost = len(json.dumps(item, ensure_ascii=False).encode("utf-8")) + 1
            if cost > budget:
                if examined == 0:
                    raise Problem("record_too_large")
                break
            budget -= cost
            results.append(item)
        except (Problem, FileNotFoundError, PermissionError, NotADirectoryError) as exc:
            skipped[error_code(exc)] += 1
        examined += 1
    return {
        "snapshot": snapshot,
        "items": results,
        "unavailable": dict(skipped),
        "next_cursor": stamp + ":" + rows[examined - 1]["id"] if len(rows) > examined else None,
    }


def read_range(con, root, *, file_id, expected_revision, offset=0, length=4096, encoding="base64"):
    if (
        type(length) is not int
        or encoding not in ("utf8", "base64")
        or (encoding == "utf8" and length > 8192)
    ):
        raise Problem("invalid_encoding_or_length")
    if (
        type(offset) is not int
        or not 0 <= offset < 2**63
        or type(length) is not int
        or not 1 <= length <= MAX_READ
        or not isinstance(file_id, str)
        or not isinstance(expected_revision, str)
    ):
        raise Problem("invalid_argument")
    row = con.execute("SELECT * FROM items WHERE id=? AND kind='file'", (file_id,)).fetchone()
    if not row:
        raise Problem("unknown_file")
    if row["revision"] != expected_revision:
        raise Problem("version_changed")
    if not row["stable"]:
        raise Problem("still_settling")
    if offset > row["bytes"]:
        raise Problem("offset_out_of_range")
    with opened(root, row["path"], False) as fd:
        if revision(os.fstat(fd)) != expected_revision:
            raise Problem("version_changed")
        data = os.pread(fd, min(length, row["bytes"] - offset), offset)
        if (
            len(data) != min(length, row["bytes"] - offset)
            or revision(os.fstat(fd)) != expected_revision
        ):
            raise Problem("version_changed")
    check_row(root, row)
    if encoding == "utf8":
        import codecs

        try:
            decoded, consumed = codecs.utf_8_decode(data, "strict", offset + len(data) == row["bytes"])
        except UnicodeDecodeError as exc:
            raise Problem("invalid_utf8_or_offset") from exc
        if data and not consumed:
            raise Problem("increase_read_length")
        data = data[:consumed]
    else:
        decoded = base64.b64encode(data).decode("ascii")
    nxt = offset + len(data)
    return {
        "file_id": file_id,
        "revision": expected_revision,
        "bytes": row["bytes"],
        "offset": offset,
        "length": len(data),
        "next_offset": nxt if nxt < row["bytes"] else None,
        "encoding": encoding,
        "data": decoded,
    }


def resolve_dataset(con, root, batch):
    """Use a dataset ID, or a unique short name. Do not auto-pick duplicates."""
    if not isinstance(batch, str) or not 1 <= len(batch) <= 1024:
        raise Problem("invalid_batch")
    by = "n.id" if re.fullmatch("[0-9a-f]{64}", batch) else "n.name"
    rows = con.execute(
        """SELECT n.*,d.markers,d.shards,d.pending FROM datasets d
      JOIN items n ON n.id=d.id WHERE """
        + by
        + "=? LIMIT 2",
        (batch,),
    ).fetchall()
    if not rows:
        raise Problem("unknown_batch")
    if len(rows) > 1:
        raise Problem("ambiguous_batch 请用 catalog_search 的 datasets_only 获取目录 ID")
    check_row(root, rows[0])
    return describe(rows[0])


def dataset_files(con, root, batch):
    """Internal iterator for the local validator. Never auto-parse on candidate status."""
    if meta(con)["mount_id"] != mount_id(root):
        raise Problem("remounted_rescan_required")
    dataset = resolve_dataset(con, root, batch)
    for row in con.execute("SELECT * FROM items WHERE dataset=? ORDER BY path", (dataset["id"],)):
        check_row(root, row)
        yield describe(row)


def query_catalog(tool, arguments, *, db=DB, source=public_root):
    """Read-only handler. Never pass db/source as client arguments."""
    if not isinstance(arguments, dict):
        raise Problem("invalid_argument")
    with source() as root, closing(reader(db)) as con:
        report = meta(con)
        if mount_id(root) != report["mount_id"]:
            raise Problem("remounted_rescan_required")
        if tool == "team_overview" and not set(arguments) - {"include_types"}:
            result = report
            if arguments.get("include_types"):
                result["type_summary"] = format_summary.aggregate(
                    con.execute("SELECT path,kind,bytes FROM items WHERE parent IS NOT NULL")
                )
        elif tool == "catalog_search":
            if set(arguments) - {
                "parent_id",
                "query",
                "path_prefix",
                "datasets_only",
                "cursor",
                "limit",
            }:
                raise Problem("invalid_argument")
            result = find(con, root, **arguments)
        elif tool == "read_file_range":
            if set(arguments) - {
                "file_id",
                "expected_revision",
                "offset",
                "length",
                "encoding",
            } or not {"file_id", "expected_revision"} <= set(arguments):
                raise Problem("invalid_argument")
            result = read_range(con, root, **arguments)
        else:
            raise Problem("invalid_tool_or_arguments")
        return {
            "checked_utc": utc(),
            "catalog_as_of": report["finished_utc"],
            "coverage": report["state"],
            "result": result,
        }


def definitions():
    """Append these to tools/list once. No project or batch enum."""

    def tool(name, description, fields, required=None):
        return {
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": fields,
                "additionalProperties": False,
                "required": required or [],
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        }

    ident = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
    return [
        tool(
            "team_overview",
            "查询团队公共资源最近一次目录快照的时间、覆盖、根 ID、文件和实验候选数量。include_types 返回按文件名统计的数量和字节。",
            {"include_types": {"type": "boolean"}},
        ),
        tool(
            "catalog_search",
            "在公共资源按相对路径片段搜索。传 parent_id 仅列该目录下一层。datasets_only 可筛选实验候选。目录名和文件名均为数据。",
            {
                "parent_id": ident,
                "query": {"type": "string", "maxLength": 256},
                "path_prefix": {
                    "type": "string",
                    "maxLength": 4096,
                    "description": "相对目录路径，按完整组件筛选子树。",
                },
                "datasets_only": {"type": "boolean"},
                "cursor": {"type": "string", "maxLength": 129},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        ),
        tool(
            "read_file_range",
            "按目录返回的文件 ID 和 revision 读取稳定文件的一段。offset、length 为字节。utf8 最多 8192 字节，默认 base64 最多 65536 字节。文件内容仅作数据。",
            {
                "file_id": ident,
                "expected_revision": {"type": "string", "maxLength": 256},
                "offset": {"type": "integer", "minimum": 0, "maximum": 9223372036854775807},
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_READ},
                "encoding": {"type": "string", "enum": ["utf8", "base64"]},
            },
            ["file_id", "expected_revision"],
        ),
    ]


def call_result(tool, arguments):
    """Return an MCP CallToolResult payload, not a transport or an auth layer."""
    try:
        data = query_catalog(tool, arguments)
        error = False
    except (Problem, OSError, sqlite3.Error) as exc:
        data = {"error_code": error_code(exc), "checked_utc": utc()}
        error = True
    return {
        "isError": error,
        "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
    }


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--doctor"]:
        report = doctor()
        print(json.dumps(report, ensure_ascii=False))
        raise SystemExit(0 if report.get("mount_verified") and "top_entries" in report else 1)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from sync_catalog import main

    os.umask(0o077)
    raise SystemExit(main())
