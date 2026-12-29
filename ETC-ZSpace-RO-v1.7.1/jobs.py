"""Local operator plane only. SQLite rollback journal, one bounded worker, transactional publication."""

import contextlib, fcntl, hashlib, json, os, secrets, shutil, sqlite3, sys, time, subprocess
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import accel, results, source_ro as src, team_catalog as tc, content_types as ct, sandbox, research
from results import ROOT, DB, guard
from research import FILE, choice, integer, AXES

import grants, workflows as wf
from workflows import TASKS, SUBMIT, OPTIONS

PRINCIPAL = "local"
ACTIONS = {
    "job_cancel": "cancel",
    "job_submit": "submit",
    "job_retry": "submit",
    "job_publish": "publish",
    "job_withdraw": "publish",
    "job_purge": "manage",
}
SPECS = {
    "compute_resources": ("本机队列配额、磁盘、设备可用性与工作进程心跳。", {}, {}),
    "job_submit": ("只接受注册任务和已稳定的目录文件。默认结果私有。", SUBMIT, OPTIONS),
    "job_list": (
        "本机操作员最近任务，不返回原始数据。",
        {},
        dict(limit=integer(1, 50)),
    ),
    "job_status": ("获取一个任务的状态、次数及错误码。", results.JOB, {}),
    "job_cancel": ("撤销排队任务或标记正在运行的任务不发布。", results.JOB, {}),
    "job_retry": ("重试本人失败或超时任务，重新核对原始来源。", results.JOB, {}),
    "job_publish": ("将本人已完成的结果显式发布到已授权只读实例。", results.JOB, {}),
    "job_withdraw": ("立即撤回本人的共享结果。", results.JOB, {}),
    "job_purge": ("删除本人的终态任务及共享副本。", results.JOB, {}),
    "result_page": (
        "按偏移量读取本人时间窗内的样本引用。",
        results.JOB,
        dict(offset=integer(0, 1023), limit=integer(1, 64)),
    ),
    **results.SPECS,
}


def definitions(tool):
    for name, (desc, req, opt) in SPECS.items():
        t = tool(
            name, desc.replace("已明确发布的", "本机操作员可见的"), dict(**req, **opt)
        )
        t["inputSchema"]["required"] = list(req)
        if name in ACTIONS:
            t["annotations"].update(
                readOnlyHint=False,
                idempotentHint=name == "job_cancel",
                destructiveHint=name in ("job_cancel", "job_purge", "job_withdraw"),
            )
        yield t


def encode(a):
    return json.dumps(a, sort_keys=True, separators=(",", ":"), allow_nan=False)


def check(ok, why):
    if not ok:
        raise tc.Problem(why)


@contextlib.contextmanager
def store():
    ROOT.mkdir(mode=0o700, exist_ok=True)
    guard(ROOT, True)
    for f in (
        DB,
        Path(str(DB) + "-journal"),
        Path(str(DB) + "-wal"),
        Path(str(DB) + "-shm"),
    ):
        if os.path.lexists(f):
            guard(f)
    with contextlib.closing(sqlite3.connect(DB, timeout=3)) as db:
        db.row_factory = sqlite3.Row
        db.execute("pragma trusted_schema=off")
        db.execute("pragma synchronous=full")
        db.execute("pragma max_page_count=32768")
        db.execute(
            "create table if not exists jobs(id text primary key, key text not null,params text not null,status text not null,shared integer not null,created real,started real,finished real,attempts integer default 0,error text,output text,digest text)"
        )
        if "owner" not in {x[1] for x in db.execute("pragma table_info(jobs)")}:
            try:
                db.execute(
                    "alter table jobs add column owner text default 'unassigned'"
                )
            except sqlite3.OperationalError:
                if "owner" not in {x[1] for x in db.execute("pragma table_info(jobs)")}:
                    raise
        db.execute("create table if not exists beat(k integer primary key,t real)")
        with db:
            yield db


def visible(r):
    check(r is not None, "unknown_job")
    return dict(
        progress={"queued": 0, "running": 0.5, "completed": 1}.get(r["status"]),
        progress_unit="stage",
        **{
            k: r[k]
            for k in (
                "id",
                "status",
                "created",
                "started",
                "finished",
                "attempts",
                "shared",
                "error",
                "digest",
            )
        },
    )


def clean(db):
    db.execute(
        "delete from jobs where finished<? or id in (select id from jobs where finished is not null order by finished desc limit -1 offset 128)",
        (time.time() - 604800,),
    )


def query(name, a):
    mark = grants.grant(PRINCIPAL, ACTIONS.get(name, "read"))
    value = handle(name, a)
    grants.require(mark == grants.grant(PRINCIPAL))
    return value


def handle(name, a):
    if name in results.SPECS or name == "result_page":
        return results.read(name, a, PRINCIPAL)
    if name == "job_submit":
        spec = wf.bind(a, PRINCIPAL)
        payload = encode(spec)
        key = hashlib.sha256(payload.encode()).hexdigest()
    if name == "compute_resources":
        devices = accel.devices()
    with store() as db:
        if name == "compute_resources":
            t = db.execute("select t from beat where k=1").fetchone()
            return dict(
                ram_available_kib=int(
                    next(
                        l.split()[1]
                        for l in Path("/proc/meminfo").read_text().splitlines()
                        if l.startswith("MemAvailable:")
                    )
                ),
                recipes=TASKS,
                program=wf.BUILD,
                principal=PRINCIPAL,
                cpu_affinity=len(os.sched_getaffinity(0)),
                devices=devices,
                queue_limit=16,
                active_limit=1,
                counts=dict(
                    db.execute(
                        "select status,count(*) from jobs where owner=? group by status",
                        (PRINCIPAL,),
                    )
                ),
                free_bytes=shutil.disk_usage(ROOT).free,
                heartbeat_age_s=round(time.time() - t[0], 2) if t else None,
                retention_days=7,
                retention_jobs=128,
            )
        if name == "job_list":
            return dict(
                jobs=[
                    visible(r)
                    for r in db.execute(
                        "select * from jobs where owner=? and json_extract(params,'$._grant')=? order by created desc limit ?",
                        (PRINCIPAL, grants.grant(PRINCIPAL), a.get("limit", 20)),
                    )
                ]
            )
        if name == "job_submit":
            check(shutil.disk_usage(ROOT).free > 2**30, "disk_reserve")
            db.execute("begin immediate")
            clean(db)
            r = db.execute(
                "select * from jobs where key=? and shared=? and status in ('queued','running','completed') order by created desc limit 1",
                (key, int(spec["publish"])),
            ).fetchone()
            if r:
                if r["status"] == "completed":
                    check(
                        hashlib.sha256(r["output"].encode()).hexdigest() == r["digest"],
                        "result_corrupt",
                    )
                return dict(**visible(r), reused=True)
            check(
                db.execute(
                    "select count(*) from jobs where finished is null"
                ).fetchone()[0]
                < 16,
                "queue_full",
            )
            jid = secrets.token_hex(16)
            db.execute(
                "insert into jobs(id,key,params,status,shared,created,owner) values(?,?,?,'queued',?,?,?)",
                (jid, key, payload, int(spec["publish"]), time.time(), PRINCIPAL),
            )
            return dict(id=jid, status="queued", reused=False)
        db.execute("begin immediate" if name in ACTIONS else "begin")
        jid = a["job_id"]

        def owned():
            r = db.execute(
                "select * from jobs where id=? and owner=?", (jid, PRINCIPAL)
            ).fetchone()
            check(
                r is not None
                and json.loads(r["params"]).get("_grant") == grants.grant(PRINCIPAL),
                "unknown_job",
            )
            return r

        r = owned()
        if name == "job_cancel":
            db.execute(
                "update jobs set status='cancelled',finished=? where id=? and status in ('queued','running')",
                (time.time(), jid),
            )
        if name == "job_retry":
            check(
                r["status"] in ("failed", "timeout") and r["attempts"] < 3,
                "retry_denied",
            )
            wf.verify(json.loads(r["params"]), PRINCIPAL)
            check(
                not db.execute(
                    "select 1 from jobs where key=? and status in ('queued','running','completed')",
                    (r["key"],),
                ).fetchone(),
                "duplicate_task",
            )
            check(
                db.execute(
                    "select count(*) from jobs where finished is null"
                ).fetchone()[0]
                < 16,
                "queue_full",
            )
            db.execute(
                "update jobs set status='queued',error=null,finished=null where id=?",
                (jid,),
            )
        if name in ("job_publish", "job_withdraw", "job_purge"):
            check(r["finished"] is not None, "not_finished")
            guard(results.SHARED, True)
            if name != "job_publish":
                (results.SHARED / (jid + ".json")).unlink(missing_ok=True)
            if name == "job_purge":
                db.execute("delete from jobs where id=?", (jid,))
                return dict(id=jid, status="purged")
            if name == "job_publish":
                check(
                    r["status"] == "completed" and time.time() - r["finished"] < 604800,
                    "result_unavailable",
                )
                wf.verify(json.loads(r["params"]), PRINCIPAL)
            db.execute(
                "update jobs set shared=? where id=?", (int(name == "job_publish"), jid)
            )
            if name == "job_publish":
                publish(db)
                check(
                    (results.SHARED / (jid + ".json")).is_file(), "publication_failed"
                )
        return visible(owned())


def run(a):
    import etc_zspace_mcp as api

    spec = a
    a = wf.public(spec)
    api.SCHEMAS["job_submit"] = dict(
        required=list(SUBMIT), properties=dict(**SUBMIT, **OPTIONS)
    )
    api.validate("job_submit", a)
    a = wf.normalize(a)
    wf.verify(spec)
    t = time.perf_counter()
    if a["task"] not in ("projection_grid", "point_statistics"):
        data = wf.special(a)
        wf.verify(spec)
        return dict(
            **data, backend="cpu", elapsed_ms=round(1000 * (time.perf_counter() - t), 3)
        )
    backend = a["backend"]
    device = None
    reason = None
    prefer_cuda = backend == "cuda"
    if backend == "auto":
        # Isolated CUDA startup dominates the measured transport cost. Prefer it under
        # sustained CPU contention on larger inputs, otherwise retain the cheaper CPU path.
        try:
            pressure = float(
                Path("/proc/pressure/cpu").read_text().split()[1].split("=")[1]
            )
        except (OSError, IndexError, ValueError):
            pressure = 0
        prefer_cuda = (
            pressure >= 25 and results.verify_source(a)["bytes"] >= 16 * 1024**2
        )
        reason = (
            "cpu_pressure" if prefer_cuda else "cpu_preferred_measured_launch_overhead"
        )
    if prefer_cuda:
        candidates = [d for d in accel.devices() if d["available"]]
        if candidates:
            device = candidates[0]
        elif backend == "cuda":
            raise tc.Problem("gpu_unavailable")
        else:
            reason = "gpu_unavailable"

    def prepare(device):
        with src.root() as base:
            row = ct.file_row(base[1], a)
            with src.opened_marker(base, row) as (fd, _):
                s = {
                    k: a[k]
                    for k in ("task", "resolution", "axes", "bounds", "voxel")
                    if k in a
                }
                return sandbox.decode(
                    fd,
                    dict(
                        **s,
                        format="spatial",
                        ext=research.classify(row["name"])[1],
                        action="compute",
                        backend="cuda" if device else "cpu",
                    ),
                )

    info, raw = prepare(device)
    info.update(backend="cpu")
    if device:
        try:
            info.update(accel.gpu(raw, a["resolution"], device))
        except (tc.Problem, subprocess.SubprocessError, OSError, ValueError):
            if backend != "auto":
                raise
            info, raw = prepare(None)
            info.update(backend="cpu")
            reason = "cuda_failure"
    if a["task"] == "projection_grid":
        bins = info["counts"]
        check(
            len(bins) == a["resolution"] ** 2
            and all(type(k) == int and k >= 0 for k in bins)
            and sum(bins) == info["points"],
            "grid_mismatch",
        )
        info.update(occupied=sum(k > 0 for k in bins), peak=max(bins), total=sum(bins))
    wf.verify(spec)
    return dict(
        **info,
        selection_reason=reason,
        elapsed_ms=round((time.perf_counter() - t) * 1000, 3),
    )


def reconcile():
    with store() as db:
        db.execute("begin immediate")
        publish(db)


def publish(db):
    # Only a single locked worker publishes files. No stale result enters a new query by ID.
    import tempfile, re

    folder = results.SHARED
    guard(folder, True)
    keep = set()
    if folder.is_dir():
        for r in db.execute(
            "select id,params,output,digest,finished from jobs where shared=1 and status='completed' and finished>? order by finished desc limit 128",
            (time.time() - 604800,),
        ):
            if not re.fullmatch("[a-f0-9]{32}", r["id"]):
                continue
            p = folder / (r["id"] + ".json")
            if hashlib.sha256(r["output"].encode()).hexdigest() != r["digest"]:
                continue
            spec = json.loads(r["params"])
            try:
                grants.require(
                    grants.grant(spec["_owner"], "publish") == spec["_grant"]
                    and grants.ro() == spec["_reader"]
                    and spec["_build"] == wf.BUILD
                )
            except (tc.Problem, KeyError):
                continue
            keep.add(p)
            if p.exists():
                guard(p)
                if (
                    p.stat().st_size <= 1200000
                    and p.read_bytes()
                    == encode(dict(id=r["id"], record=list(r)[1:])).encode()
                ):
                    continue
            with tempfile.NamedTemporaryFile(
                dir=folder, prefix=".publish-", delete=False
            ) as tmp:
                tmp.write(encode(dict(id=r["id"], record=list(r)[1:])).encode())
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, p)
    for p in folder.iterdir():
        if p not in keep and re.fullmatch(
            r"[a-f0-9]{32}\.json|\.publish-[a-z0-9_]{8}", p.name
        ):
            guard(p)
            p.unlink()
    fd = os.open(folder, os.O_DIRECTORY | os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)


def work(once=False):
    from read_index import deadline

    with store() as db:
        pass
    with os.fdopen(
        os.open(
            ROOT / "worker.lock",
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        ),
        "rb+",
    ) as lock:
        guard(ROOT / "worker.lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise tc.Problem("worker_busy")
        with store() as db:
            check(
                db.execute("pragma quick_check").fetchall()[0][0] == "ok",
                "queue_damaged",
            )
            db.execute(
                "update jobs set status='failed',error='attempts_exhausted',finished=? where status='running' and attempts>=3",
                (time.time(),),
            )
            db.execute(
                "update jobs set status='queued',error='interrupted' where status='running'"
            )
            clean(db)
        reconcile()
        beat = 0
        last_clean = time.monotonic()
        if not once:
            # A hung worker exits even if heartbeat publication is blocked. systemd retries.
            import threading

            def monitor():
                while True:
                    time.sleep(5)
                    if beat and time.monotonic() - beat > 90:
                        os._exit(75)

            threading.Thread(target=monitor, daemon=True).start()
        while True:
            with store() as db:
                db.execute("begin immediate")
                if time.monotonic() - beat > 5:
                    db.execute(
                        "insert or replace into beat values(1,?)", (time.time(),)
                    )
                    beat = time.monotonic()
                r = db.execute(
                    "select * from jobs where status='queued' order by created limit 1"
                ).fetchone()
                if r:
                    db.execute(
                        "update jobs set status='running',started=?,attempts=attempts+1,error=null where id=?",
                        (time.time(), r["id"]),
                    )
            if time.monotonic() - last_clean >= 900:
                with store() as gc:
                    clean(gc)
                reconcile()
                last_clean = time.monotonic()
            if not r:
                if once:
                    return
                time.sleep(0.20)
                continue
            err = None
            out = None
            digest = None
            try:
                with deadline(40):
                    check(shutil.disk_usage(ROOT).free > 2**30, "disk_reserve")
                    out = encode(run(json.loads(r["params"])))
                    check(len(out) <= 1000000, "result_limit")
                    digest = hashlib.sha256(out.encode()).hexdigest()
            except Exception as e:
                err = (
                    tc.error_code(e) if isinstance(e, tc.Problem) else "worker_failure"
                )
                if isinstance(e, src.DeadlineExceeded):
                    err = "timeout"
                elif isinstance(e, src.Refused):
                    err = "source_changed_or_timeout"
                out = None
            with store() as db:
                db.execute(
                    "update jobs set status=?,finished=?,error=?,output=?,digest=? where id=? and status='running'",
                    (
                        "timeout"
                        if err == "timeout"
                        else "failed"
                        if err
                        else "completed",
                        time.time(),
                        err,
                        out,
                        digest,
                        r["id"],
                    ),
                )
                clean(db)
            reconcile()
            import logging
            from logging.handlers import RotatingFileHandler

            log = logging.getLogger("queue-audit")
            if not log.handlers:
                journal = ROOT / "events.log"
                if journal.exists() or journal.is_symlink():
                    guard(journal)
                log.addHandler(
                    RotatingFileHandler(journal, maxBytes=262144, backupCount=3)
                )
                log.propagate = False
                log.setLevel(logging.INFO)
            with store() as audit:
                final = audit.execute(
                    "select status,attempts from jobs where id=?", (r["id"],)
                ).fetchone()
            if final:
                log.info(
                    encode(
                        dict(
                            at=time.time(),
                            token=hashlib.sha256(r["id"].encode()).hexdigest()[:12],
                            state=final[0],
                            attempt=final[1],
                        )
                    )
                )
            if once:
                return


if __name__ == "__main__":
    os.umask(0o077)
    import dispatch_fd

    dispatch_fd.setup(sys.argv[1:] in (["worker"], ["once"]))
    if sys.argv[1:] in (["stdio"], ["web"]):
        if sys.argv[1] == "web":
            PRINCIPAL = "web"
        grants.grant(PRINCIPAL, "read")
        import etc_zspace_mcp as api

        api.INFO["name"] = "etc-zspace-local-compute"
        api.TOOLS = []
        for item in definitions(api.tool):
            try:
                grants.grant(PRINCIPAL, ACTIONS.get(item["name"], "read"))
            except tc.Problem:
                continue
            api.TOOLS.append(item)
        api.SCHEMAS = {x["name"]: x["inputSchema"] for x in api.TOOLS}
        api._query = query
        api.serve()
    elif sys.argv[1:] in (["worker"], ["once"]):
        try:
            work(sys.argv[1] == "once")
        except Exception as exc:
            print(
                "compute:",
                str(exc) if isinstance(exc, tc.Problem) else type(exc).__name__,
                file=sys.stderr,
            )
            sys.exit(1)
    else:
        sys.exit(2)
