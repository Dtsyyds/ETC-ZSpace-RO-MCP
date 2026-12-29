"""Local operator CLI. No shell, network listener or installed service."""

import argparse
import fcntl
import json
import logging
import os
import secrets
import shutil
import sys
import time
from contextlib import contextmanager
from logging.handlers import RotatingFileHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import threading
from concurrent.futures import ThreadPoolExecutor

import build_index
import content_index
import health
import inventory
import part_store
import read_index as idx
import source_ro as src
import team_catalog as tc


@contextmanager
def exclusive():
    fd = os.open(health.STATE, src.D_FLAGS)
    try:
        st = os.fstat(fd)
        if (
            st.st_uid != os.getuid()
            or st.st_mode & 0o077
            or st.st_dev != health.STATE.parent.stat().st_dev
        ):
            raise src.Refused("unsafe_state 本地状态目录不安全")
        lock = os.open(
            "worker.lock",
            os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=fd,
        )
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise src.Refused("refresh_busy 本地同步已在运行") from exc
            yield fd
        finally:
            os.close(lock)
    finally:
        os.close(fd)


def atomic(d, name, data):
    tmp = ".status-" + secrets.token_hex(10)
    fd = os.open(
        tmp, os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600, dir_fd=d
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=d, dst_dir_fd=d)
        os.fsync(d)
    finally:
        try:
            os.unlink(tmp, dir_fd=d)
        except FileNotFoundError:
            pass


def ensure_space():
    size = sum(
        p.stat().st_size
        for parent in [health.STATE, idx.INDEX, part_store.CACHE]
        for p in parent.iterdir()
        if p.is_file()
    )
    if shutil.disk_usage(health.STATE).free < 2 * size + 1024**3:
        raise src.Refused("insufficient_space")


def current(base, batch):
    with idx.source_set(base, batch) as (_, ids):
        try:
            with idx.index_file(batch) as (meta, _):
                idx.validate_live(batch, meta, ids)
        except src.Refused as exc:
            if health.code(exc) not in {
                "index_stale",
                "index_invalid",
                "parse_failed",
                "index_not_ready",
                "index_inconsistent",
            }:
                raise
            return False
    return True


def process_queue(d):
    start = time.monotonic()
    previous = health.read("job.json")
    job = dict(
        phase="indexing",
        started_utc=health.now(),
        scan_parts=0,
        reuse_parts=0,
        skipped_batches=0,
        updated_batches=0,
        failed=0,
        pending=0,
        finished_batches=0,
        last_failure=previous.get("last_failure"),
        last_success_utc=previous.get("last_success_utc"),
    )

    def write():
        job["updated_utc"] = health.now()
        atomic(d, "job.json", job)

    def progress(part, action):
        job[action + "_parts"] += 1
        job["current_part"] = part
        write()

    rows = []
    try:
        write()
        with src.root() as base:
            con = base[1]
            job["snapshot"] = tc.meta(con)["snapshot"]
            ids = con.execute("""SELECT d.id FROM datasets d JOIN items i ON d.id=i.dataset
                GROUP BY d.id ORDER BY d.pending>0, MAX(i.since_ns) DESC, SUM(i.bytes)""").fetchall()
            job["total"] = len(ids)
            for (token,) in ids:
                row = dict(id=token)
                job.update(current_id=token, current_part=None)
                write()
                try:
                    with tc.public_root() as check:
                        if tc.mount_id(check) != tc.mount_id(base[0]):
                            raise tc.Problem("mount_changed")
                    b = inventory.resolve(base, token)
                    row["batch"] = b.name
                    if b.issues and b.issues[0] == "still_settling":
                        row["state"] = "pending"
                        job["pending"] += 1
                    elif current(base, b):
                        row["state"] = "unchanged"
                        job["skipped_batches"] += 1
                    else:
                        ensure_space()
                        import schedule_io

                        with schedule_io.maintenance():
                            build_index.build(base, b, progress)
                        if not current(base, b):
                            raise src.Refused("index_stale")
                        row["state"] = "updated"
                        job["updated_batches"] += 1
                except Exception as e:
                    row.update(state="failed", reason=health.code(e))
                    job["failed"] += 1
                    job["last_failure"] = dict(utc=health.now(), reason=health.code(e))
                rows.append(row)
                job["finished_batches"] += 1
                write()
        job["phase"] = "partial" if job["failed"] or job["pending"] else "completed"
        if job["phase"] == "completed":
            job["last_success_utc"] = health.now()
    except Exception as exc:
        job.update(
            phase="failed", last_failure=dict(utc=health.now(), reason=health.code(exc))
        )
    finally:
        job.pop("current_id", None)
        job.pop("current_part", None)
        job["elapsed_s"] = round(time.monotonic() - start, 3)
        write()
    return dict(**job, rows=rows)


def scan(d, now_ns=None):
    previous = health.read("status.json")
    state = dict(
        phase="scanning",
        started_utc=health.now(),
        last_success_utc=previous.get("last_success_utc"),
        last_failure=previous.get("last_failure"),
        last_scan_failed=previous.get("last_scan_failed", False),
    )
    atomic(d, "status.json", state)
    t = time.monotonic()
    try:
        ensure_space()
        report = tc.publish(tc.DB, source=tc.public_root, now_ns=now_ns)
        if report.get("recovery"):
            state.update(
                last_failure=dict(utc=health.now(), reason="catalog_corrupt_rebuilt")
            )
        state.update(
            phase="completed" if report["state"] == "ok" else "partial",
            last_success_utc=report["finished_utc"],
            snapshot=report["snapshot"],
            last_scan_failed=False,
        )
    except Exception as exc:
        state.update(
            phase="failed",
            last_scan_failed=True,
            last_failure=dict(utc=health.now(), reason=health.code(exc)),
        )
        report = None
    state.update(elapsed_s=round(time.monotonic() - t, 3), updated_utc=health.now())
    atomic(d, "status.json", state)
    return state, report


def process_sensors(d):
    import sensor_build
    import sensor_init

    note = dict(phase="indexing", started_utc=health.now(), built=0, reused=0, failed=0)

    def progress(part=None):
        if part:
            note[part["action"]] += 1
        note["updated_utc"] = health.now()
        atomic(d, "sensor-status.json", note)

    progress()
    try:
        sensor_init.init()
        import schedule_io

        with schedule_io.maintenance():
            result = sensor_build.refresh(progress)
        atomic(d, "sensors.json", result)
        note.update({k: v for k, v in result.items() if k != "parts"})
        note["phase"] = "partial" if note["failed"] or note["pending"] else "completed"
    except Exception as e:
        note.update(phase="failed", reason=health.code(e))
    progress()
    return note


def process_all(d, selected=None):
    job = process_queue(d)
    if job["phase"] == "failed":
        return job

    def write(stats):
        atomic(
            d,
            "content.json",
            dict(phase="indexing", counts=stats, updated_utc=health.now()),
        )

    write({})
    try:
        ensure_space()
        result = content_index.refresh(selected, write)
        counts = result["counts"]
        result["phase"] = (
            "partial"
            if any(
                counts.get(k)
                for k in ("partial", "retry", "settling", "rejected", "outside_sample")
            )
            else "completed"
        )
        if counts.get("retry"):
            job["phase"] = "partial"
    except Exception as exc:
        result = dict(phase="failed", reason=health.code(exc), updated_utc=health.now())
        job["phase"] = "partial"
    atomic(d, "content.json", result)
    job["content"] = result
    import origins

    try:
        graph = origins.refresh(d, atomic)
    except Exception as exc:
        graph = dict(failed=1, reason=health.code(exc))
    atomic(d, "links.json", graph)
    if graph["failed"]:
        job["phase"] = "partial"
    job["sensors"] = process_sensors(d)
    if job["sensors"]["phase"] != "completed":
        job["phase"] = "partial"
    return job


def heartbeat(stop, d):
    while not stop.wait(10):
        atomic(d, "heartbeat.json", dict(utc=health.now()))
        if health.worker_status().get("stalled"):
            atomic(d, "stall.json", dict(utc=health.now(), reason="no_progress_1800s"))
            os._exit(75)


def log_summary(result):
    # Keep filenames and dataset rows out of persistent operational logs.
    logger = logging.getLogger("sync-local")
    if not logger.handlers:
        path = health.STATE / "worker.log"
        if path.is_symlink():
            raise src.Refused("unsafe_state")
        handler = RotatingFileHandler(
            path, maxBytes=1024 * 1024, backupCount=3, encoding="utf-8"
        )
        logger.addHandler(handler)
        logger.propagate = False
        logger.setLevel(logging.INFO)
    logger.info(
        json.dumps(
            dict(
                scan=result["scan"],
                job=health.read("job.json"),
                content=health.read("content.json"),
                sensors=health.read("sensor-status.json"),
            ),
            ensure_ascii=False,
        )
    )


def retry_delay(interval, scans, success):
    if success:
        return interval
    failures = 0
    for scan in reversed(scans):
        if scan["ok"]:
            break
        failures += 1
    return min(interval, 30 * 2 ** min(4, max(0, failures - 1)))


def run(d, interval=None, cycles=None, log_local=False):
    stop = threading.Event()
    atomic(d, "heartbeat.json", dict(utc=health.now()))
    thread = threading.Thread(target=heartbeat, args=(stop, d), daemon=True)
    thread.start()
    session = str(os.getpid()) + "-" + secrets.token_hex(8)
    scans = []
    future = None
    i = 0
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            while True:
                i += 1
                import schedule_io

                delay = schedule_io.wait_for_slot() if interval else 0
                started = time.monotonic_ns()
                state, report = scan(d)
                scans.append(
                    dict(
                        worker_session=session,
                        start_mono_ns=started,
                        end_mono_ns=time.monotonic_ns(),
                        ok=bool(report and report["state"] == "ok"),
                        started_utc=state["started_utc"],
                        snapshot=state.get("snapshot"),
                        defer_s=delay,
                    )
                )
                atomic(d, "cycles.json", dict(scans=scans[-32:]))
                scans = scans[-32:]
                state["defer_s"] = delay
                last = not interval or i == cycles
                result = dict(cycle=i, scan=state.copy(), catalog=report)
                if report:
                    # One running job. Coalesce subsequent scans into the latest snapshot.
                    if future and not future.done() and last:
                        future.result()
                    if not future or future.done():
                        future = pool.submit(process_all, d)
                    if last:
                        result["job"] = future.result()
                    else:
                        result["job"] = "queued_or_active"
                if log_local:
                    log_summary(result)
                else:
                    print(json.dumps(result, ensure_ascii=False), flush=True)
                if last:
                    return (
                        1
                        if not report or result["job"]["phase"] == "failed"
                        else 2
                        if report["state"] != "ok"
                        or result["job"]["phase"] == "partial"
                        else 0
                    )
                state["phase"] = "waiting"
                atomic(d, "status.json", state)
                # A healthy scan still gets the full configured interval.
                # A disconnected mount retries at 30, 60, 120, 240, then 300 s.
                pause = retry_delay(interval, scans, bool(report))
                time.sleep(pause)
    finally:
        stop.set()
        thread.join()
        atomic(d, "heartbeat.json", dict(utc=health.now()))


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true")
    mode.add_argument("--watch", type=int)
    parser.add_argument("--cycles", type=int)
    parser.add_argument(
        "--log-local",
        action="store_true",
        help="私有轮转日志，每份 1 MiB，保留三个备份",
    )
    args = parser.parse_args()
    if args.watch is not None and not 30 <= args.watch <= 86400:
        parser.error("30..86400")
    if args.cycles is not None and (not args.watch or args.cycles < 1):
        parser.error("invalid cycles")
    with exclusive() as d:
        return run(d, args.watch, args.cycles, args.log_local)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as exc:
        print(health.code(exc), file=sys.stderr)
        sys.exit(1)
