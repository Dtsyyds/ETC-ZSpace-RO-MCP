"""Read-only release validation, stdio, process and storage probes."""

import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
import re
import select
import socket
import sqlite3
import stat
import subprocess as sp
import tempfile
import time
from pathlib import Path

D = Path(__file__).resolve().parent
H = D.parent
CLIENT = H / ".local/bin/tunnel-client"
BASE = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


class Fault(Exception):
    pass


def require(v, code):
    if not v:
        raise Fault(code)


def private(p):
    s = p.lstat()
    require(
        p.resolve() == p
        and s.st_uid == os.getuid()
        and not s.st_mode & 0o077
        and (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)),
        "unsafe_control_path",
    )
    return p


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read(p, default=None):
    try:
        return json.loads(private(p).read_bytes())
    except FileNotFoundError:
        if default is not None:
            return default
        raise


def save(p, obj):
    private(p.parent)
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as f:
        f.write(json.dumps(obj, ensure_ascii=False, indent=2).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, p)
    fd = os.open(p.parent, os.O_DIRECTORY)
    os.fsync(fd)
    os.close(fd)


def now():
    return dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


def age(s):
    return (
        round(time.time() - dt.datetime.fromisoformat(s).timestamp(), 2) if s else None
    )


def policy():
    for p in [D, D / "config", D / "releases"]:
        private(p)
    reg = read(D / "config/registry.json")
    require(
        reg["schema"] == 1
        and reg["initial"] in reg["versions"]
        and reg["last_stable"] in reg["versions"],
        "bad_registry",
    )
    return reg


def load(v, lab, verify=True):
    reg = policy()
    require(
        v in reg["versions"] and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v),
        "unknown_release",
    )
    p = private(D / "releases" / (v + ".json"))
    require(digest(p) == reg["versions"][v], "release_hash")
    c = read(p)
    p = private(D / "releases" / (v + ".tools.json"))
    require(c["version"] == v and digest(p) == c["tool_schema_sha256"], "schema_hash")
    c["tools"] = read(p)
    require(
        [x["name"] for x in c["tools"]] == c["tool_names"]
        and len(set(c["tool_names"])) == len(c["tools"])
        and all(
            x["annotations"]["readOnlyHint"] and not x["annotations"]["destructiveHint"]
            for x in c["tools"]
        ),
        "tool_policy",
    )
    r = private(Path(c["lab_directory" if lab else "directory"]))
    require(
        r.parent == (D / "lab" if lab else H)
        and re.fullmatch(r"[\w./-]+", str(r))
        and r.name.startswith("v" if lab else "ETC-ZSpace-RO-v"),
        "release_root",
    )
    c.update(root=r, lab=lab)
    for key in ["state", "catalog", "index", "checkpoints", "text"]:
        rel = c["storage"][key]
        if rel is not None:
            require(
                not Path(rel).is_absolute() and ".." not in Path(rel).parts,
                "unsafe_storage",
            )
    require(c["sync"]["interval"] == 300 and c["sync"]["nice"] == 12, "sync_policy")
    for k in ("sync", "runtime"):
        require(
            all(
                type(c[k][n]) == int and 0 < c[k][n] <= 32768
                for n in ["memory_mib", "tasks", "cpu_percent"]
            ),
            "resource_policy",
        )
    require(
        type(c["sync"]["restart_s"]) == int and 1 <= c["sync"]["restart_s"] <= 600,
        "restart_policy",
    )
    entry = (
        ["/bin/bash", "{root}/start.sh", "stdio"]
        if c["gateway"]
        else ["{python}", "-I", "-B", "{root}/" + c["query"], "--stdio"]
    )
    require(
        entry == c["entry"] and bool(c["gateway"]) == bool(c["parser"]), "entry_policy"
    )
    require(
        c["python"] == ".venv/bin/python"
        and (r / c["python"]).resolve() == Path("/usr/bin/python3").resolve(),
        "interpreter",
    )
    c["cmd"] = [k.format(root=r, python=r / c["python"]) for k in entry]
    s = c["sync"]
    require(
        re.fullmatch("etc-zspace-[a-z0-9-]+[.]service", s["unit"])
        and s["file"] in c["files"]
        and c["query"] in c["files"],
        "unit_policy",
    )
    c["unit"] = (
        "etc-next-lab-sync-" + v.replace(".", "-") + ".service" if lab else s["unit"]
    )
    if c.get("decoder"):
        require(c["decoder"]["script"] in c["files"] and c["storage"]["sensors"]=="sensors" and
                c["decoder"]["internal"]=="/sensor_worker.py","decoder_policy")
    if verify:
        for name, sha in c["files"].items():
            require(
                Path(name).name == name and digest(private(r / name)) == sha,
                "runtime_hash",
            )
        if c["gateway"]:
            require(
                all(
                    n in c["files"]
                    for n in (c["gateway"], c["parser"]["script"], "start.sh")
                ),
                "incomplete_manifest",
            )
    return c


def unit(name):
    fields = [
        "MainPID",
        "ActiveState",
        "SubState",
        "NRestarts",
        "Result",
        "Nice",
        "MemoryMax",
        "TasksMax",
        "NoNewPrivileges",
        "ControlGroup",
        "UnitFileState",
        "ExecMainStartTimestamp",
    ]
    a = sp.run(
        ["systemctl", "--user", "show", name, "-p", ",".join(fields)],
        text=True,
        capture_output=True,
        timeout=6,
    )
    return dict(
        x.split("=", 1)
        for x in a.stdout.splitlines()
        if "=" in x and x.split("=", 1)[0] in fields
    )


def mount():
    a = sp.run(
        [
            "findmnt",
            "-n",
            "-M",
            "/mnt/zspace/public",
            "-o",
            "ID,FSTYPE,SOURCE,VFS-OPTIONS",
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    row = a.stdout.strip().split()
    require(
        len(row) == 4
        and row[1] in ("smb3", "cifs")
        and row[2] == "//192.0.2.10/example-share"
        and set(row[3].split(",")) >= {"ro", "nosuid", "nodev", "noexec"},
        "mount_invalid",
    )
    return dict(id=row[0], type=row[1], source=row[2], flags=row[3])


def db(c, kind):
    p = c["root"] / c["storage"][kind]
    require(p.is_relative_to(c["root"]) and p.exists(), "database_unavailable")
    return sqlite3.connect(private(p).as_uri() + "?mode=ro&immutable=1", uri=True)


def storage(c, m, deep=False):
    out = {}
    for kind in ["catalog", "text"]:
        if not c["storage"][kind]:
            continue
        with contextlib.closing(db(c, kind)) as connection:
            if deep:
                require(
                    connection.execute("pragma quick_check").fetchall() == [("ok",)],
                    "database_corrupt",
                )
            a = json.loads(connection.execute("select value from info").fetchone()[0])
            require(a["mount_id"] == m["id"], "remount_rescan_required")
            out[kind] = {
                k: a[k]
                for k in (
                    "state",
                    "version",
                    "mode",
                    "generation",
                    "snapshot",
                    "counts",
                    "segments",
                    "finished_utc",
                )
                if k in a
            }
            if kind == "catalog":
                require(a["state"] == "ok", "catalog_not_ready")
            else:
                require(
                    a["version"] == c["storage"]["parser_version"]
                    and a["mode"] == "auto"
                    and a["snapshot"] == out["catalog"]["snapshot"]
                    and not a["counts"].get("retry")
                    and a["segments"] > 0,
                    "content_not_ready",
                )
    for k, ext in [("index", "*.idx"), ("checkpoints", "*.bin")]:
        out[k] = len(list(private(c["root"] / c["storage"][k]).glob(ext)))
    require(
        out["index"] >= c["minimum"]["batches"]
        and out["checkpoints"] >= c["minimum"]["shards"],
        "missing_indexes",
    )
    if c.get("decoder"):
        out["time_index"]=check_sidecars(c, deep)
    return out


def check_sidecars(c, deep):
    import struct
    r=private(c['root']/c['storage']['sensors'])
    fmt=c['storage']['sensor_format']
    with contextlib.closing(db(c,"catalog")) as con:
        rows=con.execute("SELECT dataset,id,revision FROM items WHERE marker='mcap' AND dataset IS NOT NULL AND stable=1").fetchall()
    wanted={hashlib.sha256(json.dumps([fmt,*a],ensure_ascii=False,separators=(',',':')).encode()).hexdigest() for a in rows}
    require(len(wanted)>=c['minimum']['shards'] and wanted=={f.stem for f in r.glob('*.s14')},'time_index_set')
    count=0
    for key in wanted:
        p=private(r/(key+'.s14'))
        st=p.stat()
        require(st.st_nlink==1 and 44<=st.st_size<=170000000,'time_index_size')
        if deep:
            with p.open('rb') as f:
                sig,n,digest=struct.unpack('<8sI32s',f.read(44))
                require(sig==b'ETCTIM14' and n<=8388608,'time_index_format')
                h=hashlib.sha256()
                b=f.read(n)
                h.update(b)
                while data:=f.read(1024*1024):h.update(data)
                require(h.digest()==digest,'time_index_hash')
                m=json.loads(b)
                require(m['format']==fmt and m['key']==key and m['count']*31+n+44==st.st_size,'time_index_identity')
                count+=m['count']
    return dict(files=len(wanted),format=fmt,records=count if deep else None,verified=deep)


def argv(pid):
    try:
        return Path("/proc", str(pid), "cmdline").read_bytes().split(b"\0")
    except OSError:
        return []


def children(pid):
    out = set()
    if pid:
        for task in Path("/proc", str(pid), "task").glob("*/children"):
            try:
                out.update(map(int, task.read_text().split()))
            except OSError:
                pass
    return sorted(out)


def roles(c, pid):
    def script(parent, name):
        return [
            p
            for p in children(parent)
            if os.fsencode(c["root"] / name) in argv(p) and b"--stdio" in argv(p)
        ]

    g = script(pid, c["gateway"]) if c["gateway"] else []
    q = script(g[0] if g else pid, c["query"])
    workers = []
    decoders=[]
    wrap = []
    if c["parser"]:
        pending = g[:]
        for _ in range(5):
            pending = [n for p in pending for n in children(p)]
            for n in pending:
                a = argv(n)
                if a[0:1] in ([b"bwrap"], [os.fsencode(c["parser"]["launcher"])]):
                    wrap.append(n)
                elif c.get('decoder') and os.fsencode(c['decoder']['internal']) in a:
                    decoders.append(n)
                elif os.fsencode(c["parser"]["internal"]) in a:
                    workers.append(n)
    return dict(
        gateway=g,
        query=q,
        bwrap=wrap,
        parsers=workers,decoders=decoders,
        valid=len(q) == 1 and len(g) == int(bool(c["gateway"])),
    )


def writer_lock(p):
    try:
        with private(p).open("rb") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
    except FileNotFoundError:
        pass
    return False


def sync(c):
    s = c["sync"]
    r = c["root"] / c["storage"]["state"]
    u = unit(c["unit"])
    pid = int(u.get("MainPID", 0))
    a, h, j, z = [
        read(r / (k + ".json"), {}) for k in ("status", "heartbeat", "job", "content")
    ]
    beat = age(h.get("utc"))
    scan = age(a.get("last_success_utc"))
    active = bool(
        pid
        and os.fsencode(c["root"] / s["file"]) in argv(pid)
        and u.get("ActiveState") == "active"
    )
    held = writer_lock(r / "worker.lock")
    ok = (
        active
        and held
        and beat is not None
        and -2 <= beat <= s["max_heartbeat_s"]
        and scan is not None
        and -2 <= scan <= s["max_scan_age_s"]
        and not a.get("last_scan_failed")
        and j.get("phase") == "completed"
        and not j.get("failed")
    )
    if c["storage"]["text"]:
        ok = (
            ok
            and z.get("phase") in ["completed", "partial"]
            and z.get("snapshot") == a.get("snapshot")
            and z.get("mode") == "auto"
            and not z.get("counts", {}).get("retry")
        )
    sensor=read(r / "sensor-status.json",{}) if c.get("decoder") else None
    if sensor is not None:
        ok=ok and sensor.get('phase')=='completed' and sensor.get('snapshot')==a.get('snapshot') and not sensor.get('failed') and not sensor.get('pending') and sensor.get('built',0)+sensor.get('reused',0)>=c['minimum']['shards']
    return dict(
        sensor=sensor,unit=c["unit"],
        service=u,
        lock_held=held,
        active=active,
        healthy=bool(ok),
        phase=a.get("phase"),
        last_success=a.get("last_success_utc"),
        heartbeat=h.get("utc"),
        age_s=beat,
        scan_age_s=scan,
        last_failure=a.get("last_failure"),
        job=j.get("phase"),
        content=z.get("phase"),
        counts=z.get("counts"),
    )


def clients():
    out = []
    for p in Path("/proc").glob("[0-9]*"):
        try:
            if (p / "comm").read_text().strip() == "tunnel-client":
                out.append(int(p.name))
        except OSError:
            pass
    return out


def owner(port, pid=None):
    res = sp.run(
        ["ss", "-H", "-lntp", "sport = :" + str(port)],
        capture_output=True,
        text=True,
        check=True,
        timeout=4,
    ).stdout.splitlines()
    if pid is None:
        return not res
    return (
        len(res) == 1
        and "127.0.0.1:" + str(port) in res[0].split()
        and f"pid={pid}," in res[0]
    )


def health(port, pid):
    require(1024 <= port < 65536 and owner(port, pid), "listener_owner")
    z = {}
    for k in ["healthz", "readyz", "metrics"]:
        h = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            h.request("GET", "/" + k)
            resp = h.getresponse()
            z[k] = resp.status
            raw = resp.read(1048576)
            if k == "metrics":
                for n in (
                    "cycles_total",
                    "errors_total",
                    "last_successful_timestamp_seconds",
                ):
                    vals = re.findall(
                        rb"^commands_poll_"
                        + n.encode()
                        + rb"(?:\{[^\n]*?\})? ([0-9.eE+-]+)",
                        raw,
                        re.M,
                    )
                    if vals:
                        z[n] = int(max(map(float, vals)))
        finally:
            h.close()
    z["poll_age_s"] = int(time.time()) - z.get("last_successful_timestamp_seconds", 0)
    z["ready"] = (
        all(z[k] == 200 for k in ["healthz", "readyz", "metrics"])
        and -1 <= z["poll_age_s"] <= 90
    )
    return z


class Session:
    def __init__(self, c):
        self.c = c
        self.n = 0
        self.p = sp.Popen(
            c["cmd"],
            cwd="/",
            env=BASE,
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
        )

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except (OSError, sp.TimeoutExpired):
            self.p.kill()
            self.p.wait()
        self.p.stdout.close()

    def req(self, method, params):
        self.n += 1
        self.p.stdin.write(
            json.dumps(
                dict(jsonrpc="2.0", id=self.n, method=method, params=params)
            ).encode()
            + b"\n"
        )
        self.p.stdin.flush()
        require(select.select([self.p.stdout], [], [], 35)[0], "stdio_timeout")
        a = json.loads(self.p.stdout.readline(2**20))
        require(a.get("id") == self.n and "result" in a, "rpc_error")
        return a["result"]

    def init(self, bad=False):
        i = self.req("initialize", {"protocolVersion": "2025-11-25"})
        require(i["serverInfo"]["version"] == self.c["version"], "version_mismatch")
        self.p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        tools = self.req("tools/list", {})["tools"]
        if bad:
            tools = tools[:-1]
        require(tools == self.c["tools"], "tool_mismatch")
        return dict(
            version=i["serverInfo"]["version"],
            tools=[t["name"] for t in tools],
            schema_match=True,
        )

    def call(self, name, **args):
        t = time.monotonic()
        o = self.req("tools/call", dict(name=name, arguments=args))
        require(not o.get("isError"), "tool_failed_" + name)
        if name == "media_preview":
            require(
                o["content"][1]["mimeType"] == "image/jpeg"
                and base64.b64decode(o["content"][1]["data"], validate=True)[:2]
                == b"\xff\xd8",
                "jpeg_invalid",
            )
        return json.loads(o["content"][0]["text"]), round(
            1000 * (time.monotonic() - t), 2
        )

    def sample(self, suffix):
        with (
            contextlib.closing(db(self.c, "catalog")) as a,
            contextlib.closing(db(self.c, "text")) as b,
        ):
            for i, r in a.execute(
                "select id,revision from items where stable and lower(name) like ? and bytes>0 order by bytes",
                ("%." + suffix,),
            ):
                if b.execute(
                    "select 1 from docs where id=? and revision=? and (status='ok' or (status='partial' and reason='unindexed_members' and segments>0))",
                    (i, r),
                ).fetchone():
                    return dict(file_id=i, expected_revision=r)
        raise Fault("sample_unavailable")

    def media(self):
        return self.call("media_preview", **self.sample("mp4"), time_ms=300)[1]

    def projects(self):
        a, t = self.call("project_overview")
        minimum = self.c["minimum"]
        require(
            a["ready"]
            and a["batches_ready"] >= minimum["batches"]
            and a["parts_covered"] >= minimum["shards"],
            "project_not_ready",
        )
        b, u = self.call("team_overview")
        require(b["result"]["state"] == "ok", "team_not_ready")
        return dict(
            batches=a["batches_ready"],
            shards=a["parts_covered"],
            snapshot=b["result"]["snapshot"],
            ms={"project_overview": t, "team_overview": u},
        )


def preflight(v, lab, gate=False):
    c = load(v, lab)
    m = mount()
    s = storage(c, m, True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        require(port != 8080, "reserved_port")
        sock.listen(1)
        require(owner(port, os.getpid()), "port_probe_failed")
    with contextlib.closing(Session(c)) as p:
        a = p.init(lab and (D / "lab/control/bad-list").exists())
        a.update(p.projects())
        if c.get('decoder'):
            rows,_=p.call('list_batches')
            test,ms=p.call('sensor_overview',dataset_id=rows['runs'][0]['id'])
            require(test['coverage']['state']=='complete','sensor_unavailable')
            a["ms"]["sensor_overview"]=ms
        if c["parser"]:
            require(
                len(children(p.p.pid)) == 1
                and os.fsencode(c["root"] / c["gateway"]) in argv(p.p.pid)
                and os.fsencode(c["root"] / c["query"]) in argv(children(p.p.pid)[0]),
                "gateway_chain",
            )
            a["ms"]["media_preview"] = p.media()
            b, a["ms"]["search_content"] = p.call(
                "search_content", query="示例", limit=1
            )
            require(b["items"] and b["index_mode"] == "auto", "text_probe")
            a["ms"]["read_content"] = p.call("read_content", **p.sample("md"), limit=1)[
                1
            ]
            z, a["ms"]["archive_list"] = p.call("archive_list", **p.sample("zip"))
            require(len(z["items"]) > 0, "zip_probe")
    require(p.p.returncode == 0, "stdio_exit")
    if c["storage"]["text"]:
        require(
            a["snapshot"] == s["catalog"]["snapshot"] and mount()["id"] == m["id"],
            "snapshot_changed_retry",
        )
    a.update(
        ephemeral_port_checked=port,
        mount=m,
        databases=s,
        sync=sync(c),
        lab=lab,
        verified_at=now(),
        entry=c["cmd"],
        count=len(c["tools"]),
    )
    a["promotion_ready"] = a["sync"]["healthy"] or (lab and c["sync"]["external"])
    if gate:
        require(a["promotion_ready"], "sync_not_ready")
    return a
