"""Local management CLI. No mutation of the legacy deployment."""

import argparse
import fcntl
import json
import os
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth
from core import (
    CLIENT,
    D,
    argv,
    clients,
    digest,
    load,
    owner,
    policy,
    preflight,
    private,
    require,
    sync,
)
from supervisor import (
    Supervisor,
    code,
    locked,
    mainpid,
    name,
    permitted,
    runtime,
    scope,
    state,
)


def render(c):
    r = c["root"]
    s = c["sync"]
    u = c["runtime"]
    require(not c["lab"], "live_templates_only")
    out = {}
    if not s["external"]:
        out[s["unit"]] = f"""[Unit]
Description=ETC ZSpace {c["version"]} catalog and content
StartLimitIntervalSec=0
[Service]
Type=exec
WorkingDirectory={r}
ExecStart=/usr/bin/env -i LANG=C.UTF-8 PATH=/usr/bin:/bin HOME={r}/tmp TMPDIR={r}/tmp {r / c["python"]} -I -B {r / s["file"]} --watch {s["interval"]} --log-local
Nice={s["nice"]}
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
CPUQuota={s["cpu_percent"]}%
MemoryMax={s["memory_mib"]}M
TasksMax={s["tasks"]}
Restart=on-failure
RestartSec={s["restart_s"]}s
KillMode=control-group
TimeoutStopSec=60s
[Install]
WantedBy=default.target
"""
    out[name(False)] = f"""[Unit]
Description=ETC ZSpace session supervisor
[Service]
Type=exec
WorkingDirectory={D}
ExecStart={D}/mcp supervise
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
CPUQuota={u["cpu_percent"]}%
MemoryMax={u["memory_mib"]}M
TasksMax={u["tasks"]}
KillMode=mixed
TimeoutStopSec=100s
Restart=no
StandardOutput=null
StandardError=null
"""
    return out


def ctl(action, lab):
    if action == "start" and lab:
        r = load(state(lab)["current"], lab)["runtime"]
        cmd = [
            "systemd-run",
            "--user",
            "--quiet",
            "--collect",
            "--unit=" + name(lab),
            "--working-directory=" + str(D),
            "-p",
            "Type=exec",
            "-p",
            "UMask=0077",
            "-p",
            "LimitCORE=0",
            "-p",
            "NoNewPrivileges=yes",
            "-p",
            "KillMode=mixed",
            "-p",
            "TimeoutStopSec=100s",
            "-p",
            f"MemoryMax={r['memory_mib']}M",
            "-p",
            f"CPUQuota={r['cpu_percent']}%",
            "-p",
            f"TasksMax={r['tasks']}",
            str(D / "mcp"),
            "--lab",
            "supervise",
        ]
    else:
        cmd = ["systemctl", "--user", action, name(lab)]
    sp.run(cmd, check=True, timeout=110, stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def command(op, v, lab, handover=False):
    locked(lab)
    folder = scope(lab)
    with (folder / "request.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pid = mainpid(lab)
        packet = b""
        if op == "stop":
            require(
                pid
                and os.fsencode(D / "manager.py") in argv(pid)
                and b"supervise" in argv(pid),
                "not_managed",
            )
            ctl("stop", lab)
            require(not mainpid(lab), "not_stopped")
            return dict(ok=True, stopped=name(lab))
        if handover:
            require(
                not lab and op == "start" and not pid and v == policy()["initial"],
                "invalid_handover",
            )
            # Resolve ID and both profiles on ephemeral ports while the old tunnel is still healthy.
            previous = runtime(False)
            require(
                previous["active"]
                and not previous["managed"]
                and previous["version"] == v
                and previous["sync"]["healthy"],
                "legacy_not_ready",
            )
            target = policy()["migration_candidate"]
            preflight(v, False, True)
            preflight(target, False, True)
            legacy = private(D.parent / "ETC-ZSpace-deploy-20261222/mcp")
            require(
                digest(legacy) == policy()["legacy_control_sha256"]
                and digest(private(legacy.with_name("mcp.py")))
                == policy()["legacy_module_sha256"],
                "legacy_changed",
            )
            print(
                "请在本机输入原有 Tunnel ID 和受限运行密钥。输入均不回显。可按 Ctrl+C 取消。",
                flush=True,
            )
            packet = auth.tty()
            grant = auth.Grant(packet)
            try:
                grant.prepare(load(v, False))
                grant.prepare(load(target, False))
            finally:
                grant.close()
            preflight(target, False, True)
            preflight(v, False, True)
            verified = runtime(False)
            require(
                verified["active"]
                and verified["client"] == previous["client"]
                and verified["supervisor"] == previous["supervisor"]
                and not verified["managed"],
                "handover_state_changed",
            )
            print(
                "本机校验已通过。正在正常释放旧客户端并由新管理器接管原版本，请勿关闭窗口。",
                flush=True,
            )
            sp.run([legacy, "stop"], timeout=110, check=True, capture_output=True)
            require(not clients() and owner(8080), "legacy_not_released")
            print("旧客户端已退出，8080 端口已释放。", flush=True)
        permitted(lab)
        load(v, lab)
        if op == "start":
            require(not pid, "already_managed")
            if not lab:
                require(not clients() and owner(8080), "client_or_port_busy")
                require(
                    digest(private(CLIENT)) == policy()["client_sha256"], "client_hash"
                )
                preflight(v, lab, True)
                if not handover:
                    packet = auth.tty()
            ctl("start", lab)
            for _ in range(100):
                pid = mainpid(lab)
                if pid and (folder / "control.sock").is_socket():
                    break
                time.sleep(0.1)
        require(
            pid > 0 and os.fsencode(D / "manager.py") in argv(pid),
            "supervisor_required",
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
            s.settimeout(450)
            s.connect(str(folder / "control.sock"))
            auth.peer(s, pid)
            data = (op + "\n" + v + "\n").encode() + packet
            require(s.send(data) == len(data), "incomplete_message")
            del packet, data
            return json.loads(s.recv(65536))


def main():
    pa = argparse.ArgumentParser(description="ETC MCP deployment manager")
    pa.add_argument("--lab", action="store_true")
    pa.add_argument("--handover", action="store_true")
    pa.add_argument(
        "op",
        choices="status check versions start stop restart logs sync-status preflight switch rollback supervise render".split(),
    )
    pa.add_argument("version", nargs="?")
    args = pa.parse_args()
    lab = args.lab
    op = args.op
    require(not args.handover or (op == "start" and not lab), "handover_only_for_start")
    s = state(lab)
    if op in ("switch", "preflight", "render"):
        require(args.version, "version_required")
    if args.version:
        require(
            op in ("rollback", "switch", "preflight", "render", "sync-status"),
            "unexpected_version",
        )
    v = args.version or s["previous" if op == "rollback" else "current"]
    if op == "supervise":
        Supervisor(lab).serve()
        return
    if op == "status":
        return runtime(lab)
    if op == "check":
        result = preflight(v, lab)
        status = runtime(lab)
        return dict(
            ok=status["active"]
            and status["version"] == v
            and (
                status["sync"].get("healthy")
                or (lab and load(v, lab)["sync"]["external"])
            ),
            status=status,
            probe=result,
        )
    if op == "logs":
        p = scope(lab) / "events.log"
        rows = (
            [json.loads(x) for x in private(p).read_text().splitlines()[-30:]]
            if p.exists()
            else []
        )
        st = runtime(lab)
        return dict(
            events=rows,
            service=st["service"],
            sync=st.get("sync"),
            health=st.get("health"),
        )
    if op == "versions":
        out = []
        for k in policy()["versions"]:
            c = load(k, lab)
            out.append(
                dict(
                    version=k,
                    root=str(c["root"]),
                    tools=c["tool_names"],
                    count=len(c["tools"]),
                    sha256=c["tool_schema_sha256"],
                    sync=c["unit"],
                    gateway=c["gateway"],
                )
            )
        return dict(state=s, versions=out)
    if op == "preflight":
        result = preflight(v, lab)
        result["local_checks_passed"] = True
        result["production_enabled"] = policy()["production_enabled"]
        return result
    if op == "render":
        templates = render(load(v, lab))
        for label, body in templates.items():
            file = D / "units" / label
            if file.exists():
                require(private(file).read_text() == body, "review_existing_template")
            else:
                with file.open("x") as f:
                    f.write(body)
        return dict(templates=list(templates), installed=False)
    if op == "sync-status":
        return sync(load(v, lab))
    return command(op, v, lab, args.handover)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        result = main()
        if result is not None:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            sys.exit(0 if result.get("ok", True) else 1)
    except Exception as e:
        print(json.dumps({"ok": False, "error": code(e)}))
        sys.exit(1)
