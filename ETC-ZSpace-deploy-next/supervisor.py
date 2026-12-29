"""One foreground user-unit manager per scope. Persist only validated release IDs and numeric health."""

import fcntl
import json
import logging
import logging.handlers
import os
import signal
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

import auth
from core import (
    BASE,
    CLIENT,
    D,
    Fault,
    argv,
    children,
    clients,
    health,
    load,
    mount,
    now,
    owner,
    policy,
    preflight,
    private,
    read,
    require,
    roles,
    save,
    storage,
    sync,
    unit,
)


def scope(lab):
    return private(D / ("lab/control" if lab else "live"))


def name(lab):
    return "etc-next-lab-mcp.service" if lab else "etc-zspace-next-mcp.service"


def mainpid(lab):
    return int(unit(name(lab)).get("MainPID", 0))


def locked(lab):
    require(lab or policy()["production_enabled"] is True, "production_locked")


def permitted(lab):
    locked(lab)
    if not lab:
        old = unit(policy()["observed_service"])
        require(
            old.get("ActiveState") in ["inactive", "failed"]
            and old.get("MainPID") == "0",
            "legacy_active",
        )


def ready_fallback(v, lab):
    """Wake the registered stable writer before rollback if it was parked."""
    c = load(v, lab)
    if not lab and c["sync"]["external"] and not sync(c)["healthy"]:
        permitted(False)
        service = c["unit"]
        require(service == policy()["stable_sync_unit"], "unknown_fallback_writer")
        config = D.parent / ".config/systemd/user" / service
        from core import digest

        require(
            digest(private(config)) == policy()["stable_sync_sha256"],
            "fallback_unit_changed",
        )
        sp.run(
            ["systemctl", "--user", "enable", "--now", service],
            check=True,
            timeout=45,
            capture_output=True,
        )
        deadline = time.monotonic() + 150
        while not sync(c)["healthy"] and time.monotonic() < deadline:
            time.sleep(2)
        require(sync(c)["healthy"], "fallback_sync_wait")
    return preflight(v, lab, True)


def state(lab):
    s = read(scope(lab) / "state.json")
    require(
        all(s[k] in policy()["versions"] for k in ["current", "previous"]),
        "invalid_state",
    )
    return s


def code(exc):
    return str(exc) if isinstance(exc, Fault) else type(exc).__name__


def local(pid):
    return Path("/proc", str(pid), "exe").resolve() == CLIENT


def observe(c, pid, where):
    require(pid > 0, "client_absent")
    if c["lab"]:
        rec = read(where / "mock.json", {})
        require(
            rec.get("pid") == pid
            and rec["version"] == c["version"]
            and rec["tools"] == c["tool_names"]
            and rec["port"] != 8080
            and os.fsencode(D / "mock_tunnel.py") in argv(pid),
            "mock_identity",
        )
        port = rec["port"]
    else:
        require(clients() == [pid] and local(pid), "not_single_official_client")
        port = 8080
    tree = roles(c, pid)
    require(tree["valid"], "process_chain")
    h = health(port, pid)
    require(h["ready"], "poll_unhealthy")
    return dict(
        version=c["version"],
        tools=len(c["tools"]),
        client=pid,
        port=port,
        tree=tree,
        health=h,
    )


def runtime(lab):
    where = scope(lab)
    s = state(lab)
    c = load(s["current"], lab, False)
    own = unit(name(lab))
    u = own
    if not lab and not int(own.get("MainPID", "0")):
        u = unit(policy()["observed_service"])
    supervisor = int(u.get("MainPID", 0))
    ids = [
        p
        for p in children(supervisor)
        if (os.fsencode(D / "mock_tunnel.py") in argv(p) if lab else local(p))
    ]
    a = dict(
        scope="lab" if lab else "production",
        enabled=lab or policy()["production_enabled"],
        state=s,
        supervisor=supervisor,
        service=u,
        clients=ids if lab else clients(),
        managed=bool(int(own.get("MainPID", 0))),
        active=False,
    )
    if len(ids) == 1:
        for v in dict.fromkeys([s["current"], *policy()["versions"]]):
            try:
                candidate = load(v, lab, False)
                if roles(candidate, ids[0])["valid"]:
                    c = candidate
                    a.update(observe(c, ids[0], where), active=True)
                    break
            except Exception as e:
                a["fault"] = code(e)
    for key, f in [
        ("mount", mount),
        ("sync", lambda: sync(c)),
        ("storage", lambda: storage(c, mount())),
    ]:
        try:
            a[key] = f()
        except Exception as e:
            a[key] = {"fault": code(e)}
    a["last_event"] = read(where / "last.json", {})
    return a


class Supervisor:
    def __init__(self, lab):
        self.lab = lab
        self.dir = scope(lab)
        self.p = None
        self.grant = None
        self.exiting = False
        self.s = state(lab)
        self.log = logging.getLogger("ops")
        self.log.setLevel(logging.INFO)
        self.log.addHandler(
            logging.handlers.RotatingFileHandler(
                self.dir / "events.log", maxBytes=1048576, backupCount=3
            )
        )
        self.retry = 0
        self.next_check = 0
        self.bad = None
        self.failures = []

    def event(self, stage, v=None, error=None):
        row = dict(
            time=now(),
            stage=stage,
            target=v or self.s["current"],
            client=self.p.pid if self.p else None,
            error=error,
        )
        self.log.info(json.dumps(row))
        save(self.dir / "last.json", row)

    def update(self, **kwargs):
        s = dict(self.s, **kwargs)
        save(self.dir / "state.json", s)
        self.s = s

    def prepare(self, v):
        permitted(self.lab)
        c = load(v, self.lab)
        if self.lab:
            ph = read(self.dir / "port-test.json", {})
            if ph:
                port = ph["port"]
                require(
                    1024 <= port <= 65535 and port != 8080 and owner(port),
                    "port_conflict",
                )
            return (
                c,
                [sys.executable, "-I", "-B", str(D / "mock_tunnel.py"), v],
                dict(
                    env=BASE,
                    cwd="/",
                    stdin=sp.DEVNULL,
                    stdout=sp.DEVNULL,
                    stderr=sp.DEVNULL,
                ),
            )
        cmd, opts = self.grant.prepare(c)
        return c, cmd, opts

    def close(self):
        if self.p is None:
            return
        p = self.p
        if p.poll() is None:
            p.send_signal(signal.SIGTERM if self.lab else signal.SIGINT)
            try:
                p.wait(8)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
        # A separate session is created for each client, never signal a foreign group.
        for sig in [signal.SIGTERM, signal.SIGKILL]:
            try:
                os.killpg(p.pid, sig)
            except ProcessLookupError:
                break
            time.sleep(0.15)
        self.p = None

    def launch(self, prepared):
        c, cmd, opts = prepared
        require(self.p is None and not self.exiting, "already_running_or_stopping")
        permitted(self.lab)
        if not self.lab:
            require(not clients() and owner(8080), "port_or_client_conflict")
        self.p = sp.Popen(cmd, start_new_session=True, **opts)
        self.event("starting", c["version"])
        end = time.monotonic() + (12 if self.lab else c["runtime"]["ready_s"])
        while time.monotonic() < end and not self.exiting:
            require(self.p.poll() is None, "start_failed")
            try:
                info = observe(c, self.p.pid, self.dir)
                self.bad = None
                self.next_check = time.monotonic() + 1
                self.retry = 0
                return info
            except Exception:
                time.sleep(0.12 if self.lab else 1)
        raise Fault("ready_timeout")

    def change(self, verb, v):
        current = self.s["current"]
        if verb == "rollback":
            require(v == self.s["previous"], "not_previous_stable")
        if verb in ("restart", "start"):
            require(v == current, "state_changed")
        if verb == "switch":
            require(v != current, "already_selected")
        require(verb in ("start", "restart", "switch", "rollback"), "invalid_command")
        require((verb == "start") == (self.p is None), "client_state")
        if verb == "rollback":
            ready_fallback(v, self.lab)
        else:
            preflight(v, self.lab, True)
        trial = self.prepare(v)
        if v != current:
            if verb == "switch":
                preflight(current, self.lab, True)
            if verb == "switch":
                self.prepare(current)
        if not self.lab:
            require(sync(trial[0])["healthy"], "sync_not_ready")
            require(
                storage(trial[0], mount())["catalog"]["state"] == "ok", "stale_catalog"
            )
        if self.p is not None and not self.lab:
            require(
                clients() == [self.p.pid] and owner(8080, self.p.pid),
                "ownership_changed",
            )
        self.update(pending=v)
        self.event("transition", v)
        self.close()
        try:
            info = self.launch(trial)
            self.update(
                current=v,
                previous=(
                    v
                    if verb == "rollback"
                    else current
                    if current != v
                    else self.s["previous"]
                ),
                pending=None,
            )
            self.failures = []
            self.event("ready", v)
            return dict(ok=True, **info)
        except Exception as e:
            self.event("target_failed", v, code(e))
            self.close()
            if v != current and not self.exiting and verb == "switch":
                try:
                    info = self.launch(self.prepare(current))
                    self.event("restored", current)
                    self.update(pending=None)
                    return dict(ok=False, error=code(e), restored=True, **info)
                except Exception as back:
                    self.event("restore_failed", current, code(back))
                    self.close()
            self.update(pending=None)
            self.retry = time.monotonic() + (2 if self.lab else 60)
            raise

    def watch(self):
        t = time.monotonic()
        if t < self.next_check or t < self.retry:
            return
        c = load(self.s["current"], self.lab, False)
        v = c["version"]
        self.next_check = t + (0.55 if self.lab else 10)
        if self.p and self.p.poll() is None:
            try:
                observe(c, self.p.pid, self.dir)
                self.bad = None
                return
            except Exception as e:
                if self.bad is None:
                    self.bad = t
                    self.event("unhealthy", v, code(e))
                if t - self.bad < (3 if self.lab else c["runtime"]["unhealthy_s"]):
                    return
        if self.p:
            self.event("client_lost", v)
        self.close()
        self.failures = [x for x in self.failures if t - x < 600] + [t]
        prev = self.s["previous"]
        if len(self.failures) > 3 and prev == v:
            self.event("backoff", v)
            self.retry = t + (3 if self.lab else c["runtime"]["backoff_s"])
            self.failures = []
            return
        if len(self.failures) >= 3 and prev != v:
            try:
                ready_fallback(prev, self.lab)
                self.launch(self.prepare(prev))
                self.update(current=prev, previous=prev, pending=None)
                self.failures = []
                self.event("fallback_after_retries", prev)
                return
            except Exception as e:
                self.close()
                self.event("restore_failed", prev, code(e))
        try:
            self.launch(self.prepare(v))
            self.event("recovered", v)
        except Exception as e:
            self.close()
            self.event("retry_wait", v, code(e))
            self.retry = t + (3 if self.lab else c["runtime"]["backoff_s"])

    def serve(self):
        permitted(self.lab)
        require(mainpid(self.lab) == os.getpid(), "wrong_unit")
        lock = (self.dir / "instance.lock").open("a")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if self.s.get("pending"):
            self.event("interrupted_transition")
            self.update(pending=None)

        def stop(*a):
            self.exiting = True

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        sockpath = self.dir / "control.sock"
        if sockpath.is_socket():
            sockpath.unlink()
        started = False
        deadline = time.monotonic() + 40
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
                sock.bind(str(sockpath))
                sock.listen(2)
                sock.settimeout(0.25)
                while not self.exiting:
                    if started:
                        self.watch()
                    elif time.monotonic() > deadline:
                        break
                    try:
                        conn, _ = sock.accept()
                    except TimeoutError:
                        continue
                    with conn:
                        try:
                            conn.settimeout(5)
                            pid = auth.peer(conn)
                            require(
                                os.fsencode(D / "manager.py") in argv(pid),
                                "wrong_sender",
                            )
                            raw = conn.recv(8192)
                            op, v, packet = raw.split(b"\n", 2)
                            del raw
                            op = op.decode()
                            v = v.decode()
                            require(v in policy()["versions"], "unknown_release")
                            if not started:
                                require(op == "start", "not_started")
                                if not self.lab:
                                    self.grant = auth.Grant(packet)
                            else:
                                require(
                                    not packet and op != "start", "already_authorized"
                                )
                            del packet
                            result = self.change(op, v)
                            started = True
                        except Exception as e:
                            self.event("refused", error=code(e))
                            result = dict(ok=False, error=code(e))
                            if not started:
                                self.exiting = True
                        try:
                            conn.send(json.dumps(result).encode())
                        except OSError:
                            pass
        finally:
            self.close()
            sockpath.unlink(missing_ok=True)
            if self.grant:
                self.grant.close()
            self.event("stopped")
            lock.close()
