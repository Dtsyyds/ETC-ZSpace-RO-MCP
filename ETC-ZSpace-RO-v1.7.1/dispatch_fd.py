"""Private parent-owned socketpair, no listeners. Only a validated FD, numeric bins or GPU telemetry."""

import os, sys, socket, json, struct, array, stat, signal
import accel, sandbox, team_catalog as tc


def send(sock, msg, raw=b"", fd=None):
    head = json.dumps(msg, allow_nan=False, separators=(",", ":")).encode()
    if len(head) > 1000000 or len(raw) > 6000000:
        raise tc.Problem("broker_limit")
    sock.sendmsg(
        [b"X"],
        []
        if fd is None
        else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))],
    )
    sock.sendall(struct.pack("<II", len(head), len(raw)) + head)
    if raw:
        sock.sendall(raw)


def receive(s):
    tag, anc, flags, addr = s.recvmsg(1, socket.CMSG_SPACE(4))
    if not tag:
        raise EOFError
    fd = None
    if anc:
        fd = struct.unpack("i", anc[0][2])[0]

    def read(n):
        b = bytearray(n)
        v = memoryview(b)
        while v:
            k = s.recv_into(v)
            if not k:
                raise EOFError
            v = v[k:]
        return b

    a, b = struct.unpack("<II", read(8))
    if a > 1000000 or b > 6000000:
        raise ValueError
    return json.loads(read(a)), bytes(read(b)), fd


def serve(s, worker):
    import fcntl

    while True:
        try:
            msg, raw, fd = receive(s)
        except EOFError:
            return
        try:
            cmd = msg["cmd"]
            payload = b""
            if cmd == "devices":
                out = accel.devices()
            elif cmd == "gpu" and worker:
                gpu = next(
                    (
                        r
                        for r in accel.devices()
                        if r["available"] and r["bus"] == msg["bus"]
                    ),
                    None,
                )
                if not gpu:
                    raise tc.Problem("gpu_unavailable")
                out = accel.gpu(raw, msg["n"], gpu)
            elif cmd == "parse" and worker and fd is not None:
                opts = msg["opts"]
                if not (
                    stat.S_ISREG(os.fstat(fd).st_mode)
                    and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
                    and opts.get("format") == "spatial"
                    and opts.get("action") in ("compute", "roi")
                ):
                    raise tc.Problem("broker_denied")
                out = sandbox.decode(fd, opts)
                if opts["action"] == "compute":
                    out, payload = out
            else:
                raise tc.Problem("broker_denied")
            send(s, dict(ok=out), payload)
        except Exception as exc:
            send(
                s,
                dict(
                    error=str(exc) if isinstance(exc, tc.Problem) else "worker_failure"
                ),
            )
        finally:
            if fd is not None:
                os.close(fd)


def setup(worker):
    import write_guard, ctypes

    a, b = socket.socketpair()
    parent = os.getpid()
    pid = os.fork()
    if not pid:
        a.close()
        ctypes.CDLL(None).prctl(1, signal.SIGKILL)
        if os.getppid() != parent:
            os._exit(1)
        for n in (0, 1, 2):
            dev = os.open("/dev/null", os.O_RDWR)
            os.dup2(dev, n)
            os.close(dev)
        try:
            serve(b, worker)
        finally:
            accel.close()
            os._exit(0)
    b.close()
    a.settimeout(25)
    write_guard.install()

    def call(msg, raw=b"", fd=None):
        send(a, msg, raw, fd)
        r, p, _ = receive(a)
        if "error" in r:
            raise tc.Problem(r["error"])
        return r["ok"], p

    def decode(fd, spec):
        data = call(dict(cmd="parse", opts=spec), fd=fd)
        return data if spec["action"] == "compute" else data[0]

    sandbox.decode = decode
    accel.gpu = lambda raw, n, d: call(dict(cmd="gpu", bus=d["bus"], n=n), raw)[0]
    accel.devices = lambda: call(dict(cmd="devices"))[0]
