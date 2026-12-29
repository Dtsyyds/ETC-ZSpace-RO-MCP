import json, struct, subprocess, time
from pathlib import Path
import team_catalog as tc

HOME = Path(__file__).resolve().parent


def devices():
    try:
        r = subprocess.run(
            [
                "/usr/bin/nvidia-smi",
                "--query-gpu=index,memory.free,utilization.gpu,pci.bus_id,temperature.gpu",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            timeout=3,
            check=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        out = []
        for row in r.stdout.decode().splitlines():
            i, free, use, bus, temp = [a.strip() for a in row.split(",")]
            if i.isdecimal() and len(i) <= 2:
                out.append(
                    dict(
                        index=int(i),
                        free_mib=int(free),
                        busy_percent=int(use),
                        bus=bus[-12:].lower(),
                        temperature=int(temp),
                        available=int(temp) < 80 and int(free) > 2048 and int(use) < 65,
                    )
                )
        return sorted(out, key=lambda a: (a["busy_percent"], -a["free_mib"]))
    except Exception:
        return []


proc = None
pci = None


def close():
    global proc
    if proc:
        proc.kill()
        proc.wait(timeout=3)
        proc.stdin.close()
        proc.stdout.close()
    proc = None


import atexit, threading

atexit.register(close)


def gpu(raw, n, d):
    global proc, pci
    if n not in (16, 32, 64, 128, 256) or len(raw) % 2 or not 2 <= len(raw) <= 6000000:
        raise tc.Problem("invalid_packet")
    i = d["index"]
    if type(i) != int or not 0 <= i < 100:
        raise tc.Problem("invalid_device")
    cmd = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
    ]
    for p in ("/usr/bin", "/usr/lib", "/lib", "/lib64"):
        cmd += ["--ro-bind", p, p]
    cmd += ["--proc", "/proc", "--dev", "/dev"]
    for p in ("/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia" + str(i)):
        cmd += ["--dev-bind", p, p]
    cmd += [
        "--ro-bind",
        str(HOME / "gpu_grid.py"),
        "/kernel.py",
        "--remount-ro",
        "/",
        "--",
        "/usr/bin/python3",
        "-IB",
        "/kernel.py",
    ]
    t = time.perf_counter()
    if not proc or proc.poll() is not None or pci != d["bus"]:
        close()
        pci = d["bus"]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "CUDA_CACHE_DISABLE": "1"},
        )
    timer = threading.Timer(18, proc.kill)
    timer.start()
    try:
        proc.stdin.write(struct.pack("<II", n * n, len(raw) // 2))
        proc.stdin.write(raw)
        proc.stdin.flush()
        a = json.loads(proc.stdout.readline(1000000))
        if (
            len(a["counts"]) != n * n
            or a["bus"].lower() != pci
            or sum(a["counts"]) != len(raw) // 2
        ):
            raise tc.Problem("cuda_mismatch")
        if a["turn"] == 32:
            close()
        return dict(
            **a,
            backend="cuda",
            device=i,
            transfer_bytes=len(raw),
            worker_ms=(time.perf_counter() - t) * 1000,
        )
    except BaseException:
        close()
        raise
    finally:
        timer.cancel()
