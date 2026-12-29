"""Invoked only by verify.py inside an isolated, disposable Linux filesystem."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys

base = Path.cwd()
assert base == Path("/home/mcp-example") and Path("/proc/1").exists()
assert not list(Path("/mnt/zspace/public").iterdir())
assert not Path("/run/user/1000/bus").exists()
os.umask(0o077)
app = Path(os.environ["W"])
manager = base / "ETC-ZSpace-deploy-next"
storage = base / "ETC-storage-20261228"
sys.path[:0] = [str(app), str(manager)]
import core

cfg = core.load("1.7.1", False)
assert cfg["root"] == app and not core.policy()["production_enabled"]
sp.run(["sha256sum", "--quiet", "-c", "ops/guard.sha256"], cwd=os.environ["X"], check=True)
sp.run(["sha256sum", "--quiet", "-c", "worker.example.sha256"], cwd=storage, check=True)
print("OK manager, guard and worker hashes", flush=True)

def request(n, method, params=None):
    return {"jsonrpc": "2.0", "id": n, "method": method, "params": params or {}}

reqs = [
    request(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}}),
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    request(2, "tools/list"), request(3, "ping"),
    request(4, "tools/call", {"name": "nas_status", "arguments": {}}),
    request(5, "tools/call", {"name": "submit_job", "arguments": {}}),
]
for i, name in enumerate(cfg["tool_names"], 6):
    reqs.append(request(i, "tools/call", {"name": name, "arguments": {"unknown_property": True}}))
raw = "".join(json.dumps(x) + "\n" for x in reqs)
proc = sp.run(cfg["cmd"], input=raw, text=True, stdout=sp.PIPE, check=True, timeout=30)
replies = [json.loads(line) for line in proc.stdout.splitlines()]
assert [r["id"] for r in replies] == list(range(1, 37))
responses = [r["result"] for r in replies]
assert responses[0]["serverInfo"]["version"] == "1.7.1"
assert responses[1]["tools"] == cfg["tools"] and responses[2] == {}
assert responses[3]["structuredContent"]["error_code"] == "MOUNT_UNAVAILABLE"
assert all(item["isError"] for item in responses[4:])
print("OK gateway initialize, ping, 31 live schemas, no share, unknown tool and 31 invalid requests denied", flush=True)

sp.run([sys.executable, "-IB", os.environ["X"] + "/guard-tests.py"], check=True, timeout=20)
for name in ("capacity", "publish", "retention", "primary"):
    sp.run([sys.executable, "-IB", str(storage / f"test_{name}.py")], check=True, timeout=15)
print("OK offline tests")
