"""Check the export and optionally test a disposable copy without a NAS or a network."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SERVER = "ETC-ZSpace-RO-v1.7.1"
MANAGER = "ETC-ZSpace-deploy-next"
STORAGE = "ETC-storage-20261228"
RECOVERY = "ETC-ZSpace-recovery-20261224"
HOME = "/home/mcp-example"


def read(p):
    return json.loads(p.read_bytes())


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def source_paths():
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        p = ROOT / name
        assert not Path(name).is_absolute() and ".." not in Path(name).parts
        assert p.resolve() == p and p.is_file() and sha(p) == digest, name
        yield p


def check():
    paths = list(source_paths())
    assert len(set(paths)) == len(paths)
    for p in paths:
        raw = p.read_bytes()
        first = raw.splitlines()[0]
        if p.suffix == ".py" or first.startswith(b"#!") and b"python" in first:
            compile(raw, str(p), "exec")
        elif first.startswith(b"#!") and b"bash" in first:
            subprocess.run(["/bin/bash", "-n", str(p)], check=True)
        elif p.suffix == ".json":
            read(p)
    manager = ROOT / MANAGER
    release = manager / "releases/1.7.1.example.json"
    definitions = manager / "releases/1.7.1.tools.json"
    policy = read(manager / "config/registry.example.json")
    cfg, tools = read(release), read(definitions)
    assert not policy["production_enabled"]
    assert policy["versions"][cfg["version"]] == sha(release)
    assert sha(definitions) == cfg["tool_schema_sha256"]
    assert len(tools) == len(set(cfg["tool_names"])) == 31
    assert [t["name"] for t in tools] == cfg["tool_names"]
    assert all(t["annotations"]["readOnlyHint"] is True and
               t["annotations"]["destructiveHint"] is False for t in tools)
    for name, digest in cfg["files"].items():
        p = ROOT / SERVER / name
        assert p in paths and sha(p) == digest, name
    for role in ["web", "local"]:
        assert read(ROOT / SERVER / "grants.example.json")[role]["enabled"] is False
    print(f"OK {len(paths)} checksums, syntax, {len(cfg['files'])} runtime files, 31 read-only schemas", flush=True)
    return paths


def isolated(paths, venv):
    venv = venv.resolve(strict=True)
    assert (venv / "pyvenv.cfg").is_file() and (venv / "bin/python").is_file()
    with tempfile.TemporaryDirectory(prefix="etc-mcp-test-") as base:
        dest = Path(base)
        for p in paths:
            copy = dest / p.relative_to(ROOT)
            copy.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(p, copy)
            copy.chmod(0o700 if os.access(p, os.X_OK) else 0o600)
        app = dest / SERVER
        for sub in ["state", "tmp", "index", "sensors", "shared", "checkpoints", ".venv"]:
            (app / sub).mkdir(mode=0o700)
        for sub in ["releases/1.7.1", "config/registry"]:
            f = dest / MANAGER / sub
            shutil.copyfile(str(f) + ".example.json", str(f) + ".json")
        shutil.copyfile(app / "grants.example.json", app / "state/grants.json")
        cmd = [
            "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/dev/shm", "--tmpfs", "/tmp",
            "--dir", "/mnt/zspace/public", "--bind", base, HOME,
            "--ro-bind", str(venv), f"{HOME}/{SERVER}/.venv", "--chdir", HOME,
            "--setenv", "LANG", "C.UTF-8", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "HOME", HOME, "--setenv", "W", f"{HOME}/{SERVER}",
            "--setenv", "X", f"{HOME}/{RECOVERY}",
            "--", f"{HOME}/{SERVER}/.venv/bin/python", "-IB", "tests/offline.py",
        ]
        subprocess.run(cmd, check=True, timeout=100)
        # Use the project's own Bubblewrap launcher in a sibling sandbox.
        # Nested user namespaces are unavailable on some Ubuntu installations.
        (app / ".venv").rmdir()
        (app / ".venv").symlink_to(venv, target_is_directory=True)
        sample = dest / "fixture.txt"
        sample.write_text("Offline sample only.\n")
        subprocess.run(
            [str(venv / "bin/python"), "-IB", str(dest / "tests/parser.py")],
            cwd=dest, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                           "HOME": str(dest), "TMPDIR": str(dest)},
            check=True, timeout=20,
        )


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Please run without -O")
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--venv", type=Path, help="run offline integration tests with this private venv")
    args = parser.parse_args()
    verified = check()
    if args.venv is not None:
        isolated(verified, args.venv)
