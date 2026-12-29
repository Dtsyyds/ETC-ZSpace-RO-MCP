"""Interactive local authorization. No credential recovery from an existing supervisor."""

import fcntl
import getpass
import hashlib
import os
import re
import socket
import struct
import subprocess as sp
import sys
import tempfile
import warnings
from pathlib import Path

from core import BASE, CLIENT, H, digest, policy, private, require


def peer(s, pid=None):
    n, u, _ = struct.unpack(
        "3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    require(u == os.getuid() and n > 0 and (pid is None or n == pid), "peer_mismatch")
    return n


def verify_id(tid):
    expected = H / "ETC-ZSpace-deploy-20261222/tunnel-id.sha256"
    require(
        re.fullmatch(r"tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}", tid)
        and hashlib.sha256(tid.encode()).hexdigest()
        == private(expected).read_text().strip(),
        "identity_mismatch",
    )


def tty():
    require(sys.stdin.isatty() and sys.stdout.isatty(), "trusted_tty_required")
    warnings.simplefilter("error", getpass.GetPassWarning)
    tid = getpass.getpass("原私有隧道 ID（隐藏输入）> ").strip()
    verify_id(tid)
    key = getpass.getpass("原受限运行密钥（仅限本机，隐藏输入）> ").strip()
    validate(key)
    return (tid + "\n" + key).encode("ascii")


def validate(k):
    require(
        k.isascii()
        and k.isprintable()
        and 24 <= len(k) <= 4096
        and " " not in k
        and k.startswith("sk-")
        and not k.startswith("sk-admin-"),
        "invalid_authorization",
    )


def sealed(data):
    fd = os.memfd_create("etc-session", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.fchmod(fd, 0o400)
        require(os.write(fd, data) == len(data), "short_write")
        os.lseek(fd, 0, 0)
        fcntl.fcntl(
            fd,
            fcntl.F_ADD_SEALS,
            fcntl.F_SEAL_WRITE
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_SEAL,
        )
        return fd
    except BaseException:
        os.close(fd)
        raise


class Grant:
    def __init__(self, packet):
        require(policy()["production_enabled"] is True, "production_locked")
        tid, key = packet.decode("ascii").split("\n")
        verify_id(tid)
        validate(key)
        self.tid = tid
        self.fd = sealed(key.encode())
        self.tmp = tempfile.TemporaryDirectory(
            dir=os.environ["XDG_RUNTIME_DIR"], prefix="etc-next-"
        )
        self.profiles = {}

    def close(self):
        os.close(self.fd)
        self.tmp.cleanup()

    def prepare(self, c):
        require(
            not c["lab"]
            and policy()["production_enabled"] is True
            and digest(private(CLIENT)) == policy()["client_sha256"],
            "client_policy",
        )
        v = c["version"]
        p = Path(self.tmp.name) / v
        p.mkdir(mode=0o700, exist_ok=True)
        env = dict(
            BASE,
            HOME=str(p),
            TMPDIR=str(p),
            XDG_CONFIG_HOME=str(p / "config"),
            XDG_CACHE_HOME=str(p / "cache"),
            XDG_DATA_HOME=str(p / "data"),
            XDG_STATE_HOME=str(p / "state"),
        )
        opts = dict(
            cwd=p,
            env=env,
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
            close_fds=True,
        )

        def checked(args):
            require(
                sp.run([CLIENT, *args], timeout=40, **opts).returncode == 0,
                "client_validation",
            )

        if v not in self.profiles:
            checked(
                [
                    "init",
                    "--sample",
                    "sample_mcp_stdio_local",
                    "--profile",
                    "etc-ro",
                    "--tunnel-id",
                    self.tid,
                    "--control-plane-api-key-ref",
                    f"file:/proc/{os.getpid()}/fd/{self.fd}",
                    "--mcp-command",
                    "/usr/bin/env -i LANG=C.UTF-8 PATH=/usr/bin:/bin "
                    + " ".join(c["cmd"]),
                ]
            )
            self.profiles[v] = True
        ref = [
            "--profile",
            "etc-ro",
            "--control-plane.api-key",
            f"file:/proc/{os.getpid()}/fd/{self.fd}",
            "--mcp.stdio-failure-policy",
            "exit",
        ]
        checked(["doctor", *ref, "--health.listen-addr", "127.0.0.1:0"])
        return [CLIENT, "run", *ref, "--health.listen-addr", "127.0.0.1:8080"], opts
