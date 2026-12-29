"""Restrict filesystem mutations to the two private queues. Inherited by children."""

import os, ctypes as c
from pathlib import Path


def install():
    libc = c.CDLL(None, use_errno=True)

    def ok(x):
        if x < 0:
            raise RuntimeError("write_guard_unavailable")
        return x

    abi = ok(libc.syscall(444, None, 0, 1))
    assert abi >= 3
    rights = (1 << 1) | sum(1 << n for n in range(4, 15))
    if abi >= 5:
        rights |= 1 << 15
    fd = ok(libc.syscall(444, c.byref(c.c_uint64(rights)), 8, 0))

    class Rule(c.Structure):
        _pack_ = 1
        _fields_ = [("rights", c.c_uint64), ("fd", c.c_int32)]

    try:
        dev = os.open("/dev/null", os.O_PATH)
        ok(libc.syscall(445, fd, 1, c.byref(Rule(2, dev)), 0))
        os.close(dev)
        for name in ("compute", "shared"):
            p = Path(__file__).resolve().parent / name
            item = os.open(p, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY)
            try:
                ok(
                    libc.syscall(
                        445, fd, 1, c.byref(Rule(2 | 32 | 256 | 16384, item)), 0
                    )
                )
            finally:
                os.close(item)
        ok(libc.prctl(38, 1, 0, 0, 0))
        ok(libc.syscall(446, fd, 0))
    finally:
        os.close(fd)
    sec = c.CDLL("libseccomp.so.2")
    sec.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(sec.seccomp_init(0x7FFF0000))
    if not ctx:
        raise RuntimeError("seccomp")
    for word in "execve execveat fork vfork mount unshare setns ptrace socket socketpair bind connect listen accept accept4 bpf io_uring_setup chmod fchmod fchmodat fchmodat2 chown fchown fchownat lchown utimensat utimes utime setxattr fsetxattr removexattr fremovexattr process_vm_readv process_vm_writev pidfd_getfd".split():
        nr = sec.seccomp_syscall_resolve_name(word.encode())
        if nr < 0 and word == "fchmodat2":
            nr = 452
        ok(nr)
        ok(sec.seccomp_rule_add(ctx, 0x50001, nr, 0))
    ok(sec.seccomp_load(ctx))
    sec.seccomp_release(ctx)
