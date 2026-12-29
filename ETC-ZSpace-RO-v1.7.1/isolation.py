"""Linux x86-64. Fail closed if a query cannot enter the read-only view."""

import ctypes as c, os, errno
from pathlib import Path

root = Path(__file__).resolve().parent


# Landlock path rules bind to inodes. Keep precisely these two procfs
# dentries referenced for the query lifetime, even during dcache reclaim.
# No read, write or directory enumeration capability is added by O_PATH.
_PROC_PINS = {}


def verify_pins():
    if len(_PROC_PINS) != 2 or any(
        not os.path.samestat(os.fstat(fd), os.stat(path))
        for path, fd in _PROC_PINS.items()
    ):
        raise RuntimeError("proc_identity_changed")


def harden():
    if os.uname().machine != "x86_64":
        raise RuntimeError("unsupported_abi")
    libc = c.CDLL(None, use_errno=True)
    sec = c.CDLL("libseccomp.so.2")

    def require(x):
        if x < 0:
            raise RuntimeError("isolation_unavailable")
        return x

    abi = require(libc.syscall(444, None, 0, 1))
    if abi < 3:
        raise RuntimeError("landlock_abi")
    rights = (1 << 15) - 1
    if abi >= 5:
        rights |= 1 << 15
    rules = c.c_uint64(rights)
    fd = require(libc.syscall(444, c.byref(rules), 8, 0))

    class PathRule(c.Structure):
        _pack_ = 1
        _fields_ = [("allowed", c.c_uint64), ("fd", c.c_int32)]

    def allow(path):
        desc = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            obj = PathRule(12 if os.path.isdir(path) else 4, desc)
            require(libc.syscall(445, fd, 1, c.byref(obj), 0))
            if path in ("/proc/self/fdinfo", "/proc/self/mountinfo"):
                _PROC_PINS[path] = desc
                desc = None
        finally:
            if desc is not None:
                os.close(desc)

    try:
        for p in [
            "/proc/self/fdinfo",
            "/proc/self/mountinfo",
            "/usr/lib",
            "/mnt/zspace/public",
            root / ".venv",
            root / "shared",
            root / "state",
            root / "sensors",
            root / "index",
            root / "checkpoints",
        ]:
            allow(p)
        for p in root.glob("*.py"):
            if not p.is_symlink():
                allow(p)
        require(libc.prctl(38, 1, 0, 0, 0))
        require(libc.syscall(446, fd, 0))
    finally:
        os.close(fd)
    sec.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(sec.seccomp_init(0x7FFF0000))
    if not ctx:
        raise RuntimeError("seccomp_init")
    for word in "socket socketpair connect bind listen accept accept4 execve execveat fork vfork clone clone3 unshare setns ptrace mount umount2 bpf io_uring_setup chmod fchmod fchmodat fchmodat2 chown fchown fchownat lchown utimensat utimes utime futimesat setxattr fsetxattr lsetxattr removexattr fremovexattr lremovexattr process_vm_readv process_vm_writev pidfd_getfd kill tkill tgkill".split():
        n = sec.seccomp_syscall_resolve_name(word.encode())
        if n < 0 and word == "fchmodat2":
            n = 452
        require(n)
        require(sec.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, n, 0))
    require(sec.seccomp_load(ctx))
    sec.seccomp_release(ctx)
    verify_pins()
    return abi


def install_catalog_check():
    """Use one protected kernel walk for metadata. Actual reads keep all FD checks."""
    import stat
    import team_catalog as tc

    libc = c.CDLL(None, use_errno=True)
    original = tc.check_row

    def check_row(root, row):
        path = row["path"]
        if not path:
            return original(root, row)
        for part in path.split("/"):
            tc.component(part)
        isdir = row["kind"] == "dir"
        # RESOLVE_NO_XDEV | NO_MAGICLINKS | NO_SYMLINKS | BENEATH
        how = (c.c_uint64 * 3)(tc.DIR_FLAGS if isdir else tc.FILE_FLAGS, 0, 0x0F)
        fd = libc.syscall(437, root, os.fsencode(path), c.byref(how), c.sizeof(how))
        if fd < 0:
            code = c.get_errno()
            if code in (errno.ENOSYS, errno.EINVAL, errno.EAGAIN, errno.ENAMETOOLONG):
                return original(root, row)
            if code in (errno.EXDEV, errno.ELOOP):
                raise tc.Problem("foreign_mount_or_link")
            raise OSError(code, "catalog_entry")
        try:
            st = os.fstat(fd)
            if not (stat.S_ISDIR(st.st_mode) if isdir else stat.S_ISREG(st.st_mode)):
                raise tc.Problem("wrong_type")
            if tc.mount_id(fd) != tc.mount_id(root):
                raise tc.Problem("foreign_mount")
            if tc.revision(st) != row["revision"]:
                raise tc.Problem("catalog_stale")
        finally:
            os.close(fd)

    tc.check_row = check_row
