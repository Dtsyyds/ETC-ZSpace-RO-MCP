"""Fixed histogram kernel. Only bounded uint32 cell IDs can enter this process."""

import ctypes as C
import errno, json, resource, struct, sys, time

PTX = b"""
.version 6.4
.target sm_75
.address_size 64
.visible .entry accumulate(.param .u64 a, .param .u64 b, .param .u32 n, .param .u32 limit)
{
.reg .pred p;
.reg .b32 r<8>;
.reg .b64 d<8>;
ld.param.u64 d0,[a];
ld.param.u64 d1,[b];
ld.param.u32 r0,[n];
ld.param.u32 r1,[limit];
mov.u32 r2,%ctaid.x;
mov.u32 r3,%ntid.x;
mov.u32 r4,%tid.x;
mad.lo.u32 r5,r2,r3,r4;
setp.ge.u32 p,r5,r0;
@p bra end;
mul.wide.u32 d2,r5,2;
add.u64 d3,d0,d2;
ld.global.u16 r6,[d3];
setp.ge.u32 p,r6,r1;
@p bra end;
mul.wide.u32 d4,r6,4;
add.u64 d5,d1,d4;
atom.global.add.u32 r7,[d5],1;
end:
ret;
}
"""


def restrict():
    for k, limit in [("CPU", 12), ("FSIZE", 0), ("CORE", 0), ("NOFILE", 128)]:
        resource.setrlimit(getattr(resource, "RLIMIT_" + k), (limit, limit))
    sec = C.CDLL("libseccomp.so.2")
    sec.seccomp_init.restype = C.c_void_p
    ctx = C.c_void_p(sec.seccomp_init(0x7FFF0000))
    if not ctx:
        raise ValueError
    for word in "execve execveat fork vfork unshare setns ptrace mount umount2 bpf io_uring_setup".split():
        nr = sec.seccomp_syscall_resolve_name(word.encode())
        if nr < 0 or sec.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, nr, 0):
            raise ValueError

    # Driver IPC is AF_UNIX only in a fresh network namespace without host sockets.
    class Arg(C.Structure):
        _fields_ = [
            ("arg", C.c_uint),
            ("op", C.c_uint),
            ("a", C.c_uint64),
            ("b", C.c_uint64),
        ]

    for word in (b"socket", b"socketpair"):
        nr = sec.seccomp_syscall_resolve_name(word)
        if nr < 0 or sec.seccomp_rule_add_array(
            ctx, 0x50000 | errno.EPERM, nr, 1, C.byref(Arg(0, 1, 1, 0))
        ):
            raise ValueError
    if sec.seccomp_load(ctx):
        raise ValueError
    sec.seccomp_release(ctx)


def initialize():
    c = C.CDLL("libcuda.so.1")

    def run(name, *a):
        err = getattr(c, name)(*a)
        if err:
            raise RuntimeError(name, err)

    run("cuInit", 0)
    count = C.c_int()
    run("cuDeviceGetCount", C.byref(count))
    if count.value != 1:
        raise ValueError
    addr = C.create_string_buffer(64)
    run("cuDeviceGetPCIBusId", addr, 64, 0)
    p = C.c_void_p
    ctx, mod, fn = p(), p(), p()
    run("cuDevicePrimaryCtxRetain", C.byref(ctx), 0)
    run("cuCtxSetCurrent", ctx)
    run("cuModuleLoadData", C.byref(mod), PTX)
    run("cuModuleGetFunction", C.byref(fn), mod, b"accumulate")
    return run, fn, addr


def compute(ctx, raw, limit):
    p = C.c_void_p
    run, fn, addr = ctx
    inp, out = C.c_uint64(), C.c_uint64()
    n = C.c_uint32(len(raw) // 2)
    size = C.c_uint32(limit)
    run("cuMemAlloc_v2", C.byref(inp), C.c_size_t(len(raw)))
    run("cuMemAlloc_v2", C.byref(out), C.c_size_t(limit * 4))
    run("cuMemsetD32_v2", out, 0, C.c_size_t(limit))
    run("cuMemcpyHtoD_v2", inp, raw, C.c_size_t(len(raw)))
    args = (p * 4)(*[C.addressof(x) for x in (inp, out, n, size)])
    dest = (C.c_uint32 * limit)()
    t = time.perf_counter_ns()
    run(
        "cuLaunchKernel", fn, (n.value + 255) // 256, 1, 1, 256, 1, 1, 0, p(), args, p()
    )
    run("cuCtxSynchronize")
    ms = (time.perf_counter_ns() - t) / 1e6
    run("cuMemcpyDtoH_v2", dest, out, C.c_size_t(4 * limit))
    run("cuMemFree_v2", inp)
    run("cuMemFree_v2", out)
    if sum(dest) != n.value:
        raise ValueError
    return dict(counts=list(dest), kernel_ms=ms, bus=addr.value.decode())


if __name__ == "__main__":
    restrict()
    import select

    ctx = None
    for turn in range(32):
        if not select.select([sys.stdin], [], [], 35)[0]:
            break
        head = sys.stdin.buffer.read(8)
        if not head:
            break
        limit, n = struct.unpack("<II", head)
        if limit not in (256, 1024, 4096, 16384, 65536) or not 1 <= n <= 3000000:
            raise ValueError
        raw = sys.stdin.buffer.read(n * 2)
        if len(raw) != n * 2:
            raise ValueError
        t = time.perf_counter()
        if ctx is None:
            ctx = initialize()
        init_ms = (time.perf_counter() - t) * 1000
        print(
            json.dumps(
                dict(**compute(ctx, raw, limit), turn=turn + 1, init_ms=init_ms)
            ),
            flush=True,
        )
