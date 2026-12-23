"""Start the Linux timing harness with a network filter inherited by every child."""
import ctypes
import errno
import os
import socket
import sys
from pathlib import Path


def restrict():
    lib = ctypes.CDLL("libseccomp.so.2")
    ptr, integer, action = ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32
    lib.seccomp_init.argtypes = [action]
    lib.seccomp_init.restype = ptr
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ptr, action, integer, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ptr]
    lib.seccomp_release.argtypes = [ptr]
    lib.seccomp_release.restype = None
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("no filter context")
    try:
        # Keep anonymous pipes and local socketpair IPC for subprocesses.
        for name in (b"socket", b"connect", b"bind", b"listen", b"accept", b"accept4",
                     b"io_uring_setup", b"io_uring_enter", b"io_uring_register"):
            number = lib.seccomp_syscall_resolve_name(name)
            if number < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, number, 0):
                raise RuntimeError("filter rule failed")
        if lib.seccomp_load(ctx):
            raise RuntimeError("filter installation failed")
    finally:
        lib.seccomp_release(ctx)
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        try:
            with socket.socket(family):
                raise RuntimeError("socket filter missing")
        except OSError as exc:
            if exc.errno != errno.EPERM:
                raise
    print("Timing process socket creation denied for IPv4, IPv6 and Unix", flush=True)


if __name__ == "__main__":
    script, *args = sys.argv[1:]
    if script not in ("ci/compare.py", "tests/paired.py"):
        raise SystemExit("unknown measurement")
    restrict()
    # Discard proxies, agent sockets, workflow tokens and Java/Python option overrides.
    env = {k: os.environ[k] for k in ("PATH", "PYTHONPATH", "JAVA_HOME", "TMPDIR") if k in os.environ}
    env.update(HOME=str(Path("target").resolve()), TZ="UTC", LANG="C.UTF-8", PYTHONNOUSERSITE="1")
    os.execve(sys.executable, [sys.executable, "-B", script, *args], env)
