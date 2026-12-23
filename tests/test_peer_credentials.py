"""SO_PEERCRED and SCM_CREDENTIALS should agree with the calling process."""
import ctypes
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys


def check_credentials(pid_mode, uid, gid):
    if pid_mode:
        assert os.getpid() == 1
    assert (os.getuid(), os.getgid()) == (uid, gid)
    expected = struct.pack("iII", os.getpid(), uid, gid)
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with sender, receiver:
        # Include partial fields and lengths beyond the size of struct ucred.
        # Only complete fields can be translated when the kernel truncates.
        libc = ctypes.CDLL(None, use_errno=True)
        for length in range(len(expected) + 3):
            size = ctypes.c_uint(length)
            buf = (ctypes.c_ubyte * 24)(*([0xA5] * 24))
            rc = libc.getsockopt(receiver.fileno(), socket.SOL_SOCKET,
                                 socket.SO_PEERCRED, buf, ctypes.byref(size))
            assert rc == 0, ctypes.get_errno()
            assert size.value == min(length, len(expected))
            complete = size.value // 4 * 4
            assert bytes(buf[:complete]) == expected[:complete], length
            assert bytes(buf[size.value:]) == b"\xa5" * (len(buf) - size.value), length

        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        receiver.settimeout(2)
        for length in (4, 8, len(expected)):
            sender.send(b"x")
            _, control, _, _ = receiver.recvmsg(1, socket.CMSG_LEN(length))
            assert control == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                                expected[:length])], control


if __name__ == "__main__":
    if sys.argv[1] == "--inside":
        check_credentials(sys.argv[2] == "pid", int(sys.argv[3]), int(sys.argv[4]))
    else:
        klee = Path(sys.argv[1]).resolve()
        for pid_mode, user_mode in ((True, False), (False, True), (True, True)):
            flags = ["--unshare-pid"] if pid_mode else []
            uid, gid = os.getuid(), os.getgid()
            if user_mode:
                uid, gid = 2734, 2735
                flags += ["--unshare-user", "--uid", str(uid), "--gid", str(gid)]
            subprocess.run([klee, "--bind", "/", "/", *flags, "--", sys.executable,
                            Path(__file__).resolve(), "--inside",
                            "pid" if pid_mode else "host", str(uid), str(gid)],
                           check=True, timeout=12)
