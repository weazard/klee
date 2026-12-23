"""Check that aliases, descriptors and name operations respect the guest mount."""
import ctypes
import errno
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile


def expect(err, operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except OSError as exc:
        assert exc.errno == err, (operation, args, exc)
    else:
        raise AssertionError(f"{operation} unexpectedly succeeded on {args}")


def receive(fd):
    sender, receiver = socket.socketpair()
    with sender, receiver:
        socket.send_fds(sender, [b"x"], [fd])
        return socket.recv_fds(receiver, 1, 1)[1][0]


def check_fd(fd):
    expect(errno.EROFS, os.fchmod, fd, 0o700)
    expect(errno.EROFS, os.fchown, fd, -1, -1)
    expect(errno.EROFS, os.setxattr, fd, "user.klee", b"changed")
    expect(errno.EROFS, os.removexattr, fd, "user.klee")
    expect(errno.EROFS, os.utime, fd, ns=(1, 1))
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.fchownat(fd, b"", -1, -1, 0x1000) == -1  # AT_EMPTY_PATH
    assert ctypes.get_errno() == errno.EROFS


def check_views(source, destination, overlay):
    os.chdir(source)
    expect(errno.EEXIST, os.mkdir, source / "existing")
    expect(errno.EEXIST, os.symlink, "unused", "original")
    expect(errno.EEXIST, os.link, "original", "original")
    expect(errno.EEXIST, os.mkfifo, "original")
    expect(errno.EROFS, os.mkdir, source / "missing")
    directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
    received_dir = receive(directory)
    fd = os.open("original", os.O_RDONLY)
    procfd = f"/proc/self/fd/{fd}"
    for name in ("original", "/proc/self/cwd/original",
                 f"/proc/self/fd/{directory}/original",
                 f"/proc/thread-self/fd/{received_dir}/original",
                 f"/dev/fd/{directory}/original", procfd, f"/dev/fd/{fd}",
                 f"//proc/self/fd/{fd}"):
        assert Path(name).read_text() == "input"
        expect(errno.EROFS, os.open, name, os.O_WRONLY)
        expect(errno.EROFS, os.open, name, os.O_WRONLY | os.O_TRUNC)
        expect(errno.EROFS, os.chmod, name, 0o700)
    expect(errno.EROFS, os.open, "original", os.O_WRONLY, dir_fd=received_dir)
    for descriptor in (fd, os.dup(fd), receive(fd), os.open(procfd, os.O_RDONLY)):
        check_fd(descriptor)

    # The host directories are on one filesystem. As separate guest mounts
    # they must still require a copy instead of sharing an inode.
    target = destination / "output"
    expect(errno.EXDEV, os.link, "original", target)
    expect(errno.EXDEV, os.rename, "original", target)
    libc = ctypes.CDLL(None, use_errno=True)
    for dirfd, oldpath, flags in ((fd, b"", 0x1000), (-100, os.fsencode(procfd), 0x400)):
        assert libc.linkat(dirfd, oldpath, -100, os.fsencode(target), flags) == -1
        assert ctypes.get_errno() == errno.EXDEV
    shutil.copyfile("original", target)
    target.write_text("independent")
    assert Path("original").read_text() == "input"
    alias = destination / "alias"
    os.link(target, alias)
    assert os.path.samefile(target, alias)

    # Do not perform destructive operations on a prefix after stripping "/.".
    expect(errno.ENOTDIR, os.unlink, str(target) + "/.")
    expect(errno.ENOTDIR, os.open, str(target) + "/.", os.O_TRUNC | os.O_WRONLY)
    expect(errno.ENOTDIR, os.open, str(target) + "/./", os.O_RDONLY)
    assert target.read_text() == "independent"
    subdir = destination / "subdir"
    subdir.mkdir()
    expect(errno.EINVAL, os.rmdir, str(subdir) + "/.")
    expect(errno.EBUSY, os.rename, str(subdir) + "/.", alias)
    assert subdir.is_dir()

    # A procfd still designates the opened directory after a rename.
    opened = os.open(subdir, os.O_RDONLY | os.O_DIRECTORY)
    moved = destination / "moved"
    os.rename(subdir, moved)
    subdir.mkdir()
    Path(f"/proc/self/fd/{opened}/created").touch()
    assert (moved / "created").exists()
    assert not (subdir / "created").exists()
    os.close(os.open("relative", os.O_CREAT | os.O_WRONLY, dir_fd=opened))
    assert (moved / "relative").exists()
    assert not (subdir / "relative").exists()
    os.fchdir(opened)
    assert Path.cwd() == moved

    lower = os.open(overlay / "original", os.O_RDONLY)
    check_fd(receive(lower))
    os.chmod(overlay / "original", 0o640)  # path-based copy-up
    check_fd(lower)  # old fd still refers to the lower inode
    check_fd(receive(lower))
    upper = os.open(overlay / "original", os.O_RDONLY)
    os.fchmod(upper, 0o600)
    reopened = os.open(f"/proc/self/fd/{upper}", os.O_RDONLY)
    os.fchmod(reopened, 0o660)
    assert stat.S_IMODE(os.stat(overlay / "original").st_mode) == 0o660


def run(klee):
    with tempfile.TemporaryDirectory(prefix="klee-files-") as working:
        base = Path(working)
        originals, copies, lower = base / "inputs", base / "copies", base / "lower"
        for directory in (originals, copies, lower):
            directory.mkdir()
        (originals / "existing").mkdir()
        for directory in (originals, lower):
            original = directory / "original"
            original.write_text("input")
            original.chmod(0o644)
        source, destination, overlay = base / "ro", base / "rw", base / "view"
        subprocess.run([
            klee, "--bind", "/", "/", "--ro-bind", originals, source,
            "--bind", copies, destination, "--overlay-src", lower,
            "--tmp-overlay", overlay, "--", sys.executable, Path(__file__).resolve(),
            "child", source, destination, overlay,
        ], check=True, timeout=15)
        for directory in (originals, lower):
            original = directory / "original"
            assert original.read_text() == "input"
            assert stat.S_IMODE(original.stat().st_mode) == 0o644
        assert (copies / "output").read_text() == "independent"


if __name__ == "__main__":
    if sys.argv[1] == "child":
        check_views(*map(Path, sys.argv[2:]))
    else:
        run(sys.argv[1])
