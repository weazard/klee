"""Guest mount visibility for pressure-vessel, Steam and Zypak launches."""
import errno
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


SCRIPT = Path(__file__).resolve()


def run(*args, prefix=(), env=None):
    result = subprocess.run([*prefix, KLEE, "--bind", "/", "/", *args],
                            text=True, capture_output=True, timeout=15, env=env)
    assert result.returncode == 0, (result.args, result.returncode, result.stderr)
    return result.stdout.strip()


def runtime_mounts(tmp):
    # Where available, provide writable /run that persists across
    # launches, even when the test user cannot normally create /run/host.
    backing = tmp / "run"
    backing.mkdir()
    prefix = []
    if shutil.which("unshare") and shutil.which("mount"):
        probe = ["unshare", "--map-root-user", "--mount", "sh", "-ec",
                 'mount --bind "$1" /run; shift; exec "$@"', "sh", backing]
        if subprocess.run([*probe, "true"], capture_output=True, timeout=5).returncode == 0:
            prefix = probe

    guest = Path("/run/host") / tmp.name
    script = tmp / "script"
    script.write_text(f"#!{guest}/shell\ncat '{tmp}/version'\n")
    script.chmod(0o700)
    (tmp / "version").symlink_to(guest / "version")
    for name in ("first", "second"):
        runtime = tmp / name
        runtime.mkdir()
        (runtime / "shell").symlink_to("/bin/sh")
        (runtime / "version").write_text(name)
        assert run("--ro-bind", runtime, guest, "--", script, prefix=prefix) == name

    # A stale mirror of the first root would divert the path walk before
    # it reaches a later, more specific bind.
    (tmp / "first/sub").mkdir()
    (tmp / "first/sub/version").write_text("stale")
    assert run("--ro-bind", tmp / "second", guest / "sub",
               "--", "cat", guest / "sub/version", prefix=prefix) == "second"
    host = backing / "host" / tmp.name if prefix else guest
    assert not os.path.lexists(host), host


def pressure_vessel_links(tmp):
    # Steam Runtime 4 supplies the destination relative to the new root.
    bwrap = tmp / "bwrap"
    bwrap.symlink_to(KLEE)
    cache = "etc/ld-x86_64-pc-linux-gnu.cache"
    flags = ("--tmpfs", "/etc", "--symlink", "ld.so.cache", cache)
    assert run(*flags, "--", "readlink", "/" + cache) == "ld.so.cache"
    (tmp / "cache").write_text("runtime")
    assert run("--", bwrap, *flags, "--ro-bind", tmp / "cache", "/etc/ld.so.cache",
               "--", "cat", "/" + cache) == "runtime"


def steam_shm():
    if not Path("/dev/shm").is_dir():
        return
    env = os.environ.copy()
    for key in ("SteamAppId", "STEAM_RUNTIME", "STEAM_COMPAT_DATA_PATH", "PRESSURE_VESSEL_RUNTIME"):
        env.pop(key, None)

    def shared(*mounts):
        identity = run("--dev", "/dev", *mounts, "--", "stat", "-Lc", "%d:%i", "/dev/shm", env=env)
        host = os.stat("/dev/shm")
        return identity == f"{host.st_dev}:{host.st_ino}"

    assert not shared()
    env["SteamAppId"] = "test"
    assert shared()
    assert not shared("--tmpfs", "/dev/shm")
    assert not shared("--remount-ro", "/dev")


def zypak_child(path):
    for file, content in ((path / "file", "guest"), (path / "submount", "mounted")):
        assert file.read_text() == content
        try:
            file.write_text("unexpected")
        except OSError as error:
            assert error.errno == errno.EROFS, error
        else:
            raise AssertionError(f"{file} was writable")


def zypak_parent(path):
    spawn = "/usr/bin/flatpak-spawn"
    readonly = f"--sandbox-expose-path-ro={path}"
    subprocess.run([spawn, readonly, sys.executable, SCRIPT, "child", path], check=True)

    # A sibling retains write access to the guest file.
    subprocess.run([spawn, f"--sandbox-expose-path={path}", "/bin/sh", "-ec",
                    'printf sibling > "$1/file"', "sh", path], check=True)
    assert (path / "file").read_text() == "sibling"

    # A failed exec must also restore the current process's own view.
    try:
        os.execv(spawn, [spawn, readonly, str(path / "missing")])
    except FileNotFoundError:
        pass
    (path / "file").write_text("parent")
    assert (path / "file").read_text() == "parent"


def zypak_mounts(tmp):
    # The same path exists on the host and in the caller's overlay.
    view = tmp / "view"
    lower = tmp / "lower"
    for path, text in ((view, "host"), (lower, "guest")):
        (path / "data").mkdir(parents=True)
        (path / "data/file").write_text(text)

    (tmp / "submount").write_text("mounted")
    run("--overlay-src", lower, "--tmp-overlay", view,
        "--bind", tmp / "submount", view / "data/submount",
        "--", sys.executable, SCRIPT, "parent", view / "data",
        env=dict(os.environ, ZYPAK_BIN="/nonexistent"))
    assert (view / "data/file").read_text() == "host"
    assert (lower / "data/file").read_text() == "guest"


if sys.argv[1] == "parent":
    zypak_parent(Path(sys.argv[2]))
elif sys.argv[1] == "child":
    zypak_child(Path(sys.argv[2]))
else:
    KLEE = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="klee-mounts.") as root:
        runtime_mounts(Path(root))
        pressure_vessel_links(Path(root))
        steam_shm()
        zypak_mounts(Path(root))
