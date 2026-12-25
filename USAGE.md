# Klee Usage Guide

Klee translates bubblewrap (bwrap) commands for trusted workflows. It
lets launchers such as Steam, Flatpak and pressure-vessel run in Linux
containers without `CAP_SYS_ADMIN` or unprivileged user namespaces.

**Klee provides no security boundary.** Run only software you trust with
the host account's files and privileges. Klee uses ptrace to translate
system calls and a seccomp BPF pre-filter to reduce the number of stops.
Some launcher options are accepted solely for compatibility.

## Building

### Requirements

- Linux 5.0+ on x86-64
- GCC or Clang with C11 support
- GNU Make

### Optional Dependencies

- **libfuse3** -- enables FUSE-based `/proc` overlay for full mountinfo
  synthesis. Detected automatically via `pkg-config`.
- **slirp4netns** adds connectivity for `--unshare-net`. Klee does
  not create an isolated network namespace.

### Build Commands

```sh
make            # Build the klee binary
make test       # Build and run unit tests
make install    # Install to /usr/local/bin (override with PREFIX=)
make clean      # Remove build artifacts
```

Override the compiler or install prefix:

```sh
make CC=clang
make install PREFIX=/usr DESTDIR=/tmp/staging
```

### Feature Detection

The build system automatically detects available features:

| Feature              | Macro                  | Effect                                     |
|----------------------|------------------------|--------------------------------------------|
| process_vm_readv     | `HAVE_PROCESS_VM`      | Fast tracee memory access                  |
| libfuse3             | `HAVE_FUSE3`           | FUSE /proc overlay                         |

## Quick Start

Pass bwrap command-line arguments directly to Klee.

```sh
# Basic sandbox with root bind mount
klee --bind / / -- /usr/bin/id

# Read-only root with writable /tmp
klee --ro-bind / / --tmpfs /tmp -- /bin/sh

# Simulate the namespaces used by pressure-vessel
klee --unshare-all --share-net \
     --ro-bind / / --tmpfs /tmp --proc /proc --dev /dev \
     --uid 0 --gid 0 --hostname sandbox \
     -- /usr/bin/id
```

## Command-Line Reference

```
klee [OPTIONS...] [--] COMMAND [ARGS...]
```

The `--` separator between options and the command is optional. Options
and mount operations are processed from left to right.

### Mount Options

| Option                    | Arguments | Description                                           |
|---------------------------|-----------|-------------------------------------------------------|
| `--bind SRC DEST`         | 2         | Bind mount SRC to DEST (read-write)                   |
| `--bind-try SRC DEST`     | 2         | Bind mount, ignore if SRC doesn't exist               |
| `--ro-bind SRC DEST`      | 2         | Read-only bind mount                                  |
| `--ro-bind-try SRC DEST`  | 2         | Read-only bind mount, ignore if SRC doesn't exist     |
| `--dev-bind SRC DEST`     | 2         | Bind mount with device access                         |
| `--dev-bind-try SRC DEST` | 2         | Device bind mount, ignore if SRC doesn't exist        |
| `--tmpfs DEST`            | 1         | Create a private temporary directory at DEST          |
| `--proc DEST`             | 1         | Mount procfs at DEST                                  |
| `--dev DEST`              | 1         | Mount devfs at DEST                                   |
| `--dir DEST`              | 1         | Create missing directories and keep existing contents |
| `--symlink SRC DEST`      | 2         | Create a symlink to SRC. Relative DEST starts at the guest root. |
| `--file FD DEST`          | 2         | Copy contents of file descriptor FD to DEST           |
| `--bind-data FD DEST`     | 2         | Copy FD data to DEST and bind mount it                |
| `--ro-bind-data FD DEST`  | 2         | Copy FD data to DEST and read-only bind mount it      |
| `--bind-fd FD DEST`       | 2         | Bind mount from file descriptor FD to DEST            |
| `--ro-bind-fd FD DEST`    | 2         | Read-only bind mount from file descriptor FD          |
| `--mqueue DEST`           | 1         | Provide a temporary directory at DEST                 |
| `--ro-overlay DEST`       | 1         | Mount read-only overlay at DEST                       |
| `--remount-ro DEST`       | 1         | Remount an existing mount at DEST as read-only        |
| `--chmod OCTAL DEST`      | 2         | Set permissions on an existing mount                  |
| `--overlay-src PATH`      | 1         | Add an overlay source layer (stacks)                  |
| `--overlay RW WORK DEST`  | 3         | Mount a writable overlay with a persistent upper      |
| `--tmp-overlay DEST`      | 1         | Mount a writable overlay with a temporary upper       |

Klee keeps deletion records and interrupted name operations in the reserved
`RW/.klee-overlay` directory. Keep that directory with the upper when backing
up or reopening an overlay. Klee accepts `WORK` for Bubblewrap compatibility.
One launcher owns a persistent upper at a time, and nested binds can share
that launcher's overlay. Give each independent launcher a dedicated upper and
leave it under Klee's control while mounted.

The upper filesystem must support directory locking, atomic rename, and file
and directory `fsync`. Klee reports a setup error if it cannot recover the
recorded state. Name changes require matching host filesystem credentials
between Klee and the workload, which Klee checks through `/proc`.
Applications still need to sync their own file writes.

### Mount Modifiers

These affect the next mount operation only:

| Option          | Arguments | Description                                      |
|-----------------|-----------|--------------------------------------------------|
| `--perms OCTAL` | 1         | Set permissions for next --dir/--file/etc.       |
| `--size BYTES`  | 1         | Accepted for compatibility. No quota is enforced |

### Namespace Options

| Option             | Description                                           |
|--------------------|-------------------------------------------------------|
| `--unshare-user`   | Simulate a user namespace                             |
| `--unshare-pid`    | Simulate a PID namespace (processes see virtual PIDs) |
| `--unshare-ipc`    | Simulate an IPC namespace (virtual IPC keys)          |
| `--unshare-uts`    | Simulate a UTS namespace (virtual hostname)           |
| `--unshare-net`    | Request connectivity via slirp4netns                  |
| `--unshare-cgroup` | Accepted without changing cgroups                     |
| `--unshare-all`    | Enable all supported namespace simulations            |
| `--share-net`      | Undo `--unshare-net` (keep host networking)           |

### Identity Options

| Option            | Arguments | Description                                   |
|-------------------|-----------|-----------------------------------------------|
| `--uid UID`       | 1         | Set virtual UID with `--unshare-user`         |
| `--gid GID`       | 1         | Set virtual GID with `--unshare-user`         |
| `--hostname NAME` | 1         | Set virtual hostname (requires --unshare-uts) |

### Process Options

| Option               | Arguments | Description                                      |
|----------------------|-----------|--------------------------------------------------|
| `--chdir DIR`        | 1         | Change working directory inside sandbox          |
| `--setenv VAR VAL`   | 2         | Set environment variable                         |
| `--unsetenv VAR`     | 1         | Unset environment variable                       |
| `--clearenv`         | 0         | Clear all environment variables                  |
| `--new-session`      | 0         | Create a new terminal session (setsid)           |
| `--die-with-parent`  | 0         | Kill sandbox when parent process exits           |
| `--as-pid-1`         | 0         | Accepted. `--unshare-pid` controls virtual PID 1 |
| `--argv0 VALUE`      | 1         | Set argv[0] of the child command                 |
| `--level-prefix`     | 0         | Accepted without changing log output             |
| `--exec-label LABEL` | 1         | Accepted without setting a label                 |
| `--file-label LABEL` | 1         | Accepted without setting a label                 |

### File Descriptor Options

| Option                | Arguments | Description                             |
|-----------------------|-----------|-----------------------------------------|
| `--info-fd FD`        | 1         | Write `{ "child-pid": N }` JSON to FD   |
| `--json-status-fd FD` | 1         | Write JSON status updates to FD         |
| `--sync-fd FD`        | 1         | Close FD when the sandbox exits         |
| `--block-fd FD`       | 1         | Block startup until data or EOF arrives |
| `--seccomp FD`        | 1         | Accepted without installing the filter  |
| `--add-seccomp-fd FD` | 1         | Accepted without installing the filter  |
| `--lock-file PATH`    | 1         | Hold a lock on PATH while running       |
| `--args FD`           | 1         | Read NUL-separated arguments from FD    |

### Capability Options

| Option           | Arguments | Description                            |
|------------------|-----------|----------------------------------------|
| `--cap-add CAP`  | 1         | Accepted without adding capabilities   |
| `--cap-drop CAP` | 1         | Accepted without dropping capabilities |

### Namespace and Compatibility Options

| Option                             | Arguments | Description                                |
|------------------------------------|-----------|--------------------------------------------|
| `--userns FD` / `--userns-fd FD`   | 1         | Accepted without joining a namespace       |
| `--userns2 FD` / `--userns2-fd FD` | 1         | Accepted without switching namespaces      |
| `--pidns FD` / `--pidns-fd FD`     | 1         | Accepted without joining a namespace       |
| `--userns-block-fd FD`             | 1         | Accepted without waiting on the FD         |
| `--disable-userns`                 | 0         | Accepted without disabling user namespaces |
| `--assert-userns-disabled`         | 0         | Accepted without checking the assertion    |
| `--not-a-security-boundary`        | 0         | Continue after a mount population error    |

The top-level launcher closes seccomp and namespace input descriptors
after mount setup. Descriptors shared with a monitoring option follow
that option's lifetime. Klee does not load filters from these inputs.
Filters installed by the application itself still run. A successful
launch with `--assert-userns-disabled` says nothing about whether the
kernel permits new user namespaces.

## Environment Variables

| Variable                | Values                                           | Description                                                                |
|-------------------------|--------------------------------------------------|----------------------------------------------------------------------------|
| `KLEE_LOG`              | `error`, `warn`, `info`, `debug`, `trace`        | Set log verbosity level                                                    |
| `KLEE_FILE_LOG`         | `off`, `error`, `warn`, `info`, `debug`, `trace` | Enable capped per-session file logs                                        |
| `KLEE_LOG_DIR`          | directory                                        | Set the session log directory and enable file logging at `warn` by default |
| `KLEE_EXEC_SHIM`        | `0`                                              | Use `ld.so` instead of staging copies of sandbox binaries                  |
| `KLEE_EXEC_DIR`         | directory                                        | Where staged copies live (default `$TMPDIR`, `/tmp`, `/var/tmp`)           |
| `KLEE_EXEC_COPY_MAX_MB` | number                                           | Binaries larger than this run through `ld.so` (default 512, 0 = none)      |

The default stderr log level is `warn`. Set `KLEE_LOG=debug` for detailed
operation tracing or `KLEE_LOG=trace` for syscall-level output. Setting
`KLEE_FILE_LOG` to a level enables a per-session log capped at approximately
16 MiB. The default file log directory is `/tmp/klee-logs-<uid>`.

```sh
KLEE_LOG=debug klee --bind / / -- /usr/bin/id
```

## How It Works

### Syscall interception

The supervisor attaches with `PTRACE_SEIZE` before the child installs its
BPF pre-filter. The filter requests ptrace stops for translated syscalls.
If the filter is unavailable, the supervisor requests syscall stops
with `PTRACE_SYSCALL`. It sets up descendants from fork and clone events,
uses `PTRACE_LISTEN` for job-control stops, and reports the original
command's exit status. The session ends when the original command's
thread group exits. Remaining background jobs die with Klee, including
when PID emulation is off.

The supervisor reads and writes tracee memory with `process_vm_readv`
and `process_vm_writev`. The fallback uses ptrace for word transfers
and `/proc/<tid>/mem` for writes shorter than a word. Klee reserves
anonymous memory in the tracee with `mmap` for translated arguments.
Each thread gets separate storage, which Klee reuses after that thread
exits. This leaves application stacks and guard pages alone. Klee
restores rewritten argument registers at syscall exit.

### Filesystem Virtualization

Mount operations build a radix tree (compressed trie) mapping guest
paths to host paths. When a syscall references a path:

1. The guest path is read from tracee memory
2. It is canonicalized (resolving `.`, `..`, symlinks, relative paths)
3. The radix tree performs longest-prefix matching to find the mount
4. The guest path prefix is replaced with the host source path
5. The supervisor stages the translated path in tracee memory and points
   the syscall at it.

Read-only mounts are enforced by checking write-mode syscalls against
the mount table and returning `-EROFS`, following the kernel's own rules
for a real `MS_RDONLY` mount: device nodes, fifos and sockets stay
writable (so `--ro-bind / /` still allows writing to `/dev/null`), an
existing file may be reopened with `O_CREAT`, and a missing file gets
`ENOENT` rather than `EROFS`.

### Program Loading

The kernel resolves two things on the host filesystem, bypassing the
mount table: the interpreter of a `#!` script and the `PT_INTERP` of a
dynamic ELF binary (`/lib64/ld-linux-x86-64.so.2`). When the sandbox maps
a different file at that path -- every Conty or Steam-runtime style
rootfs does -- the host's loader would be paired with the sandbox's
libraries.

Klee uses the following loader strategy.

1. The binary is copied once per session into a private directory, with
   its `PT_INTERP` string rewritten to a short symlink
   (`/tmp/kl-XXXXXX/0`) that points at the sandbox's loader. The kernel
   loads that loader itself.
2. The copy is executed through a path whose last component is the name
   the program was called by, so `comm` is right (`sleep`, or the script's
   own name for a script). ELF copies receive the caller's argument
   vector and environment. `AT_EXECFN` reflects the staged path.
3. Guest reads of `/proc/<pid>/exe` report the original executable's
   guest path.

Copies are keyed by device, inode, size and timestamps, live under
`KLEE_EXEC_DIR` (or `$TMPDIR`, `/tmp`, `/var/tmp`; the directory must
allow `exec`) and are removed when klee exits. A session that dies
without cleaning up, for example after SIGKILL, leaves its directories
behind until the next klee start, which reclaims any session directory
whose lock is no longer held.

If a copy cannot be made (`KLEE_EXEC_SHIM=0`, no usable directory, not
enough space, binary above `KLEE_EXEC_COPY_MAX_MB`), klee falls back to
executing the sandbox's `ld.so` with the program as its first argument.
`comm` is still correct in that mode, but `/proc/<pid>/cmdline` shows the
loader and the program receives its resolved path as `argv[0]`.

### 32-bit Programs

A 32-bit program (the Steam client, 32-bit games and Wine) uses the i386
syscall table and registers. klee's seccomp filter traps both ABIs, the
backend decodes each stop in the ABI it was taken in and maps i386
numbers onto the x86_64 handlers, `socketcall(2)` and `ipc(2)` are split
into the calls they carry, and handlers that read or write user structures
(`stat64`, `msghdr`, argv pointers) use the 32-bit layouts.
x32 is not supported.

### Threads

Clones created with `CLONE_FS` and `CLONE_FILES` share the virtual working
directory and fd table with their creator, as in the kernel, so a `chdir()`
in one thread is seen by the others and a directory fd opened by one thread
works in another. `unshare(2)` splits them again.

### Namespace Simulation

- **PID namespace**. The first process sees PID 1 and parent PID 0.
  Other processes keep their host numbers so `fork`, `wait` and thread
  bookkeeping agree. Klee translates PID arguments for common process
  operations and presents virtual IDs in signals, Unix socket peer
  credentials and ordinary reads of `/proc/<pid>/status` and `stat`.
  This simulation is incomplete and cannot provide process isolation.

- **User namespace**: Per-process UID/GID state tracks
  real/effective/saved/fs IDs. `setuid()` family updates internal state
  and voids the real syscall. `stat()` exit rewrites file ownership.

- **UTS namespace**: Virtual hostname stored in sandbox state. `uname()`
  exit overwrites the nodename field.

- **IPC namespace**: Virtual IPC keys are translated to real keys via a
  hash table.

- **Network namespace**: Launches `slirp4netns` for userspace networking
  when `--unshare-net` is specified.

### Steam Compatibility

Klee detects Steam through `SteamAppId`, `STEAM_RUNTIME`,
`STEAM_COMPAT_DATA_PATH` or `PRESSURE_VESSEL_RUNTIME`. It exposes the
following host paths when no mount covers them. There is one exception.
With Steam and an ordinary writable `--dev /dev`, Klee shares host
`/dev/shm` for overlay IPC. A read-only `/dev` or a later explicit
`/dev/shm` mount takes precedence. To request private shared memory use
`--dev /dev --tmpfs /dev/shm`.

- `/dev/shm` (shared memory segments)
- `$XDG_RUNTIME_DIR/steam-overlay-*` (overlay IPC)
- `$XDG_RUNTIME_DIR/steam-ipc` (Steam IPC socket)
- `gameoverlayrenderer.so` paths (`/usr/lib`, `/usr/lib64`, `/usr/lib32`,
  `~/.steam/ubuntu12_32/`, `~/.steam/ubuntu12_64/`)

Runtime links into `/run/host` resolve through the current launch's mount
table. Klee no longer creates shared host symlinks there. It leaves any
pre-existing host files or links in place.

### Zypak Compatibility

When Klee detects Zypak it enables user ID emulation and disables PID
emulation for Chrome compatibility. A `flatpak-spawn` child inherits the
caller's guest paths. `--sandbox-expose-path` keeps that view, and
`--sandbox-expose-path-ro` marks the requested subtree read-only in the
child's mount table. A failed exec restores the caller's view.

## Examples

### Basic Sandbox

```sh
# Run a command with the host filesystem visible
klee --bind / / -- /usr/bin/whoami

# Read-only root with writable home
klee --ro-bind / / --bind /home /home -- /bin/bash
```

### Pressure-Vessel Compatible

This example uses options common in pressure-vessel launches. It writes
the child PID record to `info.json`.

```sh
klee \
    --unshare-all --share-net \
    --uid 0 --gid 0 \
    --hostname steamdeck \
    --ro-bind / / \
    --tmpfs /tmp \
    --proc /proc \
    --dev /dev \
    --bind /home /home \
    --die-with-parent \
    --new-session \
    --info-fd 3 \
    -- /usr/bin/id 3>info.json
```

### Docker Integration

Use Klee as a bwrap replacement inside a Docker container that doesn't
support user namespaces:

```dockerfile
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y libfuse3-3
COPY klee /usr/bin/bwrap
# Steam/pressure-vessel will now use klee instead of bwrap
```

### Read-Only Enforcement

```sh
# This will fail with EROFS
klee --ro-bind / / -- /bin/touch /tmp/test

# Writable /tmp on top of read-only root
klee --ro-bind / / --tmpfs /tmp -- /bin/touch /tmp/test
```

### PID Namespace

```sh
# The shell sees itself as PID 1
klee --bind / / --unshare-pid -- /bin/bash -c 'echo $$'
# Output: 1

# Its children keep their host PID numbers, consistently everywhere
klee --bind / / --unshare-pid -- /bin/sh -c 'sleep 1 & echo $!; wait'
# Output: e.g. 48213 (and kill 48213 from inside works; a host PID is ESRCH)
```

### UID Simulation

```sh
# Appear as root inside the sandbox
klee --bind / / --unshare-user --uid 0 --gid 0 -- /usr/bin/id
# Output: uid=0(root) gid=0(root) groups=0(root)
```

### Environment Control

```sh
klee --bind / / \
    --clearenv \
    --setenv PATH /usr/bin:/bin \
    --setenv HOME /root \
    -- /usr/bin/env
```

## Debugging

Enable verbose logging to diagnose issues:

```sh
# Show mount table and path translations
KLEE_LOG=debug klee --bind / / -- /usr/bin/ls /

# Full syscall-level tracing
KLEE_LOG=trace klee --bind / / -- /usr/bin/id
```

The debug output includes:

- Mount table contents after population
- Path translation decisions (guest path -> host path)
- Syscall enter/exit events with arguments
- PID and UID mapping operations
- Interception backend selection

## Testing

### Unit Tests

```sh
make test
```

The unit suites cover CLI parsing, path and mount resolution, process and
descriptor bookkeeping, virtual IDs, both syscall ABIs and memory transfers.

### Integration Tests

```sh
bash tests/test_integration.sh
bash tests/test_steam.sh
bash tests/test_regression.sh
```

### Comparison Testing

Compare Klee output against real bwrap on a system with namespace
support:

```sh
diff <(bwrap --bind / / -- /usr/bin/id) \
     <(klee --bind / / -- /usr/bin/id)
```

## Limitations

- **Overlay mounts** (`--overlay`, `--tmp-overlay`, `--ro-overlay`) are
  emulated without overlayfs. Changes copy a file up to the upper layer
  and deletions are recorded as whiteouts, so lower layers are not
  modified. `--tmp-overlay` discards its changes when the session ends.
  Renaming a directory that still merges a lower layer fails with `EXDEV`,
  as on overlayfs without `redirect_dir`. Use a pathname for metadata
  changes that require copy-up. An open descriptor still refers to the
  original inode after copy-up. Klee returns `EROFS` for metadata changes
  such as `fchmod`, `fchown`, `fsetxattr`, `fremovexattr` and `futimens` on a known lower
  descriptor. Merged directories can report the backing directory's
  owner and link count. Copy-up preserves supported user attributes,
  with no guarantee for every extended attribute or ACL.
- **File descriptors and mounts**. Hard links and renames across distinct
  binds return `EXDEV` even on one host filesystem. For inherited or
  received descriptors Klee uses the host path to infer the guest mount.
  This can be ambiguous when several guest paths share a source.
- **Temporary storage**. `--tmpfs` uses the space available on the backing
  filesystem. `--size` does not limit disk usage.
- **ptrace inside the sandbox** is not available: klee is already the
  tracer, so `strace`, `gdb`, crash handlers that attach to their own
  process, and `winedbg` get `EPERM` from `PTRACE_TRACEME`/`ATTACH`.
- **`--unshare-net` does not isolate anything** without a real network
  namespace: loopback and abstract Unix sockets of the host stay
  reachable. slirp4netns, when present, only adds connectivity.
- **`/proc` without FUSE**: `/proc/self/mountinfo` is the host's, and
  `/proc/<pid>/fd/*`, `cwd` and `maps` resolve to host paths. The FUSE
  overlay fixes most of this but needs a mount, which an unprivileged
  container usually cannot do.
- **Capabilities are not virtualized**: a sandboxed process keeps the
  capabilities klee itself has. Run klee as the unprivileged user whose
  rights the sandbox should have.
- **io_uring** is blocked (`-ENOSYS`) because it bypasses both seccomp
  and ptrace interception.
- **Nested bwrap/klee** invocations get their own mount view. Namespace
  emulation for the nested command still uses the enclosing Klee process.
- **Directory listings** do not synthesize mount points that have no
  directory in the underlying rootfs (`ls /` after `--bind rootfs /
  --ro-bind /usr /usr` does not show `usr` unless `rootfs/usr` exists).

## Project Structure

```
src/
  main.c                    Entry point and supervisor setup
  cli.c / cli.h             bwrap CLI argument parser
  config.c / config.h       Configuration structures

  intercept/                Syscall interception backends
    intercept.c               Backend-agnostic API
    seccomp_notif.c           Experimental seccomp notification backend
    ptrace_backend.c          Active ptrace backend
    filter.c                  Raw BPF filter generation

  process/                  Process management
    process.c                 Per-process state and process table
    event.c                   Main epoll event loop
    memory.c                  Tracee memory read/write
    regs.c                    Register access abstraction
    scratch.c                 Tracee argument mappings and reuse

  fs/                       Filesystem virtualization
    radix_tree.c              Compressed trie for mount lookups
    mount_table.c             Virtual mount table
    path_resolve.c            Path canonicalization
    fd_table.c                FD-to-virtual-path tracking
    tmpfs.c                   tmpfs backing directories
    readonly.c                Read-only enforcement
    pivot.c                   pivot_root simulation

  ns/                       Namespace simulation
    pid_ns.c                  PID namespace (bidirectional map)
    user_ns.c                 UID/GID simulation
    ipc_ns.c                  IPC namespace (key translation)
    uts_ns.c                  UTS namespace (virtual hostname)
    net_ns.c                  Network namespace (slirp4netns)

  syscall/                  Syscall handling
    dispatch.c                Table-driven syscall dispatch
    enter.c                   Syscall-enter handlers (~45 syscalls)
    exit.c                    Syscall-exit handlers
    handlers.c                Handler registration
    sysnum.h                  x86_64 syscall number constants

  fuse/                     FUSE /proc overlay (optional)
    fuse_proc.c               Passthrough + selective synthesis
    fuse_mountinfo.c          /proc/self/mountinfo generation
    fuse_pidns.c              /proc PID filtering

  compat/                   Compatibility layer
    io_uring_block.c          io_uring blocking
    edge_cases.c              openat2, memfd, handle_at
    nested.c                  Nested bwrap detection

  steam/                    Steam-specific support
    steam_compat.c            Auto-expose overlay IPC paths

  util/                     Utilities
    log.c / log.h             Leveled logging
    arena.c / arena.h         Pool-based arena allocator
    hash_table.c              Open-addressing hash table
    list.h                    Intrusive linked list macros

tests/
  test_cli.c                CLI parsing tests
  test_radix_tree.c         Radix tree tests
  test_mount_table.c        Mount table tests
  test_path_resolve.c       Path resolution tests
  test_pid_ns.c             PID namespace tests
  test_user_ns.c            UID/GID simulation tests
  test_fd_table.c           FD tracking tests
  test_integration.sh       End-to-end tests
  test_steam.sh             Steam-specific tests
```
