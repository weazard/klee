/*
 * Klee - Userspace bwrap translation layer
 * Path canonicalization implementation
 *
 * Reference: proot/src/path/canon.c
 * Component-by-component canonicalization with symlink resolution.
 */
#include "fs/path_resolve.h"
#include "util/log.h"

#include <string.h>
#include <limits.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

/* Internal resolve state */
typedef struct {
    char guest_path[PATH_MAX];    /* canonicalized guest path being built */
    char host_path[PATH_MAX];     /* translated host path for stat */
    int depth;                     /* stack depth in guest_path */
    KleeResolveCtx *ctx;
} ResolveState;

/* Append a component to the guest path.
 * Returns pointer to the end of guest_path after append. */
static int path_append(char *path, size_t max_len, const char *component,
                        size_t comp_len)
{
    size_t cur_len = strlen(path);

    /* Ensure trailing slash */
    if (cur_len > 0 && path[cur_len - 1] != '/') {
        if (cur_len + 1 >= max_len)
            return -ENAMETOOLONG;
        path[cur_len] = '/';
        path[cur_len + 1] = '\0';
        cur_len++;
    }

    if (cur_len + comp_len >= max_len)
        return -ENAMETOOLONG;

    memcpy(path + cur_len, component, comp_len);
    path[cur_len + comp_len] = '\0';
    return 0;
}

/* Remove last component from path (go to parent) */
static void path_pop(char *path)
{
    size_t len = strlen(path);

    /* Remove trailing slash */
    if (len > 1 && path[len - 1] == '/')
        path[--len] = '\0';

    /* Find last slash */
    char *last = strrchr(path, '/');
    if (last && last != path)
        *last = '\0';
    else if (last == path)
        path[1] = '\0'; /* Keep root "/" */
}

/* Check if path is under virtual root */
static int check_beneath(const char *path, const char *root)
{
    size_t root_len = strlen(root);
    if (root_len <= 1) /* root = "/" */
        return 0;
    if (strncmp(path, root, root_len) != 0)
        return -EXDEV;
    if (path[root_len] != '\0' && path[root_len] != '/')
        return -EXDEV;
    return 0;
}

static int resolve_symlink(ResolveState *state, const char *link_target,
                            const char *remaining);
static int proc_fd_path(const KleeResolveCtx *ctx, int fd, char *guest, bool directory);

/* Recognize only the calling process's own magic links. */
int klee_path_proc_fd(const char *path, pid_t pid, pid_t tgid)
{
    if (pid <= 0 || strncmp(path, "/proc/", 6))
        return -1;
    const char *p = path + 6;
    char *end;
    if (!strncmp(p, "self/", 5))
        p += 5;
    else if (!strncmp(p, "thread-self/", 12))
        p += 12;
    else {
        if (*p < '1' || *p > '9')
            return -1;
        long id = strtol(p, &end, 10);
        if (*end != '/' || (id != pid && id != tgid))
            return -1;
        p = end + 1;
    }
    if (!strncmp(p, "task/", 5)) {
        p += 5;
        if (*p < '1' || *p > '9' || strtol(p, &end, 10) != pid || *end != '/')
            return -1;
        p = end + 1;
    }
    if (!strcmp(p, "cwd"))
        return AT_FDCWD;
    if (strncmp(p, "fd/", 3) || p[3] < '0' || p[3] > '9' ||
        (p[3] == '0' && p[4]))
        return -1;
    long fd = strtol(p + 3, &end, 10);
    return *end || fd > INT_MAX ? -1 : (int)fd;
}

static int resolve_components(ResolveState *state, const char *path)
{
    const char *p = path;

    while (*p) {
        /* Skip slashes */
        while (*p == '/')
            p++;
        if (*p == '\0')
            break;

        /* Extract component */
        const char *comp_start = p;
        while (*p != '\0' && *p != '/')
            p++;
        size_t comp_len = (size_t)(p - comp_start);

        /* A final "/." requires the preceding name to be a directory.
         * Check this before a write can trigger copy-up or creation. */
        if (comp_len == 1 && comp_start[0] == '.') {
            const char *rest = p;
            while (*rest == '/')
                rest++;
            if (!*rest) {
                int rc = klee_mount_table_translate(state->ctx->mount_table,
                                                     state->guest_path,
                                                     state->host_path, PATH_MAX);
                if (rc < 0)
                    return rc;
                struct stat st;
                if (stat(state->host_path, &st) < 0)
                    return -errno;
                if (!S_ISDIR(st.st_mode))
                    return -ENOTDIR;
            }
            continue;
        }

        /* Handle ".." */
        if (comp_len == 2 && comp_start[0] == '.' && comp_start[1] == '.') {
            /* Determine the boundary: for RESOLVE_BENEATH use dirfd_path,
             * for RESOLVE_IN_ROOT use vroot, otherwise just vroot */
            const char *boundary;
            if ((state->ctx->flags & KLEE_RESOLVE_BENEATH) &&
                state->ctx->dirfd_path)
                boundary = state->ctx->dirfd_path;
            else
                boundary = state->ctx->vroot ? state->ctx->vroot : "/";

            if (strlen(state->guest_path) > strlen(boundary))
                path_pop(state->guest_path);
            else if (state->ctx->flags & KLEE_RESOLVE_BENEATH)
                return -EXDEV;
            continue;
        }

        /* Append component */
        int rc = path_append(state->guest_path, PATH_MAX, comp_start, comp_len);
        if (rc < 0)
            return rc;

        /* Expand process names after canonicalizing the prefix and before
         * following cwd/fd links. Only init has a different PID. */
        const KleeResolveCtx *ctx = state->ctx;
        char *guest = state->guest_path;
        if (ctx->tracee_tgid > 0 && !strncmp(guest, "/proc/", 6)) {
            bool self = !strcmp(guest + 6, "self");
            if (self || !strcmp(guest + 6, "thread-self")) {
                bool follow = *p || !(ctx->flags & KLEE_RESOLVE_NOFOLLOW_LAST);
                if (follow && (ctx->flags & KLEE_RESOLVE_NO_SYMLINKS))
                    return -ELOOP;
                if (follow && self)
                    snprintf(guest, PATH_MAX, "/proc/%d", ctx->tracee_tgid);
                else if (follow)
                    snprintf(guest, PATH_MAX, "/proc/%d/task/%d",
                             ctx->tracee_tgid, ctx->tracee_pid);
            } else if (ctx->proc_init_pid > 0 && !strcmp(guest + 6, "1")) {
                snprintf(guest, PATH_MAX, "/proc/%d", ctx->proc_init_pid);
            } else if (ctx->proc_init_pid > 0 && comp_len == 1 && *comp_start == '1') {
                char *tail = guest + 6;
                tail += strspn(tail, "0123456789");
                if (tail != guest + 6 && !strcmp(tail, "/task/1"))
                    snprintf(tail, PATH_MAX - (size_t)(tail - guest),
                             "/task/%d", ctx->proc_init_pid);
            }
        }

        /* Translate through mount table to get host path */
        rc = klee_mount_table_translate_nofollow(state->ctx->mount_table,
                                                  state->guest_path,
                                                  state->host_path, PATH_MAX,
                                                  KLEE_OV_LOOKUP);
        if (rc < 0)
            return rc;

        /* Determine if this is the final path component — needed for
         * KLEE_RESOLVE_NOFOLLOW_LAST (lstat, unlink, readlink, etc.) */
        bool is_last_component = false;
        if (state->ctx->flags & KLEE_RESOLVE_NOFOLLOW_LAST) {
            const char *rest = p;
            while (*rest == '/')
                rest++;
            is_last_component = (*rest == '\0');
        }

        /* Check if this is a symlink (on the host filesystem) */
        if (!is_last_component) {
            /* Resolve a directory prefix from the same guest view as
             * openat(dirfd, ...). Never read /proc/self/fd in the
             * supervisor to discover what the tracee's fd refers to.
             * A bare procfd must still reach the kernel as a magic link,
             * even when its file has been renamed or unlinked. */
            int fd = klee_path_proc_fd(state->host_path, state->ctx->tracee_pid,
                                        state->ctx->tracee_tgid);
            struct stat st;
            if (fd != -1) {
                if (state->ctx->flags & (KLEE_RESOLVE_NO_SYMLINKS |
                                         KLEE_RESOLVE_NO_MAGICLINKS))
                    return -ELOOP;
                if (fd == AT_FDCWD || *p) {
                    rc = proc_fd_path(state->ctx, fd, state->guest_path, true);
                    if (rc < 0 && rc != -EBADF)
                        return rc;
                }
            } else if (!lstat(state->host_path, &st) && S_ISLNK(st.st_mode)) {
                bool in_proc = strncmp(state->host_path, "/proc/", 6) == 0;
                if ((state->ctx->flags & KLEE_RESOLVE_NO_SYMLINKS) ||
                    (in_proc && (state->ctx->flags & KLEE_RESOLVE_NO_MAGICLINKS)))
                    return -ELOOP;
                /* Other /proc links name host objects. Let the kernel
                 * follow these instead of treating them as guest paths. */
                if (!in_proc) {
                    if (++state->depth > KLEE_MAX_SYMLINK_DEPTH)
                        return -ELOOP;
                    char target[PATH_MAX];
                    ssize_t n = readlink(state->host_path, target, sizeof(target));
                    if (n < 0)
                        return -errno;
                    if (n == (ssize_t)sizeof(target))
                        return -ENAMETOOLONG;
                    target[n] = '\0';
                    path_pop(state->guest_path);
                    return resolve_symlink(state, target, p);
                }
            }
        }

        /* Check RESOLVE_BENEATH against dirfd path, not vroot */
        if (state->ctx->flags & KLEE_RESOLVE_BENEATH) {
            const char *base = state->ctx->dirfd_path
                             ? state->ctx->dirfd_path
                             : (state->ctx->vroot ? state->ctx->vroot : "/");
            rc = check_beneath(state->guest_path, base);
            if (rc < 0)
                return rc;
        }

        /* Check RESOLVE_IN_ROOT against vroot */
        if (state->ctx->flags & KLEE_RESOLVE_IN_ROOT) {
            const char *vroot = state->ctx->vroot ? state->ctx->vroot : "/";
            rc = check_beneath(state->guest_path, vroot);
            if (rc < 0)
                return rc;
        }

        /* Check RESOLVE_NO_XDEV - detect mount point crossings */
        if (state->ctx->flags & KLEE_RESOLVE_NO_XDEV) {
            /* If the component crosses to a different mount, that's
             * a device boundary in Klee's model. Check if the resolved
             * host path is on a different device than the parent. */
            char parent_path[PATH_MAX];
            snprintf(parent_path, sizeof(parent_path), "%s", state->guest_path);
            path_pop(parent_path);
            if (klee_mount_table_resolve(state->ctx->mount_table, parent_path) !=
                klee_mount_table_resolve(state->ctx->mount_table, state->guest_path))
                return -EXDEV;
            char parent_host[PATH_MAX];
            if (klee_mount_table_translate(state->ctx->mount_table,
                                            parent_path, parent_host,
                                            PATH_MAX) == 0) {
                struct stat st_parent, st_child;
                if (stat(parent_host, &st_parent) == 0 &&
                    stat(state->host_path, &st_child) == 0 &&
                    st_parent.st_dev != st_child.st_dev)
                    return -EXDEV;
            }
        }
    }

    return 0;
}

static int resolve_symlink(ResolveState *state, const char *link_target,
                            const char *remaining)
{
    /* Build new path: link_target + remaining */
    char combined[PATH_MAX * 2];

    if (link_target[0] == '/') {
        if (state->ctx->flags & KLEE_RESOLVE_BENEATH)
            return -EXDEV;

        /* Absolute symlink: restart from virtual root.
         * For RESOLVE_IN_ROOT, this enforces the constraint that
         * absolute symlinks cannot escape the vroot. */
        const char *vroot = state->ctx->vroot ? state->ctx->vroot : "/";
        snprintf(state->guest_path, PATH_MAX, "%s", vroot);
    }

    /* The unconsumed suffix already includes its leading slash. */
    int n = snprintf(combined, sizeof(combined), "%s%s", link_target, remaining);
    if (n < 0 || (size_t)n >= sizeof(combined))
        return -ENAMETOOLONG;
    return resolve_components(state, combined);
}

int klee_path_resolve(KleeResolveCtx *ctx, const char *guest_path,
                       char *resolved, int dirfd)
{
    if (!ctx || !guest_path || !resolved)
        return -EINVAL;

    ResolveState state;
    memset(&state, 0, sizeof(state));
    state.ctx = ctx;
    state.depth = ctx->symlink_depth;

    /* Determine starting point */
    if (guest_path[0] == '/') {
        /* Absolute path */
        const char *vroot = ctx->vroot ? ctx->vroot : "/";
        snprintf(state.guest_path, PATH_MAX, "%s", vroot);
    } else {
        int rc = klee_path_dirfd(ctx, dirfd, state.guest_path);
        if (rc < 0)
            return rc;
    }

    int rc = resolve_components(&state, guest_path);
    if (rc < 0)
        return rc;

    snprintf(resolved, PATH_MAX, "%s", state.guest_path);
    return 0;
}

static int proc_fd_path(const KleeResolveCtx *ctx, int fd, char *guest, bool directory)
{
    if (ctx->tracee_pid <= 0 || (fd < 0 && fd != AT_FDCWD))
        return -EBADF;

    char proc_fd[64], host[PATH_MAX];
    if (fd == AT_FDCWD)
        snprintf(proc_fd, sizeof(proc_fd), "/proc/%d/cwd", ctx->tracee_pid);
    else
        snprintf(proc_fd, sizeof(proc_fd), "/proc/%d/fd/%d", ctx->tracee_pid, fd);
    struct stat st;
    if (stat(proc_fd, &st) < 0)
        return -EBADF;
    if (directory && !S_ISDIR(st.st_mode))
        return -ENOTDIR;
    ssize_t n = readlink(proc_fd, host, sizeof(host));
    if (n < 0 || n == (ssize_t)sizeof(host))
        return -EBADF;
    host[n] = '\0';
    struct stat current;
    if (stat(host, &current) < 0 ||
        st.st_ino != current.st_ino || st.st_dev != current.st_dev)
        return -EBADF;
    /* Prefer the original guest spelling when several binds use the
     * same source. A directory might have moved since it was opened. */
    const char *saved = fd == AT_FDCWD ? ctx->vcwd : klee_fd_table_get(ctx->fd_table, fd);
    if (saved && saved[0]) {
        char check[PATH_MAX];
        if (klee_mount_table_translate_access(ctx->mount_table, saved, check,
                                                sizeof(check), KLEE_OV_READ) == 0 &&
            !strcmp(check, host)) {
            strcpy(guest, saved);
            return 0;
        }
    }
    if (klee_mount_table_host_to_guest(ctx->mount_table, host, guest, PATH_MAX,
                                       directory) < 0)
        return -EBADF;  /* no equivalent guest path; keep kernel dirfd semantics */
    return 0;
}

static int fd_path(const KleeResolveCtx *ctx, int fd, char *guest, bool directory)
{
    const char *saved = fd == AT_FDCWD ? (ctx->vcwd ? ctx->vcwd : "/") :
                                         klee_fd_table_get(ctx->fd_table, fd);
    if (!saved)
        return proc_fd_path(ctx, fd, guest, directory);
    if (!saved[0])
        return -EBADF;
    snprintf(guest, PATH_MAX, "%s", saved);
    return 0;
}

int klee_path_dirfd(const KleeResolveCtx *ctx, int dirfd, char *guest)
{
    /* A tracked name can refer to a different directory after rename.
     * Use it as a hint only, just as for /proc/self/fd/N/relative. */
    if (dirfd >= 0 && ctx->tracee_pid > 0)
        return proc_fd_path(ctx, dirfd, guest, true);
    return fd_path(ctx, dirfd, guest, true);
}

int klee_path_fd(const KleeResolveCtx *ctx, int fd, char *guest)
{
    return fd_path(ctx, fd, guest, false);
}

int klee_path_guest_to_host(KleeResolveCtx *ctx, const char *guest_path,
                             char *host_path, int dirfd)
{
    char resolved[PATH_MAX];
    int rc = klee_path_resolve(ctx, guest_path, resolved, dirfd);
    if (rc < 0)
        return rc;

    return klee_mount_table_translate_access(ctx->mount_table, resolved,
                                              host_path, PATH_MAX,
                                              ctx->ov_access);
}

int klee_path_resolve_nofollow(KleeResolveCtx *ctx, const char *guest_path,
                                char *resolved, int dirfd)
{
    /* Same as resolve but don't follow the final symlink component.
     * Intermediate symlinks ARE still followed (unlike NO_SYMLINKS
     * which blocks all symlink resolution). */
    unsigned int saved_flags = ctx->flags;
    ctx->flags |= KLEE_RESOLVE_NOFOLLOW_LAST;
    int rc = klee_path_resolve(ctx, guest_path, resolved, dirfd);
    ctx->flags = saved_flags;
    return rc;
}

int klee_path_guest_to_host_nofollow(KleeResolveCtx *ctx, const char *guest_path,
                                      char *host_path, int dirfd)
{
    char resolved[PATH_MAX];
    int rc = klee_path_resolve_nofollow(ctx, guest_path, resolved, dirfd);
    if (rc < 0)
        return rc;

    return klee_mount_table_translate_nofollow(ctx->mount_table, resolved,
                                              host_path, PATH_MAX,
                                              ctx->ov_access);
}
