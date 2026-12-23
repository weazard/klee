/*
 * Klee - Userspace bwrap translation layer
 * Tracee memory read/write implementation
 */
#include "process/memory.h"

#include <string.h>
#include <errno.h>

int klee_read_string(KleeInterceptor *ic, pid_t pid,
                     char *buf, size_t buf_size, const void *remote_addr)
{
    if (!buf || buf_size == 0)
        return -EINVAL;
    buf[0] = '\0';
    if (!remote_addr)
        return -EFAULT;

    size_t total = 0;
    uintptr_t remote = (uintptr_t)remote_addr;
    if (buf_size > UINTPTR_MAX - remote)
        return -EFAULT;
    while (total < buf_size) {
        /* Aligned chunks never cross an x86 page boundary. */
#ifdef HAVE_PROCESS_VM
        size_t granularity = 128;
#else
        size_t granularity = sizeof(long);
#endif
        size_t chunk = granularity - (remote + total) % granularity;
        if (chunk > buf_size - total)
            chunk = buf_size - total;

        int rc = ic->read_mem(ic, pid, buf + total,
                              (const void *)(remote + total), chunk);
        if (rc < 0) {
            buf[0] = '\0';
            return rc == -EIO ? -EFAULT : rc;
        }

        char *end = memchr(buf + total, '\0', chunk);
        if (end)
            return (int)(end - buf);
        total += chunk;
    }

    buf[0] = '\0';
    return -ENAMETOOLONG;
}

int klee_write_string(KleeInterceptor *ic, pid_t pid,
                      void *remote_addr, const char *str)
{
    if (!str || !remote_addr)
        return -EINVAL;

    size_t len = strlen(str) + 1;
    return ic->write_mem(ic, pid, remote_addr, str, len);
}

int klee_read_path(KleeInterceptor *ic, pid_t pid,
                   char *buf, size_t buf_size, const void *remote_addr)
{
    return klee_read_string(ic, pid, buf, buf_size, remote_addr);
}
