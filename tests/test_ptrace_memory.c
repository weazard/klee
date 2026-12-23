/* Exercise the normal and fallback transfers without racing the scheduler.
 * Use our own memory as the destination. Reject any read-modify-write and
 * any store outside the output, even if it would preserve a static canary. */
#include "intercept/ptrace_backend.h"

#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <unistd.h>

static unsigned char *output;
static size_t output_size;

long __wrap_ptrace(int request, ...)
{
    va_list args;
    va_start(args, request);
    pid_t pid = va_arg(args, pid_t);
    unsigned char *addr = va_arg(args, void *);
    void *word = va_arg(args, void *);
    va_end(args);

    assert(request == PTRACE_POKEDATA && pid == getpid());
    assert(addr >= output && addr + sizeof(long) <= output + output_size);
    memcpy(addr, &word, sizeof(long));
    return 0;
}

#ifdef HAVE_PROCESS_VM
static int vm_error;
static unsigned vm_calls;

ssize_t __real_process_vm_writev(pid_t, const struct iovec *, unsigned long,
                                 const struct iovec *, unsigned long, unsigned long);
ssize_t __wrap_process_vm_writev(pid_t pid, const struct iovec *src, unsigned long nsrc,
                                 const struct iovec *dst, unsigned long ndst,
                                 unsigned long flags)
{
    vm_calls++;
    if (vm_error) {
        errno = vm_error;
        return -1;
    }
    return __real_process_vm_writev(pid, src, nsrc, dst, ndst, flags);
}
#endif

static void check_outputs(KleeInterceptor *ic)
{
    unsigned char src[24], buf[48], expected[48];
    for (size_t i = 0; i < sizeof(src); i++)
        src[i] = i + 1;

    for (size_t off = 8; off < 16; off++) {
        for (size_t len = 0; len <= sizeof(src); len++) {
            memset(buf, 0xaa, sizeof(buf));
            memcpy(expected, buf, sizeof(buf));
            memcpy(expected + off, src, len);
            output = buf + off;
            output_size = len;
            assert(ic->write_mem(ic, getpid(), output, src, len) == 0);
            assert(memcmp(buf, expected, sizeof(buf)) == 0);
        }
    }
}

int main(void)
{
    KleeInterceptor *ic = klee_ptrace_create();
    assert(ic);
#ifdef HAVE_PROCESS_VM
    check_outputs(ic);
    assert(vm_calls > 0);
    /* A bad address must not trigger a forced write. */
    vm_error = EFAULT;
    unsigned dst = 1, src = 2;
    assert(ic->write_mem(ic, getpid(), &dst, &src, sizeof(src)) == -EFAULT);
    assert(dst == 1);
    vm_error = ENOSYS;
#endif
    check_outputs(ic);
    ic->destroy(ic);
    puts("Tracee output bounds passed");
    return 0;
}
