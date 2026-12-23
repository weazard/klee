/*
 * An application stack can end anywhere inside a writable mapping. Never
 * borrow memory below the stack pointer, even temporarily. Reserve anonymous
 * memory in the tracee and recycle regions as tasks leave its address space.
 */
#include "process/scratch.h"
#include "process/memory.h"
#include "process/regs.h"

#include <errno.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>

typedef struct klee_scratch_region {
    uint64_t base;
    size_t size;
    bool busy;
    struct klee_scratch_region *next;
} ScratchRegion;

typedef struct klee_scratch_pool {
    size_t refs;
    ScratchRegion *regions;
} ScratchPool;

static int ensure_pool(KleeProcess *proc)
{
    if (!proc->scratch_pool) {
        proc->scratch_pool = calloc(1, sizeof(ScratchPool));
        if (!proc->scratch_pool)
            return -ENOMEM;
        proc->scratch_pool->refs = 1;
    }
    return 0;
}

void klee_scratch_release(KleeProcess *proc)
{
    ScratchPool *pool = proc->scratch_pool;
    if (proc->scratch)
        proc->scratch->busy = false;
    proc->scratch = NULL;
    proc->scratch_pool = NULL;
    proc->mapping_size = 0;
    proc->mapping_error = 0;
    if (pool && --pool->refs == 0) {
        while (pool->regions) {
            ScratchRegion *region = pool->regions;
            pool->regions = region->next;
            free(region);
        }
        free(pool);
    }
}

int klee_scratch_fork(KleeProcess *child, KleeProcess *parent, unsigned long flags)
{
    if (flags & CLONE_VM) {
        if (ensure_pool(parent) < 0)
            return -ENOMEM;
        child->scratch_pool = parent->scratch_pool;
        child->scratch_pool->refs++;
    } else if (parent->scratch) {
        /* Only the creator's own region is known to predate the kernel's
         * fork snapshot. A sibling may have mapped a region since then. */
        if (ensure_pool(child) < 0)
            return -ENOMEM;
        ScratchRegion *copy = malloc(sizeof(*copy));
        if (!copy)
            return -ENOMEM;
        *copy = *parent->scratch;
        copy->next = NULL;
        child->scratch = child->scratch_pool->regions = copy;
    }
    return 0;
}

static bool fits(const ScratchRegion *r, KleeAbi abi, size_t size)
{
    return r && r->size >= size &&
           (abi != KLEE_ABI_I386 || r->base + r->size - 1 <= UINT32_MAX);
}

int klee_scratch_prepare(KleeProcess *proc, KleeInterceptor *ic, size_t extra)
{
    proc->scratch_used = 0;
    /* An allocation failure must not keep replaying the same instruction.
     * Calls that don't need argument translation can still run. */
    if (proc->mapping_error)
        return 0;

    /* Match the alignment used by klee_scratch_write even for unusual
     * argument limits derived from the launcher's stack limit. */
    size_t size = (4 * PATH_MAX + extra + 7) & ~(size_t)7;
    if (fits(proc->scratch, proc->abi, size))
        return 0;
    if (ensure_pool(proc) < 0)
        return -ENOMEM;
    ScratchPool *pool = proc->scratch_pool;
    for (ScratchRegion *r = pool->regions; r; r = r->next) {
        if (!r->busy && fits(r, proc->abi, size)) {
            if (proc->scratch)
                proc->scratch->busy = false;
            proc->scratch = r;
            r->busy = true;
            return 0;
        }
    }

    /* Use the current syscall instruction. Dispatch only after replay so
     * handlers with side effects (e.g. overlay copy-up) run exactly once. */
    int rc = klee_regs_fetch(ic, proc);
    if (rc < 0)
        return rc;
    klee_regs_save_original(proc);
    enum { I386_MMAP2 = 192 };
    klee_regs_set_sysnum(proc, proc->abi == KLEE_ABI_I386 ? I386_MMAP2 : SYS_mmap);
    klee_regs_set_arg_raw(proc, 0, 0);
    klee_regs_set_arg_raw(proc, 1, size);
    klee_regs_set_arg_raw(proc, 2, PROT_READ | PROT_WRITE);
    klee_regs_set_arg_raw(proc, 3, MAP_PRIVATE | MAP_ANONYMOUS);
    klee_regs_set_arg_raw(proc, 4, -1);
    klee_regs_set_arg_raw(proc, 5, 0);
    proc->mapping_size = size;
    rc = klee_regs_push(ic, proc);
    return rc < 0 ? rc : 1;
}

int klee_scratch_mapped(KleeProcess *proc, KleeInterceptor *ic, long result)
{
    /* High i386 addresses can look negative when sign-extended. */
    if (proc->abi == KLEE_ABI_I386)
        result = (int32_t)result;
    if (result < 0 && result >= -4095) {
        proc->mapping_error = (int)result;
    } else {
        ScratchRegion *r = malloc(sizeof(*r));
        if (!r)
            return -ENOMEM;
        uint64_t addr = proc->abi == KLEE_ABI_I386 ? (uint32_t)result : (uint64_t)result;
        *r = (ScratchRegion){.base = addr, .size = proc->mapping_size,
                             .busy = true, .next = proc->scratch_pool->regions};
        proc->scratch_pool->regions = r;
        if (proc->scratch)
            proc->scratch->busy = false;
        proc->scratch = r;
    }
    proc->mapping_size = 0;
    proc->changed_args = 0;
    klee_regs_restore_original(proc);
    klee_regs_repeat_syscall(proc);
    return klee_regs_push(ic, proc);
}

int klee_scratch_write(KleeProcess *proc, KleeInterceptor *ic,
                       const void *data, size_t len, uint64_t *addr)
{
    ScratchRegion *r = proc->scratch;
    if (!fits(r, proc->abi, 0))
        return proc->mapping_error ? proc->mapping_error : -EFAULT;
    if (len > r->size - proc->scratch_used)
        return -E2BIG;
    if (!proc->scratch_used) {
        int rc = klee_regs_fetch(ic, proc);
        if (rc < 0)
            return rc;
    }
    uint64_t target = r->base + proc->scratch_used;
    int rc = klee_write_mem(ic, proc->real_pid, (void *)(uintptr_t)target, data, len);
    if (rc < 0)
        return rc == -EIO ? -EFAULT : rc;
    proc->scratch_used += (len + 7) & ~(size_t)7;
    *addr = target;
    return 0;
}

int klee_scratch_string(KleeProcess *proc, KleeInterceptor *ic,
                        const char *str, uint64_t *addr)
{
    return klee_scratch_write(proc, ic, str, strlen(str) + 1, addr);
}
