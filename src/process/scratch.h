/* Argument storage for ptrace syscall translation. */
#ifndef KLEE_SCRATCH_H
#define KLEE_SCRATCH_H

#include "process/process.h"

int klee_scratch_fork(KleeProcess *child, KleeProcess *parent, unsigned long flags);
void klee_scratch_release(KleeProcess *proc);

/* Before dispatch, return 1 if this stop was converted to an mmap.
 * At its exit, restore the original call and arrange to repeat it. */
int klee_scratch_prepare(KleeProcess *proc, KleeInterceptor *ic, size_t extra);
int klee_scratch_mapped(KleeProcess *proc, KleeInterceptor *ic, long result);

#endif
