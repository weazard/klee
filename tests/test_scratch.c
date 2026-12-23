/* Exercise a translated open with almost no unused coroutine stack space. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static long small_stack_open(const char *path, void *sp)
{
    long result;
    /* Only the 128-byte red zone below the new RSP belongs to this stack. */
    __asm__ volatile("mov %%rsp, %%r8\n\t"
                     "mov %[sp], %%rsp\n\t"
                     "syscall\n\t"
                     "mov %%r8, %%rsp"
                     : "=a"(result)
                     : "a"(SYS_open), "D"(path), "S"(O_RDONLY), [sp]"r"(sp)
                     : "rcx", "r8", "r11", "memory");
    return result;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 1;
    size_t page = sysconf(_SC_PAGESIZE);
    unsigned char *data = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (data == MAP_FAILED)
        return 1;
    memset(data, 0xa5, page);
    for (int guard = 0; guard <= 1; guard++) {
        if (guard && mprotect(data, page, PROT_NONE))
            return 1;
        long fd = small_stack_open(argv[1], data + page + 128);
        char buf[8] = {0};
        if (fd < 0 || read(fd, buf, sizeof(buf)) != 7 || strcmp(buf, "mounted")) {
            fprintf(stderr, "translated open failed (guard=%d, fd=%ld)\n", guard, fd);
            return 1;
        }
        close(fd);
        if (guard && mprotect(data, page, PROT_READ))
            return 1;
        for (size_t i = 0; i < page; i++) {
            if (data[i] != 0xa5) {
                fprintf(stderr, "neighboring data changed at byte %zu\n", i);
                return 1;
            }
        }
    }
    return 0;
}
