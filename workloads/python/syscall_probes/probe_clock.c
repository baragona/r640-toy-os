// SPDX-License-Identifier: GPL-2.0-only
// Probe CLOCK_REALTIME/CLOCK_MONOTONIC sanity and progress, and that a faulting
// clock_gettime returns EFAULT without writing a partially mapped buffer.
#include <time.h>
#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
    struct timespec real, before, after;
    if (clock_gettime(CLOCK_REALTIME, &real) || real.tv_sec < 946684800 ||
        clock_gettime(CLOCK_MONOTONIC, &before))
        return 1;
    do {
        if (clock_gettime(CLOCK_MONOTONIC, &after) ||
            after.tv_nsec < 0 || after.tv_nsec >= 1000000000)
            return 2;
    } while (before.tv_sec == after.tv_sec && before.tv_nsec == after.tv_nsec);
    // Leave only the first word writable. A rejected copy must preserve it.
    char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || mprotect(pages + 4096, 4096, PROT_NONE)) return 3;
    uint64_t *first = (uint64_t *)(pages + 4096 - sizeof(uint64_t));
    *first = UINT64_MAX;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, first) != -1 || errno != EFAULT ||
        *first != UINT64_MAX) return 4;
    if (munmap(pages, 8192)) return 5;
    return after.tv_sec < before.tv_sec ||
        (after.tv_sec == before.tv_sec && after.tv_nsec < before.tv_nsec);
}
