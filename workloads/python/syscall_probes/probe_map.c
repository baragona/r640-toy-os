// SPDX-License-Identifier: GPL-2.0-only
// Probe mmap of a PROT_NONE region, mprotect of its middle page, zero fill and munmap.
#include <sys/mman.h>
#include <stddef.h>
int main(void) {
    unsigned char *p = mmap(NULL, 3*4096, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || mprotect(p+4096, 4096, PROT_READ|PROT_WRITE)) return 1;
    if (p[4096] || p[8191]) return 2;
    p[4096]=42; p[8191]=43;
    if (p[4096]!=42 || p[8191]!=43 || munmap(p,3*4096)) return 3;
    return 0;
}
