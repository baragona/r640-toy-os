// SPDX-License-Identifier: GPL-2.0-only
// Probe that fork shares MAP_SHARED pages with the child but copies MAP_PRIVATE ones.
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    uint32_t *shared = mmap(NULL, 1280, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    uint32_t *private = mmap(NULL, 1280, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED || private == MAP_FAILED) { perror("mmap"); return 1; }
    *shared = *private = 7;
    pid_t child = fork();
    if (child < 0) { perror("fork"); return 2; }
    if (!child) {
        if (*shared != 7 || *private != 7) _exit(3);
        *shared = *private = 19;
        _exit(0);
    }
    int status = -1;
    if (waitpid(child, &status, 0) != child || status != 0) return 4;
    printf("after fork: shared=%u private=%u\n", *shared, *private);
    return *shared != 19 || *private != 7;
}
