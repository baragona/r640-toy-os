// SPDX-License-Identifier: GPL-2.0-only
// Probe stat, open, split reads, EOF and ENOENT against /www/hello.txt.
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    static const char expected[] = "Hello from the R640 Python server.\n";
    struct stat st;
    if (stat("/www/hello.txt", &st) || !S_ISREG(st.st_mode) ||
        st.st_size != sizeof(expected) - 1)
        return 1;
    int fd = open("/www/hello.txt", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st)) return 2;
    char bytes[sizeof(expected)];
    if (read(fd, bytes, 5) != 5 ||
        read(fd, bytes + 5, sizeof(bytes) - 5) != sizeof(expected) - 6 ||
        memcmp(bytes, expected, sizeof(expected) - 1) ||
        read(fd, bytes, 1) != 0 || close(fd))
        return 3;
    return stat("/www/missing.txt", &st) == -1 && errno == ENOENT ? 0 : 4;
}
