// SPDX-License-Identifier: GPL-2.0-only
// Probe a nonblocking listening socket: empty poll, EAGAIN accept and O_NONBLOCK toggling.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

int main(void) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    struct pollfd p = {.fd=s, .events=POLLIN};
    if (s < 0 || bind(s,(void *)&addr,sizeof(addr)) || listen(s,1) ||
        poll(&p,1,20) != 0 || p.revents != 0) return 1;
    if (accept(s, 0, 0) != -1 || errno != EAGAIN) return 2;
    int flags = fcntl(s, F_GETFL);
    if (flags < 0 || !(flags & O_NONBLOCK)) return 3;
    if (fcntl(s, F_SETFL, flags & ~O_NONBLOCK) || (fcntl(s, F_GETFL) & O_NONBLOCK)) return 4;
    close(s);
    return 0;
}
