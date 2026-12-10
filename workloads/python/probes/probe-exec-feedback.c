// SPDX-License-Identifier: GPL-2.0-only
// Package this same executable as /worker. Exercise Passenger's feedback fd
// across fork, descriptor replacement, exec and child reaping.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

enum { feedback_fd = 3 };
struct identity { pid_t child, parent; };

static void *thread_reply(void *unused) {
    (void)unused;
    struct identity ids = { getpid(), getppid() };
    if (gettid() == ids.child || write(feedback_fd, &ids, sizeof(ids)) != sizeof(ids))
        return (void *)1;
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "child-thread") == 0) {
        pthread_t thread;
        void *result;
        int error = pthread_create(&thread, NULL, thread_reply, NULL);
        if (error) return error;
        return pthread_join(thread, &result) || result != NULL;
    }
    if (argc == 2 && strcmp(argv[1], "child") == 0) {
        struct identity ids = { getpid(), getppid() };
        return write(feedback_fd, &ids, sizeof(ids)) != sizeof(ids);
    }

    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair)) return 2;
    pid_t child = fork();
    if (child < 0) return 3;
    if (child == 0) {
        close(pair[0]);
        if (dup2(pair[1], feedback_fd) != feedback_fd) _exit(4);
        if (pair[1] != feedback_fd) close(pair[1]);
        const char *mode = argc == 2 && strcmp(argv[1], "--pthread") == 0 ? "child-thread" : "child";
        execl("/worker", "/worker", mode, (char *)0);
        _exit(5);
    }

    close(pair[1]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 6;
    struct identity ids;
    if (read(pair[0], &ids, sizeof(ids)) != sizeof(ids)) return 7;
    printf("child pid=%d waited=%d reported parent=%d parent=%d\n",
           ids.child, child, ids.parent, getpid());
    return ids.child != child || ids.parent != getpid();
}
