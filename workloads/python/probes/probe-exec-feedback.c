// SPDX-License-Identifier: GPL-2.0-only
// Package this same executable as /worker. Exercise Passenger's feedback fd
// across fork, descriptor replacement, exec and child reaping.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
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

// Keep all five helpers alive together and check TLS after rescheduling.
enum { helpers = 5 };
static atomic_uint arrived, released;
static _Thread_local pid_t local_tid;

static void *record_tid(void *destination) {
    local_tid = gettid();
    atomic_fetch_add(&arrived, 1);
    while (!atomic_load(&released)) sched_yield();
    *(pid_t *)destination = local_tid;
    return NULL;
}

static int join_five_threads(void) {
    pthread_t threads[helpers];
    pid_t ids[helpers];
    for (int i = 0; i < helpers; i++) {
        int err = pthread_create(&threads[i], NULL, record_tid, &ids[i]);
        if (err) return err;
    }
    while (atomic_load(&arrived) != helpers) sched_yield();
    atomic_store(&released, 1);
    for (int i = 0; i < helpers; i++) {
        if (pthread_join(threads[i], NULL) || ids[i] == getpid()) return 40;
        for (int j = 0; j < i; j++) if (ids[j] == ids[i]) return 41;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "child-thread") == 0) {
        pthread_t thread;
        void *result;
        int error = pthread_create(&thread, NULL, thread_reply, NULL);
        if (error) return error;
        return pthread_join(thread, &result) || result != NULL;
    }
    if (argc == 2 && (strcmp(argv[1], "child") == 0 || strcmp(argv[1], "child-six") == 0)) {
        if (strcmp(argv[1], "child-six") == 0) {
            int err = join_five_threads();
            if (err) return err;
        }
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
        if (argc == 2 && strcmp(argv[1], "--six-threads") == 0) mode = "child-six";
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
