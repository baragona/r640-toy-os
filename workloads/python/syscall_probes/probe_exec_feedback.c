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
enum { watchdog_helpers = 5, core_helpers = 14 };
static unsigned helpers;
static int exec_core;
static atomic_uint arrived, released;
static _Thread_local pid_t local_tid;

static void *record_tid(void *destination) {
    local_tid = gettid();
    atomic_fetch_add(&arrived, 1);
    while (!atomic_load(&released)) sched_yield();
    *(pid_t *)destination = local_tid;
    return NULL;
}

// Fork while the leader and four sibling threads are still live. Only the
// calling thread should survive in the child, with a private copy of its TLS.
static void *fork_from_helper(void *destination) {
    local_tid = gettid();
    atomic_fetch_add(&arrived, 1);
    while (atomic_load(&arrived) != helpers) sched_yield();
    const pid_t parent = getpid();
    const pid_t caller = local_tid;
    const pid_t child = fork();
    int status;
    if (child == 0) {
        if (getppid() != parent || gettid() != getpid() || local_tid != caller) _exit(42);
        if (exec_core) {
            execl("/worker", "/worker", "core-threads", (char *)0);
            _exit(44);
        }
        struct identity ids = {getpid(), getppid()};
        if (write(feedback_fd, &ids, sizeof(ids)) != sizeof(ids)) _exit(43);
        local_tid = 0;
        atomic_store(&released, 1);
        _exit(23);
    }
    int failed = child < 0 || waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 23 || atomic_load(&released) || local_tid != caller;
    *(pid_t *)destination = local_tid;
    atomic_store(&released, 1);
    return failed ? (void *)1 : NULL;
}

static int join_threads(unsigned count, int fork_helper) {
    helpers = count;
    pthread_t threads[core_helpers];
    pid_t ids[core_helpers];
    for (unsigned i = 0; i < helpers; i++) {
        int err = pthread_create(&threads[i], NULL, fork_helper && i == 0 ? fork_from_helper : record_tid, &ids[i]);
        if (err) return err;
    }
    while (atomic_load(&arrived) != helpers) sched_yield();
    if (!fork_helper) atomic_store(&released, 1);
    for (unsigned i = 0; i < helpers; i++) {
        void *result;
        if (pthread_join(threads[i], &result) || result || ids[i] == getpid()) return 40;
        for (unsigned j = 0; j < i; j++) if (ids[j] == ids[i]) return 41;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "core-threads") == 0) {
        int err = join_threads(core_helpers, 0);
        if (err) return err;
        struct identity ids = { getpid(), getppid() };
        return write(feedback_fd, &ids, sizeof(ids)) == sizeof(ids) ? 23 : 45;
    }
    if (argc == 2 && strcmp(argv[1], "child-thread") == 0) {
        pthread_t thread;
        void *result;
        int error = pthread_create(&thread, NULL, thread_reply, NULL);
        if (error) return error;
        return pthread_join(thread, &result) || result != NULL;
    }
    if (argc == 2 && (strcmp(argv[1], "child") == 0 || strcmp(argv[1], "child-six") == 0 || strcmp(argv[1], "child-fork") == 0 || strcmp(argv[1], "child-core") == 0)) {
        if (strcmp(argv[1], "child") != 0) {
            exec_core = strcmp(argv[1], "child-core") == 0;
            int err = join_threads(watchdog_helpers, exec_core || strcmp(argv[1], "child-fork") == 0);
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
        if (argc == 2 && strcmp(argv[1], "--nested-fork") == 0) mode = "child-fork";
        if (argc == 2 && strcmp(argv[1], "--passenger-core") == 0) mode = "child-core";
        execl("/worker", "/worker", mode, (char *)0);
        _exit(5);
    }

    close(pair[1]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 6;
    struct identity ids;
    if (argc == 2 && (strcmp(argv[1], "--nested-fork") == 0 || strcmp(argv[1], "--passenger-core") == 0)) {
        struct identity grandchild;
        if (read(pair[0], &grandchild, sizeof(grandchild)) != sizeof(grandchild) ||
            grandchild.parent != child || grandchild.child == child || grandchild.child == getpid()) return 8;
    }
    if (read(pair[0], &ids, sizeof(ids)) != sizeof(ids)) return 7;
    printf("child pid=%d waited=%d reported parent=%d parent=%d\n",
           ids.child, child, ids.parent, getpid());
    return ids.child != child || ids.parent != getpid();
}
