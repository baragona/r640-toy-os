// SPDX-License-Identifier: GPL-2.0-only
// Probe pthread create/join, mutex and condvar handoff, and per-thread TLS values.
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static atomic_int ready;
static _Thread_local int local;
static int release;

static void *worker(void *arg) {
    local = (int)(intptr_t)arg;
    pthread_mutex_lock(&lock);
    ++ready;
    pthread_cond_broadcast(&changed);
    while (!release) pthread_cond_wait(&changed, &lock);
    pthread_mutex_unlock(&lock);
    return (void *)(intptr_t)local;
}

int main(void) {
    pthread_t first, second;
    if (pthread_create(&first, 0, worker, (void *)1) ||
        pthread_create(&second, 0, worker, (void *)2)) return 1;
    pthread_mutex_lock(&lock);
    while (ready != 2) pthread_cond_wait(&changed, &lock);
    release = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
    void *a, *b;
    return pthread_join(first, &a) || pthread_join(second, &b) ||
           a != (void *)1 || b != (void *)2 || local != 0;
}
