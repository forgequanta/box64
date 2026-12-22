// SPDX-License-Identifier: MIT
#include <stdlib.h>
#include <stddef.h>
#include <pthread.h>
#include <stdatomic.h>

#include "alternate.h"
#include "custommem.h"
#include "khash.h"
#ifdef DYNAREC
#include "box64context.h"
#include "bridge.h"
#endif
#include "debug.h"

// Alternate address handling
typedef struct {
    void* addr;
    #ifdef HAVE_ALTJUMP
    uintptr_t jump;
    void* data;
    #endif
} my_alternate_t;
KHASH_MAP_INIT_INT64(alternate, my_alternate_t)

/* Readers (interpreter/dynarec hot paths) load an immutable snapshot
 * lock-free. Writers serialize on my_alternates_lock and publish a fresh
 * cloned snapshot; superseded snapshots are retired and freed only by
 * cleanAlternate() (called during engine cleanup when the caller is quiet). */
static pthread_mutex_t my_alternates_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic(kh_alternate_t*) my_alternates = NULL;
static kh_alternate_t** my_retired = NULL;
static size_t my_retired_count = 0;
static size_t my_retired_cap = 0;

static kh_alternate_t* alternate_snapshot(void)
{
    return atomic_load_explicit(&my_alternates, memory_order_acquire);
}

static void alternate_retire_locked(kh_alternate_t* old)
{
    if (!old)
        return;
    if (my_retired_count == my_retired_cap) {
        size_t ncap = my_retired_cap ? my_retired_cap * 2 : 8;
        kh_alternate_t** nlist = realloc(my_retired, ncap * sizeof(*nlist));
        if (!nlist)
            return; /* keep old snapshot leaked until process exit rather than UAF */
        my_retired = nlist;
        my_retired_cap = ncap;
    }
    my_retired[my_retired_count++] = old;
}

static kh_alternate_t* alternate_clone_locked(kh_alternate_t* old)
{
    kh_alternate_t* next = kh_init(alternate);
    if (!next)
        return NULL;
    if (!old)
        return next;
    for (khint_t k = kh_begin(old); k != kh_end(old); ++k) {
        if (!kh_exist(old, k))
            continue;
        int ret;
        khint_t nk = kh_put(alternate, next, kh_key(old, k), &ret);
        if (nk == kh_end(next)) {
            kh_destroy(alternate, next);
            return NULL;
        }
        kh_value(next, nk) = kh_value(old, k);
    }
    return next;
}

int hasAlternate(void* addr) {
    kh_alternate_t* map = alternate_snapshot();
    if(!map)
        return 0;
    khint_t k = kh_get(alternate, map, (uintptr_t)addr);
    return k!=kh_end(map);
}

void* getAlternate(void* addr) {
    kh_alternate_t* map = alternate_snapshot();
    if(!map)
        return addr;
    khint_t k = kh_get(alternate, map, (uintptr_t)addr);
    if(k!=kh_end(map))
        return kh_value(map, k).addr;
    return addr;
}

void addAlternate(void* addr, void* alt) {
    if(addr==alt)
        return; // nothing to do, alt is same as addr, but it's certainly an issue somewere!
    pthread_mutex_lock(&my_alternates_lock);
    kh_alternate_t* old = atomic_load_explicit(&my_alternates, memory_order_relaxed);
    if (old) {
        khint_t k = kh_get(alternate, old, (uintptr_t)addr);
        if (k != kh_end(old)) {
            pthread_mutex_unlock(&my_alternates_lock);
            return; // already there
        }
    }
    kh_alternate_t* next = alternate_clone_locked(old);
    if (!next) {
        pthread_mutex_unlock(&my_alternates_lock);
        return;
    }
    int ret;
    khint_t k = kh_put(alternate, next, (uintptr_t)addr, &ret);
    if (!ret) {
        kh_destroy(alternate, next);
        pthread_mutex_unlock(&my_alternates_lock);
        return;
    }
    kh_value(next, k).addr = alt;
    #ifdef HAVE_ALTJUMP
    kh_value(next, k).jump = AddAltJump(my_context->alternates, (uintptr_t)addr, (uintptr_t)alt);
    #endif
    atomic_store_explicit(&my_alternates, next, memory_order_release);
    alternate_retire_locked(old);
    pthread_mutex_unlock(&my_alternates_lock);
    #ifdef DYNAREC
    // a dynablock may have been published before this alternate was known.
    // force the next dispatch to rebuild the entry with the alternate target.
    setJumpTableDefault64(addr);
    #endif
}

void addCheckAlternate(void* addr, void* alt) {
    if(!hasAlternate(addr))
        addAlternate(addr, alt);
}

void cleanAlternate() {
    pthread_mutex_lock(&my_alternates_lock);
    kh_alternate_t* cur = atomic_exchange_explicit(&my_alternates, NULL, memory_order_acq_rel);
    if (cur)
        kh_destroy(alternate, cur);
    for (size_t i = 0; i < my_retired_count; ++i)
        kh_destroy(alternate, my_retired[i]);
    free(my_retired);
    my_retired = NULL;
    my_retired_count = my_retired_cap = 0;
    pthread_mutex_unlock(&my_alternates_lock);
}

void alternate_reset_after_fork(void)
{
    pthread_mutex_init(&my_alternates_lock, NULL);
    /* The child may have inherited an in-progress writer's retired list.
     * Drop the list without freeing so stale/partial entries cannot be
     * double-freed; the published snapshot remains valid for readers. */
    my_retired = NULL;
    my_retired_count = 0;
    my_retired_cap = 0;
}

#ifdef HAVE_ALTJUMP
#include "bridge_private.h"
uintptr_t getAlternateJump(void* addr, int is32bits) {
    kh_alternate_t* map = alternate_snapshot();
    if(!map)
        return 0;
    khint_t k = kh_get(alternate, map, (uintptr_t)addr);
    if(k!=kh_end(map)) {
        uintptr_t ret = kh_value(map, k).jump;
        if(is32bits) ret += offsetof(onebridge_t, FF_2);
        return ret;
    }
    return 0;
}
void* getAlternateData(void* addr)
{
    kh_alternate_t* map = alternate_snapshot();
    if(!map)
        return (void*)-1LL;
    khint_t k = kh_get(alternate, map, (uintptr_t)addr);
    if(k!=kh_end(map)) {
        return kh_value(map, k).data;
    }
    return (void*)-1LL;
}
void setAlternateData(void* addr, void* data)
{
    pthread_mutex_lock(&my_alternates_lock);
    kh_alternate_t* old = atomic_load_explicit(&my_alternates, memory_order_relaxed);
    if (!old) {
        pthread_mutex_unlock(&my_alternates_lock);
        return;
    }
    khint_t k = kh_get(alternate, old, (uintptr_t)addr);
    if (k == kh_end(old)) {
        pthread_mutex_unlock(&my_alternates_lock);
        return;
    }
    kh_alternate_t* next = alternate_clone_locked(old);
    if (!next) {
        pthread_mutex_unlock(&my_alternates_lock);
        return;
    }
    khint_t nk = kh_get(alternate, next, (uintptr_t)addr);
    if (nk != kh_end(next))
        kh_value(next, nk).data = data;
    atomic_store_explicit(&my_alternates, next, memory_order_release);
    alternate_retire_locked(old);
    pthread_mutex_unlock(&my_alternates_lock);
}

#endif
