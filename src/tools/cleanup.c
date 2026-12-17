// SPDX-License-Identifier: MIT
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>

#include "cleanup.h"
#include "elfs/elfloader_private.h"
#include "box64context.h"
#include "debug.h"
#include "callback.h"
#include "emu/x64emu_private.h"

typedef struct cleanup_s {
    void*       f;
    int         arg;
    void*       a;
} cleanup_t;

static pthread_mutex_t cleanup_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t cleanup_atfork_once = PTHREAD_ONCE_INIT;
static _Atomic int cleanup_gate = 0;

static void atfork_child_cleanup(void)
{
    /* The child is single-threaded; reset the cleanup lock/gate that another
     * thread may have held at the fork point so __cxa_finalize cannot hang. */
    pthread_mutex_init(&cleanup_mutex, NULL);
    atomic_store_explicit(&cleanup_gate, 0, memory_order_release);
}

static void cleanup_register_atfork_once(void)
{
    (void)pthread_atfork(NULL, NULL, atfork_child_cleanup);
}

void weft_cleanup_register_atfork(void)
{
    (void)pthread_once(&cleanup_atfork_once, cleanup_register_atfork_once);
}

void AddCleanup(x64emu_t *emu, void *p)
{
    (void)emu;
    weft_cleanup_register_atfork();

    pthread_mutex_lock(&cleanup_mutex);
    if(my_context->clean_sz == my_context->clean_cap) {
        my_context->clean_cap += 32;
        my_context->cleanups = (cleanup_t*)box_realloc(my_context->cleanups, sizeof(cleanup_t)*my_context->clean_cap);
    }
    my_context->cleanups[my_context->clean_sz].arg = 0;
    my_context->cleanups[my_context->clean_sz].a = NULL;
    my_context->cleanups[my_context->clean_sz++].f = p;
    pthread_mutex_unlock(&cleanup_mutex);
}

void AddCleanup1Arg(x64emu_t *emu, void *p, void* a, elfheader_t* h)
{
    (void)emu;
    weft_cleanup_register_atfork();
    if (!h)
        h = my_context->elfs ? my_context->elfs[0] : NULL;

    if (!h) {
        // no main executable (libbox64/weft mode): use the context-wide cleanup list
        pthread_mutex_lock(&cleanup_mutex);
        if (my_context->clean_sz == my_context->clean_cap) {
            my_context->clean_cap += 32;
            my_context->cleanups = (cleanup_t*)box_realloc(my_context->cleanups, sizeof(cleanup_t) * my_context->clean_cap);
        }
        my_context->cleanups[my_context->clean_sz].arg = 1;
        my_context->cleanups[my_context->clean_sz].a = a;
        my_context->cleanups[my_context->clean_sz++].f = p;
        pthread_mutex_unlock(&cleanup_mutex);
        return;
    }

    pthread_mutex_lock(&cleanup_mutex);
    if(h->clean_sz == h->clean_cap) {
        h->clean_cap += 32;
        h->cleanups = (cleanup_t*)box_realloc(h->cleanups, sizeof(cleanup_t)*h->clean_cap);
    }
    h->cleanups[h->clean_sz].arg = 1;
    h->cleanups[h->clean_sz].a = a;
    h->cleanups[h->clean_sz++].f = p;
    pthread_mutex_unlock(&cleanup_mutex);
}

void AddQuickCleanup(x64emu_t *emu, void *p)
{
    (void)emu;

    if(my_context->quick_clean_sz == my_context->quick_clean_cap) {
        my_context->quick_clean_cap += 32;
        my_context->quick_cleanups = (cleanup_t*)box_realloc(my_context->quick_cleanups, sizeof(cleanup_t) * my_context->quick_clean_cap);
    }
    my_context->quick_cleanups[my_context->quick_clean_sz].arg = 0;
    my_context->quick_cleanups[my_context->quick_clean_sz].a = NULL;
    my_context->quick_cleanups[my_context->quick_clean_sz++].f = p;
}

void AddThreadCleanup(x64emu_t *emu, void *p, void* a)
{
    if(!emu)
        return;
    if(emu->clean_sz == emu->clean_cap) {
        emu->clean_cap += 8;
        emu->cleanups = (cleanup_t*)box_realloc(emu->cleanups, sizeof(cleanup_t)*emu->clean_cap);
    }
    emu->cleanups[emu->clean_sz].arg = 1;
    emu->cleanups[emu->clean_sz].a = a;
    emu->cleanups[emu->clean_sz++].f = p;
}

void CallThreadCleanup(x64emu_t *emu)
{
    if(!emu || !emu->cleanups)
        return;
    printf_log(LOG_DEBUG, "Calling thread_local destructors registered functions\n");
    while(emu->clean_sz) {
        cleanup_t cleanup = emu->cleanups[--emu->clean_sz];
        printf_log(LOG_DEBUG, "Call thread cleanup #%d (args:%d, arg:%p)\n", emu->clean_sz, cleanup.arg, cleanup.a);
        RunFunctionWithEmu(emu, 0, (uintptr_t)cleanup.f, cleanup.arg, cleanup.a);
    }
    box_free(emu->cleanups);
    emu->cleanups = NULL;
    emu->clean_cap = 0;
}

void CallCleanup(x64emu_t *emu, elfheader_t* h)
{
    printf_log(LOG_DEBUG, "Calling atexit registered functions for elf: %p/%s\n", h, h?h->name:"(nil)");
    if(!h)
        return;
    for (;;) {
        cleanup_t cleanup;
        int have = 0;
        pthread_mutex_lock(&cleanup_mutex);
        if (h->clean_sz > 0) {
            cleanup = h->cleanups[--h->clean_sz];
            have = 1;
        }
        pthread_mutex_unlock(&cleanup_mutex);
        if (!have)
            break;
        printf_log(LOG_DEBUG, "Call cleanup #%d (args:%d, arg:%p)\n",
                   h->clean_sz, cleanup.arg, cleanup.a);
        RunFunctionWithEmu(emu, 0, (uintptr_t)cleanup.f, cleanup.arg, cleanup.a);
    }
}

void CallAllCleanup(x64emu_t *emu)
{
    if (!my_context || !emu)
        return;
    if (atomic_exchange_explicit(&cleanup_gate, 1, memory_order_acq_rel))
        return;
    // Run per-ELF cleanup lists (__cxa_atexit/atexit associated with a DSO)
    // in reverse load order, then the context-wide fallback list.
    for (int i = my_context->elfsize - 1; i >= 0; --i) {
        elfheader_t* h = my_context->elfs ? my_context->elfs[i] : NULL;
        if (h && h->clean_sz > 0)
            CallCleanup(emu, h);
    }
    printf_log(LOG_DEBUG, "Calling atexit registered functions\n");
    for (;;) {
        cleanup_t cleanup;
        pthread_mutex_lock(&cleanup_mutex);
        if (my_context->clean_sz > 0) {
            cleanup = my_context->cleanups[--my_context->clean_sz];
            pthread_mutex_unlock(&cleanup_mutex);
            printf_log(LOG_DEBUG, "Call cleanup #%d\n", my_context->clean_sz);
            RunFunctionWithEmu(emu, 0, (uintptr_t)cleanup.f, cleanup.arg, cleanup.a);
            continue;
        }
        box_free(my_context->cleanups);
        my_context->cleanups = NULL;
        my_context->clean_sz = 0;
        my_context->clean_cap = 0;
        pthread_mutex_unlock(&cleanup_mutex);
        break;
    }
    atomic_store_explicit(&cleanup_gate, 0, memory_order_release);
}

void CallQuickCleanup(x64emu_t *emu, int status)
{
    printf_log(LOG_DEBUG, "Calling at_quick_exit registered functions\n");
    while(my_context->quick_clean_sz) {
        cleanup_t cleanup = my_context->quick_cleanups[--my_context->quick_clean_sz];
        RunFunctionWithEmu(emu, 0, (uintptr_t)cleanup.f, 2, NULL, status);
    }
    box_free(my_context->quick_cleanups);
    my_context->quick_cleanups = NULL;
    my_context->quick_clean_cap = 0;
}
