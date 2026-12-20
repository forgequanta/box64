// SPDX-License-Identifier: MIT
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>

#include "cleanup.h"
#include "elfs/elfloader_private.h"
#include "librarian.h"
#include "box64context.h"
#include "debug.h"
#include "callback.h"
#include "emu/x64emu_private.h"

typedef struct cleanup_s {
    void*       f;
    int         arg;
    void*       a;
} cleanup_t;

/* Protects every cleanup list mutation/pop: per-ELF h->cleanups,
 * context-wide my_context->cleanups, quick_cleanups and per-emu thread
 * cleanups. Callbacks are always executed after releasing this mutex. */
static pthread_mutex_t cleanup_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t cleanup_atfork_once = PTHREAD_ONCE_INIT;

/* Process-level gate for CallAllCleanup: only one thread executes process
 * cleanup at a time; concurrent callers wait for completion and then return
 * (single execution, never truncate in-progress cleanup, no duplicate drain).
 * cleanup_gate_owned is per-thread so a cleanup callback re-entering
 * CallAllCleanup/__cxa_finalize(NULL) returns immediately instead of waiting
 * on itself. */
static pthread_mutex_t cleanup_gate_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cleanup_gate_cond = PTHREAD_COND_INITIALIZER;
static int cleanup_gate_busy = 0;
static _Thread_local int cleanup_gate_owned = 0;

static void weft_run_guest_cleanup_cb(x64emu_t* emu, uintptr_t f,
                                      int arg, void* a)
{
    int ld = weft_libloader_release_for_callback();
    RunFunctionWithEmu(emu, 0, f, arg, a);
    weft_libloader_reacquire_after_callback(ld);
}

static void weft_run_guest_quick_cleanup_cb(x64emu_t* emu, uintptr_t f,
                                            int status)
{
    int ld = weft_libloader_release_for_callback();
    RunFunctionWithEmu(emu, 0, f, 2, NULL, status);
    weft_libloader_reacquire_after_callback(ld);
}

static void atfork_child_cleanup(void)
{
    /* The child is single-threaded; reset the cleanup locks/gate that another
     * thread may have held at the fork point so __cxa_finalize cannot hang. */
    pthread_mutex_init(&cleanup_mutex, NULL);
    pthread_mutex_init(&cleanup_gate_mutex, NULL);
    pthread_cond_init(&cleanup_gate_cond, NULL);
    cleanup_gate_busy = 0;
    cleanup_gate_owned = 0;
}

static void cleanup_register_atfork_once(void)
{
    (void)pthread_atfork(NULL, NULL, atfork_child_cleanup);
}

void weft_cleanup_register_atfork(void)
{
    (void)pthread_once(&cleanup_atfork_once, cleanup_register_atfork_once);
}

static int cleanup_array_push(cleanup_t** list, int* size, int* cap,
                              void* f, int arg, void* a)
{
    if (*size == *cap) {
        int new_cap = *cap + 32;
        cleanup_t* grown = (cleanup_t*)box_realloc(*list,
                                                   sizeof(cleanup_t) * new_cap);
        if (!grown)
            return 0;
        *list = grown;
        *cap = new_cap;
    }
    (*list)[*size].arg = arg;
    (*list)[*size].a = a;
    (*list)[*size].f = f;
    (*size)++;
    return 1;
}

void AddCleanup(x64emu_t *emu, void *p)
{
    (void)emu;
    weft_cleanup_register_atfork();

    pthread_mutex_lock(&cleanup_mutex);
    if (my_context)
        (void)cleanup_array_push(&my_context->cleanups,
                                 &my_context->clean_sz,
                                 &my_context->clean_cap, p, 0, NULL);
    pthread_mutex_unlock(&cleanup_mutex);
}

void AddCleanup1Arg(x64emu_t *emu, void *p, void* a, elfheader_t* h)
{
    int use_global;
    (void)emu;
    weft_cleanup_register_atfork();
    if (!h)
        h = my_context->elfs ? my_context->elfs[0] : NULL;

    use_global = (h == NULL);
    pthread_mutex_lock(&cleanup_mutex);
    if (use_global) {
        // no main executable (libbox64/weft mode): use the context-wide cleanup list
        if (my_context)
            (void)cleanup_array_push(&my_context->cleanups,
                                     &my_context->clean_sz,
                                     &my_context->clean_cap, p, 1, a);
    } else {
        (void)cleanup_array_push(&h->cleanups, &h->clean_sz, &h->clean_cap,
                                 p, 1, a);
    }
    pthread_mutex_unlock(&cleanup_mutex);
}

void AddQuickCleanup(x64emu_t *emu, void *p)
{
    (void)emu;
    pthread_mutex_lock(&cleanup_mutex);
    if (my_context)
        (void)cleanup_array_push(&my_context->quick_cleanups,
                                 &my_context->quick_clean_sz,
                                 &my_context->quick_clean_cap, p, 0, NULL);
    pthread_mutex_unlock(&cleanup_mutex);
}

void AddThreadCleanup(x64emu_t *emu, void *p, void* a)
{
    if(!emu)
        return;
    pthread_mutex_lock(&cleanup_mutex);
    if(emu->clean_sz == emu->clean_cap) {
        int new_cap = emu->clean_cap + 8;
        cleanup_t* grown = (cleanup_t*)box_realloc(emu->cleanups,
                                                   sizeof(cleanup_t) * new_cap);
        if (!grown) {
            pthread_mutex_unlock(&cleanup_mutex);
            return;
        }
        emu->cleanups = grown;
        emu->clean_cap = new_cap;
    }
    emu->cleanups[emu->clean_sz].arg = 1;
    emu->cleanups[emu->clean_sz].a = a;
    emu->cleanups[emu->clean_sz++].f = p;
    pthread_mutex_unlock(&cleanup_mutex);
}

void CallThreadCleanup(x64emu_t *emu)
{
    if(!emu)
        return;
    printf_log(LOG_DEBUG, "Calling thread_local destructors registered functions\n");
    for (;;) {
        cleanup_t cleanup;
        int have = 0;
        int remaining = 0;
        pthread_mutex_lock(&cleanup_mutex);
        if(emu->cleanups && emu->clean_sz > 0) {
            cleanup = emu->cleanups[--emu->clean_sz];
            remaining = emu->clean_sz;
            have = 1;
            if (emu->clean_sz == 0) {
                box_free(emu->cleanups);
                emu->cleanups = NULL;
                emu->clean_cap = 0;
            }
        } else if (emu->cleanups && emu->clean_sz == 0) {
            box_free(emu->cleanups);
            emu->cleanups = NULL;
            emu->clean_cap = 0;
        }
        pthread_mutex_unlock(&cleanup_mutex);
        if (!have)
            break;
        printf_log(LOG_DEBUG, "Call thread cleanup #%d (args:%d, arg:%p)\n",
                   remaining, cleanup.arg, cleanup.a);
        weft_run_guest_cleanup_cb(emu, (uintptr_t)cleanup.f, cleanup.arg,
                                  cleanup.a);
    }
}

/* Run current-thread TLS destructors belonging to h, up to max_exec entries.
 * Returns the number executed. Callbacks run outside cleanup_mutex; entries
 * registered during callbacks are picked up by later iterations/budget. */
int CallThreadCleanupForElfBudget(x64emu_t *emu, elfheader_t *h,
                                  int max_exec)
{
    int executed = 0;
    if (!emu || !h || max_exec <= 0)
        return 0;
    for (;;) {
        cleanup_t cleanup;
        int found = 0;
        if (executed >= max_exec)
            break;
        pthread_mutex_lock(&cleanup_mutex);
        if (emu->cleanups && emu->clean_sz > 0) {
            for (int i = emu->clean_sz - 1; i >= 0; --i) {
                if (IsAddressInElfSpace(h, (uintptr_t)emu->cleanups[i].f)) {
                    cleanup = emu->cleanups[i];
                    if (i != emu->clean_sz - 1) {
                        memmove(&emu->cleanups[i], &emu->cleanups[i + 1],
                                (size_t)(emu->clean_sz - i - 1) *
                                    sizeof(cleanup_t));
                    }
                    emu->clean_sz--;
                    found = 1;
                    break;
                }
            }
            if (emu->clean_sz == 0 && emu->cleanups) {
                box_free(emu->cleanups);
                emu->cleanups = NULL;
                emu->clean_cap = 0;
            }
        }
        pthread_mutex_unlock(&cleanup_mutex);
        if (!found)
            break;
        executed++;
        weft_run_guest_cleanup_cb(emu, (uintptr_t)cleanup.f, cleanup.arg,
                                  cleanup.a);
    }
    return executed;
}

/* Run only current-thread TLS destructors whose function address belongs to
 * the guest ELF being unloaded, while that DSO is still mapped. Bounded to
 * avoid an infinite self-reregistering destructor loop; remaining entries for
 * this ELF are discarded with a diagnostic rather than left dangling after
 * unmap. */
void CallThreadCleanupForElf(x64emu_t *emu, elfheader_t *h)
{
    if (!emu || !h)
        return;
    (void)CallThreadCleanupForElfBudget(emu, h, 4096);
    if (CallThreadCleanupHasPendingForElf(emu, h)) {
        printf_log(LOG_NONE,
                   "Error: TLS destructor for ELF %s kept re-registering; "
                   "discarding remaining entries before unmap\n",
                   h->name ? h->name : "(unknown)");
        CallThreadCleanupDiscardForElf(emu, h);
    }
}

void CallThreadCleanupDiscardForElf(x64emu_t *emu, elfheader_t *h)
{
    if (!emu || !h)
        return;
    pthread_mutex_lock(&cleanup_mutex);
    if (emu->cleanups && emu->clean_sz > 0) {
        int dst = 0;
        for (int i = 0; i < emu->clean_sz; ++i) {
            if (IsAddressInElfSpace(h, (uintptr_t)emu->cleanups[i].f))
                continue;
            if (dst != i)
                emu->cleanups[dst] = emu->cleanups[i];
            dst++;
        }
        emu->clean_sz = dst;
        if (emu->clean_sz == 0 && emu->cleanups) {
            box_free(emu->cleanups);
            emu->cleanups = NULL;
            emu->clean_cap = 0;
        }
    }
    pthread_mutex_unlock(&cleanup_mutex);
}

int CallThreadCleanupHasPending(x64emu_t *emu)
{
    int pending = 0;
    if (!emu)
        return 0;
    pthread_mutex_lock(&cleanup_mutex);
    pending = emu->clean_sz > 0;
    pthread_mutex_unlock(&cleanup_mutex);
    return pending;
}

int CallThreadCleanupHasPendingForElf(x64emu_t *emu, elfheader_t *h)
{
    int pending = 0;
    if (!emu || !h)
        return 0;
    pthread_mutex_lock(&cleanup_mutex);
    if (emu->cleanups && emu->clean_sz > 0) {
        for (int i = emu->clean_sz - 1; i >= 0; --i) {
            if (IsAddressInElfSpace(h, (uintptr_t)emu->cleanups[i].f)) {
                pending = 1;
                break;
            }
        }
    }
    pthread_mutex_unlock(&cleanup_mutex);
    return pending;
}

void CallThreadCleanupDiscard(x64emu_t *emu)
{
    if (!emu)
        return;
    pthread_mutex_lock(&cleanup_mutex);
    if (emu->cleanups) {
        box_free(emu->cleanups);
        emu->cleanups = NULL;
    }
    emu->clean_sz = 0;
    emu->clean_cap = 0;
    pthread_mutex_unlock(&cleanup_mutex);
}

void CallCleanup(x64emu_t *emu, elfheader_t* h)
{
    printf_log(LOG_DEBUG, "Calling atexit registered functions for elf: %p/%s\n", h, h?h->name:"(nil)");
    if(!h)
        return;
    for (;;) {
        cleanup_t cleanup;
        int have = 0;
        int remaining = 0;
        pthread_mutex_lock(&cleanup_mutex);
        if (h->clean_sz > 0 && h->cleanups) {
            cleanup = h->cleanups[--h->clean_sz];
            remaining = h->clean_sz;
            have = 1;
            if (h->clean_sz == 0) {
                box_free(h->cleanups);
                h->cleanups = NULL;
                h->clean_cap = 0;
            }
        }
        pthread_mutex_unlock(&cleanup_mutex);
        if (!have)
            break;
        printf_log(LOG_DEBUG, "Call cleanup #%d (args:%d, arg:%p)\n",
                   remaining, cleanup.arg, cleanup.a);
        weft_run_guest_cleanup_cb(emu, (uintptr_t)cleanup.f, cleanup.arg,
                                  cleanup.a);
    }
}

void CallAllCleanup(x64emu_t *emu)
{
    if (!my_context || !emu)
        return;

    if (cleanup_gate_owned) {
        /* Same-thread reentry from a cleanup callback (for example
         * __cxa_finalize(NULL) inside an atexit handler): the outer drain
         * owns the gate and has already popped/owns the active entries.
         * Never wait on ourselves and never duplicate callbacks. */
        return;
    }

    pthread_mutex_lock(&cleanup_gate_mutex);
    if (cleanup_gate_busy) {
        /* Another thread owns process cleanup. Wait until its drain completes
         * so callers such as a concurrent exit() cannot terminate the process
         * early or run callbacks twice; cleanup was already done by the
         * owner. */
        while (cleanup_gate_busy)
            pthread_cond_wait(&cleanup_gate_cond, &cleanup_gate_mutex);
        pthread_mutex_unlock(&cleanup_gate_mutex);
        return;
    }
    cleanup_gate_busy = 1;
    cleanup_gate_owned = 1;
    pthread_mutex_unlock(&cleanup_gate_mutex);

    // Run per-ELF cleanup lists (__cxa_atexit/atexit associated with a DSO)
    // in reverse load order, then the context-wide fallback list.
    for (int i = my_context->elfsize - 1; i >= 0; --i) {
        elfheader_t* h = my_context->elfs ? my_context->elfs[i] : NULL;
        if (h)
            CallCleanup(emu, h);
    }
    printf_log(LOG_DEBUG, "Calling atexit registered functions\n");
    for (;;) {
        cleanup_t cleanup;
        int have = 0;
        int remaining = 0;
        pthread_mutex_lock(&cleanup_mutex);
        if (my_context->clean_sz > 0 && my_context->cleanups) {
            cleanup = my_context->cleanups[--my_context->clean_sz];
            remaining = my_context->clean_sz;
            have = 1;
        } else {
            box_free(my_context->cleanups);
            my_context->cleanups = NULL;
            my_context->clean_sz = 0;
            my_context->clean_cap = 0;
        }
        pthread_mutex_unlock(&cleanup_mutex);
        if (!have)
            break;
        printf_log(LOG_DEBUG, "Call cleanup #%d\n", remaining);
        weft_run_guest_cleanup_cb(emu, (uintptr_t)cleanup.f, cleanup.arg,
                                  cleanup.a);
    }

    pthread_mutex_lock(&cleanup_gate_mutex);
    cleanup_gate_owned = 0;
    cleanup_gate_busy = 0;
    pthread_cond_broadcast(&cleanup_gate_cond);
    pthread_mutex_unlock(&cleanup_gate_mutex);
}

void CallQuickCleanup(x64emu_t *emu, int status)
{
    printf_log(LOG_DEBUG, "Calling at_quick_exit registered functions\n");
    if (!my_context)
        return;
    for (;;) {
        cleanup_t cleanup;
        int have = 0;
        pthread_mutex_lock(&cleanup_mutex);
        if (my_context->quick_clean_sz > 0 && my_context->quick_cleanups) {
            cleanup = my_context->quick_cleanups[--my_context->quick_clean_sz];
            have = 1;
        } else {
            box_free(my_context->quick_cleanups);
            my_context->quick_cleanups = NULL;
            my_context->quick_clean_sz = 0;
            my_context->quick_clean_cap = 0;
        }
        pthread_mutex_unlock(&cleanup_mutex);
        if (!have)
            break;
        weft_run_guest_quick_cleanup_cb(emu, (uintptr_t)cleanup.f, status);
    }
}
