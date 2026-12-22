// SPDX-License-Identifier: MIT
// __USE_UNIX98 is needed for sttype / gettype definition
#define __USE_UNIX98
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <errno.h>
#include <limits.h>
#include <setjmp.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#include <linux/futex.h>
#endif

#include "x64_signals.h"
#include "os.h"
#include "debug.h"
#include "box64context.h"
#include "threads.h"
#include "emu/x64emu_private.h"
#include "x64emu.h"
#include "box64stack.h"
#include "box64cpu.h"
#include "box64cpu_util.h"
#include "callback.h"
#include "cleanup.h"
#include "custommem.h"
#include "khash.h"
#include "emu/x64run_private.h"
#include "x64trace.h"
#include "bridge.h"
#include "myalign.h"
#include "x64tls.h"
#include "cpumask.h"
#ifdef DYNAREC
#include "dynablock.h"
#include "dynarec/native_lock.h"
#endif
#ifdef BOX32
#include "box32.h"
#include "threads32.h"
#endif
#include <stdatomic.h>

_Atomic int g_active_emu_workers = 0;
//void _pthread_cleanup_push_defer(void* buffer, void* routine, void* arg);	// declare hidden functions
//void _pthread_cleanup_pop_restore(void* buffer, int exec);
typedef void (*vFppp_t)(void*, void*, void*);
typedef void (*vFpi_t)(void*, int);
typedef int (*iFppip_t)(void*, void*, int, void*);
typedef int (*iFli_t)(pthread_t, int);
typedef struct emuthread_s emuthread_t;

static vFppp_t real_pthread_cleanup_push_defer = NULL;
static vFpi_t real_pthread_cleanup_pop_restore = NULL;
static iFppip_t real_pthread_cond_clockwait = NULL;
#ifndef HAVE__PTHREAD_CLEANUP_PUSH
void _pthread_cleanup_push(void* buffer, void* routine, void* arg);	// declare hidden functions
#endif
#ifndef HAVE__PTHREAD_CLEANUP_POP
void _pthread_cleanup_pop(void* buffer, int exec);
#endif
// with glibc 2.34+, pthread_kill changed behaviour and might break some program, so using old version if possible
// it will be pthread_kill@GLIBC_2.17 on aarch64, but it's GLIBC_2.2.5 on x86_64
static iFli_t real_phtread_kill_old = NULL;

typedef struct threadstack_s {
	void* 	stack;
	size_t 	stacksize;
} threadstack_t;

typedef struct x64_unwind_buff_s {
	struct {
		jump_buff_x64_t		__cancel_jmp_buf;
		int					__mask_was_saved;
	} __cancel_jmp_buf[1];
	void *__pad[4];
} x64_unwind_buff_t __attribute__((__aligned__));

typedef void(*vFv_t)();

KHASH_MAP_INIT_INT64(threadstack, threadstack_t*)

void CleanStackSize(box64context_t* context)
{
	threadstack_t *ts;
	if(!context || !context->stacksizes)
		return;
	mutex_lock(&context->mutex_thread);
	kh_foreach_value(context->stacksizes, ts, box_free(ts));
	kh_destroy(threadstack, context->stacksizes);
	context->stacksizes = NULL;
	mutex_unlock(&context->mutex_thread);
}

void FreeStackSize(uintptr_t attr)
{
	kh_threadstack_t* map = my_context->stacksizes;
	if(!map) return;
	mutex_lock(&my_context->mutex_thread);
	khint_t k = kh_get(threadstack, map, attr);
	if(k!=kh_end(map)) {
		box_free(kh_value(map, k));
		kh_del(threadstack, map, k);
	}
	mutex_unlock(&my_context->mutex_thread);
}

void AddStackSize(uintptr_t attr, void* stack, size_t stacksize)
{
	if(!my_context->stacksizes)
		my_context->stacksizes = kh_init(threadstack);
	kh_threadstack_t* map = my_context->stacksizes;
	khint_t k;
	int ret;
	mutex_lock(&my_context->mutex_thread);
	k = kh_put(threadstack, map, attr, &ret);
	if(ret) kh_value(map, k) = (threadstack_t*)box_calloc(1, sizeof(threadstack_t));
	threadstack_t* ts = kh_value(map, k);
	ts->stack = stack;
	ts->stacksize = stacksize;
	mutex_unlock(&my_context->mutex_thread);
}

// return stack from attr (or from current emu if attr is not found..., wich is wrong but approximate enough?)
int GetStackSize(uintptr_t attr, void** stack, size_t* stacksize)
{
	if(my_context->stacksizes && attr) {
		mutex_lock(&my_context->mutex_thread);
		khint_t k = kh_get(threadstack, my_context->stacksizes, attr);
		if(k!=kh_end(my_context->stacksizes)) {
			threadstack_t* ts = kh_value(my_context->stacksizes, k);
			*stack = ts->stack;
			*stacksize = ts->stacksize;
			mutex_unlock(&my_context->mutex_thread);
			return 1;
		}
		mutex_unlock(&my_context->mutex_thread);
	}
	return 0;
}

void my_longjmp(x64emu_t* emu, /*struct __jmp_buf_tag __env[1]*/void *p, int32_t __val);
#ifdef BOX32
void my32_longjmp(x64emu_t* emu, /*struct __jmp_buf_tag __env[1]*/void *p, int32_t __val);
#endif

#ifdef BAD_PKILL
// tracking of threads that are alive
KHASH_MAP_INIT_INT64(threads, emuthread_t*)
static pthread_mutex_t threads_mutex = PTHREAD_MUTEX_INITIALIZER;
static kh_threads_t* threads_alive = NULL;

void add_thread(void* t, emuthread_t* et)
{
	pthread_mutex_lock(&threads_mutex);
	if(!threads_alive)
		threads_alive = kh_init(threads);
	khint_t k;
	int ret;
	k = kh_put(threads, threads_alive, (uintptr_t)t, &ret);
	kh_value(threads_alive, k) = et;
	pthread_mutex_unlock(&threads_mutex);
}
void del_thread(void* t)
{
	pthread_mutex_lock(&threads_mutex);
	if(threads_alive) {
		khint_t k;
		k = kh_get(threads, threads_alive, (uintptr_t)t);
		if(k!=kh_end(threads_alive))
			kh_del(threads, threads_alive, k);
	}
	pthread_mutex_unlock(&threads_mutex);
}
emuthread_t* get_thread(void* t)
{
	emuthread_t* ret = NULL;
	pthread_mutex_lock(&threads_mutex);
	if(threads_alive) {
		khint_t k;
		k = kh_get(threads, threads_alive, (uintptr_t)t);
		if(k!=kh_end(threads_alive))
			ret = kh_value(threads_alive, k);
	}
	pthread_mutex_unlock(&threads_mutex);
	return ret;
}
#endif

/* Host fork child cleanup: only the forking thread survives in the new
 * process, so active guest worker count and clone scratch ownership must be
 * reset. The current thread's emulator/TLS state is intentionally retained. */
static void weft_thread_registry_after_fork(void);

void weft_thread_reset_after_fork(void)
{
    extern void weft_pthread_once_reset_after_fork(void);
    extern void alternate_reset_after_fork(void);
    atomic_store_explicit(&g_active_emu_workers, 0, memory_order_relaxed);
    if(my_context)
        my_context->stack_clone_used = 0;
    weft_pthread_once_reset_after_fork();
    alternate_reset_after_fork();
    weft_thread_registry_after_fork();
#ifdef BAD_PKILL
    pthread_mutex_init(&threads_mutex, NULL);
    threads_alive = NULL;
#endif
}

static void* weft_alloc_guarded_stack(size_t requested, int is32bits, size_t* out_total)
{
    size_t page = box64_pagesize ? box64_pagesize : 4096;
    if (requested == 0 || requested > WEFT_PTHREAD_STACK_MAX ||
        requested > SIZE_MAX - (page - 1u))
        return MAP_FAILED;
    size_t usable = (requested + page - 1u) & ~(page - 1u);
    if (!usable || usable > SIZE_MAX - page)
        return MAP_FAILED;
    size_t total = usable + page;
    if (total > (size_t)INT_MAX)
        return MAP_FAILED;
    void* base;
    if (is32bits)
        base = mmap(NULL, total, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    else
        base = InternalMmap(NULL, total, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return MAP_FAILED;
    if (mprotect(base, page, PROT_NONE) != 0) {
        munmap(base, total);
        return MAP_FAILED;
    }
    setProtection_stack((uintptr_t)base, page, PROT_NONE);
    setProtection_stack((uintptr_t)base + page, usable,
                        PROT_READ | PROT_WRITE);
    if (out_total)
        *out_total = total;
    return base;
}

static pthread_key_t thread_key;
static int thread_key_ready = 0;

/* ------------------------------------------------------------------------- */
/* Per-thread emulator ownership registry (task 2.8)                         */
/* ------------------------------------------------------------------------- */
//
// emuthread_t is owned by its TLS slot for normal thread lifetime, but engine
// unload/reload can happen while host threads stay alive. This registry lets
// engine cleanup find and detach every emuthread bound to the released
// box64context_t, while thread exit and cleanup--who owns the allocation--
// are serialized by one mutex (never held while running guest code/freeing).

typedef struct weft_thread_node_s {
    struct weft_thread_node_s* next;
    emuthread_t* et;
    x64emu_t* emu;
    box64context_t* context;
    uint64_t generation;
    /* Set by emuthread_destroy on the owning thread before running guest TLS
     * destructors so concurrent cleanup does not free the same emu/node. */
    int destroying;
    /* Node is kept (with emu detached) after engine cleanup while the owning
     * host thread remains alive so its TLS pointer never becomes stale. */
} weft_thread_node_t;

static pthread_mutex_t g_thread_reg_lock = PTHREAD_MUTEX_INITIALIZER;
static weft_thread_node_t* g_thread_nodes = NULL;
static box64context_t* g_thread_active_context = NULL;
static uint64_t g_thread_active_generation = 0;

static void weft_thread_registry_after_fork(void)
{
    emuthread_t* current = NULL;
    weft_thread_node_t** link;
    if (thread_key_ready)
        current = (emuthread_t*)pthread_getspecific(thread_key);
    pthread_mutex_init(&g_thread_reg_lock, NULL);
    /* Vanished threads cannot run cleanup in the child. Drop their nodes
     * without allocating/freeing (locks held at fork point may belong to
     * vanished threads); their TLS state is unreachable. */
    link = &g_thread_nodes;
    while (*link) {
        weft_thread_node_t* node = *link;
        if (!current || node->et != current) {
            *link = node->next;
            if (node->et)
                node->et->emu = NULL;
            continue;
        }
        node->destroying = 0;
        link = &node->next;
    }
}

static weft_thread_node_t* weft_node_find_et_locked(emuthread_t* et)
{
    weft_thread_node_t* node;
    for (node = g_thread_nodes; node; node = node->next) {
        if (node->et == et)
            return node;
    }
    return NULL;
}

static int weft_thread_node_register_ex(emuthread_t* et, x64emu_t* emu)
{
    weft_thread_node_t* node;
    box64context_t* context;
    if (!et)
        return 0;
    pthread_mutex_lock(&g_thread_reg_lock);
    context = emu ? emu->context : g_thread_active_context;
    node = weft_node_find_et_locked(et);
    if (!node) {
        node = (weft_thread_node_t*)box_calloc(1, sizeof(*node));
        if (node) {
            node->et = et;
            node->next = g_thread_nodes;
            g_thread_nodes = node;
        }
    }
    if (node) {
        node->et = et;
        node->emu = emu;
        node->context = context;
        node->generation = g_thread_active_generation;
        node->destroying = 0;
    }
    pthread_mutex_unlock(&g_thread_reg_lock);
    return node != NULL;
}

static void weft_thread_node_register(emuthread_t* et, x64emu_t* emu)
{
    (void)weft_thread_node_register_ex(et, emu);
}

static void weft_thread_node_unlink_locked(weft_thread_node_t* target)
{
    weft_thread_node_t** link = &g_thread_nodes;
    while (*link) {
        if (*link == target) {
            *link = target->next;
            return;
        }
        link = &(*link)->next;
    }
}

/* Used only for a failed pthread_create in my_pthread_create/
 * my_prepare_thread where no worker thread ever observed this et. */
static void weft_thread_node_unregister_rollback(emuthread_t* et)
{
    weft_thread_node_t* node;
    if (!et)
        return;
    pthread_mutex_lock(&g_thread_reg_lock);
    node = weft_node_find_et_locked(et);
    if (node) {
        weft_thread_node_unlink_locked(node);
        node->et = NULL;
        node->emu = NULL;
        et->emu = NULL;
    }
    pthread_mutex_unlock(&g_thread_reg_lock);
    if (node)
        box_free(node);
}

static int weft_thread_emu_matches_locked(x64emu_t* emu,
                                          box64context_t* context,
                                          uint64_t generation)
{
    weft_thread_node_t* node;
    if (!emu || !context || emu->context != context)
        return 0;
    for (node = g_thread_nodes; node; node = node->next) {
        if (node->emu == emu && node->et && node->et->emu == emu) {
            return node->context == context &&
                   node->generation == generation;
        }
    }
    return 0;
}

int weft_thread_emu_matches(x64emu_t* emu, box64context_t* context,
                            uint64_t generation)
{
    int ok;
    pthread_mutex_lock(&g_thread_reg_lock);
    ok = weft_thread_emu_matches_locked(emu, context, generation);
    pthread_mutex_unlock(&g_thread_reg_lock);
    return ok;
}

void weft_thread_context_begin(box64context_t* context, uint64_t generation)
{
    pthread_mutex_lock(&g_thread_reg_lock);
    g_thread_active_context = context;
    g_thread_active_generation = generation;
    pthread_mutex_unlock(&g_thread_reg_lock);
}

static int weft_node_matches_locked(const weft_thread_node_t* node,
                                    box64context_t* context,
                                    uint64_t generation)
{
    return node->context == context &&
           (generation == 0 || node->generation == generation);
}

/* Detach/free all nodes belonging to context/generation in fixed-size stack
 * batches (the teardown path cannot fail on allocation). The caller guarantees
 * no concurrent valid guest use at final unload; destroy-in-progress nodes are
 * skipped and owned by their exiting thread. */
static void weft_thread_detach_nodes(box64context_t* context,
                                     uint64_t generation,
                                     emuthread_t* skip_et)
{
    pthread_mutex_lock(&g_thread_reg_lock);
    for (;;) {
        x64emu_t* batch[32];
        size_t nbatch = 0;
        int more = 0;
        for (weft_thread_node_t* n = g_thread_nodes; n; n = n->next) {
            if (!weft_node_matches_locked(n, context, generation))
                continue;
            if (skip_et && n->et == skip_et)
                continue;
            if (n->destroying)
                continue;
            if (n->emu && nbatch == sizeof(batch) / sizeof(batch[0])) {
                more = 1;
                break;
            }
            if (n->emu)
                batch[nbatch++] = n->emu;
            n->emu = NULL;
            n->context = NULL;
            n->generation = 0;
            n->destroying = 0;
            if (n->et)
                n->et->emu = NULL;
        }
        pthread_mutex_unlock(&g_thread_reg_lock);
        for (size_t i = 0; i < nbatch; ++i) {
            x64emu_t* emu = batch[i];
            if (!emu)
                continue;
            CallThreadCleanupDiscard(emu);
            FreeX64Emu(&emu);
        }
        if (!more)
            break;
        pthread_mutex_lock(&g_thread_reg_lock);
    }
}

void weft_thread_context_end(box64context_t* context, uint64_t generation)
{
    emuthread_t* current = NULL;
    pthread_mutex_lock(&g_thread_reg_lock);
    g_thread_active_context = NULL;
    g_thread_active_generation = 0;
    pthread_mutex_unlock(&g_thread_reg_lock);
    if (thread_key_ready)
        current = (emuthread_t*)pthread_getspecific(thread_key);
    /* Engine cleanup already ran guest TLS cleanup before closing DSOs; do
     * not execute detached guest code after dlclose from this path. */
    weft_thread_detach_nodes(context, generation, current);
}

void emuthread_destroy(void* p)
{
	emuthread_t *et = (emuthread_t*)p;
	x64emu_t* emu = NULL;
	weft_thread_node_t* node = NULL;
	if(!et)
		return;
	/* Find and mark the node while it stays in the registry: engine cleanup
	 * must wait until our guest TLS destructors and emu free complete. If no
	 * node owns this pointer it was already retired/cleaned (do not
	 * dereference the stale pointer). */
	pthread_mutex_lock(&g_thread_reg_lock);
	node = weft_node_find_et_locked(et);
	if (!node || node->destroying) {
		pthread_mutex_unlock(&g_thread_reg_lock);
		return;
	}
	node->destroying = 1;
	emu = et->emu;
	node->emu = emu;
	pthread_mutex_unlock(&g_thread_reg_lock);
	#ifdef BOX32
	if(et->is32bits && !et->join && et->fnc)
		to_hash_d(et->self);
	#endif
	if(emu) {
		CallThreadCleanup(emu);
	}
	pthread_mutex_lock(&g_thread_reg_lock);
	et->emu = NULL;
	node->emu = NULL;
	node->et = NULL;
	pthread_mutex_unlock(&g_thread_reg_lock);
	if(emu) {
		FreeX64Emu(&emu);
	}
	#ifdef BAD_PKILL
	del_thread((void*)et->self);
	#endif
	box_free(et);
	pthread_mutex_lock(&g_thread_reg_lock);
	weft_thread_node_unlink_locked(node);
	pthread_mutex_unlock(&g_thread_reg_lock);
	box_free(node);
}

static void emuthread_cancel(void* p)
{
	emuthread_t *et = (emuthread_t*)p;
	if(!et)
		return;
	// check cancels threads
	for(int i=et->cancel_size-1; i>=0; --i) {
		et->emu->flags.quitonlongjmp = 0;
		et->emu->quit = 0;
		#ifdef BOX32
		if(et->is32bits)
			my32_longjmp(et->emu, ((i386_unwind_buff_t*)et->cancels[i])->__cancel_jmp_buf, 1);
		else
		#endif
			my_longjmp(et->emu, ((x64_unwind_buff_t*)et->cancels[i])->__cancel_jmp_buf, 1);
		DynaRun(et->emu);	// will return after a __pthread_unwind_next()
	}
	#ifdef BOX32
	/*if(box64_is32bits)
		to_hash_d(et->self);*/ // not removing hash for old pthread_t
	#endif
	box_free(et->cancels);
	et->cancels=NULL;
	et->cancel_size = et->cancel_cap = 0;
	atomic_fetch_sub_explicit(&g_active_emu_workers, 1, memory_order_relaxed);
}
void thread_forget_emu()
{
	if(thread_key_ready)
		pthread_setspecific(thread_key, NULL);
}
void thread_set_emu(x64emu_t* emu)
{
	if(!thread_key_ready)
		return;
	emuthread_t *et = (emuthread_t*)pthread_getspecific(thread_key);
	if(!emu) {
		/* Clear TLS before running the destructor so it cannot observe or
		 * re-enter a stale et pointer. */
		pthread_setspecific(thread_key, NULL);
		if(et) emuthread_destroy(et);
		return;
	}
	if(!et) {
		et = (emuthread_t*)box_calloc(1, sizeof(emuthread_t));
		if(!et)
			return;
	} else {
		if(et->emu != NULL && et->emu != emu)
			FreeX64Emu(&et->emu);
	}
	et->emu = emu;
	et->emu->type = EMUTYPE_MAIN;
	weft_thread_node_register(et, emu);
	#ifdef BOX32
	if(box64_is32bits) {
		et->is32bits = 1;
		et->self = (uintptr_t)pthread_self();
		et->hself = to_hash(et->self);
	}
	#endif
	#ifdef BAD_PKILL
	if(!et->self)
		et->self = (uintptr_t)pthread_self();
	add_thread((void*)et->self, et);
	#endif
	pthread_setspecific(thread_key, et);
}

int thread_emu_ready(void)
{
	return thread_key_ready;
}

x64emu_t* thread_get_emu_no_create(void)
{
	if(!thread_key_ready) return NULL;
	emuthread_t* et = (emuthread_t*)pthread_getspecific(thread_key);
	return et ? et->emu : NULL;
}

extern int box64_quit;
static x64emu_t* weft_thread_create_lazy_emu(void)
{
	if(!thread_key_ready)
		return NULL;
	// Lazily-created host-thread emulator: use the configured guest stack
	// size (including small 64KiB configurations) with a guard page.
	size_t stacksize = 256*1024;
	if (my_context && my_context->no_main_elf && my_context->stacksz)
		stacksize = my_context->stacksz;
	size_t total = 0;
	void* stack = weft_alloc_guarded_stack(stacksize, box64_is32bits, &total);
	if(stack==MAP_FAILED)
		return NULL;
	sigset_t sigs;
	sigemptyset(&sigs);
	sigaddset(&sigs, SIGSEGV);
	sigaddset(&sigs, SIGBUS);
	sigaddset(&sigs, SIGILL);
	pthread_sigmask(SIG_UNBLOCK, &sigs, NULL);
	x64emu_t *emu = NewX64Emu(my_context, my_context->exit_bridge, (uintptr_t)stack, (int)total, 1);
	if(!emu) {
		munmap(stack, total);
		freeProtection((uintptr_t)stack, total);
		return NULL;
	}
	SetupX64Emu(emu, NULL);
	refreshTLSData(emu);
	thread_set_emu(emu);
	return emu;
}

x64emu_t* thread_get_emu(void)
{
	if(!thread_key_ready) return NULL;
	emuthread_t *et = (emuthread_t*)pthread_getspecific(thread_key);
	if(et && et->emu) {
		int matches;
		pthread_mutex_lock(&g_thread_reg_lock);
		matches = weft_thread_emu_matches_locked(
			et->emu, my_context, g_thread_active_generation);
		pthread_mutex_unlock(&g_thread_reg_lock);
		if(matches)
			return et->emu;
		/* Stale TLS emulator (old engine context/generation): drop it before
		 * creating a replacement bound to the current context. */
		{
			x64emu_t* old = et->emu;
			et->emu = NULL;
			weft_thread_node_register(et, NULL);
			FreeX64Emu(&old);
		}
	}
	return weft_thread_create_lazy_emu();
}

emuthread_t* thread_get_et()
{
	return (emuthread_t*)pthread_getspecific(thread_key);
}

void thread_set_et(emuthread_t* et)
{
	if(!thread_key_ready)
		return;
	#ifdef BAD_PKILL
	if(et && !et->self)
		et->self = (uintptr_t)pthread_self();
	add_thread((void*)(et?et->self:(uintptr_t)pthread_self()), et);
	#endif
	if(et)
		weft_thread_node_register(et, et->emu);
	pthread_setspecific(thread_key, et);
}

static void* pthread_routine(void* p)
{
	atomic_fetch_add_explicit(&g_active_emu_workers, 1, memory_order_relaxed);
	// free current emuthread if it exist
	{
		void* t = pthread_getspecific(thread_key);
		if(t) {
			// not sure how this could happens
			printf_log(LOG_INFO, "Clean of an existing ET for Thread %04d\n", GetTID());
			pthread_setspecific(thread_key, NULL);
			emuthread_destroy(t);
		}
	}
	pthread_setspecific(thread_key, p);
	// call the function
	emuthread_t *et = (emuthread_t*)p;
	while(et->pthread_t_addr && !__atomic_load_n(&et->pthread_t_ready, __ATOMIC_ACQUIRE))
		SchedYield();
	et->emu->type = EMUTYPE_MAIN;
	// setup callstack and run...
	x64emu_t* emu = et->emu;
	#ifdef BAD_PKILL
	if(!et->self)
		et->self = (uintptr_t)pthread_self();
	add_thread((void*)et->self, et);
	#endif
	refreshTLSData(emu);
	Push64(emu, 0);	// PUSH 0 (backtrace marker: return address is 0)
	Push64(emu, 0);	// PUSH BP
	R_RBP = R_RSP;	// MOV BP, SP
	R_RSP -= 64;	// Guard zone
	R_RSP &= ~15LL;
	PushExit(emu);
	R_RIP = et->fnc;
	R_RDI = (uintptr_t)et->arg;
	pthread_cleanup_push(emuthread_cancel, p);
	DynaRun(emu);
	pthread_cleanup_pop(0);
	void* ret = (void*)R_RAX;
	atomic_fetch_sub_explicit(&g_active_emu_workers, 1, memory_order_relaxed);
	//void* ret = (void*)RunFunctionWithEmu(et->emu, 0, et->fnc, 1, et->arg);
	return ret;
}

#ifdef NOALIGN
#define PTHREAD_ATTR_ALIGN(A)
#define PTHREAD_ATTR_UNALIGN(A)
#define PTHREAD_ATTR(A) 	A
#else
#define PTHREAD_ATTR_ALIGN(A) pthread_attr_t aligned_attr = {0}; if(A) memcpy(&aligned_attr, A, 56)
#define PTHREAD_ATTR_UNALIGN(A) if(A) memcpy(A, &aligned_attr, 56)
#define PTHREAD_ATTR(A)		(A)?&aligned_attr:(pthread_attr_t*)(A)
#endif

EXPORT int my_pthread_attr_destroy(x64emu_t* emu, void* attr)
{
	if(emu->context->stacksizes)
		FreeStackSize((uintptr_t)attr);
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_destroy(PTHREAD_ATTR(attr));
	// no unaligned, it's destroyed
	return ret;
}

EXPORT int my_pthread_attr_getstack(x64emu_t* emu, void* attr, void** stackaddr, size_t* stacksize)
{
	PTHREAD_ATTR_ALIGN(attr);
	int ret = 0;
	if(!GetStackSize((uintptr_t)attr, stackaddr, stacksize))
		ret = pthread_attr_getstack(PTHREAD_ATTR(attr), stackaddr, stacksize);
//printf_log(LOG_INFO, "pthread_attr_getstack gives (%d) %p 0x%zx\n", ret, *stackaddr, *stacksize);
	return ret;
}

EXPORT int my_pthread_attr_setstack(x64emu_t* emu, void* attr, void* stackaddr, size_t stacksize)
{
	(void)emu;
	if(stacksize > WEFT_PTHREAD_STACK_MAX)
		return EINVAL;
	//Don't call actual setstack...
	//return pthread_attr_setstack(attr, stackaddr, stacksize);
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setstacksize(PTHREAD_ATTR(attr), stacksize);
	PTHREAD_ATTR_UNALIGN(attr);
	if(ret == 0)
		AddStackSize((uintptr_t)attr, stackaddr, stacksize);
	return ret;
}

EXPORT int my_pthread_attr_setstacksize(x64emu_t* emu, void* attr, size_t stacksize)
{
	(void)emu;
	if(stacksize > WEFT_PTHREAD_STACK_MAX)
		return EINVAL;
	//aarch64 have an PTHREAD_STACK_MIN of 131072 instead of 16384 on x86_64!
	if(stacksize<(size_t)PTHREAD_STACK_MIN)
		stacksize = PTHREAD_STACK_MIN;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setstacksize(PTHREAD_ATTR(attr), stacksize);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}

#ifndef NOALIGN
EXPORT int my_pthread_attr_getdetachstate(x64emu_t* emu, pthread_attr_t* attr, int *state)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	return pthread_attr_getdetachstate(PTHREAD_ATTR(attr), state);
}
EXPORT int my_pthread_attr_getguardsize(x64emu_t* emu, pthread_attr_t* attr, size_t* size)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	return pthread_attr_getguardsize(PTHREAD_ATTR(attr), size);
}
EXPORT int my_pthread_attr_getinheritsched(x64emu_t* emu, pthread_attr_t* attr, int* sched)
{
#ifndef TERMUX
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	return pthread_attr_getinheritsched(PTHREAD_ATTR(attr), sched);
#else
	(void)emu; (void)attr; (void)sched;
	return 0;
#endif
}
EXPORT int my_pthread_attr_getschedparam(x64emu_t* emu, pthread_attr_t* attr, void* param)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	return pthread_attr_getschedparam(PTHREAD_ATTR(attr), param);
}
EXPORT int my_pthread_attr_getschedpolicy(x64emu_t* emu, pthread_attr_t* attr, int* policy)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	return pthread_attr_getschedpolicy(PTHREAD_ATTR(attr), policy);
}
EXPORT int my_pthread_attr_getscope(x64emu_t* emu, pthread_attr_t* attr, int* scope)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	return pthread_attr_getscope(PTHREAD_ATTR(attr), scope);
}
EXPORT int my_pthread_attr_getstackaddr(x64emu_t* emu, pthread_attr_t* attr, void** addr)
{
	(void)emu;
	size_t size;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = 0;
	if(!GetStackSize((uintptr_t)attr, addr, &size ))
		ret = pthread_attr_getstack(PTHREAD_ATTR(attr), addr, &size);
//printf_log(LOG_INFO, "pthread_attr_getstackaddr gives %p\n", *addr);
	return ret;
}
EXPORT int my_pthread_attr_getstacksize(x64emu_t* emu, pthread_attr_t* attr, size_t* size)
{
	(void)emu;
	void* addr;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = 0;
	if(!GetStackSize((uintptr_t)attr, &addr, size ))
		ret = pthread_attr_getstack(PTHREAD_ATTR(attr), &addr, size);
	if(!*size)
		*size = 2*1024*1024;
	//return pthread_attr_getstacksize(getAlignedAttr(attr), size);
	return ret;
}
EXPORT int my_pthread_attr_init(x64emu_t* emu, pthread_attr_t* attr)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_init(PTHREAD_ATTR(attr));
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
#ifdef HAVE_PTHREAD_ATTR_GETAFFINITY_NP
EXPORT int my_pthread_attr_getaffinity_np(x64emu_t* emu, pthread_attr_t* attr, size_t cpusize, void* cpuset)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_getaffinity_np(PTHREAD_ATTR(attr), cpusize, cpuset);
	PTHREAD_ATTR_UNALIGN(attr);
	if(BOX64ENV(skipcpu)) {
		cpumask_shiftright(cpuset, cpusize, BOX64ENV(skipcpu));
		cpumask_maxcpu(cpuset, cpusize, BOX64ENV(maxcpu));
	}
	return ret;
}
#endif
#ifdef HAVE_PTHREAD_ATTR_SETAFFINITY_NP
EXPORT int my_pthread_attr_setaffinity_np(x64emu_t* emu, pthread_attr_t* attr, size_t cpusize, void* cpuset)
{
	(void)emu;
	uint8_t mask_[cpusize];
	cpu_set_t* cpuset_ = BOX64ENV(skipcpu)?(void*)mask_:cpuset;
	if(BOX64ENV(skipcpu)) {
		memcpy(mask_, cpuset, cpusize);
		cpumask_maxcpu(mask_, cpusize, BOX64ENV(maxcpu));
		cpumask_shiftleft(mask_, cpusize, BOX64ENV(skipcpu));
	}
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setaffinity_np(PTHREAD_ATTR(attr), cpusize, cpuset_);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
EXPORT int my_pthread_attr_setaffinity_np_old(x64emu_t* emu, pthread_attr_t* attr, void* cpuset)
{
	return my_pthread_attr_setaffinity_np(emu, attr, 128, cpuset);
}
#endif
EXPORT int my_pthread_attr_setdetachstate(x64emu_t* emu, pthread_attr_t* attr, int state)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setdetachstate(PTHREAD_ATTR(attr), state);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
EXPORT int my_pthread_attr_setguardsize(x64emu_t* emu, pthread_attr_t* attr, size_t size)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setguardsize(PTHREAD_ATTR(attr), size);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
EXPORT int my_pthread_attr_setinheritsched(x64emu_t* emu, pthread_attr_t* attr, int sched)
{
#ifndef TERMUX
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setinheritsched(PTHREAD_ATTR(attr), sched);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
#else
	(void)emu; (void)attr; (void)sched;
	return 0;
#endif
}
EXPORT int my_pthread_attr_setschedparam(x64emu_t* emu, pthread_attr_t* attr, void* param)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setschedparam(PTHREAD_ATTR(attr), param);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
EXPORT int my_pthread_attr_setschedpolicy(x64emu_t* emu, pthread_attr_t* attr, int policy)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setschedpolicy(PTHREAD_ATTR(attr), policy);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
EXPORT int my_pthread_attr_setscope(x64emu_t* emu, pthread_attr_t* attr, int scope)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_attr_setscope(PTHREAD_ATTR(attr), scope);
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
EXPORT int my_pthread_attr_setstackaddr(x64emu_t* emu, pthread_attr_t* attr, void* addr)
{
	size_t size = 2*1024*1024;
	void* pp = NULL;
	GetStackSize((uintptr_t)attr, &pp, &size);
	AddStackSize((uintptr_t)attr, addr, size);
	return 0;
	//return pthread_attr_setstackaddr(getAlignedAttr(attr), addr);
}
#ifndef ANDROID
EXPORT int my_pthread_getattr_np(x64emu_t* emu, pthread_t thread_id, pthread_attr_t* attr)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_getattr_np(thread_id, PTHREAD_ATTR(attr));
	PTHREAD_ATTR_UNALIGN(attr);
	if(!ret && thread_id==pthread_self()) {
		if(!emu->context->stacksizes) {
			emu->context->stacksizes = kh_init(threadstack);
		}
		void* stack = emu->init_stack;
		size_t sz = emu->size_stack;
//printf_log(LOG_INFO, "pthread_getattr_np called for self, stack=%p, sz=%lx\n", stack, sz);
		if (!sz) {
			// get default stack size
			pthread_attr_t attr;
			pthread_getattr_default_np(&attr);
			pthread_attr_getstacksize(&attr, &sz);
			pthread_attr_destroy(&attr);
			// should stack be adjusted?
		}
		AddStackSize((uintptr_t)attr, stack, sz);
	}
	return ret;
}
EXPORT int my_pthread_getattr_default_np(x64emu_t* emu, pthread_attr_t* attr)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_getattr_default_np(PTHREAD_ATTR(attr));
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
EXPORT int my_pthread_setattr_default_np(x64emu_t* emu, pthread_attr_t* attr)
{
	(void)emu;
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_setattr_default_np(PTHREAD_ATTR(attr));
	PTHREAD_ATTR_UNALIGN(attr);
	return ret;
}
#endif	//!ANDROID
#endif

EXPORT int my_pthread_create(x64emu_t *emu, void* t, void* attr, void* start_routine, void* arg)
{
	size_t stacksize = 2*1024*1024;	//default stack size is 2Mo
	if(my_context && my_context->no_main_elf && my_context->stacksz) {
		if(my_context->stacksz > WEFT_PTHREAD_STACK_MAX)
			return EINVAL;
		stacksize = (size_t)my_context->stacksz;
	}
	void* attr_stack = NULL;
	size_t attr_stacksize = 0;
	int own;
	void* stack = MAP_FAILED;
	size_t emu_stacksize = stacksize;

	if(attr) {
		size_t stsize = 0;
		PTHREAD_ATTR_ALIGN(attr);
		if(pthread_attr_getstacksize(PTHREAD_ATTR(attr), &stsize)==0) {
			if(stsize > WEFT_PTHREAD_STACK_MAX)
				return EINVAL;
			if(stsize) {
				stacksize = stsize;
				emu_stacksize = stacksize;
			}
		}
	}
	if(GetStackSize((uintptr_t)attr, &attr_stack, &attr_stacksize))
	{
		if(attr_stacksize == 0 || attr_stacksize > WEFT_PTHREAD_STACK_MAX)
			return EINVAL;
		stack = attr_stack;
		emu_stacksize = attr_stacksize;
		own = 0;
	} else {
		size_t total = 0;
		stack = weft_alloc_guarded_stack(stacksize, box64_is32bits, &total);
		if(stack!=MAP_FAILED)
			emu_stacksize = total;
		own = 1;
	}
	if(emu_stacksize > (size_t)INT_MAX) {
		if(own && stack!=MAP_FAILED) {
			munmap(stack, emu_stacksize);
			freeProtection((uintptr_t)stack, emu_stacksize);
		}
		return EINVAL;
	}

	emuthread_t *et = (emuthread_t*)box_calloc(1, sizeof(emuthread_t));
	if(!et) {
		if(own && stack!=MAP_FAILED) {
			munmap(stack, emu_stacksize);
			freeProtection((uintptr_t)stack, emu_stacksize);
		}
		return EAGAIN;
	}
    x64emu_t *emuthread = (stack!=MAP_FAILED) ? NewX64Emu(my_context, (uintptr_t)start_routine, (uintptr_t)stack, (int)emu_stacksize, own) : NULL;
	if(!emuthread) {
		if(own && stack!=MAP_FAILED) {
			munmap(stack, emu_stacksize);
			freeProtection((uintptr_t)stack, emu_stacksize);
		}
		box_free(et);
		return EAGAIN;
	}
	SetupX64Emu(emuthread, emu);
	//SetFS(emuthread, GetFS(emu));
	et->emu = emuthread;
	et->fnc = (uintptr_t)start_routine;
	et->arg = arg;
	et->pthread_t_addr = t;
	if(!weft_thread_node_register_ex(et, emuthread)) {
		/* Registration allocation failed: do not publish a worker or leak
		 * the emu/et/guarded stack. */
		weft_thread_node_unregister_rollback(et);
		FreeX64Emu(&emuthread);
		box_free(et);
		return EAGAIN;
	}
	#ifdef DYNAREC
	if(BOX64ENV(dynarec)) {
		// pre-creation of the JIT code for the entry point of the thread
		DBGetBlock(emu, (uintptr_t)start_routine, 1, 0);	// function wrapping are 64bits only on box64
	}
	if(BOX64ENV(nodynarec_delay)) {
		static int num_threads = 0;
		++num_threads;
		if(num_threads==2 && nodynarec_tree) {
			ranges_reset(&nodynarec_tree);
		}
	}
	#endif
	// create thread
	PTHREAD_ATTR_ALIGN(attr);
	int ret = pthread_create((pthread_t*)t, PTHREAD_ATTR(attr),
		pthread_routine, et);
	// no need too unalign for attr, it's const
	if(ret != 0) {
		/* Host thread creation failed: undo registry publication and release
		 * the emu (which also unmaps an owned guarded stack) and et. */
		weft_thread_node_unregister_rollback(et);
		FreeX64Emu(&emuthread);
		box_free(et);
		return ret;
	}
	// publish the guest pthread_t before the new thread runs guest code
	__atomic_store_n(&et->pthread_t_ready, 1, __ATOMIC_RELEASE);
	return 0;
}

void* my_prepare_thread(x64emu_t *emu, void* f, void* arg, size_t ssize, void** pet)
{
	if(ssize > WEFT_PTHREAD_STACK_MAX) {
		*pet = NULL;
		errno = EINVAL;
		return NULL;
	}
	size_t stacksize = ssize ? ssize : (size_t)(2*1024*1024);	//default stack size is 2Mo
	if(!ssize && my_context && my_context->no_main_elf && my_context->stacksz) {
		if(my_context->stacksz > WEFT_PTHREAD_STACK_MAX) {
			*pet = NULL;
			errno = EINVAL;
			return NULL;
		}
		stacksize = my_context->stacksz;
	}
	size_t total = 0;
	void* stack = weft_alloc_guarded_stack(stacksize, box64_is32bits, &total);
	if(stack==MAP_FAILED) {
		*pet = NULL;
		errno = EAGAIN;
		return NULL;
	}
	emuthread_t *et = (emuthread_t*)box_calloc(1, sizeof(emuthread_t));
	if(!et) {
		munmap(stack, total);
		freeProtection((uintptr_t)stack, total);
		*pet = NULL;
		errno = ENOMEM;
		return NULL;
	}
	x64emu_t *emuthread = NewX64Emu(emu->context, (uintptr_t)f, (uintptr_t)stack, (int)total, 1);
	if(!emuthread) {
		munmap(stack, total);
		freeProtection((uintptr_t)stack, total);
		box_free(et);
		*pet = NULL;
		errno = EAGAIN;
		return NULL;
	}
	SetupX64Emu(emuthread, emu					);
	//SetFS(emuthread, GetFS(emu));
	et->emu = emuthread;
	et->fnc = (uintptr_t)f;
	et->arg = arg;
	if(!weft_thread_node_register_ex(et, emuthread)) {
		weft_thread_node_unregister_rollback(et);
		FreeX64Emu(&emuthread);
		box_free(et);
		*pet = NULL;
		errno = EAGAIN;
		return NULL;
	}
	#ifdef DYNAREC
	if(BOX64ENV(dynarec)) {
		// pre-creation of the JIT code for the entry point of the thread
		DBGetBlock(emu, (uintptr_t)f, 1, 0);	// function wrapping are 64bits only on box64
	}
	#endif
	*pet =  et;
	return pthread_routine;
}

EXPORT void my___pthread_register_cancel(x64emu_t* emu, x64_unwind_buff_t* buff)
{
	emuthread_t *et = (emuthread_t*)pthread_getspecific(thread_key);
	if(et->cancel_cap == et->cancel_size) {
		et->cancel_cap+=8;
		et->cancels = box_realloc(et->cancels, sizeof(x64_unwind_buff_t*)*et->cancel_cap);
	}
	et->cancels[et->cancel_size++] = buff;
}

EXPORT void my___pthread_unregister_cancel(x64emu_t* emu, x64_unwind_buff_t* buff)
{
	emuthread_t *et = (emuthread_t*)pthread_getspecific(thread_key);
	for (int i=et->cancel_size-1; i>=0; --i) {
		if(et->cancels[i] == buff) {
			if(i!=et->cancel_size-1)
				memmove(et->cancels+i, et->cancels+i+1, sizeof(x64_unwind_buff_t*)*(et->cancel_size-i-1));
			et->cancel_size--;
		}
	}
}

EXPORT void my___pthread_unwind_next(x64emu_t* emu, x64_unwind_buff_t* buff)
{
	emu->quit = 1;
}

KHASH_MAP_INIT_INT(once, int)

#define SUPER() \
GO(0)			\
GO(1)			\
GO(2)			\
GO(3)			\
GO(4)			\
GO(5)			\
GO(6)			\
GO(7)			\
GO(8)			\
GO(9)			\
GO(10)			\
GO(11)			\
GO(12)			\
GO(13)			\
GO(14)			\
GO(15)			\
GO(16)			\
GO(17)			\
GO(18)			\
GO(19)			\
GO(20)			\
GO(21)			\
GO(22)			\
GO(23)			\
GO(24)			\
GO(25)			\
GO(26)			\
GO(27)			\
GO(28)			\
GO(29)

// cleanup_routine
#define GO(A)   \
static uintptr_t my_cleanup_routine_fct_##A = 0;  \
static void my_cleanup_routine_##A(void* a)    			\
{                                       		\
    RunFunction(my_cleanup_routine_fct_##A, 1, a);\
}
SUPER()
#undef GO
static void* findcleanup_routineFct(void* fct)
{
    if(!fct) return fct;
    if(GetNativeFnc((uintptr_t)fct))  return GetNativeFnc((uintptr_t)fct);
    #define GO(A) if(my_cleanup_routine_fct_##A == (uintptr_t)fct) return my_cleanup_routine_##A;
    SUPER()
    #undef GO
    #define GO(A) if(my_cleanup_routine_fct_##A == 0) {my_cleanup_routine_fct_##A = (uintptr_t)fct; return my_cleanup_routine_##A; }
    SUPER()
    #undef GO
    printf_log(LOG_NONE, "Warning, no more slot for pthread cleanup_routine callback\n");
    return NULL;
}

// key_dtor
#define GO(A)   \
static uintptr_t my_key_dtor_fct_##A = 0;  		\
static void my_key_dtor_##A(void* a)    		\
{                                       		\
    RunFunction(my_key_dtor_fct_##A, 1, a);		\
}
SUPER()
#undef GO
static void* findkey_dtorFct(void* fct)
{
    if(!fct) return fct;
    if(GetNativeFnc((uintptr_t)fct))  return GetNativeFnc((uintptr_t)fct);
    #define GO(A) if(my_key_dtor_fct_##A == (uintptr_t)fct) return my_key_dtor_##A;
    SUPER()
    #undef GO
    #define GO(A) if(my_key_dtor_fct_##A == 0) {my_key_dtor_fct_##A = (uintptr_t)fct; return my_key_dtor_##A; }
    SUPER()
    #undef GO
    printf_log(LOG_NONE, "Warning, no more slot for pthread key_dtor callback\n");
    return NULL;
}

#undef SUPER

/* Guest pthread_once uses glibc-compatible state encoding (0=uninitialized,
 * 1=in-progress, 2=done) with futex wait/wakeup and cleanup, plus a per-thread
 * callback frame chain so nested once calls do not clobber each other's
 * callback context. */
typedef struct weft_once_frame_s {
	x64emu_t* emu;
	void* cb;
	int* once;
	int is32;
	int aborted;
	struct weft_once_frame_s* prev;
} weft_once_frame_t;

static __thread weft_once_frame_t* weft_once_top = NULL;

#define WEFT_ONCE_ACTIVE_MAX 2048
typedef struct weft_once_active_s {
	int* once;
	uintptr_t owner;
	int used;
} weft_once_active_t;

static pthread_mutex_t g_once_active_lock = PTHREAD_MUTEX_INITIALIZER;
static weft_once_active_t g_once_active[WEFT_ONCE_ACTIVE_MAX];

static uintptr_t weft_once_owner(void)
{
	return (uintptr_t)pthread_self();
}

static void weft_once_wake(int* once)
{
#if defined(__linux__) && defined(SYS_futex) && defined(FUTEX_WAKE_PRIVATE)
	if (once)
		syscall(SYS_futex, once, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
#else
	(void)once;
#endif
}

static void weft_once_active_add(int* once)
{
	uintptr_t owner = weft_once_owner();
	pthread_mutex_lock(&g_once_active_lock);
	for (int i = 0; i < WEFT_ONCE_ACTIVE_MAX; ++i) {
		if (g_once_active[i].used &&
		    g_once_active[i].once == once &&
		    g_once_active[i].owner == owner) {
			pthread_mutex_unlock(&g_once_active_lock);
			return;
		}
	}
	int added = 0;
	for (int i = 0; i < WEFT_ONCE_ACTIVE_MAX; ++i) {
		if (!g_once_active[i].used) {
			g_once_active[i].once = once;
			g_once_active[i].owner = owner;
			g_once_active[i].used = 1;
			added = 1;
			break;
		}
	}
	if (!added)
		printf_log(LOG_NONE,
		           "weft: pthread_once active table full (%d entries); "
		           "fork/longjmp recovery may miss a control block\n",
		           WEFT_ONCE_ACTIVE_MAX);
	pthread_mutex_unlock(&g_once_active_lock);
}

static void weft_once_active_remove(int* once)
{
	uintptr_t owner = weft_once_owner();
	pthread_mutex_lock(&g_once_active_lock);
	for (int i = 0; i < WEFT_ONCE_ACTIVE_MAX; ++i) {
		if (g_once_active[i].used &&
		    g_once_active[i].once == once &&
		    g_once_active[i].owner == owner) {
			g_once_active[i].used = 0;
			g_once_active[i].once = NULL;
			g_once_active[i].owner = 0;
			break;
		}
	}
	pthread_mutex_unlock(&g_once_active_lock);
}

static void weft_once_reset_if_inprogress(int* once);
static void weft_once_active_remove_all_owner(void);

/* Called from guest longjmp paths: guest longjmp only rewrites emulator state
 * and does not unwind host pthread_once frames, so mark active callback frames
 * as aborted and detach the TLS chain. The enclosing my_pthread_once restores
 * the control block to uninitialized when its host call returns. */
void weft_pthread_once_abort_thread(void)
{
	for (weft_once_frame_t* f = weft_once_top; f; f = f->prev) {
		f->aborted = 1;
		weft_once_reset_if_inprogress(f->once);
	}
	weft_once_top = NULL;
	weft_once_active_remove_all_owner();
}

/* Fork child reset: make controls whose owner vanished in the parent
 * reusable and reinitialize the inherited active-table lock. */
void weft_pthread_once_reset_after_fork(void)
{
	uintptr_t owner = weft_once_owner();
	for (int i = 0; i < WEFT_ONCE_ACTIVE_MAX; ++i) {
		if (g_once_active[i].used && g_once_active[i].owner != owner) {
			weft_once_reset_if_inprogress(g_once_active[i].once);
			g_once_active[i].used = 0;
			g_once_active[i].once = NULL;
			g_once_active[i].owner = 0;
		}
	}
	pthread_mutex_init(&g_once_active_lock, NULL);
}

static void weft_once_reset_if_inprogress(int* once)
{
	if (!once)
		return;
	int expected = 1;
	if (__atomic_compare_exchange_n(once, &expected, 0, 0,
	                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		weft_once_wake(once);
}

static void weft_once_active_remove_all_owner(void)
{
	uintptr_t owner = weft_once_owner();
	pthread_mutex_lock(&g_once_active_lock);
	for (int i = 0; i < WEFT_ONCE_ACTIVE_MAX; ++i) {
		if (g_once_active[i].used && g_once_active[i].owner == owner) {
			g_once_active[i].used = 0;
			g_once_active[i].once = NULL;
			g_once_active[i].owner = 0;
		}
	}
	pthread_mutex_unlock(&g_once_active_lock);
}

static void weft_once_unwind_cleanup(void* arg)
{
	weft_once_frame_t* f = (weft_once_frame_t*)arg;
	if (!f)
		return;
	f->aborted = 1;
	weft_once_reset_if_inprogress(f->once);
	weft_once_active_remove(f->once);
	if (weft_once_top == f)
		weft_once_top = f->prev;
}

static void weft_once_run_callback(weft_once_frame_t* f)
{
	x64emu_t* emu = f->emu;
	uintptr_t oldip = R_RIP;
	int old_quit = emu->quit;
	int oldlong = emu->flags.quitonlongjmp;
	weft_once_active_add(f->once);
	pthread_cleanup_push(weft_once_unwind_cleanup, f);
	emu->quit = 0;
	emu->flags.quitonlongjmp = 1;
#ifdef BOX32
	if (f->is32) {
		Push_32(emu, R_EBP);
		R_EBP = R_ESP;
		R_ESP -= 0x200;
		R_ESP &= ~63LL;
		DynaCall(emu, (uintptr_t)f->cb, 0);
		if (oldip == R_RIP) {
			R_ESP = R_EBP;
			R_EBP = Pop32(emu);
		}
	} else
#endif
	{
		Push64(emu, R_RBP);
		R_RBP = R_RSP;
		R_RSP &= ~63LL;
		DynaCall(emu, (uintptr_t)f->cb, 0);
		if (oldip == R_RIP) {
			R_RSP = R_RBP;
			R_RBP = Pop64(emu);
		}
	}
	emu->quit = old_quit;
	emu->flags.quitonlongjmp = oldlong;
	pthread_cleanup_pop(0);
}

static void weft_once_futex_wait(int* once)
{
#if defined(__linux__) && defined(SYS_futex) && defined(FUTEX_WAIT_PRIVATE)
	if (syscall(SYS_futex, once, FUTEX_WAIT_PRIVATE, 1, NULL, NULL, 0) != 0 &&
	    errno != EAGAIN && errno != EINTR)
		sched_yield();
#else
	(void)once;
	sched_yield();
#endif
}

int weft_pthread_once_common(x64emu_t* emu, int* once, void* cb, int is32)
{
	int saved_errno = errno;
	if (!emu || !once || !cb ||
	    ((uintptr_t)once & (sizeof(int) - 1)) != 0) {
		errno = saved_errno;
		return EINVAL;
	}
	/* Register before the CAS/wait loop so a concurrent fork can always see
	 * this thread's attempt and reset controls owned by vanished threads. */
	weft_once_active_add(once);
	for (;;) {
		int v = __atomic_load_n(once, __ATOMIC_ACQUIRE);
		if (v == 2) {
			weft_once_active_remove(once);
			errno = saved_errno;
			return 0;
		}
		if (v == 1) {
			weft_once_futex_wait(once);
			continue;
		}
		if (v != 0) {
			sched_yield();
			continue;
		}
		int expected = 0;
		if (!__atomic_compare_exchange_n(once, &expected, 1, 0,
		                                 __ATOMIC_ACQ_REL,
		                                 __ATOMIC_ACQUIRE))
			continue;

		weft_once_frame_t frame;
		frame.emu = emu;
		frame.cb = cb;
		frame.once = once;
		frame.is32 = is32;
		frame.aborted = 0;
		frame.prev = weft_once_top;
		weft_once_top = &frame;

		weft_once_run_callback(&frame);

		if (weft_once_top == &frame)
			weft_once_top = frame.prev;
		weft_once_active_remove(once);
		if (!frame.aborted) {
			__atomic_store_n(once, 2, __ATOMIC_RELEASE);
			weft_once_wake(once);
		}
		errno = saved_errno;
		return 0;
	}
}

int EXPORT my_pthread_once(x64emu_t* emu, int* once, void* cb)
{
	return weft_pthread_once_common(emu, once, cb, 0);
}
EXPORT int my___pthread_once(x64emu_t* emu, void* once, void* cb) __attribute__((alias("my_pthread_once")));

EXPORT int my_pthread_key_create(x64emu_t* emu, pthread_key_t* key, void* dtor)
{
	(void)emu;
	int ret = pthread_key_create(key, findkey_dtorFct(dtor));
	return ret;
}
EXPORT int my___pthread_key_create(x64emu_t* emu, pthread_key_t* key, void* dtor) __attribute__((alias("my_pthread_key_create")));

EXPORT int my_pthread_key_delete(x64emu_t* emu, pthread_key_t key)
{
	int ret = pthread_key_delete(key);
	return ret;
}

static pthread_cond_t* alignCond(pthread_cond_t* pc)
{
#ifndef NOALIGN
	if((uintptr_t)pc&7)
		return (pthread_cond_t*)(((uintptr_t)pc+7)&~7LL);
#endif
	return pc;
}

EXPORT int my_pthread_cond_signal(x64emu_t* emu, pthread_cond_t* cond)
{
	(void)emu;
	int ret = pthread_cond_signal(alignCond(cond));
	return ret;
}
EXPORT int my_pthread_cond_timedwait(x64emu_t* emu, pthread_cond_t* cond, void* mutex, void* abstime)
{
	(void)emu;
	int ret = pthread_cond_timedwait(alignCond(cond), mutex, (const struct timespec*)abstime);
	return ret;
}
EXPORT int my_pthread_cond_wait(x64emu_t* emu, pthread_cond_t* cond, void* mutex)
{
	(void)emu;
	int ret = pthread_cond_wait(alignCond(cond), mutex);
	return ret;
}
EXPORT int my_pthread_cond_clockwait(x64emu_t *emu, pthread_cond_t* cond, void* mutex, clockid_t __clock_id, const struct timespec* __abstime)
{
	(void)emu;
	int ret;
	if(real_pthread_cond_clockwait) {
		ret = real_pthread_cond_clockwait(alignCond(cond), mutex, __clock_id, (void*)__abstime);
	} else {
		errno = EINVAL;
		ret = -1;
	}
	return ret;
}

#ifndef ANDROID
EXPORT void my__pthread_cleanup_push_defer(x64emu_t* emu, void* buffer, void* routine, void* arg)
{
    (void)emu;
	real_pthread_cleanup_push_defer(buffer, findcleanup_routineFct(routine), arg);
}

EXPORT void my__pthread_cleanup_push(x64emu_t* emu, void* buffer, void* routine, void* arg)
{
    (void)emu;
	_pthread_cleanup_push(buffer, findcleanup_routineFct(routine), arg);
}

EXPORT void my__pthread_cleanup_pop_restore(x64emu_t* emu, void* buffer, int exec)
{
    (void)emu;
	real_pthread_cleanup_pop_restore(buffer, exec);
}

EXPORT void my__pthread_cleanup_pop(x64emu_t* emu, void* buffer, int exec)
{
    (void)emu;
	_pthread_cleanup_pop(buffer, exec);
}

EXPORT int my_pthread_getaffinity_np(x64emu_t* emu, pthread_t thread, size_t cpusetsize, void* cpuset)
{
	(void)emu;
	int ret = pthread_getaffinity_np(thread, cpusetsize, cpuset);
	if(ret<0) {
		printf_log(LOG_INFO, "Warning, pthread_getaffinity_np(%p, %zd, %p) errored, with errno=%d\n", (void*)thread, cpusetsize, cpuset, errno);
	} else {
		if(BOX64ENV(skipcpu)) {
			cpumask_shiftright(cpuset, cpusetsize, BOX64ENV(skipcpu));
			cpumask_maxcpu(cpuset, cpusetsize, BOX64ENV(maxcpu));
		}
	}

    return ret;
}
EXPORT int my_pthread_getaffinity_np_old(x64emu_t* emu, pthread_t thread, void* cpuset)
{
	int ret = my_pthread_getaffinity_np(emu, thread, 128, cpuset);
	if(ret>=0) {
		if(BOX64ENV(skipcpu)) {
			cpumask_shiftright(cpuset, 128, BOX64ENV(skipcpu));
			cpumask_maxcpu(cpuset, 128, BOX64ENV(maxcpu));
		}
	}

	return ret;
}


EXPORT int my_pthread_setaffinity_np(x64emu_t* emu, pthread_t thread, size_t cpusetsize, void* cpuset)
{
	(void)emu;
	uint8_t mask_[cpusetsize];
	cpu_set_t* cpuset_ = BOX64ENV(skipcpu)?(void*)mask_:cpuset;
	if(BOX64ENV(skipcpu)) {
		memcpy(mask_, cpuset, cpusetsize);
		cpumask_maxcpu(mask_, cpusetsize, BOX64ENV(maxcpu));
		cpumask_shiftleft(mask_, cpusetsize, BOX64ENV(skipcpu));
	}
	int ret = pthread_setaffinity_np(thread, cpusetsize, cpuset_);
	if(ret<0) {
		printf_log(LOG_INFO, "Warning, pthread_setaffinity_np(%p, %zd, %p) errored, with errno=%d\n", (void*)thread, cpusetsize, cpuset, errno);
	}

    return ret;
}
EXPORT int my_pthread_setaffinity_np_old(x64emu_t* emu, pthread_t thread, void* cpuset)
{
	return my_pthread_setaffinity_np(emu, thread, 128, cpuset);
}
#endif

//EXPORT int my_pthread_attr_setaffinity_np(x64emu_t* emu, void* attr, uint32_t cpusetsize, void* cpuset)
//{
//	(void)emu;
//	int ret = pthread_attr_setaffinity_np(attr, cpusetsize, cpuset);
//	if(ret<0) {
//		printf_log(LOG_INFO, "Warning, pthread_attr_setaffinity_np(%p, %d, %p) errored, with errno=%d\n", attr, cpusetsize, cpuset, errno);
//	}
//
//    return ret;
//}

EXPORT int my_pthread_kill(x64emu_t* emu, void* thread, int sig)
{
	sig = signal_from_x64(sig);
	// should ESCHR result be filtered, as this is expected to be the 2.34 behaviour?
	(void)emu;
	// check for old "is everything ok?"
	if(thread==NULL && sig==0)
		return pthread_kill(pthread_self(), 0);
	#ifdef BAD_PKILL
	if(sig==0 && thread!=(void*)pthread_self())
		return get_thread(thread)?0:ESRCH;
	#endif
	return pthread_kill((pthread_t)thread, sig);
}

EXPORT int my_pthread_kill_old(x64emu_t* emu, void* thread, int sig)
{
	sig = signal_from_x64(sig);
    // check for old "is everything ok?"
    if((thread==NULL) && (sig==0))
        return real_phtread_kill_old(pthread_self(), 0);
	#ifdef BAD_PKILL
	if(sig==0 && thread!=(void*)pthread_self())
		return get_thread(thread)?0:ESRCH;
	#endif
    return real_phtread_kill_old((pthread_t)thread, sig);
}

//EXPORT void my_pthread_exit(x64emu_t* emu, void* retval)
//{
//	(void)emu;
//	pthread_exit(retval);
//}

#ifndef NOALIGN
typedef union my_mutexattr_s {
	int					x86;
	pthread_mutexattr_t nat;
} my_mutexattr_t;
// mutexattr
EXPORT int my_pthread_mutexattr_destroy(x64emu_t* emu, my_mutexattr_t *attr)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_destroy(&mattr.nat);
	attr->x86 = mattr.x86;
	return ret;
}
EXPORT int my___pthread_mutexattr_destroy(x64emu_t* emu, my_mutexattr_t *attr) __attribute__((alias("my_pthread_mutexattr_destroy")));
EXPORT int my_pthread_mutexattr_getkind_np(x64emu_t* emu, my_mutexattr_t *attr, void* p)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	//int ret = pthread_mutexattr_getkind_np(&mattr.nat, p);
	int ret = pthread_mutexattr_gettype(&mattr.nat, p);
	attr->x86 = mattr.x86;
	return ret;
}
EXPORT int my_pthread_mutexattr_getprotocol(x64emu_t* emu, my_mutexattr_t *attr, void* p)
{
#ifndef TERMUX
	(void)emu;
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_getprotocol(&mattr.nat, p);
	attr->x86 = mattr.x86;
	return ret;
#else
	(void)emu; (void)attr; (void)p;
	return 0;
#endif
}
EXPORT int my_pthread_mutexattr_gettype(x64emu_t* emu, my_mutexattr_t *attr, void* p)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_gettype(&mattr.nat, p);
	attr->x86 = mattr.x86;
	return ret;
}
#ifndef ANDROID
EXPORT int my_pthread_mutexattr_getrobust(x64emu_t* emu, my_mutexattr_t *attr, void* p)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_getrobust(&mattr.nat, p);
	attr->x86 = mattr.x86;
	return ret;
}
#endif
EXPORT int my_pthread_mutexattr_init(x64emu_t* emu, my_mutexattr_t *attr)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_init(&mattr.nat);
	attr->x86 = mattr.x86;
	return ret;
}
EXPORT int my___pthread_mutexattr_init(x64emu_t* emu, my_mutexattr_t *attr) __attribute__((alias("my_pthread_mutexattr_init")));
EXPORT int my_pthread_mutexattr_setkind_np(x64emu_t* emu, my_mutexattr_t *attr, int k)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	//int ret = pthread_mutexattr_setkind_np(&mattr.nat, k);
	int ret = pthread_mutexattr_settype(&mattr.nat, k);
	attr->x86 = mattr.x86;
	return ret;
}
EXPORT int my_pthread_mutexattr_setprioceiling(x64emu_t* emu, my_mutexattr_t *attr, int p)
{
#ifdef HAVE_PTHREAD_MUTEXATTR_SETPRIOCEILING
	(void)emu;
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_setprioceiling(&mattr.nat, p);
	attr->x86 = mattr.x86;
	return ret;
#else
	(void)emu; (void)attr; (void)p;
	return 0;
#endif
}
EXPORT int my_pthread_mutexattr_setprotocol(x64emu_t* emu, my_mutexattr_t *attr, int p)
{
#ifndef TERMUX
	(void)emu;
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_setprotocol(&mattr.nat, p);
	attr->x86 = mattr.x86;
	return ret;
#else
	(void)emu; (void)attr; (void)p;
	return 0;
#endif
}
EXPORT int my_pthread_mutexattr_setpshared(x64emu_t* emu, my_mutexattr_t *attr, int p)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_setpshared(&mattr.nat, p);
	attr->x86 = mattr.x86;
	return ret;
}
EXPORT int my_pthread_mutexattr_settype(x64emu_t* emu, my_mutexattr_t *attr, int t)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_settype(&mattr.nat, t);
	attr->x86 = mattr.x86;
	return ret;
}
EXPORT int my___pthread_mutexattr_settype(x64emu_t* emu, my_mutexattr_t *attr, int t) __attribute__((alias("my_pthread_mutexattr_settype")));
#ifndef ANDROID
EXPORT int my_pthread_mutexattr_setrobust(x64emu_t* emu, my_mutexattr_t *attr, int t)
{
	my_mutexattr_t mattr = {0};
	mattr.x86 = attr->x86;
	int ret = pthread_mutexattr_setrobust(&mattr.nat, t);
	attr->x86 = mattr.x86;
	return ret;
}
EXPORT int my_pthread_mutexattr_setrobust_np(x64emu_t* emu, my_mutexattr_t *attr, int t)
    __attribute__((alias("my_pthread_mutexattr_setrobust")));
#endif

#ifdef __SIZEOF_PTHREAD_MUTEX_T
#if __SIZEOF_PTHREAD_MUTEX_T == 48
#define MUTEX_OVERSIZED_8
#elif __SIZEOF_PTHREAD_MUTEX_T == 40
#define MUTEX_SIZE_X64
#endif
#endif

EXPORT int my_pthread_mutex_init(pthread_mutex_t *m, my_mutexattr_t *att)
{
	my_mutexattr_t mattr = {0};
	if(att)
		mattr.x86 = att->x86;
	#ifdef MUTEX_OVERSIZED_8
	uint64_t save = *(uint64_t*)(((uintptr_t)m) + 40);
	int ret = pthread_mutex_init(m, att?(&mattr.nat):NULL);
	*(uint64_t*)(((uintptr_t)m) + 40) = save;	// put back overwritten value. Nasty but should be fast and quite safe
	#elif defined(MUTEX_SIZE_X64)
	int ret = pthread_mutex_init(m, att?(&mattr.nat):NULL);
	#else
	pthread_mutex_t native;
	int ret = pthread_mutex_init(&native, att?(&mattr.nat):NULL);
	memcpy(m, &native, 40);	// 40 == sizeof(pthread_mutex_t) on x86_64
	#endif
	return ret;
}
EXPORT int my___pthread_mutex_init(pthread_mutex_t *m, my_mutexattr_t *att) __attribute__((alias("my_pthread_mutex_init")));

#define THRD_SUCCESS	0
#define THRD_BUSY		1
#define THRD_ERROR		2
#define THRD_NOMEM		3
#define THRD_TIMEDOUT	4
#define MTX_RECURSIVE	1

static int thrd_err(int err)
{
	switch(err) {
		case 0:			return THRD_SUCCESS;
		case ENOMEM:	return THRD_NOMEM;
		case ETIMEDOUT:	return THRD_TIMEDOUT;
		case EBUSY:		return THRD_BUSY;
		default:		return THRD_ERROR;
	}
}

EXPORT int my_thrd_create(x64emu_t* emu, void* thr, void* func, void* arg)
{
	return thrd_err(my_pthread_create(emu, thr, NULL, func, arg));
}

EXPORT void my_call_once(x64emu_t* emu, void* flag, void* cb)
{
	my_pthread_once(emu, (int*)flag, cb);
}

EXPORT int my_mtx_init(x64emu_t* emu, void* m, int type)
{
	my_mutexattr_t attr = {0};
	my_pthread_mutexattr_init(emu, &attr);
	if(type&MTX_RECURSIVE)
		my_pthread_mutexattr_settype(emu, &attr, PTHREAD_MUTEX_RECURSIVE);
	int ret = my_pthread_mutex_init((pthread_mutex_t*)m, &attr);
	my_pthread_mutexattr_destroy(emu, &attr);
	return thrd_err(ret);
}

EXPORT int my_cnd_init(x64emu_t* emu, void* cond)
{
	(void)emu;
	return thrd_err(pthread_cond_init(alignCond((pthread_cond_t*)cond), NULL));
}
EXPORT void my_cnd_destroy(x64emu_t* emu, void* cond)
{
	(void)emu;
	pthread_cond_destroy(alignCond((pthread_cond_t*)cond));
}
EXPORT int my_cnd_signal(x64emu_t* emu, void* cond)
{
	(void)emu;
	return thrd_err(pthread_cond_signal(alignCond((pthread_cond_t*)cond)));
}
EXPORT int my_cnd_broadcast(x64emu_t* emu, void* cond)
{
	(void)emu;
	return thrd_err(pthread_cond_broadcast(alignCond((pthread_cond_t*)cond)));
}
EXPORT int my_cnd_wait(x64emu_t* emu, void* cond, void* mutex)
{
	(void)emu;
	return thrd_err(pthread_cond_wait(alignCond((pthread_cond_t*)cond), (pthread_mutex_t*)mutex));
}
EXPORT int my_cnd_timedwait(x64emu_t* emu, void* cond, void* mutex, void* abstime)
{
	(void)emu;
	return thrd_err(pthread_cond_timedwait(alignCond((pthread_cond_t*)cond), (pthread_mutex_t*)mutex, (const struct timespec*)abstime));
}

typedef union my_condattr_s {
	int					x86;
	pthread_condattr_t 	nat;
} my_condattr_t;
// condattr
EXPORT int my_pthread_condattr_destroy(x64emu_t* emu, my_condattr_t* c)
{
	my_condattr_t cond = {0};
	cond.x86 = c->x86;
	int ret = pthread_condattr_destroy(&cond.nat);
	c->x86 = cond.x86;
	return ret;
}
EXPORT int my_pthread_condattr_getclock(x64emu_t* emu, my_condattr_t* c, void* cl)
{
	my_condattr_t cond = {0};
	cond.x86 = c->x86;
	int ret = pthread_condattr_getclock(&cond.nat, cl);
	c->x86 = cond.x86;
	return ret;
}
EXPORT int my_pthread_condattr_getpshared(x64emu_t* emu, my_condattr_t* c, void* p)
{
	my_condattr_t cond = {0};
	cond.x86 = c->x86;
	int ret = pthread_condattr_getpshared(&cond.nat, p);
	c->x86 = cond.x86;
	return ret;
}
EXPORT int my_pthread_condattr_init(x64emu_t* emu, my_condattr_t* c)
{
	my_condattr_t cond = {0};
	cond.x86 = c->x86;
	int ret = pthread_condattr_init(&cond.nat);
	c->x86 = cond.x86;
	return ret;
}
EXPORT int my_pthread_condattr_setclock(x64emu_t* emu, my_condattr_t* c, int cl)
{
	my_condattr_t cond = {0};
	cond.x86 = c->x86;
	int ret = pthread_condattr_setclock(&cond.nat, cl);
	c->x86 = cond.x86;
	return ret;
}
EXPORT int my_pthread_condattr_setpshared(x64emu_t* emu, my_condattr_t* c, int p)
{
	my_condattr_t cond = {0};
	cond.x86 = c->x86;
	int ret = pthread_condattr_setpshared(&cond.nat, p);
	c->x86 = cond.x86;
	return ret;
}
EXPORT int my_pthread_cond_init(x64emu_t* emu, pthread_cond_t *pc, my_condattr_t* c)
{
	my_condattr_t cond = {0};
	if(c)
		cond.x86 = c->x86;
	int ret;
	#ifndef NOALIGN
	if((uintptr_t)pc & 7) {
		// cond is not allign, re-align it on the fly
		pthread_cond_t newc;
		ret = pthread_cond_init(&newc, c?(&cond.nat):NULL);
		memcpy((void*)(((uintptr_t)pc+7)&~7LL), &newc, sizeof(pthread_cond_t)-((uintptr_t)pc&7));
	} else
	#endif
	ret = pthread_cond_init(pc, c?(&cond.nat):NULL);
	if(c)
		c->x86 = cond.x86;
	return ret;
}
#ifndef NOALIGN
EXPORT int my_pthread_cond_destroy(x64emu_t* emu, pthread_cond_t *pc)
{
		return pthread_cond_destroy(alignCond(pc));
}
EXPORT int my_pthread_cond_broadcast(x64emu_t* emu, pthread_cond_t *pc)
{
		return pthread_cond_broadcast(alignCond(pc));
}
#endif

typedef struct pthread_cond_old_s {
	pthread_cond_t* cond;
} pthread_cond_old_t;

static pthread_cond_t* get_cond(pthread_cond_old_t* cond) {
	if(!cond->cond) {
		pthread_cond_t* newcond = box_calloc(1, sizeof(pthread_cond_t));
		#ifdef DYNAREC
		if(native_lock_storeifnull(&cond->cond, newcond))
			box_free(newcond);
		#else
		static pthread_mutex_t mutex_cond = PTHREAD_MUTEX_INITIALIZER;
		pthread_mutex_lock(&mutex_cond);
		if(!cond->cond)
			cond->cond = newcond;
		else
			box_free(newcond);
		#endif
	}
	return cond->cond;
}

EXPORT int my_pthread_cond_broadcast_old(x64emu_t* emu, pthread_cond_old_t* cond)
{
    (void)emu;
	pthread_cond_t * c = get_cond(cond);
	return pthread_cond_broadcast(c);
}
EXPORT int my_pthread_cond_destroy_old(x64emu_t* emu, pthread_cond_old_t* cond)
{
    (void)emu;
	pthread_cond_t * c = get_cond(cond);
	int ret = pthread_cond_destroy(c);
	box_free(cond->cond);
	cond->cond = NULL;
	return ret;
}
EXPORT int my_pthread_cond_init_old(x64emu_t* emu, pthread_cond_old_t* cond, void* attr)
{
    (void)emu;
	pthread_cond_t *c = get_cond(cond);
	return pthread_cond_init(c, (const pthread_condattr_t*)attr);
}
EXPORT int my_pthread_cond_signal_old(x64emu_t* emu, pthread_cond_old_t* cond)
{
    (void)emu;
	pthread_cond_t * c = get_cond(cond);
	return pthread_cond_signal(c);
}
EXPORT int my_pthread_cond_timedwait_old(x64emu_t* emu, pthread_cond_old_t* cond, void* mutex, void* abstime)
{
    (void)emu;
	pthread_cond_t * c = get_cond(cond);
	return pthread_cond_timedwait(c, mutex, (const struct timespec*)abstime);
	#undef T
}
EXPORT int my_pthread_cond_wait_old(x64emu_t* emu, pthread_cond_old_t* cond, void* mutex)
{
    (void)emu;
	pthread_cond_t * c = get_cond(cond);
	return pthread_cond_wait(c, mutex);
}

typedef union my_barrierattr_s {
	int						x86;
	pthread_barrierattr_t 	nat;
} my_barrierattr_t;
// barrierattr
EXPORT int my_pthread_barrierattr_destroy(x64emu_t* emu, my_barrierattr_t* b)
{
	my_barrierattr_t battr = {0};
	battr.x86 = b->x86;
	int ret = pthread_barrierattr_destroy(&battr.nat);
	b->x86 = battr.x86;
	return ret;
}
EXPORT int my_pthread_barrierattr_getpshared(x64emu_t* emu, my_barrierattr_t* b, void* p)
{
	my_barrierattr_t battr = {0};
	battr.x86 = b->x86;
	int ret = pthread_barrierattr_getpshared(&battr.nat, p);
	b->x86 = battr.x86;
	return ret;
}
EXPORT int my_pthread_barrierattr_init(x64emu_t* emu, my_barrierattr_t* b)
{
	my_barrierattr_t battr = {0};
	battr.x86 = b->x86;
	int ret = pthread_barrierattr_init(&battr.nat);
	b->x86 = battr.x86;
	return ret;
}
EXPORT int my_pthread_barrierattr_setpshared(x64emu_t* emu, my_barrierattr_t* b, int p)
{
	my_barrierattr_t battr = {0};
	battr.x86 = b->x86;
	int ret = pthread_barrierattr_setpshared(&battr.nat, p);
	b->x86 = battr.x86;
	return ret;
}
EXPORT int my_pthread_barrier_init(x64emu_t* emu, pthread_barrier_t* bar, my_barrierattr_t* b, uint32_t count)
{
	my_barrierattr_t battr = {0};
	if(b)
		battr.x86 = b->x86;
	int ret = pthread_barrier_init(bar, b?(&battr.nat):NULL, count);
	if(b)
		b->x86 = battr.x86;
	return ret;
}

#endif

void init_pthread_helper()
{
	#ifdef BOX32
	if(box64_is32bits)
		init_pthread_helper_32();
	#endif
	real_pthread_cleanup_push_defer = (vFppp_t)dlsym(NULL, "_pthread_cleanup_push_defer");
	real_pthread_cleanup_pop_restore = (vFpi_t)dlsym(NULL, "_pthread_cleanup_pop_restore");
	real_pthread_cond_clockwait = (iFppip_t)dlsym(NULL, "pthread_cond_clockwait");

	// search for older symbol for pthread_kill
	{
#ifdef HAVE_DLVSYM
		char buff[50];
		for(int i=0; i<34 && !real_phtread_kill_old; ++i) {
			snprintf(buff, 50, "GLIBC_2.%d", i);
			real_phtread_kill_old = (iFli_t)dlvsym(NULL, "pthread_kill", buff);
		}
	}
	if(!real_phtread_kill_old)
		real_phtread_kill_old = (iFli_t)dlvsym(NULL, "pthread_kill", "GLIBC_2.2.5");
	if(!real_phtread_kill_old) {
		printf_log(LOG_INFO, "Warning, older then 2.34 pthread_kill not found, using current one\n");
#endif
		real_phtread_kill_old = (iFli_t)pthread_kill;
	}

	if(!thread_key_ready) {
		if(pthread_key_create(&thread_key, emuthread_destroy)==0) {
			thread_key_ready = 1;
			pthread_setspecific(thread_key, NULL);
		}
	}
}

void clean_current_emuthread()
{
	emuthread_t *et = NULL;
	if(!thread_key_ready)
		return;
	et = (emuthread_t*)pthread_getspecific(thread_key);
	if(et) {
		pthread_setspecific(thread_key, NULL);
		emuthread_destroy(et);
	}
}

void fini_pthread_helper(box64context_t* context)
{
	#ifdef BOX32
	if(box64_is32bits)
		fini_pthread_helper_32(context);
	#endif
	CleanStackSize(context);
	clean_current_emuthread();
	#ifdef BAD_PKILL
	/* threads_alive is allocated from box64's custommem arena, which is
	 * released with the context. Drop it before custommem teardown so a
	 * retained TLS key / surviving host thread never touches stale arena. */
	pthread_mutex_lock(&threads_mutex);
	if(threads_alive) {
		kh_destroy(threads, threads_alive);
		threads_alive = NULL;
	}
	pthread_mutex_unlock(&threads_mutex);
	#endif
	/* Detach any remaining emuthreads bound to this context before releasing
	 * the TLS key. */
	pthread_mutex_lock(&g_thread_reg_lock);
	if (g_thread_active_context == context)
		g_thread_active_context = NULL;
	if (g_thread_active_context == NULL)
		g_thread_active_generation = 0;
	pthread_mutex_unlock(&g_thread_reg_lock);
	weft_thread_detach_nodes(context, 0, NULL);
	/* Only delete the pthread key when no live host thread still holds an et
	 * in TLS. Long-lived pool threads keep the key across engine generations
	 * so they can safely reuse their et node on reload and have their own
	 * destructor run on exit (no stale/leaked key slots or ABA). */
	pthread_mutex_lock(&g_thread_reg_lock);
	int have_live_nodes = (g_thread_nodes != NULL);
	pthread_mutex_unlock(&g_thread_reg_lock);
	if(thread_key_ready && !have_live_nodes) {
		pthread_key_t key = thread_key;
		thread_key_ready = 0;
		pthread_key_delete(key);
	}
}

int checkUnlockMutex(void* m)
{
	pthread_mutex_t* mutex = (pthread_mutex_t*)m;
	int ret = pthread_mutex_unlock(mutex);
	if(ret==0) {
		return 1;
	}
	return 0;
}

int checkNolockMutex(void* m)
{
	pthread_mutex_t* mutex = (pthread_mutex_t*)m;
	int ret = pthread_mutex_trylock(mutex);
	if(ret==0) {
		pthread_mutex_unlock(mutex);
		return 0;
	}
	if(ret == EDEADLK)
		return 1;
	return 0;
}
