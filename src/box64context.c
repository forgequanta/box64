// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dlfcn.h>
#include <signal.h>
#include <sys/mman.h>
#include <pthread.h>
#include <inttypes.h>

#include "os.h"
#include "box64context.h"
#include "debug.h"
#ifdef DYNAREC
#include "dynablock.h"
#endif
#include "elfloader.h"
#include "custommem.h"
#include "threads.h"
#include "x64trace.h"
#include "bridge.h"
#include "alternate.h"
#include "librarian.h"
#include "library.h"
#include "wrapper.h"
#include "x64emu.h"
#include "signals.h"
#include "gltools.h"
#include "rbtree.h"
#include "box64cpu.h"
#ifdef BOX32
#include "box32.h"
#endif

static int helpers_inited = 0;
static int helpers_finied = 0;

extern void weft_cleanup_register_atfork(void);

EXPORTDYN
void initAllHelpers(box64context_t* context)
{
    if(helpers_inited)
        return;
    my_context = context;
    weft_cleanup_register_atfork();
    #ifdef BOX32
    init_hash_helper();
    #endif
    init_pthread_helper();
    init_bridge_helper();
    init_signal_helper(context);
    helpers_inited = 1;
}

EXPORTDYN
void finiAllHelpers(box64context_t* context)
{
    if(helpers_finied)
        return;
    fini_pthread_helper(context);
    fini_signal_helper();
    fini_bridge_helper();
    #ifdef BOX32
    fini_hash_helper();
    #endif
    fini_custommem_helper(context);
    helpers_finied = 1;
}

// Allow an embedded engine to tear down and recreate the box64 context in the
// same process (task 2.2 cleanup/re-init support).
EXPORTDYN
void weft_reset_all_helpers(void)
{
    helpers_inited = 0;
    helpers_finied = 0;
}

/// maxval not inclusive
int getrand(int maxval)
{
    if(maxval<1024) {
        return ((random()&0x7fff)*maxval)/0x7fff;
    } 
        uint64_t r = random();
        r = (r*maxval) / RAND_MAX;
        return r;

}

void x64Syscall(x64emu_t *emu);
void x86Syscall(x64emu_t *emu);

void relockMutex(int locks)
{
    relockCustommemMutex(locks);
    #define GO(A, B)                    \
        if(locks&(1<<B))                \
            mutex_trylock(&A);          \

    GO(my_context->mutex_trace, 7)
    GO(my_context->mutex_dyndump, 8)
    GO(my_context->mutex_tls, 9)
    GO(my_context->mutex_thread, 10)
    GO(my_context->mutex_bridge, 11)
    #ifdef DYNAREC
    #else
    GO(my_context->mutex_lock, 12)
    #endif
    #undef GO
}

void init_mutexes(box64context_t* context)
{
#ifndef DYNAREC
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&context->mutex_lock, &attr);
    pthread_mutex_init(&context->mutex_trace, &attr);
    pthread_mutex_init(&context->mutex_tls, &attr);
    pthread_mutex_init(&context->mutex_thread, &attr);
    pthread_mutex_init(&context->mutex_bridge, &attr);
    pthread_mutex_init(&context->mutex_dyndump, &attr);

    pthread_mutexattr_destroy(&attr);
#else
    #ifdef USE_CUSTOM_MUTEX
    native_lock_store(&context->mutex_trace, 0);
    native_lock_store(&context->mutex_tls, 0);
    native_lock_store(&context->mutex_thread, 0);
    native_lock_store(&context->mutex_bridge, 0);
    native_lock_store(&context->mutex_dyndump, 0);
    #else
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&context->mutex_trace, &attr);
    pthread_mutex_init(&context->mutex_tls, &attr);
    pthread_mutex_init(&context->mutex_thread, &attr);
    pthread_mutex_init(&context->mutex_bridge, &attr);
    pthread_mutex_init(&context->mutex_dyndump, &attr);
    pthread_mutexattr_destroy(&attr);
    #endif
    pthread_mutex_init(&context->mutex_lock, NULL);
#endif
}

static void atfork_child_box64context(void)
{
    // The embedded engine may have been cleaned up after this callback was
    // registered; a host fork with no active box64 context is a no-op.
    if(!my_context)
        return;
    // (re)init mutex if it was lock before the fork
    init_mutexes(my_context);
    {
        extern void weft_thread_reset_after_fork(void);
        weft_thread_reset_after_fork();
    }
    #ifdef DYNAREC
    // Cancel FillBlock if needed
    void CancelBlock64(int need_lock);
    CancelBlock64(0);
    #endif
}

static pthread_once_t box64_context_atfork_once = PTHREAD_ONCE_INIT;

static void box64_context_register_atfork(void)
{
    (void)pthread_atfork(NULL, NULL, atfork_child_box64context);
}

void custommem_reset_after_fork(void);
extern FILE* ftrace;
void box64_clone_lock_stdio(void)
{
    flockfile(stdout);
    flockfile(stderr);
    if(ftrace && ftrace!=stdout && ftrace!=stderr)
        flockfile(ftrace);
}
void box64_clone_unlock_stdio(void)
{
    if(ftrace && ftrace!=stdout && ftrace!=stderr)
        funlockfile(ftrace);
    funlockfile(stderr);
    funlockfile(stdout);
}
void box64_reset_locks_in_new_process(void)
{
    atfork_child_box64context();
    custommem_reset_after_fork();
    box64_clone_unlock_stdio();
}

int box64_cycle_log_initialized = 0;

void freeCycleLog(box64context_t* ctx)
{
    if (BOX64ENV(rolling_log) && box64_cycle_log_initialized) {
        box_free(ctx->log_call);
        box_free(ctx->log_ret);
        ctx->log_call = NULL;
        ctx->log_ret = NULL;
        box64_cycle_log_initialized = 0;
    }
}

void initCycleLog(box64context_t* context)
{
    if(context && BOX64ENV(rolling_log)) {
        context->log_call = (char*)box_calloc(BOX64ENV(rolling_log), 256*sizeof(char));
        context->log_ret = (char*)box_calloc(BOX64ENV(rolling_log), 128*sizeof(char));
        box64_cycle_log_initialized = 1;
    }
}

EXPORTDYN
/*
 * Built-in default library classification (task 5.3). Keep this table and
 * strict ".so(\.digits)*" matching rule identical to src/loader/policy.c;
 * the loader suite compares the direct-engine default against that policy
 * oracle for boundary names.
 */
static const char* const weft_default_wrapped_libs[] = {
    "libc.so",          "libm.so",          "libpthread.so",
    "libdl.so",         "librt.so",         "ld-linux-x86-64.so",
    "libresolv.so",     "libutil.so",       "libanl.so",
    "libcrypt.so",      "libnsl.so",        "libmvec.so",
    "libatomic.so",     "libbsd.so",
    "libX11.so",        "libXext.so",       "libXrender.so",
    "libXrandr.so",     "libXfixes.so",     "libXcursor.so",
    "libXi.so",         "libXinerama.so",   "libXxf86vm.so",
    "libXft.so",        "libXss.so",        "libXpm.so",
    "libXau.so",        "libXdmcp.so",      "libX11-xcb.so",
    "libXtst.so",       "libXt.so",         "libXaw.so",
    "libXcomposite.so", "libXdamage.so",    "libXpresent.so",
    "libXmu.so",        "libSM.so",         "libICE.so",
    "libxkbcommon.so",  "libxkbcommon-x11.so",
    "libxkbfile.so",    "libxkbregistry.so",
    "libxcb.so",        "libxcb-cursor.so", "libxcb-xfixes.so",
    "libxcb-shape.so",  "libxcb-shm.so",    "libxcb-randr.so",
    "libxcb-present.so", "libxcb-image.so", "libxcb-keysyms.so",
    "libxcb-xtest.so",  "libxcb-glx.so",    "libxcb-dri2.so",
    "libxcb-dri3.so",   "libxcb-icccm.so",  "libxcb-util.so",
    "libxcb-render-util.so", "libxcb-render.so", "libxcb-res.so",
    "libxcb-sync.so",   "libxcb-xinerama.so", "libxcb-xinput.so",
    "libxcb-xkb.so",
    "libGL.so",         "libGLX.so",        "libGLX_nvidia.so",
    "libEGL.so",        "libGLESv2.so",     "libGLU.so",
    "libOpenGL.so",     "libasound.so",     "libpulse.so",
    "libpulse-simple.so", "libpulse-mainloop-glib.so",
    "libvulkan.so",     "libtcmalloc_minimal.so",
    NULL
};

static int weft_default_versionless_match(const char* tok, const char* name,
                                          size_t nlen)
{
    size_t tlen = strlen(tok);
    size_t i;
    if (nlen < tlen || memcmp(name, tok, tlen) != 0)
        return 0;
    if (nlen == tlen)
        return 1;
    i = tlen;
    while (i < nlen) {
        if (name[i] != '.')
            return 0;
        i++;
        if (i >= nlen || !isdigit((unsigned char)name[i]))
            return 0;
        while (i < nlen && isdigit((unsigned char)name[i]))
            i++;
    }
    return 1;
}

int weft_default_library_policy(void* user, const char* path, const char* name)
{
    (void)user;
    const char* src = (path && path[0]) ? path : name;
    if (!src)
        return -1;
    const char* start = src;
    while (*start && isspace((unsigned char)*start))
        start++;
    const char* end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1]))
        end--;
    if (end == start)
        return -1;
    const char* slash = NULL;
    for (const char* p = start; p < end; ++p)
        if (*p == '/')
            slash = p;
    const char* base = slash ? slash + 1 : start;
    if (base >= end)
        return -1;
    size_t nlen = (size_t)(end - base);
    for (int i = 0; weft_default_wrapped_libs[i]; ++i) {
        if (weft_default_versionless_match(weft_default_wrapped_libs[i],
                                           base, nlen))
            return 1;
    }
    return 0;
}

box64context_t *NewBox64Context(int argc)
{
#ifdef BUILD_DYNAMIC
    if(my_context) {
        ++my_context->count;
        return my_context;
    }
#endif
    // init and put default values
    box64context_t *context = my_context = (box64context_t*)box_calloc(1, sizeof(box64context_t));

    context->weft_library_policy = (void*)weft_default_library_policy;
    context->weft_library_policy_user = NULL;

    initCycleLog(context);

    context->deferredInit = 1;

    init_custommem_helper(context);

    context->maplib = NewLibrarian(context);
    context->local_maplib = NewLibrarian(context);
    context->versym = NewDictionnary();
    context->system = NewBridge();
    #ifdef DYNAREC
    int old_is32bits = box64_is32bits;
    box64_is32bits = 1;
    context->alternates = NewBridge();  // this needs to be in 32bits address space
    box64_is32bits = old_is32bits;
    #endif
    // Cannot use Bridge name as the map is not initialized yet
    // create vsyscall
    context->vsyscall = AddBridge(context->system, vFEv, box64_is32bits?x86Syscall:x64Syscall, 0, NULL);
    // create the vsyscalls
    if(box64_is32bits) {
        #ifdef BOX32
        addAlternate((void*)0xffffe400, from_ptrv(context->vsyscall));
        #endif
    } else {
        context->vsyscalls[0] = AddVSyscall(context->system, 96);
        context->vsyscalls[1] = AddVSyscall(context->system, 201);
        context->vsyscalls[2] = AddVSyscall(context->system, 309);
        // create the alternate to map at address
        addAlternate((void*)0xffffffffff600000, (void*)context->vsyscalls[0]);
        addAlternate((void*)0xffffffffff600400, (void*)context->vsyscalls[1]);
        addAlternate((void*)0xffffffffff600800, (void*)context->vsyscalls[2]);
    }
    // create exit bridge
    context->exit_bridge = AddBridge(context->system, NULL, NULL, 0, NULL);
    // get handle to box64 itself
    #ifndef STATICBUILD
    context->box64lib = dlopen(NULL, RTLD_NOW|RTLD_GLOBAL);
    #endif
    context->dlprivate = NewDLPrivate();

    context->argc = argc;
    context->argv = (char**)box_calloc(context->argc+1, sizeof(char*));

    init_mutexes(context);
    (void)pthread_once(&box64_context_atfork_once,
                       box64_context_register_atfork);

    for (int i=0; i<8; ++i) context->canary[i] = 1 +  getrand(255);
    context->canary[getrand(4)] = 0;
    printf_log(LOG_DEBUG, "Setting up canary (for Stack protector) at FS:0x28, value:%08X\n", *(uint32_t*)context->canary);

    // init segments
    for(int i=0; i<16; i++) {
        context->seggdt[i].limit = (uintptr_t)-1LL;
        context->seggdt[i].access = 0x00c0f300; // Flat user data.
    }
    // 0x53 selector
    context->seggdt[10].present = 1;
    // 0x43 selector
    context->seggdt[8].present = 1;
    // 0x33 selector
    context->seggdt[6].present = 1;
    context->seggdt[6].access = 0x00a0fb00; // 64-bit user code.
    // 0x2b selector
    context->seggdt[5].present = 1;
    // 0x23 selector
    context->seggdt[4].present = 1;
    context->seggdt[4].is32bits = 1;
    context->seggdt[4].access = 0x00c0fb00; // Compatibility-mode user code.

    context->globdata = NewMapSymbols();
    context->uniques = NewMapSymbols();

    initAllHelpers(context);
    
    #ifdef DYNAREC
    context->db_sizes = rbtree_init("db_sizes");
    #endif

    return context;
}

void freeALProcWrapper(box64context_t* context);
void freeCUDAProcWrapper(box64context_t* context);

#ifdef DYNAREC
//#define DYNAREC_HIST    // uncomment to print dynablock size histogram at exit
#ifdef DYNAREC_HIST
#define HIST_BUCKETS 12
static const uintptr_t bucket_limits[HIST_BUCKETS] = {
    8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, (uintptr_t)-1
};
static const char* bucket_labels[HIST_BUCKETS] = {
    "1-8", "9-16", "17-32", "33-64", "65-128", "129-256",
    "257-512", "513-1024", "1025-2048", "2049-4096", "4097-8192", "8193+"
};
typedef struct {
    uint64_t count[HIST_BUCKETS];
    uint64_t total_blocks;
    uint64_t total_bytes;
    uintptr_t max_size;
} hist_data_t;
static void db_size_walk_cb(uintptr_t start, uintptr_t end, uint64_t data, void* userdata) {
    (void)end;
    hist_data_t* h = (hist_data_t*)userdata;
    uintptr_t size = start;  // key = x64_size
    uint64_t n = data;       // value = count of blocks
    for (int i = 0; i < HIST_BUCKETS; i++) {
        if (size <= bucket_limits[i]) {
            h->count[i] += n;
            break;
        }
    }
    h->total_blocks += n;
    h->total_bytes += size * n;
    if (size > h->max_size) h->max_size = size;
}
#endif
#endif
EXPORTDYN
void FreeBox64Context(box64context_t** context)
{
    if(!context)
        return;
    
    if(--(*context)->forked >= 0)
        return;

    box64context_t* ctx = *context;   // local copy to do the cleaning

    if(ctx->video_mem) {
        munmap(ctx->video_mem, 0x10000);
        ctx->video_mem = NULL;
    }

    //clean_current_emuthread();    // cleaning main thread seems a bad idea
    if(ctx->local_maplib)
        FreeLibrarian(&ctx->local_maplib, NULL);
    if(ctx->maplib)
        FreeLibrarian(&ctx->maplib, NULL);
    FreeDictionnary(&ctx->versym);

    for(int i=0; i<ctx->elfsize; ++i) {
        FreeElfHeader(&ctx->elfs[i]);
    }
    box_free(ctx->elfs);

    FreeCollection(&ctx->box64_path);
    FreeCollection(&ctx->box64_ld_lib);
    FreeCollection(&ctx->box64_emulated_libs);
    // stop trace now
    if(ctx->dec)
        DeleteX64TraceDecoder(&ctx->dec);
    if(ctx->dec32)
        DeleteX86TraceDecoder(&ctx->dec32);
    if(ctx->zydis)
        DeleteX64Trace(ctx);

    if(ctx->deferredInitList)
        box_free(ctx->deferredInitList);

    /*box_free(ctx->argv);*/
    
    /*for (int i=0; i<ctx->envc; ++i)
        box_free(ctx->envv[i]);
    box_free(ctx->envv);*/

    if(ctx->atfork_sz) {
        box_free(ctx->atforks);
        ctx->atforks = NULL;
        ctx->atfork_sz = ctx->atfork_cap = 0;
    }

    box_free(ctx->quick_cleanups);

    for(int i=0; i<MAX_SIGNAL; ++i)
        if(ctx->signals[i]!=0 && ctx->signals[i]!=1) {
            if (weft_signal_helper_is_embedded() &&
                (i == SIGSEGV || i == SIGBUS || i == SIGILL || i == SIGABRT))
                continue;   // embedded signal helper restores saved host handlers
            signal(i, SIG_DFL);
        }

    #ifdef DYNAREC
    FlushZombieDynablocks();  // free all deferred-free dynablocks before my_context goes away
    #endif

    *context = NULL;                // bye bye my_context

    CleanStackSize(ctx);

    FreeDLPrivate(&ctx->dlprivate);

    box_free(ctx->fullpath);
    box_free(ctx->box64path);
    box_free(ctx->bashpath);
    box_free(ctx->pythonpath);

    FreeBridge(&ctx->system);
    #ifdef DYNAREC
    FreeBridge(&ctx->alternates);
    #endif

    #ifndef STATICBUILD
    freeGLProcWrapper(ctx);
    freeALProcWrapper(ctx);
    freeCUDAProcWrapper(ctx);
    #ifdef BOX32
    #endif
    #endif

    if(ctx->stack_clone)
        box_free(ctx->stack_clone);


    if(ctx->tlsdata)
        box_free(ctx->tlsdata);

    free_neededlib(ctx->neededlibs);
    ctx->neededlibs = NULL;

    if(ctx->emu_sig)
        FreeX64Emu(&ctx->emu_sig);

    FreeMapSymbols(&ctx->globdata);
    FreeMapSymbols(&ctx->uniques);

#ifdef DYNAREC
#ifdef DYNAREC_HIST
    {
        hist_data_t hist = {0};
        rbtree_walk(ctx->db_sizes, db_size_walk_cb, &hist);
        if(hist.total_blocks) {
            printf_log(LOG_INFO, "BOX64 Dynarec block size histogram: %" PRIu64 " blocks, %" PRIu64 " total x86 bytes, max=%" PRIuPTR "\n",
                hist.total_blocks, hist.total_bytes, hist.max_size);
            for(int i = 0; i < HIST_BUCKETS; i++) {
                if(hist.count[i])
                    printf_log(LOG_INFO, "  %10s: %" PRIu64 " blocks (%.1f%%)\n",
                        bucket_labels[i], hist.count[i], hist.count[i] * 100.0 / hist.total_blocks);
            }
        }
    }
#endif
    rbtree_delete(ctx->db_sizes);
#endif

    finiAllHelpers(ctx);

#ifdef DYNAREC
    pthread_mutex_destroy(&ctx->mutex_lock);
#else
    pthread_mutex_destroy(&ctx->mutex_trace);
    pthread_mutex_destroy(&ctx->mutex_lock);
    pthread_mutex_destroy(&ctx->mutex_tls);
    pthread_mutex_destroy(&ctx->mutex_thread);
    pthread_mutex_destroy(&ctx->mutex_bridge);
    pthread_mutex_destroy(&ctx->mutex_dyndump);
#endif

    freeCycleLog(ctx);

    box_free(ctx);
}

int AddElfHeader(box64context_t* ctx, elfheader_t* head) {
    int idx = 0;
    mutex_lock(&ctx->mutex_tls);
    if (ctx->no_main_elf) {
        // slot 0 is reserved for the (absent) main elf, so make sure it exists and is never used
        if (!ctx->elfs) {
            ctx->elfcap = 16;
            ctx->elfs = (elfheader_t**)box_calloc(ctx->elfcap, sizeof(elfheader_t*));
            ctx->elfsize = 1;
        } else if (ctx->elfsize < 1) {
            ctx->elfsize = 1;
        }
        idx = 1;
    }
    while(idx<ctx->elfsize && ctx->elfs[idx]) idx++;
    if(idx == ctx->elfsize) {
        if(idx==ctx->elfcap) {
            // resize...
            ctx->elfcap += 16;
            ctx->elfs = (elfheader_t**)box_realloc(ctx->elfs, sizeof(elfheader_t*) * ctx->elfcap);
            memset(ctx->elfs + ctx->elfsize, 0, (ctx->elfcap - ctx->elfsize) * sizeof(elfheader_t*));
        }
        ctx->elfs[idx] = head;
        ctx->elfsize++;
    } else {
        ctx->elfs[idx] = head;
    }
    mutex_unlock(&ctx->mutex_tls);
    printf_log(LOG_DEBUG, "Adding \"%s\" as #%d in elf collection\n", ElfName(head), idx);
    return idx;
}

void RemoveElfHeader(box64context_t* ctx, elfheader_t* head) {
    mutex_lock(&ctx->mutex_tls);
    if(GetTLSBase(head)) {
        // should remove the tls info
        int tlsbase = GetTLSBase(head);
        /*if(tlsbase == -ctx->tlssize) {
            // not really correct, but will do for now
            ctx->tlssize -= GetTLSSize(head);
        }*/
    }
    for(int i=0; i<ctx->elfsize; ++i)
        if(ctx->elfs[i] == head) {
            ctx->elfs[i] = NULL;
            mutex_unlock(&ctx->mutex_tls);
            return;
        }
    mutex_unlock(&ctx->mutex_tls);
}

int AddTLSPartition(box64context_t* context, int tlssize) {
    mutex_lock(&context->mutex_tls);
    int oldsize = context->tlssize;
    // should in fact first try to map a hole, but rewinding all elfs and checking filled space, like with the mapmem utilities
    context->tlssize += tlssize;
    context->tlsdata = box_realloc(context->tlsdata, context->tlssize);
    memmove(context->tlsdata+tlssize, context->tlsdata, oldsize);   // move to the top, using memmove as regions will probably overlap
    memset(context->tlsdata, 0, tlssize);           // fill new space with 0 (not mandatory)
    int ret = -context->tlssize;    // negative offset
    mutex_unlock(&context->mutex_tls);
    // clean GS segment for current emu?

    return ret;
}

