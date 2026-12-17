// SPDX-License-Identifier: MIT
// Embedded weft engine API (task 2.2).
//
// This is a minimal, independent in-process engine built on box64's mainobj
// without libbox64.c and without any libpython integration.
#include "weft_engine.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#include "debug.h"
#include "box64context.h"
#include "box64stack.h"
#include "box64cpu.h"
#include "custommem.h"
#include "auxval.h"
#include "core.h"
#include "env.h"
#include "hostext.h"
#include "sysinfo.h"
#include "threads.h"
#include "x64emu.h"
#include "x64tls.h"
#include "cleanup.h"
#include "elfloader.h"
#include "library.h"
#include "librarian.h"
#include "pathcoll.h"
#include "fileutils.h"
#include "bridge.h"
#include "alternate.h"
#include "signals.h"
#include "wrapper.h"
#include "emu/x64emu_private.h"
#include "emu/x87emu_private.h"

extern char** environ;
extern int box64_quit;
extern const char* box64_guest_name;
extern void init_guestalloc(void);
#ifndef STATICBUILD
extern void guest_alloc_fini(void);
#endif

// box64 wrapped libdl entry points (defined in src/wrapped/wrappedlibdl.c).
void* my_dlopen(x64emu_t* emu, void* filename, int flag);
char* my_dlerror(x64emu_t* emu);
void* my_dlsym(x64emu_t* emu, void* handle, void* symbol);
int my_dlclose(x64emu_t* emu, void* handle);
int my_dlinfo(x64emu_t* emu, void* handle, int request, void* info);
void closeAllDLOpened(void);
void weft_fini_env_files(void);
void weft_reset_all_helpers(void);
void weft_load_env_defaults(void);
void weft_initialize_system_info(void);
void weft_set_log_stream(FILE* stream, char* name);
wrapper_t weft_engine_lookup_wrapper(const char* name);
void weft_box64_set_exit_policy(int policy);
int weft_box64_get_exit_policy(void);
void weft_thread_context_begin(box64context_t* context, uint64_t generation);
void weft_thread_context_end(box64context_t* context, uint64_t generation);
int weft_thread_emu_matches(x64emu_t* emu, box64context_t* context,
                            uint64_t generation);
extern FILE* ftrace;
#if defined(DYNAREC)
extern void reset_dynarec_native_caches(void);
#endif
#if defined(DYNAREC) && defined(LA64)
extern void reset_updateflags_la64(void);
extern void reset_la64_native_caches(void);
#endif

typedef struct weft_callback_entry {
    struct weft_callback_entry* next;
    weft_engine* engine;
    void* host_entry;
    char* signature;
    uintptr_t bridge;
    uint32_t token;
    int valid;
    wrapper_t fallback;
} weft_callback_entry_t;

struct weft_engine {
    int initialized;
    uint64_t generation;
    pthread_mutex_t op_lock;
    char* library_paths;
    char* log_path;
    int dynarec;
    int trace;
    weft_exit_policy exit_policy;
    int host_dispatch_signal;
    size_t guest_stack_size;
    FILE* log_file;
    FILE* saved_ftrace;
    char* saved_ftrace_name;
    int log_stream_changed;
    box64env_t saved_box64env;
    int saved_box64env_valid;
    int saved_exit_policy;
    weft_callback_entry_t* callbacks;
    weft_engine_callback_dispatch_fn callback_dispatch;
    void* callback_dispatch_user;
    void* stack_map_base;
    size_t stack_map_size;
};

static pthread_mutex_t g_engine_mutex = PTHREAD_MUTEX_INITIALIZER;
static weft_engine* g_active_engine = NULL;
static _Atomic uint64_t g_next_engine_generation = 1;
static pthread_once_t g_engine_atfork_once = PTHREAD_ONCE_INIT;

static void weft_engine_atfork_child(void)
{
    /* The child is single-threaded; any lock inherited as held belonged to a
     * vanished thread. Reinitialize the engine-level mutexes so guest calls
     * and weft_unload() in the fork child cannot deadlock. */
    pthread_mutex_init(&g_engine_mutex, NULL);
    weft_engine* e = g_active_engine;
    if (e) {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&e->op_lock, &attr);
        pthread_mutexattr_destroy(&attr);
    }
}

static void weft_engine_register_atfork(void)
{
    (void)pthread_atfork(NULL, NULL, weft_engine_atfork_child);
}
static const char* const WEFT_GUEST_NAME = "weft";
static __thread char weft_tls_error[512];

static void weft_set_error(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(weft_tls_error, sizeof(weft_tls_error), fmt, ap);
    va_end(ap);
}

static void weft_clear_error(void)
{
    weft_tls_error[0] = '\0';
}

static const char* host_path(void)
{
    static char exe[4096];
    if (!exe[0]) {
        ssize_t len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        if (len > 0)
            exe[len] = '\0';
        else
            snprintf(exe, sizeof(exe), "libweft-engine");
    }
    return exe;
}

static void setup_host_env(box64context_t* ctx)
{
    int envc = 0;
    while (environ && environ[envc])
        ++envc;
    ctx->argc = 1;
    if (!ctx->argv)
        ctx->argv = (char**)box_calloc(2, sizeof(char*));
    ctx->argv[0] = box_strdup(host_path());
    ctx->envc = envc;
    ctx->envv = (char**)box_calloc((size_t)envc + 1, sizeof(char*));
    for (int i = 0; i < envc; ++i)
        ctx->envv[i] = box_strdup(environ[i]);
}

static int validate_config(const weft_engine_config* c)
{
    if (c->struct_size != sizeof(weft_engine_config)) {
        weft_set_error("invalid config: struct_size=%zu (expected %zu)",
                       c->struct_size, sizeof(weft_engine_config));
        return 0;
    }
    if (c->abi_version != WEFT_ABI_VERSION) {
        weft_set_error("invalid config: abi_version=%u (expected %u)",
                       (unsigned)c->abi_version,
                       (unsigned)WEFT_ABI_VERSION);
        return 0;
    }
    if (c->dynarec < -1 || c->dynarec > 1) {
        weft_set_error("invalid config: dynarec=%d (expected -1, 0 or 1)",
                       c->dynarec);
        return 0;
    }
    if (c->trace != 0 && c->trace != 1) {
        weft_set_error("invalid config: trace=%d (expected 0 or 1)", c->trace);
        return 0;
    }
    if (c->exit_policy != WEFT_EXIT_LINUX && c->exit_policy != WEFT_EXIT_PARK &&
        c->exit_policy != WEFT_EXIT_RETURN_ERROR) {
        weft_set_error("invalid config: exit_policy=%d (expected 0, 1 or 2)",
                       (int)c->exit_policy);
        return 0;
    }
    if (c->host_dispatch_signal != 0 && c->host_dispatch_signal != 1) {
        weft_set_error("invalid config: host_dispatch_signal=%d (expected 0 or 1)",
                       c->host_dispatch_signal);
        return 0;
    }
    if (c->guest_stack_size != 0 &&
        (c->guest_stack_size < 64u * 1024u ||
         c->guest_stack_size > 1024u * 1024u * 1024u)) {
        weft_set_error("invalid config: guest_stack_size=%zu (expected 0 or 64KiB..1GiB)",
                       c->guest_stack_size);
        return 0;
    }
    return 1;
}

static void setup_library_paths(box64context_t* ctx, const char* explicit_paths)
{
    const char* liblist =
        (explicit_paths && *explicit_paths) ? explicit_paths
                                            : ".:lib:lib64:x86_64:bin64:libs64";
    ParseList(liblist, &ctx->box64_ld_lib, 1);

    static const char* const default_dirs[] = {
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/x86_64-linux-gnu/lib",
        "/usr/lib/box64-x86_64-linux-gnu",
        "/opt/box64/lib64",
        "/usr/gnemul/lat-x86_64/lib/x86_64-linux-gnu",
        "/usr/gnemul/lat-x86_64/usr/lib/x86_64-linux-gnu",
        NULL
    };
    for (int i = 0; default_dirs[i]; ++i) {
        if (FileExist(default_dirs[i], 0))
            AddPath(default_dirs[i], &ctx->box64_ld_lib, 1);
    }

    static const char* const emulated_libs[] = {
        "libssl.so.1", "libssl.so.1.0.0", "libcrypto.so.1",
        "libcrypto.so.1.0.0", "libunwind.so.8", "libpng12.so.0",
        "libpng16.so.16", "libcurl.so.4", "libtbbmalloc.so.2",
        "libtbbmalloc_proxy.so.2", "libicuuc.so.64", "libicui18n.so.64",
        "libicuuc.so.66", "libicui18n.so.66", "libicuuc.so.67",
        "libicui18n.so.67", "libicuuc.so.68", "libicui18n.so.68",
        "libicuuc.so.72", "libicui18n.so.72", "libicuuc.so.73",
        "libicui18n.so.73", "libicuuc.so.74", "libicui18n.so.74",
        "libicuuc.so.75", "libicui18n.so.75", "libicuuc.so.76",
        "libicui18n.so.76", "libSDL3.so.0", NULL
    };
    for (int i = 0; emulated_libs[i]; ++i)
        AddPath(emulated_libs[i], &ctx->box64_emulated_libs, 0);

    ParseList(".:bin", &ctx->box64_path, 1);
}

static int apply_guest_stack_size(weft_engine* e, box64context_t* ctx,
                                  size_t requested)
{
    if (!requested)
        return 0;
    size_t page = box64_pagesize ? box64_pagesize : 4096;
    if (requested > SIZE_MAX - (page - 1u))
        return -1;
    size_t usable = (requested + page - 1u) & ~(page - 1u);
    if (usable == 0 || usable > SIZE_MAX - page)
        return -1;
    size_t total = usable + page;
    // Guard page below the usable stack; no MAP_GROWSDOWN so deep recursion
    // cannot silently extend beyond the configured guest_stack_size.
    void* base = mmap(NULL, total, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    if (mprotect(base, page, PROT_NONE) != 0) {
        munmap(base, total);
        return -1;
    }
    setProtection_stack((uintptr_t)base, page, PROT_NONE);
    setProtection_stack((uintptr_t)base + page, usable,
                        PROT_READ | PROT_WRITE);
    if (ctx->stack) {
        munmap(ctx->stack, ctx->stacksz);
        freeProtection((uintptr_t)ctx->stack, ctx->stacksz);
    }
    ctx->stack = (unsigned char*)base + page;
    ctx->stacksz = usable;
    e->stack_map_base = base;
    e->stack_map_size = total;
    return 0;
}

static x64emu_t* ensure_emu(weft_engine* e)
{
    if (!e || !e->initialized || !my_context)
        return NULL;
    x64emu_t* emu = thread_get_emu_no_create();
    if (emu && !weft_thread_emu_matches(emu, my_context, e->generation)) {
        /* Stale TLS emulator from an older engine instance (or address-reused
         * box64context_t): destroy it before creating/binding a new one. */
        if (thread_emu_ready())
            thread_set_emu(NULL);
        emu = NULL;
    }
    if (!emu) {
        if (!thread_emu_ready())
            return NULL;
        emu = thread_get_emu();
        if (emu && !weft_thread_emu_matches(emu, my_context, e->generation))
            return NULL;
    }
    return emu;
}

static void free_callback_entries(weft_engine* e)
{
    weft_callback_entry_t* p = e->callbacks;
    e->callbacks = NULL;
    e->callback_dispatch = NULL;
    e->callback_dispatch_user = NULL;
    while (p) {
        weft_callback_entry_t* next = p->next;
        __atomic_store_n(&p->valid, 0, __ATOMIC_RELEASE);
        box_free(p->signature);
        box_free(p);
        p = next;
    }
}

static void restore_log_stream(weft_engine* e)
{
    if (e->log_stream_changed) {
        weft_set_log_stream(e->saved_ftrace, e->saved_ftrace_name);
        e->log_stream_changed = 0;
    }
    if (e->log_file) {
        fclose(e->log_file);
        e->log_file = NULL;
    }
}

int weft_engine_init(const weft_engine_config* cfg, weft_engine** out)
{
    weft_clear_error();
    if (!out) {
        weft_set_error("weft_engine_init: out pointer is NULL");
        return WEFT_ERR_INVALID;
    }
    *out = NULL;

    weft_engine_config c;
    memset(&c, 0, sizeof(c));
    c.dynarec = -1;
    c.exit_policy = WEFT_EXIT_LINUX;
    c.struct_size = sizeof(c);
    c.abi_version = WEFT_ABI_VERSION;
    if (cfg)
        c = *cfg;
    if (!validate_config(&c))
        return WEFT_ERR_INVALID;

    weft_engine* e = (weft_engine*)box_calloc(1, sizeof(*e));
    if (!e) {
        weft_set_error("weft_engine_init: out of memory");
        return WEFT_ERR_NOMEM;
    }
    pthread_mutexattr_t mattr;
    pthread_mutexattr_init(&mattr);
    pthread_mutexattr_settype(&mattr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&e->op_lock, &mattr);
    pthread_mutexattr_destroy(&mattr);
    e->generation = atomic_fetch_add_explicit(&g_next_engine_generation, 1,
                                              memory_order_relaxed);
    e->dynarec = c.dynarec;
    e->trace = c.trace;
    e->exit_policy = c.exit_policy;
    e->host_dispatch_signal = c.host_dispatch_signal;
    e->guest_stack_size = c.guest_stack_size;
    if (c.library_paths && *c.library_paths)
        e->library_paths = box_strdup(c.library_paths);
    if (c.log_path && *c.log_path)
        e->log_path = box_strdup(c.log_path);

    (void)pthread_once(&g_engine_atfork_once, weft_engine_register_atfork);
    pthread_mutex_lock(&g_engine_mutex);
    if (g_active_engine) {
        pthread_mutex_unlock(&g_engine_mutex);
        weft_set_error("weft_engine_init: engine is already initialized (single-instance)");
        pthread_mutex_destroy(&e->op_lock);
        box_free(e->library_paths);
        box_free(e->log_path);
        box_free(e);
        return WEFT_ERR_BUSY;
    }

    if (e->log_path && *e->log_path) {
        e->log_file = fopen(e->log_path, "w");
        if (!e->log_file) {
            int saved_errno = errno;
            pthread_mutex_unlock(&g_engine_mutex);
            weft_set_error("weft_engine_init: cannot open log_path \"%s\": %s",
                           e->log_path, strerror(saved_errno));
            pthread_mutex_destroy(&e->op_lock);
            box_free(e->library_paths);
            box_free(e->log_path);
            box_free(e);
            return WEFT_ERR_IO;
        }
    }
    g_active_engine = e;

    int fail_code = WEFT_ERR_NOMEM;
    x64emu_t* emu = NULL;
    int stack_allocated = 0;
    int context_created = 0;

    // Save and restore box64's process-global environment/config and log stream
    // so that the engine config stays isolated from the host process.
    e->saved_box64env = box64env;
    e->saved_box64env_valid = 1;
    e->saved_exit_policy = weft_box64_get_exit_policy();
    weft_box64_set_exit_policy((int)c.exit_policy);
    e->saved_ftrace = ftrace;
    e->saved_ftrace_name = ftrace_name;
    if (e->log_file) {
        weft_set_log_stream(e->log_file, NULL);
        e->log_stream_changed = 1;
    }

    init_guestalloc();
    init_auxval(0, NULL, environ);
    box64_pagesize = (uintptr_t)sysconf(_SC_PAGESIZE);
    if (!box64_pagesize)
        box64_pagesize = 4096;

    weft_load_env_defaults();
    // Prefer guest/emulated libraries for non-essential stacks (GTK/GLib/
    // Pango/Cairo/etc) while box64 keeps essential libc/libm/X11/GL wrapped.
    // This is engine-internal policy, not read from host BOX64_* variables.
    SET_BOX64ENV(prefer_emulated, 1);
    if (c.dynarec == 0 || c.dynarec == 1)
        SET_BOX64ENV(dynarec, c.dynarec);
    SET_BOX64ENV(log, c.trace ? LOG_DEBUG : LOG_NONE);
    weft_initialize_system_info();

#ifdef DYNAREC
    if (DetectHostCpuFeatures())
        PrintHostCpuFeatures();
    else {
        printf_log(LOG_INFO, "Minimum CPU requirements not met, disabling DynaRec\n");
        SET_BOX64ENV(dynarec, 0);
    }
#endif
    SetYmmMode();

    box64_quit = 0;
    box64_is32bits = 0;
    box64_hasinterp = 1;
    box64_nolibs = 0;
    box64_guest_name = WEFT_GUEST_NAME;

    // Configure box64 signal handler installation before NewBox64Context()
    // calls initAllHelpers()/init_signal_helper(): embedded mode saves host
    // sync-exception handlers and (unless host_dispatch_signal=1) installs the
    // engine handler for conditional restore during cleanup.
    weft_signal_helper_configure(1, c.host_dispatch_signal);

    my_context = NewBox64Context(1);
    if (!my_context) {
        weft_set_error("weft_engine_init: NewBox64Context failed");
        fail_code = WEFT_ERR_NOMEM;
        goto fail;
    }
    context_created = 1;
    weft_thread_context_begin(my_context, e->generation);
    my_context->no_main_elf = 1;
    my_context->fullpath = box_strdup(host_path());
    my_context->box64path = box_strdup(host_path());
    my_context->elfcap = 16;
    my_context->elfs = (elfheader_t**)box_calloc(my_context->elfcap, sizeof(elfheader_t*));
    my_context->elfsize = 1;
    if (!my_context->elfs) {
        weft_set_error("weft_engine_init: cannot allocate ELF table");
        fail_code = WEFT_ERR_NOMEM;
        goto fail;
    }

    setup_library_paths(my_context, e->library_paths);
    setup_host_env(my_context);

    if (CalcStackSize(my_context)) {
        weft_set_error("weft_engine_init: cannot allocate emulated guest stack");
        fail_code = WEFT_ERR_NOMEM;
        goto fail;
    }
    stack_allocated = 1;
    if (apply_guest_stack_size(e, my_context, e->guest_stack_size)) {
        int saved_errno = errno;
        weft_set_error("weft_engine_init: cannot allocate requested guest stack size %zu: %s",
                       e->guest_stack_size, strerror(saved_errno));
        fail_code = WEFT_ERR_NOMEM;
        goto fail;
    }

    printf_log(LOG_INFO,
               "weft-engine: dynarec=%d trace=%d stack=%zu log=%s\n",
               BOX64ENV(dynarec), c.trace, (size_t)my_context->stacksz,
               e->log_path ? e->log_path : "stderr");

    my_context->ep = my_context->exit_bridge;
    emu = NewX64Emu(my_context, my_context->exit_bridge,
                    (uintptr_t)my_context->stack, (int)my_context->stacksz, 0);
    if (!emu) {
        weft_set_error("weft_engine_init: NewX64Emu failed");
        fail_code = WEFT_ERR_NOMEM;
        goto fail;
    }
    SetupX64Emu(emu, NULL);
    SetupInitialStack(emu);
    refreshTLSData(emu);
    thread_set_emu(emu);
    loadProtectionFromMap();

    e->initialized = 1;
    g_active_engine = e;
    pthread_mutex_unlock(&g_engine_mutex);
    weft_clear_error();
    *out = e;
    return WEFT_OK;

fail:
    if (emu)
        FreeX64Emu(&emu);
    if (!context_created) {
        // init_signal_helper may not have run; make sure any configured
        // embedded state is cleared and no handler was left behind.
        fini_signal_helper();
    }
    if (my_context) {
        void* st = e->stack_map_base ? e->stack_map_base : my_context->stack;
        size_t stsz = e->stack_map_base ? e->stack_map_size
                                        : (size_t)my_context->stacksz;
        if (context_created)
            weft_thread_context_end(my_context, e->generation);
        weft_fini_env_files();
#ifndef STATICBUILD
        guest_alloc_fini();
#endif
        FreeBox64Context(&my_context);
#if defined(DYNAREC)
        reset_dynarec_native_caches();
#endif
#if defined(DYNAREC) && defined(LA64)
        reset_updateflags_la64();
        reset_la64_native_caches();
#endif
        if (context_created)
            weft_reset_all_helpers();
        if ((stack_allocated || e->stack_map_base) && st && stsz)
            munmap(st, stsz);
    }
    free_callback_entries(e);
    restore_log_stream(e);
    if (e->saved_box64env_valid) {
        box64env = e->saved_box64env;
        e->saved_box64env_valid = 0;
    }
    weft_box64_set_exit_policy(e->saved_exit_policy);
    box64_quit = 0;
    box64_guest_name = NULL;
    g_active_engine = NULL;
    pthread_mutex_unlock(&g_engine_mutex);
    pthread_mutex_destroy(&e->op_lock);
    box_free(e->library_paths);
    box_free(e->log_path);
    box_free(e);
    return fail_code;
}

void weft_engine_cleanup(weft_engine* e)
{
    if (!e)
        return;
    pthread_mutex_lock(&g_engine_mutex);
    if (g_active_engine != e) {
        pthread_mutex_unlock(&g_engine_mutex);
        return;
    }
    int was_init = e->initialized;
    e->initialized = 0;

    if (was_init && my_context) {
        x64emu_t* emu = thread_get_emu_no_create();
        if (!emu && thread_emu_ready())
            emu = thread_get_emu();
        if (emu)
            CallAllCleanup(emu);
        closeAllDLOpened();
        /* Detach every other live host thread's emulator from the context
         * being freed before the context disappears. */
        weft_thread_context_end(my_context, e->generation);
        if (thread_emu_ready())
            thread_set_emu(NULL);  // CallThreadCleanup + FreeX64Emu + clear TLS
        weft_fini_env_files();
#ifndef STATICBUILD
        guest_alloc_fini();
#endif

        void* st = e->stack_map_base ? e->stack_map_base : my_context->stack;
        size_t stsz = e->stack_map_base ? e->stack_map_size
                                        : (size_t)my_context->stacksz;
        FreeBox64Context(&my_context);
#if defined(DYNAREC)
        reset_dynarec_native_caches();
#endif
#if defined(DYNAREC) && defined(LA64)
        reset_updateflags_la64();
        reset_la64_native_caches();
#endif
        weft_reset_all_helpers();
        if (st && stsz)
            munmap(st, stsz);
        box64_quit = 0;
        box64_guest_name = NULL;
    }
    free_callback_entries(e);

    restore_log_stream(e);
    if (e->saved_box64env_valid) {
        box64env = e->saved_box64env;
        e->saved_box64env_valid = 0;
    }
    weft_box64_set_exit_policy(e->saved_exit_policy);
    g_active_engine = NULL;
    pthread_mutex_unlock(&g_engine_mutex);
    pthread_mutex_destroy(&e->op_lock);
    box_free(e->library_paths);
    box_free(e->log_path);
    box_free(e);
}

void* weft_engine_dlopen(weft_engine* e, const char* path, int mode)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_dlopen: engine is not initialized");
        return NULL;
    }
    if (!path) {
        weft_set_error("weft_engine_dlopen: NULL library path");
        return NULL;
    }
    x64emu_t* emu = ensure_emu(e);
    if (!emu) {
        weft_set_error("weft_engine_dlopen(\"%s\"): no emulator context for current thread",
                       path);
        return NULL;
    }
    pthread_mutex_lock(&e->op_lock);
    void* ret = my_dlopen(emu, (void*)path, mode);
    if (!ret) {
        char* err = my_dlerror(emu);
        weft_set_error("weft_engine_dlopen(\"%s\") failed: %s", path,
                       err ? err : "unknown error");
    } else {
        weft_clear_error();
    }
    pthread_mutex_unlock(&e->op_lock);
    return ret;
}

void* weft_engine_dlsym(weft_engine* e, void* handle, const char* name)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_dlsym: engine is not initialized");
        return NULL;
    }
    if (!name) {
        weft_set_error("weft_engine_dlsym: NULL symbol name");
        return NULL;
    }
    x64emu_t* emu = ensure_emu(e);
    if (!emu) {
        weft_set_error("weft_engine_dlsym(\"%s\"): no emulator context for current thread",
                       name);
        return NULL;
    }
    pthread_mutex_lock(&e->op_lock);
    void* ret = my_dlsym(emu, handle, (void*)name);
    if (!ret) {
        char* err = my_dlerror(emu);
        weft_set_error("weft_engine_dlsym(handle=%p, \"%s\") failed: %s",
                       handle, name, err ? err : "symbol not found");
    } else {
        weft_clear_error();
    }
    pthread_mutex_unlock(&e->op_lock);
    return ret;
}

int weft_engine_dlclose(weft_engine* e, void* handle)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_dlclose: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (!handle) {
        weft_set_error("weft_engine_dlclose: NULL library handle");
        return WEFT_ERR_INVALID;
    }
    x64emu_t* emu = ensure_emu(e);
    if (!emu) {
        weft_set_error("weft_engine_dlclose(handle=%p): no emulator context for current thread",
                       handle);
        return WEFT_ERR_NOT_INIT;
    }
    pthread_mutex_lock(&e->op_lock);
    int ret = my_dlclose(emu, handle);
    if (ret) {
        char* err = my_dlerror(emu);
        weft_set_error("weft_engine_dlclose(handle=%p) failed: %s", handle,
                       err ? err : "unknown error");
    } else {
        weft_clear_error();
    }
    pthread_mutex_unlock(&e->op_lock);
    return ret ? WEFT_ERR_INVALID : WEFT_OK;
}

int weft_engine_dlinfo(weft_engine* e, void* handle, int req, void* arg)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_dlinfo: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (!handle) {
        weft_set_error("weft_engine_dlinfo(req=%d): NULL library handle", req);
        return WEFT_ERR_INVALID;
    }
    if (!arg) {
        weft_set_error("weft_engine_dlinfo(handle=%p, req=%d): NULL output pointer",
                       handle, req);
        return WEFT_ERR_INVALID;
    }
    if (req != RTLD_DI_LINKMAP) {
        weft_set_error("weft_engine_dlinfo(handle=%p, req=%d): unsupported request",
                       handle, req);
        return WEFT_ERR_UNSUPPORTED;
    }
    x64emu_t* emu = ensure_emu(e);
    if (!emu) {
        weft_set_error("weft_engine_dlinfo(handle=%p, req=%d): no emulator context for current thread",
                       handle, req);
        return WEFT_ERR_NOT_INIT;
    }
    pthread_mutex_lock(&e->op_lock);
    int ret = my_dlinfo(emu, handle, req, arg);
    if (ret) {
        char* err = my_dlerror(emu);
        weft_set_error("weft_engine_dlinfo(handle=%p, req=%d) failed: %s",
                       handle, req, err ? err : "unsupported request");
    } else {
        weft_clear_error();
    }
    pthread_mutex_unlock(&e->op_lock);
    return ret ? WEFT_ERR_INVALID : WEFT_OK;
}

const char* weft_engine_dlerror(weft_engine* e)
{
    (void)e;
    return weft_tls_error;
}

typedef struct weft_saved_emu {
    reg64_t regs[16];
    reg64_t ip;
    x64flags_t eflags;
    deferred_flags_t df;
    multiuint_t op1, op2, res;
    avx_regs_t ymm256[16];
    emu_flags_t flags;
    int quit;
    int error;
    // Full x87/MMX and MXCSR state so nested weft_engine_call invocations do
    // not corrupt an outer guest call's floating-point context.
    mmx87_regs_t x87[8];
    mmx87_regs_t mmx[8];
    x87flags_t sw;
    uint32_t top;
    int fpu_stack;
    x87control_t cw;
    uint16_t dummy_cw;
    mmxcontrol_t mxcsr;
    fpu_ld_t fpu_ld[8];
    fpu_ll_t fpu_ll[8];
    uint64_t fpu_tags;
    uintptr_t old_ip;
} weft_saved_emu_t;

static void weft_emu_guest_stack_bounds(x64emu_t* emu, uintptr_t* lo,
                                            uintptr_t* hi)
{
    *lo = 0;
    *hi = 0;
    if (!emu || !emu->init_stack || !emu->size_stack)
        return;
    uintptr_t base = (uintptr_t)emu->init_stack;
    size_t sz = emu->size_stack;
    if (emu->stack2free) {
        size_t page = box64_pagesize ? box64_pagesize : 4096;
        if (sz > page) {
            base += page;
            sz -= page;
        }
    }
    *lo = base;
    *hi = base + sz;
}

/* Public host-call stubs supply a temporary host-heap stack frame containing
 * the stack arguments. Redirect calls whose RSP is outside the configured
 * guest stack onto the guarded per-thread guest stack, copying the incoming
 * stack-argument window, so guest_stack_size applies to all call paths. */
static int weft_relocate_external_stack(x64emu_t* emu, uint64_t orig_rsp,
                                        uint64_t* out_rsp)
{
    uintptr_t lo = 0, hi = 0;
    weft_emu_guest_stack_bounds(emu, &lo, &hi);
    if (!lo || hi <= lo)
        return 0;
    if (orig_rsp >= lo && orig_rsp < hi)
        return 0;
    uint64_t entry = orig_rsp;
    if ((entry & 0xFULL) != 8)
        entry = (entry & ~0xFULL) | 8ULL;
    uintptr_t orig_pre = (uintptr_t)(entry + 8);
    size_t usable = hi - lo;
    size_t copy_len = 4096;
    if (copy_len + 0x100 + 0x20 > usable) {
        if (usable < 0x200)
            return 0;
        copy_len = usable - 0x200;
    }
    uintptr_t new_pre = (hi - copy_len - 0x100) & ~(uintptr_t)0xF;
    if (new_pre < lo + 0x100)
        return 0;
    struct iovec local = { (void*)new_pre, copy_len };
    struct iovec remote = { (void*)orig_pre, copy_len };
    ssize_t got = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    if (got < 0)
        return 0;
    if ((size_t)got < copy_len)
        memset((void*)(new_pre + (size_t)got), 0, copy_len - (size_t)got);
    *out_rsp = (uint64_t)(new_pre - 8);
    return 1;
}

int weft_engine_call(weft_engine* e, void* entry, weft_guest_regs* regs)
{
    if (!e || !e->initialized) {
        weft_set_error("weft engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (!entry) {
        weft_set_error("NULL guest entry address");
        return WEFT_ERR_INVALID;
    }
    if (!regs) {
        weft_set_error("NULL guest register context");
        return WEFT_ERR_INVALID;
    }
    x64emu_t* emu = ensure_emu(e);
    if (!emu) {
        weft_set_error("no emulator context for current thread");
        return WEFT_ERR_NOT_INIT;
    }

    weft_saved_emu_t saved;
    memcpy(saved.regs, emu->regs, sizeof(saved.regs));
    saved.ip = emu->ip;
    saved.eflags = emu->eflags;
    saved.df = emu->df;
    saved.op1 = emu->op1;
    saved.op2 = emu->op2;
    saved.res = emu->res;
    memcpy(saved.ymm256, emu->ymm256, sizeof(saved.ymm256));
    saved.flags = emu->flags;
    saved.quit = emu->quit;
    saved.error = emu->error;
    memcpy(saved.x87, emu->x87, sizeof(saved.x87));
    memcpy(saved.mmx, emu->mmx, sizeof(saved.mmx));
    saved.sw = emu->sw;
    saved.top = emu->top;
    saved.fpu_stack = emu->fpu_stack;
    saved.cw = emu->cw;
    saved.dummy_cw = emu->dummy_cw;
    saved.mxcsr = emu->mxcsr;
    memcpy(saved.fpu_ld, emu->fpu_ld, sizeof(saved.fpu_ld));
    memcpy(saved.fpu_ll, emu->fpu_ll, sizeof(saved.fpu_ll));
    saved.fpu_tags = emu->fpu_tags;
    saved.old_ip = emu->old_ip;

    // Build the guest call frame. regs->rsp is treated as the desired entry
    // RSP (SysV entry alignment: RSP%16 == 8, with [RSP] = return address).
    // When zero, pick a fresh area below the current guest stack pointer.
    uint64_t original_rsp = regs->rsp;
    int redirected_stack = 0;
    uint64_t call_rsp = original_rsp;
    uint64_t pre_rsp;
    if (original_rsp) {
        uint64_t relocated = 0;
        if (weft_relocate_external_stack(emu, original_rsp, &relocated)) {
            call_rsp = relocated;
            redirected_stack = 1;
        }
        uint64_t entry_rsp = call_rsp;
        if ((entry_rsp & 0xFULL) != 8)
            entry_rsp = (entry_rsp & ~0xFULL) | 8ULL;
        pre_rsp = entry_rsp + 8;
    } else {
        uint64_t cur = emu->regs[_RSP].q[0];
        pre_rsp = (cur - 0x100ULL) & ~0xFULL;
    }

    emu->regs[_RAX].q[0] = regs->rax;
    emu->regs[_RBX].q[0] = regs->rbx;
    emu->regs[_RCX].q[0] = regs->rcx;
    emu->regs[_RDX].q[0] = regs->rdx;
    emu->regs[_RSI].q[0] = regs->rsi;
    emu->regs[_RDI].q[0] = regs->rdi;
    emu->regs[_RBP].q[0] = regs->rbp;
    emu->regs[_RSP].q[0] = pre_rsp;
    emu->regs[_R8].q[0] = regs->r8;
    emu->regs[_R9].q[0] = regs->r9;
    emu->regs[_R10].q[0] = regs->r10;
    emu->regs[_R11].q[0] = regs->r11;
    emu->regs[_R12].q[0] = regs->r12;
    emu->regs[_R13].q[0] = regs->r13;
    emu->regs[_R14].q[0] = regs->r14;
    emu->regs[_R15].q[0] = regs->r15;
    emu->ip.q[0] = (uintptr_t)entry;
    emu->eflags.x64 = regs->rflags ? regs->rflags : 0x202ULL;
    for (int i = 0; i < 16; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        x->q[0] = regs->xmm[i][0];
        x->q[1] = regs->xmm[i][1];
        memset(getYMM(emu, i), 0, sizeof(sse_regs_t));
    }
    emu->df = d_none;
    emu->quit = 0;
    emu->error = 0;
    emu->flags.quitonlongjmp = 0;
    weft_clear_error();

    DynaCall(emu, (uintptr_t)entry, 0);

    // Capture returned register state before restoring the outer context.
    regs->rax = emu->regs[_RAX].q[0];
    regs->rbx = emu->regs[_RBX].q[0];
    regs->rcx = emu->regs[_RCX].q[0];
    regs->rdx = emu->regs[_RDX].q[0];
    regs->rsi = emu->regs[_RSI].q[0];
    regs->rdi = emu->regs[_RDI].q[0];
    regs->rbp = emu->regs[_RBP].q[0];
    regs->rsp = redirected_stack ? original_rsp : (pre_rsp - 8);
    regs->r8 = emu->regs[_R8].q[0];
    regs->r9 = emu->regs[_R9].q[0];
    regs->r10 = emu->regs[_R10].q[0];
    regs->r11 = emu->regs[_R11].q[0];
    regs->r12 = emu->regs[_R12].q[0];
    regs->r13 = emu->regs[_R13].q[0];
    regs->r14 = emu->regs[_R14].q[0];
    regs->r15 = emu->regs[_R15].q[0];
    regs->rip = emu->ip.q[0];
    regs->rflags = emu->eflags.x64;
    for (int i = 0; i < 16; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        regs->xmm[i][0] = x->q[0];
        regs->xmm[i][1] = x->q[1];
    }

    // Restore the outer emulator context for re-entrant calls.
    memcpy(emu->regs, saved.regs, sizeof(saved.regs));
    emu->ip = saved.ip;
    emu->eflags = saved.eflags;
    emu->df = saved.df;
    emu->op1 = saved.op1;
    emu->op2 = saved.op2;
    emu->res = saved.res;
    memcpy(emu->ymm256, saved.ymm256, sizeof(saved.ymm256));
    emu->flags = saved.flags;
    emu->quit = saved.quit;
    emu->error = saved.error;
    memcpy(emu->x87, saved.x87, sizeof(saved.x87));
    memcpy(emu->mmx, saved.mmx, sizeof(saved.mmx));
    emu->sw = saved.sw;
    emu->top = saved.top;
    emu->fpu_stack = saved.fpu_stack;
    emu->cw = saved.cw;
    emu->dummy_cw = saved.dummy_cw;
    emu->mxcsr = saved.mxcsr;
    memcpy(emu->fpu_ld, saved.fpu_ld, sizeof(saved.fpu_ld));
    memcpy(emu->fpu_ll, saved.fpu_ll, sizeof(saved.fpu_ll));
    emu->fpu_tags = saved.fpu_tags;
    emu->old_ip = saved.old_ip;
    /* Keep a diagnostic set by a callback wrapper during guest execution;
     * validation errors were cleared just before DynaCall above. */
    return WEFT_OK;
}

static void weft_callback_fill_regs(x64emu_t* emu, weft_guest_regs* r)
{
    memset(r, 0, sizeof(*r));
    r->rax = emu->regs[_RAX].q[0];
    r->rbx = emu->regs[_RBX].q[0];
    r->rcx = emu->regs[_RCX].q[0];
    r->rdx = emu->regs[_RDX].q[0];
    r->rsi = emu->regs[_RSI].q[0];
    r->rdi = emu->regs[_RDI].q[0];
    r->rbp = emu->regs[_RBP].q[0];
    r->rsp = emu->regs[_RSP].q[0];
    r->r8 = emu->regs[_R8].q[0];
    r->r9 = emu->regs[_R9].q[0];
    r->r10 = emu->regs[_R10].q[0];
    r->r11 = emu->regs[_R11].q[0];
    r->r12 = emu->regs[_R12].q[0];
    r->r13 = emu->regs[_R13].q[0];
    r->r14 = emu->regs[_R14].q[0];
    r->r15 = emu->regs[_R15].q[0];
    r->rip = emu->ip.q[0];
    r->rflags = emu->eflags.x64;
    for (int i = 0; i < 16; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        r->xmm[i][0] = x->q[0];
        r->xmm[i][1] = x->q[1];
    }
}

static void weft_callback_zero_return(x64emu_t* emu)
{
    R_RAX = 0;
    R_RDX = 0;
    for (int i = 0; i < 2; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        x->q[0] = 0;
        x->q[1] = 0;
    }
}

static void weft_callback_write_return(x64emu_t* emu,
                                       const weft_guest_regs* out,
                                       const unsigned char x87_ret[16],
                                       uint32_t flags)
{
    R_RAX = out->rax;
    R_RDX = out->rdx;
    for (int i = 0; i < 2; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        x->q[0] = out->xmm[i][0];
        x->q[1] = out->xmm[i][1];
    }
    if (flags & WEFT_ENGINE_CALLBACK_X87_RETURN) {
        fpu_do_push(emu);
        memcpy(&STld(0).ld, x87_ret, 10);
        LD2D(&STld(0), &ST(0).d);
        STld(0).uref = ST0.q;
    }
}

static void weft_engine_callback_bridge_wrapper(x64emu_t* emu, uintptr_t fnc);

static int weft_callback_token_in_use_locked(weft_engine* e, uint32_t token,
                                             const weft_callback_entry_t* skip)
{
    if (!token)
        return 0;
    for (weft_callback_entry_t* it = e->callbacks; it; it = it->next) {
        if (it == skip)
            continue;
        if (__atomic_load_n(&it->token, __ATOMIC_ACQUIRE) == token)
            return 1;
    }
    return 0;
}

static void weft_engine_callback_bridge_wrapper(x64emu_t* emu, uintptr_t fnc)
{
    weft_callback_entry_t* rec = (weft_callback_entry_t*)fnc;
    if (!emu || !rec || !rec->engine)
        return;
    uint32_t token = __atomic_load_n(&rec->token, __ATOMIC_ACQUIRE);
    if (!__atomic_load_n(&rec->valid, __ATOMIC_ACQUIRE)) {
        weft_callback_zero_return(emu);
        weft_set_error("weft_engine_callback_bridge: host entry %p (\"%s\", "
                       "token %u) is tombstoned/unregistered",
                       rec->host_entry, rec->signature, (unsigned)token);
        printf_log(LOG_NONE,
                   "weft-engine: callback bridge for %p (\"%s\", token %u) is "
                   "tombstoned/unregistered\n",
                   rec->host_entry, rec->signature, (unsigned)token);
        return;
    }
    weft_engine* e = rec->engine;
    weft_engine_callback_dispatch_fn dispatch =
        __atomic_load_n(&e->callback_dispatch, __ATOMIC_ACQUIRE);
    if (dispatch) {
        weft_guest_regs in_regs, out_regs;
        unsigned char x87_ret[16];
        uint32_t flags = 0;
        char errbuf[512];
        char* user = __atomic_load_n(&e->callback_dispatch_user,
                                     __ATOMIC_ACQUIRE);
        weft_callback_fill_regs(emu, &in_regs);
        out_regs = in_regs;
        memset(x87_ret, 0, sizeof(x87_ret));
        errbuf[0] = '\0';
        int rc = dispatch(user, rec->host_entry, rec->signature, token,
                          &in_regs, &out_regs, x87_ret, &flags, errbuf,
                          sizeof(errbuf));
        if (rc == WEFT_OK) {
            weft_callback_write_return(emu, &out_regs, x87_ret, flags);
            return;
        }
        weft_callback_zero_return(emu);
        weft_set_error("weft_engine_callback_bridge: dispatch failed for host "
                       "entry %p (\"%s\", token %u) rc=%d: %s",
                       rec->host_entry, rec->signature, (unsigned)token, rc,
                       errbuf[0] ? errbuf : "unknown error");
        printf_log(LOG_NONE,
                   "weft-engine: callback bridge dispatch failed for %p "
                   "(\"%s\", token %u): %s (rc=%d)\n",
                   rec->host_entry, rec->signature, (unsigned)token,
                   errbuf[0] ? errbuf : "unknown error", rc);
        return;
    }
    if (__atomic_load_n(&rec->valid, __ATOMIC_ACQUIRE) && rec->fallback) {
        rec->fallback(emu, (uintptr_t)rec->host_entry);
        return;
    }
    weft_callback_zero_return(emu);
    weft_set_error("weft_engine_callback_bridge: no dispatcher and no scalar "
                   "fallback wrapper for signature \"%s\" (host entry %p)",
                   rec->signature, rec->host_entry);
    printf_log(LOG_NONE,
               "weft-engine: callback bridge has no dispatcher/fallback for "
               "signature \"%s\" (host entry %p)\n",
               rec->signature, rec->host_entry);
}

void* weft_engine_make_callback_bridge(weft_engine* e, const void* host_entry,
                                       const char* signature, uint32_t token)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_make_callback_bridge: engine is not initialized");
        return NULL;
    }
    if (!host_entry) {
        weft_set_error("weft_engine_make_callback_bridge: NULL host entry");
        return NULL;
    }
    if (!signature || !*signature) {
        weft_set_error("weft_engine_make_callback_bridge: empty signature");
        return NULL;
    }
    if (!my_context || !my_context->system) {
        weft_set_error("weft_engine_make_callback_bridge: engine context is unavailable");
        return NULL;
    }
    wrapper_t fallback = weft_engine_lookup_wrapper(signature);

    pthread_mutex_lock(&e->op_lock);
    for (weft_callback_entry_t* it = e->callbacks; it; it = it->next) {
        if (it->host_entry == host_entry) {
            if (strcmp(it->signature, signature) != 0) {
                int active = __atomic_load_n(&it->valid, __ATOMIC_ACQUIRE);
                weft_set_error(
                    "weft_engine_make_callback_bridge: host entry %p already "
                    "%s with signature \"%s\" (conflicts with \"%s\")",
                    host_entry, active ? "bridged" : "tombstoned", it->signature,
                    signature);
                pthread_mutex_unlock(&e->op_lock);
                return NULL;
            }
            if (__atomic_load_n(&it->valid, __ATOMIC_ACQUIRE)) {
                void* existing = (void*)it->bridge;
                pthread_mutex_unlock(&e->op_lock);
                weft_clear_error();
                return existing;
            }
            /* Tombstoned record: reactivate the same bridge brick with the
             * new token; the alternate mapping cannot be replaced, so only
             * the same host entry + signature can be reused. */
            int have_dispatch =
                __atomic_load_n(&e->callback_dispatch, __ATOMIC_ACQUIRE) != NULL;
            if (!have_dispatch && !it->fallback) {
                pthread_mutex_unlock(&e->op_lock);
                weft_set_error(
                    "weft_engine_make_callback_bridge: unsupported signature "
                    "\"%s\" without a callback dispatcher", signature);
                return NULL;
            }
            if (weft_callback_token_in_use_locked(e, token, it)) {
                pthread_mutex_unlock(&e->op_lock);
                weft_set_error("weft_engine_make_callback_bridge: token %u is "
                               "already used by another callback bridge",
                               (unsigned)token);
                return NULL;
            }
            __atomic_store_n(&it->token, token, __ATOMIC_RELEASE);
            __atomic_store_n(&it->valid, 1, __ATOMIC_RELEASE);
            void* existing = (void*)it->bridge;
            pthread_mutex_unlock(&e->op_lock);
            weft_clear_error();
            return existing;
        }
    }

    int have_dispatch =
        __atomic_load_n(&e->callback_dispatch, __ATOMIC_ACQUIRE) != NULL;
    if (!have_dispatch && !fallback) {
        pthread_mutex_unlock(&e->op_lock);
        weft_set_error("weft_engine_make_callback_bridge: unsupported signature \"%s\"",
                       signature);
        return NULL;
    }
    if (weft_callback_token_in_use_locked(e, token, NULL)) {
        pthread_mutex_unlock(&e->op_lock);
        weft_set_error("weft_engine_make_callback_bridge: token %u is already "
                       "used by another callback bridge",
                       (unsigned)token);
        return NULL;
    }

    weft_callback_entry_t* ne = (weft_callback_entry_t*)box_calloc(1, sizeof(*ne));
    if (!ne) {
        pthread_mutex_unlock(&e->op_lock);
        weft_set_error("weft_engine_make_callback_bridge: out of memory");
        return NULL;
    }
    ne->signature = box_strdup(signature);
    if (!ne->signature) {
        box_free(ne);
        pthread_mutex_unlock(&e->op_lock);
        weft_set_error("weft_engine_make_callback_bridge: out of memory");
        return NULL;
    }
    ne->engine = e;
    ne->host_entry = (void*)host_entry;
    ne->token = token;
    ne->valid = 1;
    ne->fallback = fallback;
    uintptr_t br = AddBridge(my_context->system,
                             weft_engine_callback_bridge_wrapper, ne, 0,
                             ne->signature);
    if (!br) {
        box_free(ne->signature);
        box_free(ne);
        pthread_mutex_unlock(&e->op_lock);
        weft_set_error("weft_engine_make_callback_bridge: AddBridge failed for %p "
                       "signature \"%s\"", host_entry, signature);
        return NULL;
    }
    addAlternate((void*)host_entry, (void*)br);
    ne->bridge = br;
    ne->next = e->callbacks;
    e->callbacks = ne;
    pthread_mutex_unlock(&e->op_lock);
    weft_clear_error();
    return (void*)br;
}

int weft_engine_set_callback_dispatcher(weft_engine* e,
                                        weft_engine_callback_dispatch_fn fn,
                                        void* user)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_set_callback_dispatcher: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    pthread_mutex_lock(&e->op_lock);
    if (fn) {
        __atomic_store_n(&e->callback_dispatch_user, user, __ATOMIC_RELEASE);
        __atomic_store_n(&e->callback_dispatch, fn, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&e->callback_dispatch, (weft_engine_callback_dispatch_fn)NULL,
                         __ATOMIC_RELEASE);
        __atomic_store_n(&e->callback_dispatch_user, (void*)NULL,
                         __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&e->op_lock);
    weft_clear_error();
    return WEFT_OK;
}

int weft_engine_invalidate_callback_bridge(weft_engine* e,
                                           const void* host_entry,
                                           const char* signature)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_invalidate_callback_bridge: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (!host_entry || !signature || !*signature) {
        weft_set_error("weft_engine_invalidate_callback_bridge: NULL host entry or empty signature");
        return WEFT_ERR_INVALID;
    }
    pthread_mutex_lock(&e->op_lock);
    for (weft_callback_entry_t* it = e->callbacks; it; it = it->next) {
        if (it->host_entry == host_entry &&
            strcmp(it->signature, signature) == 0) {
            __atomic_store_n(&it->valid, 0, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&e->op_lock);
            weft_clear_error();
            return WEFT_OK;
        }
    }
    pthread_mutex_unlock(&e->op_lock);
    weft_set_error("weft_engine_invalidate_callback_bridge: no callback "
                   "bridge for host entry %p with signature \"%s\"",
                   host_entry, signature);
    return WEFT_ERR_NOT_FOUND;
}

void weft_internal_note_exit_error(int code)
{
    weft_set_error("guest exit(%d) suppressed by WEFT_EXIT_RETURN_ERROR", code);
    printf_log(LOG_NONE,
               "weft-engine: guest exit(%d) suppressed by WEFT_EXIT_RETURN_ERROR\n",
               code);
}

int weft_engine_set_symbol_resolver(weft_engine* e, void* fn, void* user)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_set_symbol_resolver: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (!my_context) {
        weft_set_error("weft_engine_set_symbol_resolver: engine context is unavailable");
        return WEFT_ERR_NOT_INIT;
    }
    pthread_mutex_lock(&e->op_lock);
    my_context->weft_symbol_resolver = fn;
    my_context->weft_symbol_resolver_user = fn ? user : NULL;
    pthread_mutex_unlock(&e->op_lock);
    weft_clear_error();
    return WEFT_OK;
}

int weft_engine_handle_signal(weft_engine* e, int sig, siginfo_t* info, ucontext_t* uc)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_handle_signal: engine is not initialized");
        return WEFT_SIGNAL_INVALID;
    }
    if (sig <= 0 || sig >= NSIG) {
        weft_set_error("weft_engine_handle_signal: invalid signal %d", sig);
        return WEFT_SIGNAL_INVALID;
    }
    if (!info || !uc) {
        weft_set_error("weft_engine_handle_signal: NULL siginfo or ucontext");
        return WEFT_SIGNAL_INVALID;
    }
    if (!my_context) {
        weft_set_error("weft_engine_handle_signal: no active engine context");
        return WEFT_SIGNAL_INVALID;
    }
    int olderr = errno;
    int handled = weft_signal_handle_guest_signal(sig, info, uc);
    errno = olderr;
    if (handled) {
        weft_clear_error();
        return WEFT_SIGNAL_HANDLED;
    }
    weft_clear_error();
    return WEFT_SIGNAL_UNHANDLED;
}
