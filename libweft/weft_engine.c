// SPDX-License-Identifier: MIT
// Embedded weft engine API (task 2.2).
//
// This is a minimal, independent in-process engine built on box64's mainobj
// without libbox64.c and without any libpython integration.
#include "weft_engine.h"
#include "weft_engine_protocol.h"

#include <ctype.h>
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
#include <sys/stat.h>
#include <time.h>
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
#include "librarian/library_private.h"
#include "pathcoll.h"
#include "fileutils.h"
#include "bridge.h"
#include "alternate.h"
#include "signals.h"
#include "wrapper.h"
#include "weft_default_policy_table.h"
#include "emu/x64emu_private.h"
#include "emu/x87emu_private.h"

extern char** environ;
extern int box64_quit;
extern const char* box64_guest_name;
extern uint32_t box64_weft_host_pid;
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
void weft_box64_set_exit_policy(int policy);
int weft_box64_get_exit_policy(void);
void weft_thread_context_begin(box64context_t* context, uint64_t generation);
void weft_thread_context_end(box64context_t* context, uint64_t generation);
void CallThreadCleanupForElf(x64emu_t* emu, elfheader_t* h);
int weft_dlclose_final_targets(x64emu_t* emu, void* handle,
                               elfheader_t*** out_elfs, int* out_nelfs,
                               library_t*** out_libs, int* out_nlibs);
int weft_find_owner_handle_for_addr_ex(x64emu_t* emu, void* addr,
                                       void* exclude_handle,
                                       void** out_handle,
                                       int* out_retained);
int weft_thread_emu_matches(x64emu_t* emu, box64context_t* context,
                            uint64_t generation);
extern __thread int weft_plt_unresolved_abort;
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
    int active;
} weft_callback_entry_t;

struct weft_engine {
    int initialized;
    uint64_t generation;
    /* box64 context owned by this engine generation.  Kept separately from
     * the box64 global so reentrant/restore validation can detect a stale or
     * replaced context instead of operating on another generation. */
    box64context_t* context;
    pthread_mutex_t op_lock;
    /* Guards initialized/callback_shutting_down transitions; valid calls are
     * ordered by the caller, and no quiesce wait is performed here. */
    pthread_mutex_t lifecycle_lock;
    int callback_shutting_down;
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
    uint32_t saved_host_pid;
    int saved_host_pid_valid;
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
        pthread_mutex_init(&e->lifecycle_lock, NULL);
    }
}

static void weft_engine_register_atfork(void)
{
    (void)pthread_atfork(NULL, NULL, weft_engine_atfork_child);
}
static const char* const WEFT_GUEST_NAME = "weft";
static __thread char weft_tls_error[512];
/* Per-thread nesting depth of weft_engine_call.  Extended emulator state
 * (segments/TLS/fork flags/signal deferral/etc.) is snapshot/restored only for
 * nested calls (depth > 0); top-level guest mutations persist across host
 * calls as part of the guest process state. */
static __thread int weft_call_depth = 0;
static __thread int weft_teardown_depth = 0;

/* True when this thread is already inside a guest call or running fini/TLS
 * cleanup for a teardown. Such nested frames may legally re-enter the engine
 * while the context is still alive. */
static int weft_in_active_frame(void)
{
    return weft_call_depth > 0 || weft_teardown_depth > 0;
}

static void weft_set_error(const char* fmt, ...);
static void weft_clear_error(void);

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

/* Embedded x86_64 ELF executions are routed through the sibling weft-exec
 * launcher instead of re-executing the host process. Resolution is based on
 * the engine library's own path, validated before use, and never falls back
 * to a bare name/PATH search. */
static pthread_once_t g_weft_exec_helper_once = PTHREAD_ONCE_INIT;
static char g_weft_exec_helper_path[PATH_MAX];
static int g_weft_exec_helper_ok = 0;

static void weft_exec_helper_init(void)
{
    Dl_info info;
    const char* fname = NULL;
    char resolved[PATH_MAX];
    if (dladdr((void*)&weft_exec_helper_init, &info) && info.dli_fname)
        fname = info.dli_fname;
    if (!fname)
        return;
    if (realpath(fname, resolved))
        fname = resolved;
    if (!fname[0] || !strchr(fname, '/'))
        return;
    char dir[PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s", fname) >= (int)sizeof(dir))
        return;
    char* slash = strrchr(dir, '/');
    if (!slash)
        return;
    if (slash == dir)
        slash[1] = '\0';
    else
        *slash = '\0';
    if (snprintf(g_weft_exec_helper_path, sizeof(g_weft_exec_helper_path),
                 "%s/weft-exec", dir) >= (int)sizeof(g_weft_exec_helper_path))
        return;
    if (access(g_weft_exec_helper_path, X_OK) == 0) {
        struct stat st;
        if (stat(g_weft_exec_helper_path, &st) == 0 && S_ISREG(st.st_mode))
            g_weft_exec_helper_ok = 1;
    }
}

static const char* weft_exec_helper_path(void)
{
    pthread_once(&g_weft_exec_helper_once, weft_exec_helper_init);
    return g_weft_exec_helper_ok ? g_weft_exec_helper_path : NULL;
}

extern int box64_weft_embedded_exec;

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

static int weft_engine_guest_write(void* user, uintptr_t addr,
                                   const void* src, size_t len)
{
    (void)user;
    return weft_controlled_write(addr, src, len);
}

static int weft_engine_set_protection(void* user, uintptr_t addr, size_t len,
                                      int prot)
{
    (void)user;
    return weft_controlled_set_protection(addr, len, prot);
}

static int weft_engine_get_protection(void* user, uintptr_t addr, int* out_prot)
{
    (void)user;
    return weft_controlled_get_protection(addr, out_prot);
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

/* True when explicit_paths contains at least one non-empty, non-whitespace
 * ':'-separated entry. Empty or whitespace-only values select the documented
 * built-in defaults, matching the loader policy's trimming semantics. */
static int has_explicit_library_path(const char* explicit_paths)
{
    if (!explicit_paths)
        return 0;
    const char* p = explicit_paths;
    while (*p) {
        const char* colon = strchr(p, ':');
        const char* end = colon ? colon : p + strlen(p);
        while (p < end && isspace((unsigned char)*p))
            ++p;
        if (p < end)
            return 1;
        if (!colon)
            break;
        p = colon + 1;
    }
    return 0;
}

/* Split a ':'-separated path list, trimming surrounding whitespace and
 * ignoring empty entries (same normalization as src/loader/policy.c).
 * AddPath/ParseList copy into a MAX_PATH (4096) stack buffer in pathcoll.c,
 * so entries that do not fit are skipped here instead of overflowing it. */
static void add_trimmed_library_paths(const char* list,
                                      path_collection_t* collection)
{
    if (!list)
        return;
    if (collection->cap)
        FreeCollection(collection);
    const char* p = list;
    while (*p) {
        const char* colon = strchr(p, ':');
        const char* end = colon ? colon : p + strlen(p);
        while (p < end && isspace((unsigned char)*p))
            ++p;
        while (end > p && isspace((unsigned char)end[-1]))
            --end;
        if (end > p) {
            size_t len = (size_t)(end - p);
            /* AddPath copies into a 4096-byte buffer and may append '/', so
             * only entries of at most 4094 bytes fit safely. */
            if (len < 4095) {
                char* entry = (char*)box_calloc(len + 1, 1);
                if (entry) {
                    memcpy(entry, p, len);
                    AddPath(entry, collection, 1);
                    box_free(entry);
                }
            } else {
                printf_log(LOG_INFO,
                           "weft-engine: ignoring over-long library_paths entry "
                           "(%zu bytes, max %d)\n",
                           len, 4094);
            }
        }
        if (!colon)
            break;
        p = colon + 1;
    }
}

void weft_setup_library_paths_core(box64context_t* ctx,
                                   const char* explicit_paths);

static void setup_library_paths(box64context_t* ctx, const char* explicit_paths)
{
    /* Documented default search set (used only when library_paths is unset,
     * empty or whitespace-only). Shared with src/loader/policy.c through
     * weft_default_policy_table.h so the two copies cannot drift. When
     * library_paths is explicit, it is the sole non-ELF search source: no
     * host default directories and no host environment variables are
     * appended. ELF RPATH/RUNPATH/$ORIGIN still resolve through box64's
     * LoadNeededLibs/ExpandNeededLibs. */
    if (has_explicit_library_path(explicit_paths)) {
        add_trimmed_library_paths(explicit_paths, &ctx->box64_ld_lib);
    } else {
        add_trimmed_library_paths(WEFT_DEFAULT_LIBRARY_RELATIVE_PATHS,
                                  &ctx->box64_ld_lib);
        /* Only append default absolute directories that exist on this host,
         * matching the documented loader policy and shared-table contract. */
        static const char* const default_dirs[] = {
            WEFT_DEFAULT_LIBRARY_ABSOLUTE_DIR_LIST
        };
        for (size_t i = 0;
             i < sizeof(default_dirs) / sizeof(default_dirs[0]); ++i) {
            if (FileExist(default_dirs[i], 0))
                AddPath(default_dirs[i], &ctx->box64_ld_lib, 1);
        }
    }

    /* Library category decisions come exclusively from the engine policy hook
     * (or the matching built-in fallback), not box64_emulated_libs. */
    ParseList(".:bin", &ctx->box64_path, 1);
}

void weft_setup_library_paths_core(box64context_t* ctx,
                                   const char* explicit_paths)
{
    setup_library_paths(ctx, explicit_paths);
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

static int weft_engine_emu_context_valid(weft_engine* e, x64emu_t* emu)
{
    box64context_t* ctx;
    if (!e || !emu)
        return 0;
    ctx = e->context;
    if (!ctx || my_context != ctx || emu->context != ctx)
        return 0;
    return weft_thread_emu_matches(emu, ctx, e->generation);
}

static x64emu_t* ensure_emu(weft_engine* e)
{
    box64context_t* ctx;
    if (!e || !e->context || !my_context)
        return NULL;
    if (!e->initialized && !weft_in_active_frame())
        return NULL;
    ctx = e->context;
    if (my_context != ctx)
        return NULL;
    x64emu_t* emu = thread_get_emu_no_create();
    if (emu && !weft_thread_emu_matches(emu, ctx, e->generation)) {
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
        if (!emu || !weft_engine_emu_context_valid(e, emu))
            return NULL;
    }
    return emu;
}

static void free_callback_entries(weft_engine* e)
{
    weft_callback_entry_t* p = e->callbacks;
    e->callbacks = NULL;
    __atomic_store_n(&e->callback_dispatch,
                     (weft_engine_callback_dispatch_fn)NULL,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&e->callback_dispatch_user, (void*)NULL,
                     __ATOMIC_RELEASE);
    while (p) {
        weft_callback_entry_t* next = p->next;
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
    pthread_mutex_init(&e->lifecycle_lock, NULL);
    e->callback_shutting_down = 0;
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
        pthread_mutex_destroy(&e->lifecycle_lock);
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
            pthread_mutex_destroy(&e->lifecycle_lock);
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
    e->saved_host_pid = box64_weft_host_pid;
    e->saved_host_pid_valid = 1;
    box64_weft_host_pid = (uint32_t)getpid();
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
    /* applyCustomRules() may read SDL_VIDEO_GL_DRIVER from the host
     * environment into box64env.libgl.  The embedded engine's library search
     * and category decisions must not be host-environment controlled. */
    if (BOX64ENV(libgl)) {
        box_free(BOX64ENV(libgl));
        BOX64ENV(libgl) = NULL;
        box64env.is_libgl_overridden = 0;
    }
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
    e->context = my_context;
    weft_thread_context_begin(my_context, e->generation);
    if (c.library_policy) {
        my_context->weft_library_policy = (void*)c.library_policy;
        my_context->weft_library_policy_user = c.library_policy_user;
        my_context->weft_library_policy_is_default =
            c.library_policy_is_default ? 1 : 0;
    }
    if (c.memory_ops &&
        c.memory_ops->struct_size >= sizeof(weft_engine_memory_ops)) {
        c.memory_ops->user = my_context;
        c.memory_ops->write_guest = weft_engine_guest_write;
        c.memory_ops->set_protection = weft_engine_set_protection;
        c.memory_ops->get_protection = weft_engine_get_protection;
    }
    /* With no config callback, NewBox64Context's built-in default policy
     * (weft_default_library_policy) remains installed. */
    my_context->no_main_elf = 1;
    my_context->fullpath = box_strdup(host_path());
    {
        const char* helper = weft_exec_helper_path();
        my_context->box64path = helper ? box_strdup(helper) : NULL;
    }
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
    e->context = NULL;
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
    if (e->saved_host_pid_valid) {
        box64_weft_host_pid = e->saved_host_pid;
        e->saved_host_pid_valid = 0;
    }
    weft_box64_set_exit_policy(e->saved_exit_policy);
    box64_quit = 0;
    box64_guest_name = NULL;
    g_active_engine = NULL;
    pthread_mutex_unlock(&g_engine_mutex);
    pthread_mutex_destroy(&e->op_lock);
    pthread_mutex_destroy(&e->lifecycle_lock);
    box_free(e->library_paths);
    box_free(e->log_path);
    box_free(e);
    return fail_code;
}

static int weft_engine_cleanup_internal(weft_engine* e)
{
    if (!e)
        return WEFT_OK;
    pthread_mutex_lock(&g_engine_mutex);
    if (g_active_engine != e) {
        pthread_mutex_unlock(&g_engine_mutex);
        return WEFT_OK;
    }
    /* Gate new root calls. Final unload has no concurrent valid guest users
     * by contract; cleanup runs teardown directly without quiesce waits. */
    int was_init;
    pthread_mutex_lock(&e->lifecycle_lock);
    was_init = e->initialized;
    e->initialized = 0;
    e->callback_shutting_down = 1;
    pthread_mutex_unlock(&e->lifecycle_lock);

    if (was_init && my_context) {
        x64emu_t* emu = thread_get_emu_no_create();
        if (!emu && thread_emu_ready())
            emu = thread_get_emu();
        weft_teardown_depth++;
        if (emu)
            CallThreadCleanup(emu);
        if (emu)
            CallAllCleanup(emu);
        /* Drain any destructor registered while atexit callbacks ran, still
         * before any DSO mapping is closed. */
        if (emu)
            CallThreadCleanup(emu);
        closeAllDLOpened();
        e->context = NULL;
        /* Clear active-generation routing and detach any remaining nodes.
         * Guest code/cleanup must not run after closeAll. */
        weft_thread_context_end(my_context, e->generation);
        if (thread_emu_ready())
            thread_set_emu(NULL);  // TLS cleanup is already done; free emu/TLS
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
        weft_teardown_depth--;
    }
    free_callback_entries(e);

    restore_log_stream(e);
    if (e->saved_box64env_valid) {
        box64env = e->saved_box64env;
        e->saved_box64env_valid = 0;
    }
    if (e->saved_host_pid_valid) {
        box64_weft_host_pid = e->saved_host_pid;
        e->saved_host_pid_valid = 0;
    }
    weft_box64_set_exit_policy(e->saved_exit_policy);
    g_active_engine = NULL;
    pthread_mutex_unlock(&g_engine_mutex);
    pthread_mutex_destroy(&e->op_lock);
    pthread_mutex_destroy(&e->lifecycle_lock);
    box_free(e->library_paths);
    box_free(e->log_path);
    box_free(e);
    weft_clear_error();
    return WEFT_OK;
}

void weft_engine_cleanup(weft_engine* e)
{
    (void)weft_engine_cleanup_internal(e);
}

extern int box64_weft_embedded_exec;
extern const char* box64_weft_exec_argv0;
extern char* const* box64_weft_exec_envp;
extern const void* box64_weft_exec_auxv;
extern size_t box64_weft_exec_stack_size;
extern void weft_signal_helper_configure(int embedded, int host_dispatch);

static int weft_exec_write_status(int fd, int status, int err)
{
    if (fd < 0)
        return 0;
    struct {
        int32_t status;
        int32_t err;
    } msg = {status, err};
    ssize_t n;
    do {
        n = write(fd, &msg, sizeof(msg));
    } while (n < 0 && errno == EINTR);
    close(fd);
    return n == (ssize_t)sizeof(msg) ? 0 : -1;
}

int weft_engine_exec_main(const weft_engine_config* cfg,
                          const char* guest_argv0, int argc,
                          const char* const argv[], char* const envp[],
                          int status_fd, const void* auxv)
{
    static _Atomic int s_exec_state = 0;
    weft_clear_error();
    weft_engine_config c;
    memset(&c, 0, sizeof(c));
    c.dynarec = -1;
    c.exit_policy = WEFT_EXIT_LINUX;
    c.struct_size = sizeof(c);
    c.abi_version = WEFT_ABI_VERSION;
    if (cfg)
        c = *cfg;
    if (!validate_config(&c)) {
        weft_exec_write_status(status_fd, -1, EINVAL);
        return WEFT_ERR_INVALID;
    }
    if (c.library_policy || c.library_policy_user || c.memory_ops ||
        (c.log_path && *c.log_path) || c.exit_policy != WEFT_EXIT_LINUX) {
        weft_set_error("weft_engine_exec_main: unsupported helper config field");
        weft_exec_write_status(status_fd, -1, ENOTSUP);
        return WEFT_ERR_INVALID;
    }
    if (!argv || argc < 2 || !argv[1] || !argv[1][0]) {
        weft_set_error("weft_engine_exec_main: missing x86_64 executable");
        weft_exec_write_status(status_fd, -1, ENOENT);
        return WEFT_ERR_INVALID;
    }
    int expected = 0;
    if (!__atomic_compare_exchange_n(&s_exec_state, &expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        weft_set_error("weft_engine_exec_main: process already entered exec");
        weft_exec_write_status(status_fd, -1, EBUSY);
        return WEFT_ERR_BUSY;
    }
    pthread_mutex_lock(&g_engine_mutex);
    if (g_active_engine || my_context) {
        pthread_mutex_unlock(&g_engine_mutex);
        __atomic_store_n(&s_exec_state, 0, __ATOMIC_RELEASE);
        weft_set_error("weft_engine_exec_main: process already owns an engine");
        weft_exec_write_status(status_fd, -1, EBUSY);
        return WEFT_ERR_BUSY;
    }
    pthread_mutex_unlock(&g_engine_mutex);

    box64env_t saved_env = box64env;
    int saved_exit_policy = weft_box64_get_exit_policy();
    uint32_t saved_host_pid = box64_weft_host_pid;
    const char* saved_guest_name = box64_guest_name;
    int saved_embedded = box64_weft_embedded_exec;
    const char* saved_argv0 = box64_weft_exec_argv0;
    char* const* saved_envp_override = box64_weft_exec_envp;
    const void* saved_auxv = box64_weft_exec_auxv;
    size_t saved_stack_size = box64_weft_exec_stack_size;

    weft_load_env_defaults();
    if (c.library_paths && *c.library_paths) {
        if (box64env.ld_library_path)
            box_free(box64env.ld_library_path);
        box64env.ld_library_path = box_strdup(c.library_paths);
    }
    if (BOX64ENV(libgl)) {
        box_free(BOX64ENV(libgl));
        BOX64ENV(libgl) = NULL;
        box64env.is_libgl_overridden = 0;
    }
    if (c.dynarec == 0 || c.dynarec == 1)
        SET_BOX64ENV(dynarec, c.dynarec);
    SET_BOX64ENV(log, c.trace ? LOG_DEBUG : LOG_NONE);
    SET_BOX64ENV(nobanner, 1);
    box64_pagesize = (uintptr_t)sysconf(_SC_PAGESIZE);
    if (!box64_pagesize)
        box64_pagesize = 4096;
    box64_weft_embedded_exec = 1;
    box64_weft_host_pid = c.host_pid ? c.host_pid : (uint32_t)getpid();
    box64_weft_exec_argv0 = guest_argv0;
    box64_weft_exec_envp = envp;
    box64_weft_exec_auxv = auxv;
    box64_weft_exec_stack_size = c.guest_stack_size;
    weft_box64_set_exit_policy((int)c.exit_policy);
    box64_guest_name = WEFT_GUEST_NAME;
    weft_signal_helper_configure(1, c.host_dispatch_signal);

    x64emu_t* emu = NULL;
    elfheader_t* elf_header = NULL;
    errno = 0;
    int rc = initialize(argc, (const char**)argv, (char**)envp, &emu,
                        &elf_header, 1);
    if (rc != 0 || !emu || !elf_header) {
        int err = errno ? errno : ENOEXEC;
        weft_set_error("weft_engine_exec_main: failed to load %s: %s",
                       argv[1], strerror(err));
        /* thread_set_emu(NULL) frees any emu bound by initialize(); on failure
         * initialize leaves *emulator NULL after its own TLS detach. */
        thread_set_emu(NULL);
        weft_fini_env_files();
        guest_alloc_fini();
        if (my_context)
            FreeBox64Context(&my_context);
        weft_signal_helper_configure(0, 0);
        weft_reset_all_helpers();
        if (box64env.ld_library_path &&
            box64env.ld_library_path != saved_env.ld_library_path)
            box_free(box64env.ld_library_path);
        box64env = saved_env;
        weft_box64_set_exit_policy(saved_exit_policy);
        box64_guest_name = saved_guest_name;
        box64_weft_embedded_exec = saved_embedded;
        box64_weft_host_pid = saved_host_pid;
        box64_weft_exec_argv0 = saved_argv0;
        box64_weft_exec_envp = saved_envp_override;
        box64_weft_exec_auxv = saved_auxv;
        box64_weft_exec_stack_size = saved_stack_size;
        __atomic_store_n(&s_exec_state, 0, __ATOMIC_RELEASE);
        weft_exec_write_status(status_fd, -1, err);
        return WEFT_ERR_INVALID;
    }
    weft_exec_write_status(status_fd, 0, 0);
    int ret = emulate(emu, elf_header);
    /* Successful entry is one-shot for the process lifetime; keep state 1. */
    return ret & 0xff;
}

void* weft_engine_dlopen(weft_engine* e, const char* path, int mode)
{
    if (!e || (!e->initialized && !weft_in_active_frame())) {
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
    pthread_mutex_lock(&e->lifecycle_lock);
    int deny = !e->initialized || e->callback_shutting_down;
    pthread_mutex_unlock(&e->lifecycle_lock);
    if (deny) {
        weft_set_error("weft_engine_dlopen(\"%s\"): engine is closing", path);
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
    if (!e || (!e->initialized && !weft_in_active_frame())) {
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
    if (!weft_in_active_frame()) {
        pthread_mutex_lock(&e->lifecycle_lock);
        int deny = !e->initialized || e->callback_shutting_down;
        pthread_mutex_unlock(&e->lifecycle_lock);
        if (deny) {
            weft_set_error("weft_engine_dlsym(handle=%p, \"%s\"): engine is "
                           "closing", handle, name);
            return NULL;
        }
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
    if (!e) {
        weft_set_error("weft_engine_dlclose: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (!handle) {
        weft_set_error("weft_engine_dlclose: NULL library handle");
        return WEFT_ERR_INVALID;
    }
    if (!e->initialized && !weft_in_active_frame()) {
        weft_set_error("weft_engine_dlclose: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    x64emu_t* emu = ensure_emu(e);
    if (!emu) {
        weft_set_error("weft_engine_dlclose(handle=%p): no emulator context for current thread",
                       handle);
        return WEFT_ERR_NOT_INIT;
    }
    /* Only execute current-thread TLS destructors for ELFs that this close
     * will actually unmap (final handle close, not NODELETE/gnu-unique/
     * still-referenced dependency). Any helper error is fail-closed: never
     * call my_dlclose unless the final-unload set was computed successfully. */
    pthread_mutex_lock(&e->op_lock);
    elfheader_t** unload_elfs = NULL;
    int nelfs = 0;
    library_t** unload_libs = NULL;
    int nlibs = 0;
    int frc = weft_dlclose_final_targets(emu, handle, &unload_elfs, &nelfs,
                                         &unload_libs, &nlibs);
    pthread_mutex_unlock(&e->op_lock);
    box_free(unload_libs);
    unload_libs = NULL;
    if (frc != 0) {
        box_free(unload_elfs);
        if (frc == -1)
            weft_set_error("weft_engine_dlclose(handle=%p): invalid handle",
                           handle);
        else
            weft_set_error("weft_engine_dlclose(handle=%p): cannot compute "
                           "unload target set (out of memory)", handle);
        return frc == -1 ? WEFT_ERR_INVALID : WEFT_ERR_NOMEM;
    }
    /* Run fini/TLS callbacks and my_dlclose outside op_lock so legal
     * re-entrant loader operations cannot deadlock. */
    weft_teardown_depth++;
    for (int i = 0; i < nelfs; ++i) {
        if (unload_elfs[i] != NULL)
            CallThreadCleanupForElf(emu, unload_elfs[i]);
    }
    int ret = my_dlclose(emu, handle);
    weft_teardown_depth--;
    box_free(unload_elfs);
    if (ret) {
        char* err = my_dlerror(emu);
        weft_set_error("weft_engine_dlclose(handle=%p) failed: %s", handle,
                       err ? err : "unknown error");
    } else {
        weft_clear_error();
    }
    return ret ? WEFT_ERR_INVALID : WEFT_OK;
}

int weft_engine_dlinfo(weft_engine* e, void* handle, int req, void* arg)
{
    if (!e || !e->initialized) {
        weft_set_error("weft_engine_dlinfo: engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (req == (int)WEFT_ENGINE_PROTOCOL_FIND_OWNER) {
        weft_engine_find_owner_request* fr =
            (weft_engine_find_owner_request*)arg;
        if (!handle || !fr || !fr->entry) {
            weft_set_error("weft_engine_dlinfo(req=FIND_OWNER): invalid "
                           "entry/request");
            return WEFT_ERR_INVALID;
        }
        if (!weft_engine_protocol_header_valid(&fr->header, sizeof(*fr))) {
            weft_set_error("weft_engine_dlinfo(req=FIND_OWNER): invalid "
                           "protocol header (struct_size=%u version=%u)",
                           (unsigned)fr->header.struct_size,
                           (unsigned)fr->header.protocol_version);
            return WEFT_ERR_INVALID;
        }
        x64emu_t* emu = ensure_emu(e);
        if (!emu) {
            weft_set_error("weft_engine_dlinfo(req=FIND_OWNER): no emulator "
                           "context for current thread");
            return WEFT_ERR_NOT_INIT;
        }
        pthread_mutex_lock(&e->op_lock);
        void* owner = NULL;
        int retained = 0;
        int orc = weft_find_owner_handle_for_addr_ex(
            emu, (void*)fr->entry, NULL, &owner, &retained);
        pthread_mutex_unlock(&e->op_lock);
        if (orc == -2) {
            weft_set_error("weft_engine_dlinfo(req=FIND_OWNER): entry %p "
                           "belongs to an unloading library", fr->entry);
            return WEFT_ERR_BUSY;
        }
        if (orc == -3) {
            weft_set_error("weft_engine_dlinfo(req=FIND_OWNER): entry %p is "
                           "not in any mapped ELF or host symbol", fr->entry);
            return WEFT_ERR_NOT_FOUND;
        }
        if (orc == -4) {
            weft_set_error("weft_engine_dlinfo(req=FIND_OWNER): entry %p "
                           "has no live owning handle", fr->entry);
            return WEFT_ERR_NOT_FOUND;
        }
        if (orc != 0) {
            weft_set_error("weft_engine_dlinfo(req=FIND_OWNER): cannot locate "
                           "owner of entry %p", fr->entry);
            return WEFT_ERR_INVALID;
        }
        fr->owner = owner;
        fr->result_flags = retained
                               ? WEFT_ENGINE_FIND_OWNER_RESULT_RETAINED
                               : 0u;
        weft_clear_error();
        return WEFT_OK;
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
    int fork;
    int exit;
    forkpty_t* forkpty_info;
    int type;
    uint8_t sud_enabled;
    uint8_t* sud_selector;
    uintptr_t sud_offset;
    uintptr_t sud_len;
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
    uint32_t fpu_ip;
    uint64_t scratch[N_SCRATCH];
    // Segments and TLS.  tls_data_base is captured before the nested call so
    // restore can detect and migrate outer FS/GS bases when an inner TLS
    // resize replaces (and frees) the saved tlsdata block.
    uint16_t segs[6];
    uint16_t dummy_seg6, dummy_seg7;
    uintptr_t segs_offs[6];
    base_segment_t segldt[16];
    base_segment_t seggdt[16];
    tlsdatasize_t* tlsdata;
    uintptr_t tls_data_base;
#if defined(RV64) || defined(PPC64LE)
    uintptr_t xSPSave;
    uintptr_t old_savedsp;
#endif
#ifdef HAVE_TRACE
    sse_regs_t old_xmm[16];
    sse_regs_t old_ymm[16];
    reg64_t oldregs[16];
    uintptr_t prev2_ip;
#endif
#ifdef _WIN32
    uint64_t win64_teb;
#endif
#ifdef BOX64EC
    uintptr_t callret_stack;
    uintptr_t callret_sp;
    uintptr_t callret_sp_top;
    size_t callret_size;
    uintptr_t jit_frame;
    uint32_t live_mxcsr;
    uint32_t live_fpcr;
    uint32_t live_fpsr;
#endif
#ifndef _WIN32
    // Outer deferred-signal snapshot; the nested call gets an isolated queue.
    sig_atomic_t critical_section;
    sig_atomic_t deferred_signal_processing;
    sig_atomic_t deferred_signal_count;
    sig_atomic_t deferred_signal_pending[MAX_SIGNAL + 1];
    siginfo_t deferred_siginfo[MAX_SIGNAL + 1];
#endif
} weft_saved_emu_t;

static void weft_emu_state_save(const x64emu_t* emu, weft_saved_emu_t* s)
{
    memcpy(s->regs, emu->regs, sizeof(s->regs));
    s->ip = emu->ip;
    s->eflags = emu->eflags;
    s->df = emu->df;
    s->op1 = emu->op1;
    s->op2 = emu->op2;
    s->res = emu->res;
    memcpy(s->ymm256, emu->ymm256, sizeof(s->ymm256));
    s->flags = emu->flags;
    s->quit = emu->quit;
    s->error = emu->error;
    s->fork = emu->fork;
    s->exit = emu->exit;
    s->forkpty_info = emu->forkpty_info;
    s->type = emu->type;
    s->sud_enabled = emu->sud_enabled;
    s->sud_selector = emu->sud_selector;
    s->sud_offset = emu->sud_offset;
    s->sud_len = emu->sud_len;
    memcpy(s->x87, emu->x87, sizeof(s->x87));
    memcpy(s->mmx, emu->mmx, sizeof(s->mmx));
    s->sw = emu->sw;
    s->top = emu->top;
    s->fpu_stack = emu->fpu_stack;
    s->cw = emu->cw;
    s->dummy_cw = emu->dummy_cw;
    s->mxcsr = emu->mxcsr;
    memcpy(s->fpu_ld, emu->fpu_ld, sizeof(s->fpu_ld));
    memcpy(s->fpu_ll, emu->fpu_ll, sizeof(s->fpu_ll));
    s->fpu_tags = emu->fpu_tags;
    s->old_ip = emu->old_ip;
    s->fpu_ip = emu->fpu_ip;
    memcpy(s->scratch, emu->scratch, sizeof(s->scratch));
    memcpy(s->segs, emu->segs, sizeof(s->segs));
    s->dummy_seg6 = emu->dummy_seg6;
    s->dummy_seg7 = emu->dummy_seg7;
    memcpy(s->segs_offs, emu->segs_offs, sizeof(s->segs_offs));
    memcpy(s->segldt, emu->segldt, sizeof(s->segldt));
    memcpy(s->seggdt, emu->seggdt, sizeof(s->seggdt));
    s->tlsdata = emu->tlsdata;
    s->tls_data_base = emu->tlsdata ? (uintptr_t)emu->tlsdata->data : 0;
#if defined(RV64) || defined(PPC64LE)
    s->xSPSave = emu->xSPSave;
    s->old_savedsp = emu->old_savedsp;
#endif
#ifdef HAVE_TRACE
    memcpy(s->old_xmm, emu->old_xmm, sizeof(s->old_xmm));
    memcpy(s->old_ymm, emu->old_ymm, sizeof(s->old_ymm));
    memcpy(s->oldregs, emu->oldregs, sizeof(s->oldregs));
    s->prev2_ip = emu->prev2_ip;
#endif
#ifdef _WIN32
    s->win64_teb = emu->win64_teb;
#endif
#ifdef BOX64EC
    /* suspend_doorbell is an external Wine->thread request, not CPU state;
     * leave it untouched so a nested call cannot lose a suspend request. */
    s->callret_stack = emu->callret_stack;
    s->callret_sp = emu->callret_sp;
    s->callret_sp_top = emu->callret_sp_top;
    s->callret_size = emu->callret_size;
    s->jit_frame = emu->jit_frame;
    s->live_mxcsr = emu->live_mxcsr;
    s->live_fpcr = emu->live_fpcr;
    s->live_fpsr = emu->live_fpsr;
#endif
#ifndef _WIN32
    s->critical_section = emu->critical_section;
    s->deferred_signal_processing = emu->deferred_signal_processing;
    s->deferred_signal_count = emu->deferred_signal_count;
    for (int i = 0; i <= MAX_SIGNAL; ++i)
        s->deferred_signal_pending[i] = emu->deferred_signal_pending[i];
    memcpy(s->deferred_siginfo, emu->deferred_siginfo,
           sizeof(s->deferred_siginfo));
#endif
}

/* Prepare the inner call's signal-deferral working set.
 *
 * Policy: outer critical_section depth is kept so the outer critical-region
 * invariant is not weakened by re-entry; processing=0 avoids stale
 * "currently dispatching" state in the inner call.  The inner deferred queue
 * starts empty so it can never overwrite outer pending bits/siginfo.  Any
 * signals deferred into the inner queue are discarded with a diagnostic when
 * the nested call returns (they cannot safely outlive the unwound inner
 * call); the outer snapshot is then restored verbatim.
 */
static void weft_emu_state_begin_nested(x64emu_t* emu)
{
#ifndef _WIN32
    emu->deferred_signal_processing = 0;
    emu->deferred_signal_count = 0;
    for (int i = 0; i <= MAX_SIGNAL; ++i)
        emu->deferred_signal_pending[i] = 0;
#else
    (void)emu;
#endif
}

static void weft_emu_state_restore(x64emu_t* emu, const weft_saved_emu_t* s,
                                   int nested)
{
    memcpy(emu->regs, s->regs, sizeof(s->regs));
    emu->ip = s->ip;
    emu->eflags = s->eflags;
    emu->df = s->df;
    emu->op1 = s->op1;
    emu->op2 = s->op2;
    emu->res = s->res;
    memcpy(emu->ymm256, s->ymm256, sizeof(s->ymm256));
    emu->flags = s->flags;
    emu->quit = s->quit;
    emu->error = s->error;
    memcpy(emu->x87, s->x87, sizeof(s->x87));
    memcpy(emu->mmx, s->mmx, sizeof(s->mmx));
    emu->sw = s->sw;
    emu->top = s->top;
    emu->fpu_stack = s->fpu_stack;
    emu->cw = s->cw;
    emu->dummy_cw = s->dummy_cw;
    emu->mxcsr = s->mxcsr;
    memcpy(emu->fpu_ld, s->fpu_ld, sizeof(s->fpu_ld));
    memcpy(emu->fpu_ll, s->fpu_ll, sizeof(s->fpu_ll));
    emu->fpu_tags = s->fpu_tags;
    emu->old_ip = s->old_ip;
    if (nested) {
        /* TLS policy: an inner dlopen/ELF load can resize TLS, replacing and
         * freeing the saved tlsdata block.  Never restore a stale freed
         * pointer: retain the current block and migrate outer segment bases
         * that referred to the old TLS data area onto the new one. */
        tlsdatasize_t* cur_tls = emu->tlsdata;
        uintptr_t new_tls_base = cur_tls ? (uintptr_t)cur_tls->data : 0;
        int tls_replaced = (cur_tls != s->tlsdata);
#ifndef _WIN32
        if (emu->deferred_signal_count != 0 ||
            emu->deferred_signal_processing != 0) {
            printf_log(LOG_INFO,
                       "weft-engine: nested call discarded %d deferred "
                       "signal(s) (processing=%d); restoring outer deferred "
                       "state\n",
                       (int)emu->deferred_signal_count,
                       (int)emu->deferred_signal_processing);
        }
#endif
        emu->fpu_ip = s->fpu_ip;
        memcpy(emu->scratch, s->scratch, sizeof(s->scratch));
        emu->fork = s->fork;
        emu->exit = s->exit;
        emu->forkpty_info = s->forkpty_info;
        emu->type = s->type;
        emu->sud_enabled = s->sud_enabled;
        emu->sud_selector = s->sud_selector;
        emu->sud_offset = s->sud_offset;
        emu->sud_len = s->sud_len;
        memcpy(emu->segs, s->segs, sizeof(s->segs));
        emu->dummy_seg6 = s->dummy_seg6;
        emu->dummy_seg7 = s->dummy_seg7;
        for (int i = 0; i < 6; ++i) {
            uintptr_t v = s->segs_offs[i];
            if (tls_replaced && s->tls_data_base && v == s->tls_data_base)
                v = new_tls_base;
            emu->segs_offs[i] = v;
        }
        memcpy(emu->segldt, s->segldt, sizeof(s->segldt));
        memcpy(emu->seggdt, s->seggdt, sizeof(s->seggdt));
        /* If tlsdata was replaced, emu->tlsdata already points at the live
         * new block; otherwise it is the same saved block.  Never restore a
         * stale freed pointer. */
        if (!tls_replaced)
            emu->tlsdata = s->tlsdata;
#if defined(RV64) || defined(PPC64LE)
        emu->xSPSave = s->xSPSave;
        emu->old_savedsp = s->old_savedsp;
#endif
#ifdef HAVE_TRACE
        memcpy(emu->old_xmm, s->old_xmm, sizeof(s->old_xmm));
        memcpy(emu->old_ymm, s->old_ymm, sizeof(s->old_ymm));
        memcpy(emu->oldregs, s->oldregs, sizeof(s->oldregs));
        emu->prev2_ip = s->prev2_ip;
#endif
#ifdef _WIN32
        emu->win64_teb = s->win64_teb;
#endif
#ifdef BOX64EC
        emu->callret_stack = s->callret_stack;
        emu->callret_sp = s->callret_sp;
        emu->callret_sp_top = s->callret_sp_top;
        emu->callret_size = s->callret_size;
        emu->jit_frame = s->jit_frame;
        emu->live_mxcsr = s->live_mxcsr;
        emu->live_fpcr = s->live_fpcr;
        emu->live_fpsr = s->live_fpsr;
#endif
#ifndef _WIN32
        emu->critical_section = s->critical_section;
        emu->deferred_signal_processing = s->deferred_signal_processing;
        emu->deferred_signal_count = s->deferred_signal_count;
        for (int i = 0; i <= MAX_SIGNAL; ++i)
            emu->deferred_signal_pending[i] = s->deferred_signal_pending[i];
        memcpy(emu->deferred_siginfo, s->deferred_siginfo,
               sizeof(s->deferred_siginfo));
#endif
    }
    /* Not saved/restored by design:
     *  - context: validated, never overwritten by nested state;
     *  - stack2free/init_stack/size_stack: stable emu-owned guest stack;
     *  - jmpbuf: managed by EmuRun around each run/setjmp;
     *  - cleanups/clean_sz/clean_cap: thread-local destructor registrations
     *    are thread-lifetime side effects and may be reallocated by inner code,
     *    so restoring an old pointer/size would drop or dangle entries;
     *  - BOX64EC suspend_doorbell: external request that must not be lost.
     */
}

/* Test-only diagnostic hook used by tests/stress/abi/stress_engine_reentrant.c
 * to observe/inject reentrant state policy without depending on host signal
 * timing.  It is intentionally hidden and uses a non-public prefix so it is
 * never exported from libweft-engine.so (the engine ABI is fixed at 13
 * weft_engine_* symbols); the stress test resolves it from the engine ELF
 * symbol table for its own process only.
 *
 * op=0 query field a (index b)
 * op=1 set critical_section=a
 * op=2 defer signal a with si_code=b (requires critical_section>0)
 * op=3 clear critical/processing/count/pending/siginfo
 * op=4 set deferred_signal_processing=a
 */
__attribute__((visibility("hidden"), used, noinline))
long long libweft_internal_test_state(weft_engine* e, int op, int a, int b)
{
    x64emu_t* emu = e ? thread_get_emu_no_create() : NULL;
    if (!emu || !weft_engine_emu_context_valid(e, emu))
        return -1;
    if (op == 0) {
        switch (a) {
        case 1:
#ifndef _WIN32
            return (long long)emu->critical_section;
#else
            return -1;
#endif
        case 2:
#ifndef _WIN32
            return (long long)emu->deferred_signal_processing;
#else
            return -1;
#endif
        case 3:
#ifndef _WIN32
            return (long long)emu->deferred_signal_count;
#else
            return -1;
#endif
        case 4:
#ifndef _WIN32
            if (b < 0 || b > MAX_SIGNAL)
                return -1;
            return (long long)emu->deferred_signal_pending[b];
#else
            return -1;
#endif
        case 5:
#ifndef _WIN32
            if (b < 0 || b > MAX_SIGNAL)
                return -1;
            return (long long)emu->deferred_siginfo[b].si_signo;
#else
            return -1;
#endif
        case 6:
#ifndef _WIN32
            if (b < 0 || b > MAX_SIGNAL)
                return -1;
            return (long long)emu->deferred_siginfo[b].si_code;
#else
            return -1;
#endif
        case 7:
#ifndef _WIN32
            if (b < 0 || b > MAX_SIGNAL)
                return -1;
            return (long long)emu->deferred_siginfo[b].si_pid;
#else
            return -1;
#endif
        case 8:
            return (long long)emu->segs_offs[_FS];
        case 9:
            return (long long)emu->segs_offs[_GS];
        case 10:
            return (long long)(uintptr_t)emu->tlsdata;
        case 11:
            return emu->tlsdata ? (long long)(uintptr_t)emu->tlsdata->data : 0;
        case 12:
            return emu->tlsdata ? (long long)emu->tlsdata->tlssize : 0;
        default:
            return -1;
        }
    }
#ifndef _WIN32
    if (op == 1) {
        emu->critical_section = a;
        return 0;
    }
    if (op == 2) {
        siginfo_t info;
        memset(&info, 0, sizeof(info));
        info.si_signo = a;
        info.si_code = b;
        info.si_pid = 0x12340000 + a;
        info.si_uid = 0x5678 + b;
        return defer_signal(emu, a, &info);
    }
    if (op == 3) {
        emu->critical_section = 0;
        emu->deferred_signal_processing = 0;
        emu->deferred_signal_count = 0;
        for (int i = 0; i <= MAX_SIGNAL; ++i) {
            emu->deferred_signal_pending[i] = 0;
            memset(&emu->deferred_siginfo[i], 0,
                   sizeof(emu->deferred_siginfo[i]));
        }
        return 0;
    }
    if (op == 4) {
        emu->deferred_signal_processing = a;
        return 0;
    }
#else
    (void)a;
    (void)b;
#endif
    return -1;
}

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

/* Build an exact guest call frame on the guarded per-thread guest stack.
 *
 * New host stubs pass regs->stack_args/stack_args_len containing only the
 * already-packed stack-argument payload. The engine places [args_start] at a
 * 16-byte aligned address inside [lo,hi), leaves the return-address slot at
 * args_start-8 for PushExit, and copies exactly stack_args_len bytes. Placement
 * starts below the current guest RSP minus the 128-byte SysV red zone so
 * re-entrant calls cannot overwrite an outer guest frame.
 *
 * Legacy direct callers with stack_args==NULL/len==0 keep regs->rsp semantics
 * when it points inside the guest stack, or pick the historical fresh region
 * below the current guest RSP when regs->rsp==0. An external/host rsp is
 * rejected instead of executing on an unguarded host stack. */
static int weft_prepare_guest_frame(x64emu_t* emu, const weft_guest_regs* regs,
                                    uint64_t* out_pre_rsp,
                                    uint64_t* out_original_rsp,
                                    int* out_stack_args_placed)
{
    uintptr_t lo = 0, hi = 0;
    uint64_t original_rsp = regs->rsp;
    int has_stack_args =
        (regs->stack_args != NULL || regs->stack_args_len != 0);
    uint64_t pre_rsp = 0;

    *out_stack_args_placed = 0;
    *out_original_rsp = original_rsp;
    weft_emu_guest_stack_bounds(emu, &lo, &hi);
    if (!lo || hi <= lo) {
        weft_set_error("weft_engine_call: guest stack bounds unavailable");
        return WEFT_ERR_INVALID;
    }

    if (has_stack_args) {
        size_t args_len = regs->stack_args_len;
        uint64_t cur = emu->regs[_RSP].q[0];
        uint64_t limit = (uint64_t)hi;
        uint64_t max_start;
        uint64_t args_start;

        if (args_len != 0 && regs->stack_args == NULL) {
            weft_set_error("weft_engine_call: NULL stack arguments buffer "
                           "with non-zero length %zu", args_len);
            return WEFT_ERR_INVALID;
        }
        if (hi - lo < 16u || args_len > (size_t)(hi - lo) - 8u) {
            weft_set_error("weft_engine_call: stack arguments (%zu bytes) "
                           "exceed guest stack bounds", args_len);
            return WEFT_ERR_INVALID;
        }
        if (cur >= (uint64_t)lo && cur <= (uint64_t)hi) {
            if (cur < (uint64_t)lo + 128u)
                limit = (uint64_t)lo;
            else
                limit = cur - 128u;
        }
        if (limit > (uint64_t)hi)
            limit = (uint64_t)hi;
        if (limit < (uint64_t)lo + 16u || limit < args_len) {
            weft_set_error("weft_engine_call: insufficient guest stack for "
                           "%zu stack-argument bytes (bounds 0x%llx..0x%llx, "
                           "rsp=0x%llx)",
                           args_len, (unsigned long long)lo,
                           (unsigned long long)hi,
                           (unsigned long long)cur);
            return WEFT_ERR_INVALID;
        }
        max_start = limit - args_len;
        args_start = max_start & ~(uint64_t)15u;
        if (args_start < (uint64_t)lo + 16u ||
            args_start > (uint64_t)hi ||
            args_start < 8u) {
            weft_set_error("weft_engine_call: insufficient guest stack below "
                           "rsp for %zu stack-argument bytes (bounds "
                           "0x%llx..0x%llx, rsp=0x%llx)",
                           args_len, (unsigned long long)lo,
                           (unsigned long long)hi,
                           (unsigned long long)cur);
            return WEFT_ERR_INVALID;
        }
        if (args_len != 0)
            memcpy((void*)(uintptr_t)args_start, regs->stack_args, args_len);
        /* PushExit subtracts 8 and stores the exit bridge, so the guest sees
         * RSP = args_start - 8 and stack arguments at [RSP+8] = args_start. */
        pre_rsp = args_start;
        *out_stack_args_placed = 1;
    } else if (original_rsp != 0) {
        uint64_t entry_rsp = original_rsp;
        if ((entry_rsp & 0xFULL) != 8ULL)
            entry_rsp = (entry_rsp & ~0xFULL) | 8ULL;
        if (entry_rsp < (uint64_t)lo ||
            entry_rsp > (uint64_t)hi - 8u) {
            weft_set_error("weft_engine_call: legacy rsp 0x%llx is outside "
                           "the guest stack 0x%llx..0x%llx",
                           (unsigned long long)original_rsp,
                           (unsigned long long)lo,
                           (unsigned long long)hi);
            return WEFT_ERR_INVALID;
        }
        pre_rsp = entry_rsp + 8u;
    } else {
        uint64_t cur = emu->regs[_RSP].q[0];
        uint64_t base = (cur >= (uint64_t)lo && cur <= (uint64_t)hi)
                            ? cur
                            : (uint64_t)hi;
        uint64_t candidate;
        if (base < (uint64_t)lo + 0x110u) {
            weft_set_error("weft_engine_call: guest stack too small "
                           "(bounds 0x%llx..0x%llx, rsp=0x%llx)",
                           (unsigned long long)lo,
                           (unsigned long long)hi,
                           (unsigned long long)cur);
            return WEFT_ERR_INVALID;
        }
        candidate = (base - 0x100ULL) & ~(uint64_t)0xFULL;
        if (candidate < (uint64_t)lo + 8u || candidate > (uint64_t)hi) {
            weft_set_error("weft_engine_call: cannot place guest frame "
                           "(bounds 0x%llx..0x%llx, candidate=0x%llx)",
                           (unsigned long long)lo,
                           (unsigned long long)hi,
                           (unsigned long long)candidate);
            return WEFT_ERR_INVALID;
        }
        pre_rsp = candidate;
    }

    *out_pre_rsp = pre_rsp;
    return WEFT_OK;
}

static int weft_engine_call_internal(weft_engine* e, void* entry,
                                     weft_guest_regs* regs)
{
    if (!e) {
        weft_set_error("weft engine is not initialized");
        return WEFT_ERR_NOT_INIT;
    }
    if (!regs) {
        weft_set_error("NULL guest register context");
        return WEFT_ERR_INVALID;
    }
    if (regs->x87_ret != NULL)
        memset(regs->x87_ret, 0, 16);
    if (!entry) {
        weft_set_error("NULL guest entry address");
        return WEFT_ERR_INVALID;
    }
    int in_frame = weft_in_active_frame();
    pthread_mutex_lock(&e->lifecycle_lock);
    int reject = in_frame ? (!e->context || !my_context)
                          : (!e->initialized || e->callback_shutting_down ||
                             !e->context || !my_context);
    pthread_mutex_unlock(&e->lifecycle_lock);
    if (reject) {
        weft_set_error("weft engine is not initialized or is closing");
        return WEFT_ERR_NOT_INIT;
    }
    x64emu_t* emu = ensure_emu(e);
    if (!emu) {
        weft_set_error("no emulator context for current thread");
        return WEFT_ERR_NOT_INIT;
    }
    if (!weft_engine_emu_context_valid(e, emu)) {
        weft_set_error("weft_engine_call: emulator context/generation "
                       "mismatch at entry");
        return WEFT_ERR_NOT_INIT;
    }

    int nested = (weft_call_depth > 0);
    weft_call_depth++;
    weft_saved_emu_t saved;
    weft_emu_state_save(emu, &saved);

    // Build the guest call frame on the guarded per-thread guest stack.
    uint64_t original_rsp = 0;
    uint64_t pre_rsp = 0;
    int stack_args_placed = 0;
    int prep_rc = weft_prepare_guest_frame(emu, regs, &pre_rsp, &original_rsp,
                                           &stack_args_placed);
    if (prep_rc != WEFT_OK) {
        weft_emu_state_restore(emu, &saved, nested);
        weft_call_depth--;
        return prep_rc;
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
    if (!weft_engine_emu_context_valid(e, emu)) {
        weft_emu_state_restore(emu, &saved, nested);
        weft_call_depth--;
        weft_set_error("weft_engine_call: emulator context/generation "
                       "mismatch before guest entry");
        return WEFT_ERR_NOT_INIT;
    }
    weft_clear_error();
    /* Only an actual lazy PLT resolver abort should fail the engine call;
     * guest dlsym/dlopen failures are recoverable and may leave dl error state
     * pending while guest execution continues normally. */
    weft_plt_unresolved_abort = 0;
    if (nested)
        weft_emu_state_begin_nested(emu);

    DynaCall(emu, (uintptr_t)entry, 0);

    int call_error = emu->error;
    int call_plt_unresolved = weft_plt_unresolved_abort;
    weft_plt_unresolved_abort = 0;
    int context_valid_after = weft_engine_emu_context_valid(e, emu);
    char call_dl_error[512];
    call_dl_error[0] = '\0';
    if (call_plt_unresolved && context_valid_after && e->context) {
        char* dlerr = my_dlerror(emu);
        if (dlerr && dlerr[0])
            snprintf(call_dl_error, sizeof(call_dl_error), "%s", dlerr);
    }
    /* Export an x87 return value directly from emu x87 state before restoring
     * the outer context. SysV returns long double/x87-class values in ST(0);
     * an empty stack or failed/aborted execution yields zero bytes. */
    if (regs->x87_ret != NULL) {
        memset(regs->x87_ret, 0, 16);
        if (context_valid_after && !call_plt_unresolved && call_error == 0 &&
            emu->fpu_stack > 0 && (emu->fpu_tags & 0x3u) == 0) {
            longdouble_t raw;
            uint64_t lo;
            uint16_t hi;
            memset(&raw, 0, sizeof(raw));
            fpu_st_get_raw(emu, 0, &raw);
            lo = raw.l.lower;
            hi = raw.l.upper;
            for (int bi = 0; bi < 8; ++bi) {
                regs->x87_ret[bi] = (unsigned char)(lo & 0xFFu);
                lo >>= 8;
            }
            regs->x87_ret[8] = (unsigned char)(hi & 0xFFu);
            regs->x87_ret[9] = (unsigned char)(hi >> 8);
            memset(regs->x87_ret + 10, 0, 6);
        }
    }

    // Capture returned register state before restoring the outer context.
    regs->rax = emu->regs[_RAX].q[0];
    regs->rbx = emu->regs[_RBX].q[0];
    regs->rcx = emu->regs[_RCX].q[0];
    regs->rdx = emu->regs[_RDX].q[0];
    regs->rsi = emu->regs[_RSI].q[0];
    regs->rdi = emu->regs[_RDI].q[0];
    regs->rbp = emu->regs[_RBP].q[0];
    regs->rsp = stack_args_placed ? original_rsp : (pre_rsp - 8);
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
    weft_emu_state_restore(emu, &saved, nested);
    weft_call_depth--;
    /* Keep a diagnostic set by a callback wrapper or suppressed guest exit
     * (WEFT_EXIT_RETURN_ERROR) during normal execution. DynaCall resets
     * emu->quit after EmuRun, so post-call quit is not an abort signal; guest
     * exit/fork/PARK semantics are handled inside box64 and must not be
     * reclassified here. Only a lazy PLT resolver abort, a context/generation
     * invalidation, or a surviving interpreter error flag turns the call into
     * a non-OK result. */
    int call_rc = WEFT_OK;
    if (!context_valid_after) {
        weft_set_error("weft_engine_call(entry=%p): emulator context/"
                       "generation invalidated during guest execution",
                       entry);
        call_rc = WEFT_ERR_NOT_INIT;
    } else if (call_plt_unresolved) {
        weft_set_error("weft_engine_call(entry=%p): unresolved lazy PLT "
                       "symbol: %s", entry,
                       call_dl_error[0] ? call_dl_error
                                        : "symbol resolution aborted");
        call_rc = WEFT_ERR_NOT_FOUND;
    } else if (call_error != 0) {
        weft_set_error("weft_engine_call(entry=%p): guest execution error "
                       "flags=0x%x", entry, call_error);
        call_rc = (call_error & (ERR_UNIMPL | ERR_ILLEGAL))
                      ? WEFT_ERR_UNSUPPORTED
                      : WEFT_ERR_INVALID;
    }
    return call_rc;
}

int weft_engine_call(weft_engine* e, void* entry, weft_guest_regs* regs)
{
    return weft_engine_call_internal(e, entry, regs);
}

static void weft_callback_fill_regs(x64emu_t* emu, weft_guest_regs* r)
{
    uintptr_t lo = 0, hi = 0;
    memset(r, 0, sizeof(*r));
    weft_emu_guest_stack_bounds(emu, &lo, &hi);
    r->guest_stack_lo = (uint64_t)lo;
    r->guest_stack_hi = (uint64_t)hi;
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

/* Explicit safety whitelist for simple scalar callbacks when no generic
 * dispatcher is installed. This is intentionally tiny and calls the native
 * host function directly with the matching C signature; it NEVER looks up the
 * NBL signature as a box64 primitive wrapper name (iFS/iFb/iFI etc. must not
 * reach io_convert/XCB-style wrappers). */
static int weft_callback_signature_whitelisted(const char* signature)
{
    return signature != NULL &&
           (strcmp(signature, "iFi") == 0 ||
            strcmp(signature, "iFii") == 0 ||
            strcmp(signature, "dFd") == 0 ||
            strcmp(signature, "dFdd") == 0);
}

static void weft_callback_call_whitelisted(x64emu_t* emu,
                                           const void* host_entry,
                                           const char* signature)
{
    if (strcmp(signature, "iFi") == 0) {
        int (*fn)(int) = (int (*)(int))(uintptr_t)host_entry;
        int r = fn((int32_t)R_RDI);
        R_RAX = (uint64_t)(int64_t)r;
        return;
    }
    if (strcmp(signature, "iFii") == 0) {
        int (*fn)(int, int) = (int (*)(int, int))(uintptr_t)host_entry;
        int r = fn((int32_t)R_RDI, (int32_t)R_RSI);
        R_RAX = (uint64_t)(int64_t)r;
        return;
    }
    if (strcmp(signature, "dFd") == 0) {
        double (*fn)(double) = (double (*)(double))(uintptr_t)host_entry;
        sse_regs_t* x0 = getXMM(emu, 0);
        double a, r;
        memcpy(&a, &x0->q[0], sizeof(a));
        r = fn(a);
        memcpy(&x0->q[0], &r, sizeof(r));
        return;
    }
    if (strcmp(signature, "dFdd") == 0) {
        double (*fn)(double, double) =
            (double (*)(double, double))(uintptr_t)host_entry;
        sse_regs_t* x0 = getXMM(emu, 0);
        sse_regs_t* x1 = getXMM(emu, 1);
        double a, b, r;
        memcpy(&a, &x0->q[0], sizeof(a));
        memcpy(&b, &x1->q[0], sizeof(b));
        r = fn(a, b);
        memcpy(&x0->q[0], &r, sizeof(r));
        return;
    }
}

/* Match exactly one x87-class return value: 'D' or a struct/union whose sole
 * member is recursively one x87-class value (e.g. H{D}, U{D}, H{H{D}}).
 * Aggregates such as H{D i} (size>16, MEMORY/sret) or H{DD} are not x87
 * returns and must not push ST(0). */
static int weft_nbl_return_x87_one(const char** pp, const char* end)
{
    const char* p = *pp;
    if (p >= end)
        return 0;
    if (*p == 'D') {
        *pp = p + 1;
        return 1;
    }
    if (*p == 'H' || *p == 'U') {
        if (p + 1 >= end || p[1] != '{')
            return 0;
        p += 2;
        if (!weft_nbl_return_x87_one(&p, end))
            return 0;
        if (p >= end || *p != '}')
            return 0;
        p++;
        if (p < end && *p >= '0' && *p <= '9')
            return 0; /* array of two or more / unsupported count suffix */
        *pp = p;
        return 1;
    }
    return 0;
}

/* Return the NBL return-type prefix (text before the 'F' separator). */
static int weft_signature_returns_x87(const char* signature)
{
    const char* p;
    const char* end;

    if (!signature || !*signature)
        return 0;
    end = strchr(signature, 'F');
    if (!end || end == signature)
        return 0;
    p = signature;
    if (!weft_nbl_return_x87_one(&p, end))
        return 0;
    return p == end;
}

static void weft_callback_write_x87_return(
    x64emu_t* emu, const unsigned char x87_ret[16])
{
    fpu_do_push(emu);
    fpu_st_set_raw(emu, 0, x87_ret);
}

static void weft_callback_zero_return(x64emu_t* emu, const char* signature)
{
    R_RAX = 0;
    R_RDX = 0;
    for (int i = 0; i < 2; ++i) {
        sse_regs_t* x = getXMM(emu, i);
        x->q[0] = 0;
        x->q[1] = 0;
    }
    /* Failure path for an x87 ('D' or x87-class aggregate) return must still
     * supply a zero ST(0) value and maintain the x87 return stack slot,
     * otherwise the guest observes its pre-call ST(0) residue. */
    if (weft_signature_returns_x87(signature)) {
        unsigned char zero[16];
        memset(zero, 0, sizeof(zero));
        weft_callback_write_x87_return(emu, zero);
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
    if (flags & WEFT_ENGINE_CALLBACK_X87_RETURN)
        weft_callback_write_x87_return(emu, x87_ret);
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
    weft_engine* e = rec ? __atomic_load_n(&rec->engine, __ATOMIC_ACQUIRE)
                         : NULL;
    /* Stable records live until engine cleanup, so the alternate mapping can
     * never point at freed memory. An inactive record (after unregister) is
     * rejected without touching host state; direct calls through a stale
     * bridge pointer remain caller UB contractually. */
    if (!emu || !rec || !e ||
        !__atomic_load_n(&rec->active, __ATOMIC_ACQUIRE)) {
        if (emu && rec && rec->signature)
            weft_callback_zero_return(emu, rec->signature);
        return;
    }
    uint32_t token = __atomic_load_n(&rec->token, __ATOMIC_ACQUIRE);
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
        weft_callback_zero_return(emu, rec->signature);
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
    if (weft_callback_signature_whitelisted(rec->signature)) {
        weft_callback_call_whitelisted(emu, rec->host_entry, rec->signature);
        return;
    }
    weft_callback_zero_return(emu, rec->signature);
    weft_set_error("weft_engine_callback_bridge: no callback dispatcher "
                   "installed for signature \"%s\" (host entry %p)",
                   rec->signature, rec->host_entry);
    printf_log(LOG_NONE,
               "weft-engine: callback bridge has no dispatcher for signature "
               "\"%s\" (host entry %p)\n",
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

    int safe_whitelist = weft_callback_signature_whitelisted(signature);
    pthread_mutex_lock(&e->op_lock);
    if (__atomic_load_n(&e->callback_dispatch, __ATOMIC_ACQUIRE) == NULL &&
        !safe_whitelist) {
        pthread_mutex_unlock(&e->op_lock);
        weft_set_error("weft_engine_make_callback_bridge: unsupported callback "
                       "signature \"%s\" without a generic dispatcher",
                       signature);
        return NULL;
    }
    for (weft_callback_entry_t* it = e->callbacks; it; it = it->next) {
        if (it->host_entry == host_entry) {
            if (strcmp(it->signature, signature) != 0) {
                weft_set_error(
                    "weft_engine_make_callback_bridge: host entry %p already "
                    "bridged with signature \"%s\" (conflicts with \"%s\")",
                    host_entry, it->signature, signature);
                pthread_mutex_unlock(&e->op_lock);
                return NULL;
            }
            /* Alias registration / unregister retarget or re-register after
             * invalidation: reuse the stable bridge brick and update its
             * dispatch token, then mark it active again. */
            if (token != 0 &&
                token != __atomic_load_n(&it->token, __ATOMIC_ACQUIRE)) {
                if (weft_callback_token_in_use_locked(e, token, it)) {
                    pthread_mutex_unlock(&e->op_lock);
                    weft_set_error(
                        "weft_engine_make_callback_bridge: token %u is "
                        "already used by another callback bridge",
                        (unsigned)token);
                    return NULL;
                }
                __atomic_store_n(&it->token, token, __ATOMIC_RELEASE);
            }
            __atomic_store_n(&it->active, 1, __ATOMIC_RELEASE);
            void* existing = (void*)it->bridge;
            pthread_mutex_unlock(&e->op_lock);
            weft_clear_error();
            return existing;
        }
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
    ne->active = 1;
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
    /* Callback records and their bridge bricks stay allocated until engine
     * cleanup, so the process-global alternate mapping host_entry -> bridge
     * never points at freed memory. Invalidation only marks the record
     * inactive; re-registration of the same host_entry + signature reuses this
     * stable record and bridge. */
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
            if (!__atomic_load_n(&it->active, __ATOMIC_ACQUIRE)) {
                pthread_mutex_unlock(&e->op_lock);
                weft_set_error("weft_engine_invalidate_callback_bridge: "
                               "callback bridge already inactive for host "
                               "entry %p with signature \"%s\"",
                               host_entry, signature);
                return WEFT_ERR_NOT_FOUND;
            }
            /* Keep the record/bridge stable until engine cleanup so box64's
             * write-once alternate mapping cannot route to freed memory.
             * Re-registering the same host_entry+signature reactivates it. */
            __atomic_store_n(&it->active, 0, __ATOMIC_RELEASE);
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
