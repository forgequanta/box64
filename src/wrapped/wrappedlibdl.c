// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>

#include "wrappedlibs.h"

#include "debug.h"
#include "wrapper.h"
#include "bridge.h"
#include "custommem.h"
#include "librarian/library_private.h"
#include "librarian/librarian_private.h"
#include "emu/x64emu_private.h"
#include "library.h"
#include "librarian.h"
#include "box64context.h"
#include "x64tls.h"
#include "elfloader.h"
#include "elfs/elfloader_private.h"
#include "mydlfcn.h"

#ifndef RTLD_NOLOAD
#define RTLD_NOLOAD 0x00004
#endif
#ifndef RTLD_NODELETE
#define RTLD_NODELETE 0x01000
#endif
#ifndef RTLD_DI_LINKMAP
#define RTLD_DI_LINKMAP 2
#endif

typedef struct dllib_s {
    library_t*  lib;
    int         count;
    int         dlopened;
    int         is_self;
    int         full;
    int         nodelete;
    void*       handle;
} dllib_t;

#define ERROR_LEN 512
typedef struct dlprivate_s {
    dllib_t     *dllibs;
    size_t      lib_sz;
    size_t      lib_cap;
    char        error_msg[ERROR_LEN];
    char        last_msg[ERROR_LEN];
    int         is_error;
} dlprivate_t;

dlprivate_t *NewDLPrivate() {
    dlprivate_t* dl =  (dlprivate_t*)box_calloc(1, sizeof(dlprivate_t));
    return dl;
}
void FreeDLPrivate(dlprivate_t **lib) {
    box_free(*lib);
}

// dead_cells consider the "2" value to be some king of issue?
#define MIN_NLIB 3
int GetTID();

void* my_dlopen(x64emu_t* emu, void *filename, int flag) EXPORT;
void* my_dlmopen(x64emu_t* emu, void* mlid, void *filename, int flag) EXPORT;
char* my_dlerror(x64emu_t* emu) EXPORT;
void* my_dlsym(x64emu_t* emu, void *handle, void *symbol) EXPORT;
int my_dlclose(x64emu_t* emu, void *handle) EXPORT;
int my_dladdr(x64emu_t* emu, void *addr, void *info) EXPORT;
int my_dladdr1(x64emu_t* emu, void *addr, void *info, void** extra_info, int flags) EXPORT;
void* my_dlvsym(x64emu_t* emu, void *handle, void *symbol, const char *vername) EXPORT;
int my_dlinfo(x64emu_t* emu, void* handle, int request, void* info) EXPORT;

#define LIBNAME libdl
const char* libdlName = "libdl.so.2";
#define ALTNAME "libdl.so"

#define CLEARERR    dl->is_error = 0
void dl_clear_error()
{
    dlprivate_t *dl = my_context->dlprivate;
    CLEARERR;
}

void dl_set_error(const char* msg)
{
    dlprivate_t *dl = my_context->dlprivate;
    snprintf(dl->last_msg, ERROR_LEN, "%s", msg);
    dl->is_error = 1;
}

int dl_has_error(void)
{
    dlprivate_t *dl = my_context ? my_context->dlprivate : NULL;
    return dl ? dl->is_error : 0;
}

#define SET_ERROR(M, ...) do { snprintf(dl->last_msg, ERROR_LEN, M, __VA_ARGS__); dl->is_error=1; } while(0)

static void* dl_set_handle(dlprivate_t* dl, size_t idx)
{
    void* handle = NULL;
    #ifdef BOX32
    if(box64_is32bits)
        handle = getLinkMapLib32(dl->dllibs[idx].lib);
    else
    #endif
        handle = getLinkMapLib(dl->dllibs[idx].lib);
    if(!handle)
        handle = (void*)(idx+1);
    dl->dllibs[idx].handle = handle;
    return handle;
}

static size_t dl_handle_index(dlprivate_t* dl, void* handle)
{
    size_t nlib = (size_t)handle - 1;
    // size_t is unsigned
    if(nlib<dl->lib_sz)
        return nlib;
    for(size_t i=MIN_NLIB; i<dl->lib_sz; ++i)
        if(dl->dllibs[i].full && dl->dllibs[i].handle==handle)
            return i;
    return (size_t)-1;
}

library_t* dl_get_library(void* handle)
{
    dlprivate_t *dl = my_context->dlprivate;
    CLEARERR;
    size_t nlib = dl_handle_index(dl, handle);
    if(nlib>=dl->lib_sz) {
        SET_ERROR("Bad handle %p)\n", handle);
        return (void*)-1LL;
    }
    if(!dl->dllibs[nlib].count || !dl->dllibs[nlib].full) {
        SET_ERROR("Bad handle %p (already closed))\n", handle);
        return (void*)-1LL;
    }
    return dl->dllibs[nlib].lib;
}
#ifdef BOX32
char* dl_last_error()
{
    dlprivate_t *dl = my_context->dlprivate;
    return dl->last_msg;
}
#endif
void RemoveDlopen(library_t** lib, size_t idx)
{
    (void)lib;
    if(!my_context)
        return;
    dlprivate_t *dl = my_context->dlprivate;
    if(dl && idx<dl->lib_sz) {
        /* Always clear the stable slot; lib pointer may belong to an old
         * dllibs allocation after a re-entrant dlopen reallocated it. */
        dl->dllibs[idx].lib = NULL;
        dl->dllibs[idx].count = 0;
        dl->dllibs[idx].dlopened = 0;
        dl->dllibs[idx].full = 0;
        dl->dllibs[idx].nodelete = 0;
    }
}

extern int box64_zoom;
void setupTraceMapLib(lib_t* maplib);
static void weft_dllib_mark_nodelete(dllib_t* d, x64emu_t* emu)
{
    if(!d || !d->lib || d->nodelete)
        return;
    d->nodelete = 1;
    // Permanent pin: keeps the library mapped after all public handles close.
    IncRefCount(d->lib, emu);
}

// Implementation
static void* my_dlopen_internal(x64emu_t* emu, void *filename, int flag)
{
    //void *dlopen(const char *filename, int flag);
    // TODO, handling special values for filename, like RTLD_SELF?
    // TODO, handling flags?
    library_t *lib = NULL;
    dlprivate_t *dl = my_context->dlprivate;
    size_t dlopened = 0;
    int is_local = (flag&0x100)?0:1;  // if not global, then local, and that means symbols are not put in the global "pot" for other libs
    int deepbind = (flag&0x0008)?1:0;  // RTLD_DEEPBIND means LOCAL before GLOBAL scope during symbol resolution
    CLEARERR;
    if(filename) {
        char* rfilename = (char*)alloca(MAX_PATH);
        strcpy(rfilename, (char*)filename);
        if(box64_zoom && rfilename && strstr(rfilename, "/libturbojpeg.so")) {
            void* sys = my_dlopen(emu, "libturbojpeg.so.0", flag);
            if(sys)
                return sys;
        }
        if(!strcmp(rfilename, "/usr/lib/x86_64-linux-gnu/d3d")) {
            void* sys = my_dlopen(emu, "d3dadapter9.so.1", flag);
            if(sys)
                return sys;
        }
        printf_dlsym(LOG_DEBUG, "%04d|Call to dlopen(\"%s\"/%p, %X)\n", GetTID(), rfilename, filename, flag);
        // Transform any ${...} that maight be present
        while(strstr(rfilename, "${ORIGIN}")) {
            char* origin = box_strdup(my_context->fullpath);
            char* p = strrchr(origin, '/');
            if(p) *p = '\0';    // remove file name to have only full path, without last '/'
            char* tmp = (char*)box_calloc(1, strlen(rfilename)-strlen("${ORIGIN}")+strlen(origin)+1);
            p = strstr(rfilename, "${ORIGIN}");
            memcpy(tmp, rfilename, p-rfilename);
            strcat(tmp, origin);
            strcat(tmp, p+strlen("${ORIGIN}"));
            strcpy(rfilename, tmp);
            box_free(tmp);
            box_free(origin);
        }
        while(strstr(rfilename, "${PLATFORM}")) {
            char* platform = box_strdup("x86_64");
            char* p = strrchr(platform, '/');
            if(p) *p = '\0';    // remove file name to have only full path, without last '/'
            char* tmp = (char*)box_calloc(1, strlen(rfilename)-strlen("${PLATFORM}")+strlen(platform)+1);
            p = strstr(rfilename, "${PLATFORM}");
            memcpy(tmp, rfilename, p-rfilename);
            strcat(tmp, platform);
            strcat(tmp, p+strlen("${PLATFORM}"));
            strcpy(rfilename, tmp);
            box_free(tmp);
            box_free(platform);
        }
        // Fail closed if this path belongs to a committed final-unload batch.
        if(weft_is_unloading_path(rfilename)) {
            SET_ERROR("Cannot dlopen(\"%s\"/%p, %X): library is unloading\n",
                      rfilename, filename, flag);
            printf_dlsym(LOG_DEBUG, "dlopen: %s", dl->last_msg);
            return NULL;
        }
        // check if already dlopened...
        for (size_t i=MIN_NLIB; i<dl->lib_sz; ++i) {
            if(dl->dllibs[i].full && IsSameLib(dl->dllibs[i].lib, rfilename)) {
                if(dl->dllibs[i].lib &&
                   (dl->dllibs[i].lib->unloading ||
                    (dl->dllibs[i].lib->type == LIB_EMULATED &&
                     dl->dllibs[i].lib->e.elf &&
                     dl->dllibs[i].lib->e.elf->unloading))) {
                    SET_ERROR("Cannot dlopen(\"%s\"/%p, %X): library is "
                              "unloading\n", rfilename, filename, flag);
                    printf_dlsym(LOG_DEBUG, "dlopen: %s", dl->last_msg);
                    return NULL;
                }
                if(flag&RTLD_NOLOAD) {   // don't re-open in RTLD_NOLOAD mode
                    if(!dl->dllibs[i].nodelete && dl->dllibs[i].count==0 && dl->dllibs[i].dlopened) {
                        printf_dlsym(LOG_DEBUG, " => not present anymore\n");
                        SET_ERROR("Cannot dlopen(\"%s\"/%p, %X) (not loaded)\n", rfilename, filename, flag);
                        return NULL;    // don't re-open in RTLD_NOLOAD mode
                    }
                }
                IncRefCount(dl->dllibs[i].lib, emu);
                ++dl->dllibs[i].count;
                if(flag&RTLD_NODELETE)
                    weft_dllib_mark_nodelete(&dl->dllibs[i], emu);
                if(!is_local && isLibLocal(dl->dllibs[i].lib))
                    promoteLocalLibGlobal(dl->dllibs[i].lib);
                printf_dlsym(LOG_DEBUG, "dlopen: Recycling %s/%p count=%ld (dlopened=%ld, elf_index=%d)\n", rfilename, dl->dllibs[i].handle, dl->dllibs[i].count, dl->dllibs[i].dlopened, GetElfIndex(dl->dllibs[i].lib));
                return dl->dllibs[i].handle;
            }
        }
        lib = GetLibInternal(rfilename);
        if(flag&RTLD_NOLOAD) {   //RTLD_NOLOAD is just a "check" if lib is already loaded
            if(lib) {
                if(dl->lib_sz == dl->lib_cap) {
                    dl->lib_cap += 4;
                    dl->dllibs = (dllib_t*)box_realloc(dl->dllibs, sizeof(dllib_t)*dl->lib_cap);
                    // memset count...
                    memset(dl->dllibs+dl->lib_sz, 0, (dl->lib_cap-dl->lib_sz)*sizeof(dllib_t));
                    if(!dl->lib_sz)
                        dl->lib_sz = MIN_NLIB;
                }
                intptr_t idx = dl->lib_sz++;
                dl->dllibs[idx].lib = lib;
                ++dl->dllibs[idx].count;
                dl->dllibs[idx].dlopened = dlopened;
                dl->dllibs[idx].is_self = lib?0:1;
                dl->dllibs[idx].full = 1;
                IncRefCount(dl->dllibs[idx].lib, emu);
                if(flag&RTLD_NODELETE)
                    weft_dllib_mark_nodelete(&dl->dllibs[idx], emu);
                SetDlOpenIdx(lib, idx);
                refreshTLSData(emu);
                void* handle = dl_set_handle(dl, idx);
                printf_dlsym(LOG_DEBUG, "dlopen: New handle %p (%s), dlopened=%ld\n", handle, (char*)filename, dlopened);
                return handle;

            }
            printf_dlsym(LOG_DEBUG, " => not present\n");
            SET_ERROR("Cannot dlopen(\"%s\"/%p, %X) (not loaded)\n", rfilename, filename, flag);
            return NULL;
        }
        dlopened = (lib==NULL);
        // cleanup the old deferredInit state
        int old_deferredInit = my_context->deferredInit;
        my_context->deferredInit = 1;
        elfheader_t** old_deferredInitList = my_context->deferredInitList;
        my_context->deferredInitList = NULL;
        int old_deferredInitSz = my_context->deferredInitSz;
        int old_deferredInitCap = my_context->deferredInitCap;
        my_context->deferredInitSz = my_context->deferredInitCap = 0;

        // Then open the lib
        int bindnow = (!box64_musl && (flag&0x2))?1:0;
        needed_libs_t *tmp = new_neededlib(1);
        tmp->names[0] = rfilename;
        if(AddNeededLib(NULL, is_local, bindnow, deepbind, tmp, NULL, my_context, emu)) {
            printf_dlsym(strchr(rfilename,'/')?LOG_DEBUG:LOG_INFO, "Warning: Cannot dlopen(\"%s\"/%p, %X)\n", rfilename, filename, flag);
            if(!dl->is_error)
                SET_ERROR("Cannot dlopen(\"%s\"/%p, %X)\n", rfilename, filename, flag);
            RemoveNeededLib(NULL, is_local, tmp, my_context, emu);
            if(my_context->deferredInitList)
                box_free(my_context->deferredInitList);
            my_context->deferredInit = old_deferredInit;
            my_context->deferredInitList = old_deferredInitList;
            my_context->deferredInitSz = old_deferredInitSz;
            my_context->deferredInitCap = old_deferredInitCap;
            return NULL;
        }
        library_t* loaded_lib = tmp->libs[0];
        setupTraceMapLib(tmp->libs[0]->maplib);
        free_neededlib(tmp);
        lib = loaded_lib ? loaded_lib : GetLibInternal(rfilename);
        refreshTLSData(emu);
        RunDeferredElfInit(emu);
        my_context->deferredInit = old_deferredInit;
        my_context->deferredInitList = old_deferredInitList;
        my_context->deferredInitSz = old_deferredInitSz;
        my_context->deferredInitCap = old_deferredInitCap;
    } else {
        // check if already dlopened...
        for (size_t i=MIN_NLIB; i<dl->lib_sz; ++i) {
            if(dl->dllibs[i].is_self) {
                ++dl->dllibs[i].count;
                return dl->dllibs[i].handle;
            }
        }
        printf_dlsym(LOG_DEBUG, "Call to dlopen(NULL, %X)\n", flag);
    }
    //get the lib and add it to the collection
    
    if(dl->lib_sz == dl->lib_cap) {
        dl->lib_cap += 4;
        dl->dllibs = (dllib_t*)box_realloc(dl->dllibs, sizeof(dllib_t)*dl->lib_cap);
        // memset count...
        memset(dl->dllibs+dl->lib_sz, 0, (dl->lib_cap-dl->lib_sz)*sizeof(dllib_t));
        if(!dl->lib_sz)
            dl->lib_sz = MIN_NLIB;
    }
    intptr_t idx = dl->lib_sz++;
    dl->dllibs[idx].lib = lib;
    ++dl->dllibs[idx].count;
    dl->dllibs[idx].dlopened = dlopened;
    dl->dllibs[idx].is_self = lib?0:1;
    dl->dllibs[idx].full = 1;
    dl->dllibs[idx].nodelete = 0;
    if(filename && lib && (flag&RTLD_NODELETE))
        weft_dllib_mark_nodelete(&dl->dllibs[idx], emu);
    SetDlOpenIdx(lib, idx);
    void* handle = dl_set_handle(dl, idx);
    printf_dlsym(LOG_DEBUG, "dlopen: New handle %p (%s), dlopened=%ld\n", handle, (char*)filename, dlopened);
    return handle;
}
void* my_dlopen(x64emu_t* emu, void *filename, int flag)
{
    lockLibLoader();
    void* ret = my_dlopen_internal(emu, filename, flag);
    unlockLibLoader();
    return ret;
}
void* my_dlmopen(x64emu_t* emu, void* lmid, void *filename, int flag)
{
    if(lmid) {
        printf_dlsym(LOG_INFO, "Warning, dlmopen(%p, %p(\"%s\"), 0x%x) called with lmid not LMID_ID_BASE (unsupported)\n", lmid, filename, filename?(char*)filename:"self", flag);
    }
    // lmid is ignored for now...
    return my_dlopen(emu, filename, flag);
}
char* my_dlerror(x64emu_t* emu)
{
    dlprivate_t *dl = my_context->dlprivate;
    //printf_dlsym(LOG_INFO, "call to dlerror(): \"%s\"\n", dl->last_error?dl->last_error:"(nil)"); //too chatty
    if(!dl->is_error)
        return NULL;
    strncpy(dl->error_msg, dl->last_msg, ERROR_LEN);
    dl->is_error = 0;
    return dl->error_msg;
}

KHASH_SET_INIT_INT(libs);

// TODO: deepbind is probably not followed correctly here
int recursive_dlsym_lib(kh_libs_t* collection, library_t* lib, const char* rsymbol, uintptr_t *start, uintptr_t *end, int* version, const char** vername, int* veropt)
{
    if(!lib || lib->unloading ||
       (lib->type == LIB_EMULATED && lib->e.elf && lib->e.elf->unloading))
        return 0;
    khint_t k = kh_get(libs, collection, (uintptr_t)lib);
    if(k != kh_end(collection))
        return 0;
    int ret;
    kh_put(libs, collection, (uintptr_t)lib, &ret);
    // TODO: should use librarian functions instead!
    int weak;
    // look in the library itself
    if(lib->getglobal(lib, rsymbol, start, end, 0, &weak, version, vername, 1, veropt, NULL))
        return 1;
    if(lib->getweak(lib, rsymbol, start, end, 0, &weak, version, vername, 1, veropt, NULL))
        return 1;
    // look in other libs
    int n = GetNeededLibsInitN(lib);
    for (int i=0; i<n; ++i) {
        library_t *l = GetNeededLib(lib, i);
        if(recursive_dlsym_lib(collection, l, rsymbol, start, end, version, vername, veropt))
            return 1;
    }
        
    return 0;
}

int my_dlsym_lib(library_t* lib, const char* rsymbol, uintptr_t *start, uintptr_t *end, int version, const char* vername)
{
    kh_libs_t *collection = kh_init(libs);
    int veropt = 0;
    int ret = recursive_dlsym_lib(collection, lib, rsymbol, start, end, &version, &vername, &veropt);
    kh_destroy(libs, collection);

    return ret;
}

static void* my_dlsym_internal_unlocked(x64emu_t* emu, void *handle, void *symbol, int version, const char* vername)
{
    (void)emu;
    static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mutex);
    dlprivate_t *dl = my_context->dlprivate;
    uintptr_t start = 0, end = 0;
    char* rsymbol = (char*)symbol;
    if(box64_is32bits && handle==(void*)0xffffffff)
        handle = (void*)~0LL;
    CLEARERR;
    if(handle==NULL) {
        // special case, look globably
        int lk = GetGlobalSymbolStartEnd(my_context->maplib, rsymbol, &start, &end, NULL, version, vername, 0, NULL);
        if(lk<0) {
            pthread_mutex_unlock(&mutex);
            return NULL;
        }
        if(lk) {
            printf_dlsym_prefix(0, LOG_NEVER, "%p\n", (void*)start);
            pthread_mutex_unlock(&mutex);
            return (void*)start;
        }
        SET_ERROR("Symbol \"%s\" not found in %p)\n", rsymbol, handle);
        printf_dlsym_prefix(0, LOG_NEVER, "%p\n", NULL);
        pthread_mutex_unlock(&mutex);
        return NULL;
    }
    if(handle==(void*)~0LL) {
        // special case, look globably after self in the lm chain (RTLD_NEXT)
        uintptr_t ret_addr = 0;
        #ifdef BOX32
        if(box64_is32bits)
            ret_addr = from_ptri(ptr_t, R_ESP);
        else
        #endif
            ret_addr = *(uintptr_t*)R_RSP;
        elfheader_t *elf = FindElfAddress(my_context, ret_addr); // use return address to guess "self"
        if(GetNextSymbolStartEnd(my_context->maplib, rsymbol, &start, &end, elf, 0, version, vername, 0, NULL)) {
            printf_dlsym_prefix(0, LOG_NEVER, "%p\n", (void*)start);
            pthread_mutex_unlock(&mutex);
            return (void*)start;
        }
        if(version==-1)
            SET_ERROR("Symbol \"%s\" not found in %p)\n", rsymbol, handle);
        else
            SET_ERROR("Symbol \"%s@%s\" not found in %p)\n", rsymbol, vername, handle);
        printf_dlsym_prefix(0, LOG_NEVER, "%p\n", NULL);
        pthread_mutex_unlock(&mutex);
        return NULL;
    }
    size_t nlib = dl_handle_index(dl, handle);
    if(nlib>=dl->lib_sz) {
        SET_ERROR("Bad handle %p)\n", handle);
        printf_dlsym_prefix(0, LOG_NEVER, "%p\n", NULL);
        pthread_mutex_unlock(&mutex);
        return NULL;
    }
    if(!dl->dllibs[nlib].count || !dl->dllibs[nlib].full) {
        SET_ERROR("Bad handle %p (already closed))\n", handle);
        printf_dlsym_prefix(0, LOG_NEVER, "%p\n", (void*)NULL);
        pthread_mutex_unlock(&mutex);
        return NULL;
    }
    if(dl->dllibs[nlib].lib &&
       (dl->dllibs[nlib].lib->unloading ||
        (dl->dllibs[nlib].lib->type == LIB_EMULATED &&
         dl->dllibs[nlib].lib->e.elf &&
         dl->dllibs[nlib].lib->e.elf->unloading))) {
        SET_ERROR("Bad handle %p (library is unloading))\n", handle);
        printf_dlsym_prefix(0, LOG_NEVER, "%p\n", (void*)NULL);
        pthread_mutex_unlock(&mutex);
        return NULL;
    }
    if(dl->dllibs[nlib].lib) {
        if(my_dlsym_lib(dl->dllibs[nlib].lib, rsymbol, &start, &end, version, vername)==0) {
            // not found
            if(version==-1)
                printf_dlsym_prefix(0, LOG_NEVER, "%p\nCall to dlsym(%s, \"%s\") Symbol not found\n", NULL, GetNameLib(dl->dllibs[nlib].lib), rsymbol);
            else
                printf_dlsym_prefix(0, LOG_NEVER, "%p\nCall to dlvsym(%s, \"%s\", \"%s\") Symbol not found\n", NULL, GetNameLib(dl->dllibs[nlib].lib), rsymbol, vername?vername:"NULL");
            printf_log_prefix(0, LOG_DEBUG, " Symbol not found\n");
            if(version==-1)
                SET_ERROR("Symbol \"%s\" not found in %p(%s)", rsymbol, handle, GetNameLib(dl->dllibs[nlib].lib));
            else
                SET_ERROR("Symbol \"%s@%s\" not found in %p(%s)", rsymbol, vername, handle, GetNameLib(dl->dllibs[nlib].lib));
            pthread_mutex_unlock(&mutex);
            return NULL;
        }
    } else {
        // for "self" dlopen
        //  => look globably
        //look in main elf first
        int found = 0;
        if(ElfGetSymTabStartEnd(my_context->elfs[0], &start, &end, rsymbol))
            found = 1;
        if(!found) {
            int lk = GetGlobalSymbolStartEnd(my_context->maplib, rsymbol, &start, &end, NULL, -1, NULL, 0, NULL);
            if(lk<0) {
                pthread_mutex_unlock(&mutex);
                return NULL;
            }
            if(lk)
                found = 1;
        }
        if(!found && GetSymTabStartEnd(my_context->maplib, rsymbol, &start, &end))
            found = 1;
        if(found) {
            printf_dlsym_prefix(0, LOG_NEVER, "%p\n", (void*)start);
            pthread_mutex_unlock(&mutex);
            return (void*)start;
        }
        if(version==-1)
            SET_ERROR("Symbol \"%s\" not found in %p)\n", rsymbol, handle);
        else
            SET_ERROR("Symbol \"%s@%s\" not found in %p)\n", rsymbol, vername, handle);
        printf_dlsym_prefix(0, LOG_NEVER, "%p\n", NULL);
        pthread_mutex_unlock(&mutex);
        return NULL;
    }
    printf_dlsym_prefix(0, LOG_NEVER, "%p\n", (void*)start);
    pthread_mutex_unlock(&mutex);
    return (void*)start;
}
void* my_dlsym_internal(x64emu_t* emu, void *handle, void *symbol, int version, const char* vername)
{
    lockLibLoader();
    void* ret = my_dlsym_internal_unlocked(emu, handle, symbol, version, vername);
    unlockLibLoader();
    return ret;
}
void* my_dlsym(x64emu_t* emu, void *handle, void *symbol)
{
    printf_dlsym(LOG_DEBUG, "%04d|Call to dlsym(%p, \"%s\")%s", GetTID(), handle, symbol, BOX64ENV(dlsym_error)?"":"\n");
    void* ret = my_dlsym_internal(emu, handle, symbol, -1, NULL);
    #if 0
    char* symb = symbol;
    static char* previous = NULL;
    static char previous_storage[128];
    if(previous && ret && (!strcmp(previous, symb) || (previous[0]=='_' && !strcmp(&previous[1], symb)) || (symb[0]=='_' && !strcmp(previous, &symb[1]))))
        previous = NULL;
    else if(previous && ret) {
        printf_log(LOG_INFO, "Warning, symbol %s might be missing\n", previous);
        previous = NULL;
    } else if(!ret) {
        if(previous && !(!strcmp(previous, symb) || (previous[0]=='_' && !strcmp(&previous[1], symb)) || (symb[0]=='_' && !strcmp(previous, &symb[1]))))
            printf_log(LOG_INFO, "Warning, symbol %s might be missing\n", previous);
        previous = previous_storage;
        strcpy(previous, symb);
    }
    #endif
    return ret;
}

void* my_dlvsym(x64emu_t* emu, void *handle, void *symbol, const char *vername)
{
    int version = (vername)?2:-1;
    printf_dlsym(LOG_DEBUG, "Call to dlvsym(%p, \"%s\", %s)%s", handle, symbol, vername?vername:"(nil)", BOX64ENV(dlsym_error)?"":"\n");
    return my_dlsym_internal(emu, handle, symbol, version, vername);
}

static int actualy_closing = 0;

/* Predict which guest ELFs a public dlclose(handle) will actually unload
 * (including needed libraries whose refcount drops to zero recursively).
 * Non-final closes, NODELETE pins, gnu-unique libraries and libraries still
 * referenced by other handles/dependencies yield an empty list. Caller holds
 * no box64 locks. Returns 0 on success (out_elfs/out_count owned by caller via
 * box_free), -1 for an invalid handle, or -2 on allocation failure. */
typedef struct weft_final_sim_s {
    library_t** libs;
    int* refs;
    unsigned char* done;
    int nlibs;
    int cap;
    int error;
    elfheader_t** out;
    int out_count;
    int out_cap;
    library_t** out_libs;
    int out_lib_count;
    int out_lib_cap;
} weft_final_sim_t;

static int weft_final_sim_grow(weft_final_sim_t* s)
{
    int ncap = s->cap ? s->cap * 2 : 16;
    library_t** nl = (library_t**)box_realloc(s->libs,
                                              (size_t)ncap * sizeof(*nl));
    if (!nl)
        return 0;
    s->libs = nl;
    int* nr = (int*)box_realloc(s->refs, (size_t)ncap * sizeof(*nr));
    if (!nr)
        return 0;
    s->refs = nr;
    unsigned char* nd = (unsigned char*)box_realloc(
        s->done, (size_t)ncap * sizeof(*nd));
    if (!nd)
        return 0;
    s->done = nd;
    s->cap = ncap;
    return 1;
}

static int weft_final_sim_add_out(weft_final_sim_t* s, elfheader_t* elf)
{
    if (s->error)
        return 0;
    if (s->out_count == s->out_cap) {
        int ncap = s->out_cap ? s->out_cap * 2 : 16;
        elfheader_t** no = (elfheader_t**)box_realloc(
            s->out, (size_t)ncap * sizeof(*no));
        if (!no) {
            s->error = 1;
            return 0;
        }
        s->out = no;
        s->out_cap = ncap;
    }
    s->out[s->out_count++] = elf;
    return 1;
}

static int weft_final_sim_add_out_lib(weft_final_sim_t* s, library_t* lib)
{
    if (s->error)
        return 0;
    if (s->out_lib_count == s->out_lib_cap) {
        int ncap = s->out_lib_cap ? s->out_lib_cap * 2 : 16;
        library_t** nl = (library_t**)box_realloc(
            s->out_libs, (size_t)ncap * sizeof(*nl));
        if (!nl) {
            s->error = 1;
            return 0;
        }
        s->out_libs = nl;
        s->out_lib_cap = ncap;
    }
    s->out_libs[s->out_lib_count++] = lib;
    return 1;
}

static void weft_final_sim_dec(library_t* lib, weft_final_sim_t* s)
{
    if (!lib || s->error)
        return;
    int idx = -1;
    for (int i = 0; i < s->nlibs; ++i) {
        if (s->libs[i] == lib) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (s->nlibs >= s->cap && !weft_final_sim_grow(s)) {
            s->error = 1;
            return;
        }
        idx = s->nlibs++;
        s->libs[idx] = lib;
        s->refs[idx] = GetRefCount(lib);
        s->done[idx] = 0;
    }
    if (s->done[idx])
        return;
    int refs = s->refs[idx];
    if (refs <= 0 || refs >= 255)
        return;
    refs--;
    s->refs[idx] = refs;
    if (refs != 0)
        return;
    s->done[idx] = 1;
    (void)weft_final_sim_add_out_lib(s, lib);
    elfheader_t* elf = GetElf(lib);
    if (elf)
        (void)weft_final_sim_add_out(s, elf);
    int n = GetNeededLibsN(lib);
    for (int i = 0; i < n && !s->error; ++i) {
        library_t* dep = GetNeededLib(lib, i);
        if (dep)
            weft_final_sim_dec(dep, s);
    }
}

int weft_dlclose_final_targets(x64emu_t* emu, void* handle,
                               elfheader_t*** out_elfs, int* out_nelfs,
                               library_t*** out_libs, int* out_nlibs)
{
    dlprivate_t* dl;
    (void)emu;
    if (out_elfs)
        *out_elfs = NULL;
    if (out_nelfs)
        *out_nelfs = 0;
    if (out_libs)
        *out_libs = NULL;
    if (out_nlibs)
        *out_nlibs = 0;
    if (!my_context || !my_context->dlprivate)
        return 0;
    lockLibLoader();
    dl = my_context->dlprivate;
    size_t nlib = dl_handle_index(dl, handle);
    if (nlib >= dl->lib_sz || !dl->dllibs[nlib].count ||
        !dl->dllibs[nlib].full) {
        unlockLibLoader();
        return -1;
    }
    dllib_t* d = &dl->dllibs[nlib];
    library_t* lib = d->lib;
    elfheader_t* h = lib ? GetElf(lib) : NULL;
    weft_final_sim_t sim;
    memset(&sim, 0, sizeof(sim));
    if (lib && (d->nodelete || (h && !h->gnuunique) || !h))
        weft_final_sim_dec(lib, &sim);
    unlockLibLoader();
    box_free(sim.libs);
    box_free(sim.refs);
    box_free(sim.done);
    if (sim.error) {
        box_free(sim.out);
        box_free(sim.out_libs);
        return -2;
    }
    if (out_elfs)
        *out_elfs = sim.out;
    else
        box_free(sim.out);
    if (out_nelfs)
        *out_nelfs = sim.out_count;
    if (out_libs)
        *out_libs = sim.out_libs;
    else
        box_free(sim.out_libs);
    if (out_nlibs)
        *out_nlibs = sim.out_lib_count;
    return 0;
}

static int weft_dllib_should_dec(dllib_t* d, elfheader_t* h)
{
    int nodelete = d ? d->nodelete : 0;
    return nodelete || (h && !h->gnuunique) || !h || actualy_closing;
}

static int my_dlclose_internal(x64emu_t* emu, void *handle)
{
    printf_dlsym(LOG_DEBUG, "Call to dlclose(%p)\n", handle);
    dlprivate_t *dl = my_context->dlprivate;
    CLEARERR;
    size_t nlib = dl_handle_index(dl, handle);
    if(nlib>=dl->lib_sz) {
        SET_ERROR("Bad handle %p)\n", handle);
        printf_dlsym(LOG_DEBUG, "dlclose: %s\n", dl->last_msg);
        return -1;
    }
    if(!dl->dllibs[nlib].count || !dl->dllibs[nlib].full) {
        SET_ERROR("Bad handle %p (already closed))\n", handle);
        printf_dlsym(LOG_DEBUG, "dlclose: %s\n", dl->last_msg);
        return -1;
    }
    elfheader_t* h = GetElf(dl->dllibs[nlib].lib);
    int should_dec = weft_dllib_should_dec(&dl->dllibs[nlib], h);
    --dl->dllibs[nlib].count;
    if(should_dec)
        DecRefCount(&dl->dllibs[nlib].lib, emu);
    refreshTLSData(emu);
    return 0;
}
int my_dlclose(x64emu_t* emu, void *handle)
{
    lockLibLoader();
    int ret = my_dlclose_internal(emu, handle);
    unlockLibLoader();
    return ret;
}

static int weft_lib_needs_lib(library_t* lib, library_t* target, int depth)
{
    if (!lib || !target || lib->unloading || depth > 128)
        return 0;
    if (lib == target)
        return 1;
    int n = GetNeededLibsN(lib);
    for (int i = 0; i < n; ++i) {
        library_t* dep = GetNeededLib(lib, i);
        if (dep != lib && weft_lib_needs_lib(dep, target, depth + 1))
            return 1;
    }
    return 0;
}

static int weft_lib_needs_elf(library_t* lib, elfheader_t* elf, int depth)
{
    if (!lib || lib->unloading || depth > 128)
        return 0;
    if (GetElf(lib) == elf)
        return 1;
    if (lib->type == LIB_EMULATED && lib->e.elf && lib->e.elf->unloading)
        return 0;
    int n = GetNeededLibsN(lib);
    for (int i = 0; i < n; ++i) {
        library_t* dep = GetNeededLib(lib, i);
        if (dep != lib && weft_lib_needs_elf(dep, elf, depth + 1))
            return 1;
    }
    return 0;
}

/* Map a resolved guest entry address back to the public dlopen handle that
 * owns (or transitively loads) its ELF. Returns 0 on success (out_handle may
 * be NULL for the main ELF/host symbols), -2 when the entry belongs to an ELF
 * currently being finally unloaded. */
static int weft_host_addr_readable(uintptr_t addr)
{
    if (!addr)
        return 0;
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f)
        return 0;
    char line[512];
    int readable = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) == 3) {
            if (addr >= (uintptr_t)start && addr < (uintptr_t)end) {
                readable = (perms[0] == 'r');
                break;
            }
        }
    }
    fclose(f);
    return readable;
}

int weft_find_owner_handle_for_addr_ex(x64emu_t* emu, void* addr,
                                       void* exclude_handle,
                                       void** out_handle,
                                       int* out_retained)
{
    (void)emu;
    if (out_handle)
        *out_handle = NULL;
    if (out_retained)
        *out_retained = 0;
    if (!addr)
        return -3;
    lockLibLoader();
    if (!my_context || !my_context->dlprivate) {
        unlockLibLoader();
        return -3;
    }
    elfheader_t* elf = FindElfAddress(my_context, (uintptr_t)addr);
    if (!elf) {
        uintptr_t uaddr = (uintptr_t)addr;
        lib_t* maps[2] = {my_context->maplib, my_context->local_maplib};
        /* Box64 bridge bricks are anonymous executable mappings, invisible to
         * dladdr. A bridge owned by a wrapped library follows that library's
         * handle lifetime; system/callback/hostfunc bridges are ownerless host
         * symbols valid until engine cleanup. */
        if (isBridgeAddress(uaddr)) {
            library_t* wlib = NULL;
            for (int m = 0; m < 2 && !wlib; ++m) {
                lib_t* map = maps[m];
                if (!map)
                    continue;
                for (int i = 0; i < map->libsz; ++i) {
                    library_t* l = map->libraries[i];
                    if (!l || l->type != LIB_WRAPPED || !l->w.bridge)
                        continue;
                    if (BridgeContainsAddress(l->w.bridge, uaddr)) {
                        wlib = l;
                        break;
                    }
                }
            }
            if (!wlib) {
                unlockLibLoader();
                return 0;
            }
            if (weft_library_is_unloading(wlib)) {
                unlockLibLoader();
                return -2;
            }
            dlprivate_t* dl = my_context->dlprivate;
            void* owner = NULL;
            int retained = 0;
            for (size_t i = 0; i < dl->lib_sz; ++i) {
                dllib_t* d = &dl->dllibs[i];
                if (!d->full || d->count <= 0 || d->lib != wlib)
                    continue;
                if (d->lib->unloading)
                    continue;
                if (!d->handle)
                    (void)dl_set_handle(dl, i);
                if (d->handle == exclude_handle)
                    continue;
                owner = d->handle;
                break;
            }
            if (!owner) {
                for (size_t i = 0; i < dl->lib_sz; ++i) {
                    dllib_t* d = &dl->dllibs[i];
                    if (!d->full || d->count <= 0 || !d->lib)
                        continue;
                    if (d->lib->unloading)
                        continue;
                    if (!d->handle)
                        (void)dl_set_handle(dl, i);
                    if (d->handle == exclude_handle)
                        continue;
                    if (!weft_lib_needs_lib(d->lib, wlib, 0))
                        continue;
                    owner = d->handle;
                    break;
                }
            }
            if (!owner) {
                retained = 1;
                /* Mapping is still present (NODELETE/GNU_UNIQUE/shared refs)
                 * but no active count>0 handle owns it. Prefer a retained
                 * count==0 dllib handle if one exists. */
                for (size_t i = 0; i < dl->lib_sz; ++i) {
                    dllib_t* d = &dl->dllibs[i];
                    if (!d->full || !d->lib || d->count > 0)
                        continue;
                    if (d->lib->unloading)
                        continue;
                    if (d->lib != wlib &&
                        !weft_lib_needs_lib(d->lib, wlib, 0))
                        continue;
                    if (!d->handle)
                        (void)dl_set_handle(dl, i);
                    if (d->handle == exclude_handle)
                        continue;
                    owner = d->handle;
                    break;
                }
            }
            unlockLibLoader();
            if (out_retained)
                *out_retained = retained;
            if (out_handle)
                *out_handle = owner;
            return 0;
        }
        unlockLibLoader();
        Dl_info dinfo;
        memset(&dinfo, 0, sizeof(dinfo));
        /* A host executable/shared-object symbol or any host-readable mapping
         * (including mmap/malloc created after weft_load) is ownerless but
         * valid. An address absent from /proc/self/maps or mapped without read
         * permission is an unmapped/PROT_NONE (guest) entry and must fail
         * closed. */
        if (dladdr(addr, &dinfo) != 0)
            return 0;
        if (weft_host_addr_readable(uaddr))
            return 0;
        return -3;
    }
    if (elf->unloading) {
        unlockLibLoader();
        return -2;
    }
    if (my_context->elfs && my_context->elfsize > 0 &&
        elf == my_context->elfs[0]) {
        unlockLibLoader();
        return 0;
    }
    dlprivate_t* dl = my_context->dlprivate;
    void* owner = NULL;
    int retained = 0;
    library_t* elf_lib = elf->lib;
    if (elf_lib) {
        for (size_t i = 0; i < dl->lib_sz; ++i) {
            dllib_t* d = &dl->dllibs[i];
            if (!d->full || d->count <= 0 || d->lib != elf_lib)
                continue;
            if (d->lib->unloading)
                continue;
            if (!d->handle)
                (void)dl_set_handle(dl, i);
            if (d->handle == exclude_handle)
                continue;
            owner = d->handle;
            break;
        }
    }
    if (!owner) {
        for (size_t i = 0; i < dl->lib_sz; ++i) {
            dllib_t* d = &dl->dllibs[i];
            if (!d->full || d->count <= 0 || !d->lib)
                continue;
            if (d->lib->unloading)
                continue;
            if (!d->handle)
                (void)dl_set_handle(dl, i);
            if (d->handle == exclude_handle)
                continue;
            if (!weft_lib_needs_elf(d->lib, elf, 0))
                continue;
            owner = d->handle;
            break;
        }
    }
    if (!owner) {
        retained = 1;
        /* Mapping is still present (NODELETE/GNU_UNIQUE/shared refs) but no
         * active count>0 handle owns it. Prefer a retained count==0 dllib
         * handle if one exists. */
        for (size_t i = 0; i < dl->lib_sz; ++i) {
            dllib_t* d = &dl->dllibs[i];
            if (!d->full || !d->lib || d->count > 0)
                continue;
            if (d->lib->unloading)
                continue;
            if (!elf_lib) {
                if (!weft_lib_needs_elf(d->lib, elf, 0))
                    continue;
            } else if (d->lib != elf_lib &&
                       !weft_lib_needs_elf(d->lib, elf, 0)) {
                continue;
            }
            if (!d->handle)
                (void)dl_set_handle(dl, i);
            if (d->handle == exclude_handle)
                continue;
            owner = d->handle;
            break;
        }
    }
    unlockLibLoader();
    if (out_retained)
        *out_retained = retained;
    if (out_handle)
        *out_handle = owner;
    return 0;
}

int weft_find_owner_handle_for_addr(x64emu_t* emu, void* addr, void** out_handle)
{
    return weft_find_owner_handle_for_addr_ex(emu, addr, NULL, out_handle,
                                              NULL);
}

static int my_dladdr1_internal(x64emu_t* emu, void *addr, void *i, void** extra_info, int flags)
{
    //int dladdr(void *addr, Dl_info *info);
    dlprivate_t *dl = my_context->dlprivate;
    CLEARERR;
    Dl_info *info = (Dl_info*)i;
    printf_log(LOG_DEBUG, "Warning: partially unimplement call to dladdr/dladdr1(%p, %p, %p, %d)\n", addr, info, extra_info, flags);
    
    //emu->quit = 1;
    library_t* lib = NULL;
    info->dli_saddr = NULL;
    info->dli_fname = NULL;
    // TODO: If dli_sname points to native_name, how do I avoid data tampering during usage?
    info->dli_sname = FindSymbolName(my_context->maplib, addr, &info->dli_saddr, NULL, &info->dli_fname, &info->dli_fbase, &lib);
    printf_log(LOG_DEBUG, "     dladdr return saddr=%p, fname=\"%s\", sname=\"%s\"\n", info->dli_saddr, info->dli_sname?info->dli_sname:"", info->dli_fname?info->dli_fname:"");
    if(flags==RTLD_DL_SYMENT) {
        printf_log(LOG_INFO, "Warning, unimplement call to dladdr1 with RTLD_DL_SYMENT flags\n");
    } else if (flags==RTLD_DL_LINKMAP) {
        printf_log(LOG_INFO, "Warning, partially unimplemented call to dladdr1 with RTLD_DL_LINKMAP flags for %s\n", lib?lib->name:"current process");
        *(linkmap_t**)extra_info = getLinkMapLib(lib);
    }
    return (info->dli_sname)?1:0;   // success is non-null here...
}
int my_dladdr1(x64emu_t* emu, void *addr, void *i, void** extra_info, int flags)
{
    lockLibLoader();
    int ret = my_dladdr1_internal(emu, addr, i, extra_info, flags);
    unlockLibLoader();
    return ret;
}
int my_dladdr(x64emu_t* emu, void *addr, void *i)
{
    return my_dladdr1(emu, addr, i, NULL, 0);
}

static int my_dlinfo_internal(x64emu_t* emu, void* handle, int request, void* info)
{
    (void)emu;
    printf_dlsym(LOG_DEBUG, "Call to dlinfo(%p, %d, %p)\n", handle, request, info);
    dlprivate_t *dl = my_context->dlprivate;
    CLEARERR;
    size_t nlib = dl_handle_index(dl, handle);
    if(nlib>=dl->lib_sz) {
        SET_ERROR("Bad handle %p)\n", handle);
        printf_dlsym(LOG_DEBUG, "dlinfo: %s\n", dl->last_msg);
        return -1;
    }
    if(!dl->dllibs[nlib].count || !dl->dllibs[nlib].full) {
        SET_ERROR("Bad handle %p (already closed))\n", handle);
        printf_dlsym(LOG_DEBUG, "dlinfo: %s\n", dl->last_msg);
        return -1;
    }
    library_t *lib = dl->dllibs[nlib].lib;
    if(lib && (lib->unloading ||
       (lib->type == LIB_EMULATED && lib->e.elf && lib->e.elf->unloading))) {
        SET_ERROR("Bad handle %p (library is unloading))\n", handle);
        printf_dlsym(LOG_DEBUG, "dlinfo: %s\n", dl->last_msg);
        return -1;
    }
    if(!info) {
        SET_ERROR("dlinfo: NULL output pointer for request %d\n", request);
        printf_dlsym(LOG_DEBUG, "dlinfo: %s\n", dl->last_msg);
        return -1;
    }
    //elfheader_t *h = (GetElfIndex(lib)>-1)?my_context->elfs[GetElfIndex(lib)]:NULL;
    switch(request) {
        case RTLD_DI_LINKMAP:
            {
                *(linkmap_t**)info = getLinkMapLib(lib);
            }
            return 0;
        default:
            printf_log(LOG_NONE, "Warning, unsupported call to dlinfo(%p, %d, %p)\n", handle, request, info);
            SET_ERROR("unsupported call to dlinfo request:%d\n", request);
    }
    return -1;
}
int my_dlinfo(x64emu_t* emu, void* handle, int request, void* info)
{
    lockLibLoader();
    int ret = my_dlinfo_internal(emu, handle, request, info);
    unlockLibLoader();
    return ret;
}

typedef struct my_dl_find_object_s {
    uint64_t    dlfo_flags;
    void*       dlfo_map_start;
    void*       dlfo_map_end;
    struct link_map *dlf_link_map;
    void*       dlfo_eh_frame;
    // other stuff...
} my_dl_find_object_t;

EXPORT int my__dl_find_object(x64emu_t* emu, void* addr, my_dl_find_object_t* result)
{
    //printf_log(LOG_INFO, "Unimplemented _dl_find_object called\n");
    uintptr_t start=0, sz=0;
    elfheader_t* h = FindElfAddress(my_context, (uintptr_t)addr);
    if(h) {
        // find an actual elf
        /*const char* name =*/ //FindNearestSymbolName(h, addr, &start, &sz);
        // simplified version
        result->dlfo_map_start = (void*)GetBaseAddress(h);
        result->dlfo_map_end = result->dlfo_map_start+GetBaseSize(h);
        result->dlfo_eh_frame = (void*)(h->ehframehdr+h->delta);
        result->dlfo_flags = 0;   // unused it seems
        result->dlf_link_map = (struct link_map *)getLinkMapElf(h);
        return 0;
    }
    return -1;
}

void closeAllDLOpened()
{
    dlprivate_t *dl = my_context ? my_context->dlprivate : NULL;
    int old_closing = actualy_closing;
    actualy_closing = 1;
    if(dl) {
        x64emu_t* emu = thread_get_emu();
        // Release permanent NODELETE pins so context teardown can unload all
        // remaining libraries; their handles are still closed below.
        for(size_t i=MIN_NLIB; i<dl->lib_sz; ++i) {
            if(!dl->dllibs[i].full || !dl->dllibs[i].lib || !dl->dllibs[i].nodelete)
                continue;
            dl->dllibs[i].nodelete = 0;
            DecRefCount(&dl->dllibs[i].lib, emu);
        }
        for(size_t i=0; i<dl->lib_sz; ++i)
            while(dl->dllibs[i].full && dl->dllibs[i].count) {
                printf_log(LOG_DEBUG, "  closing %s\n", dl->dllibs[i].lib ? dl->dllibs[i].lib->name : "???");
                if (my_dlclose(emu, (void*)(i+1)) != 0) {
                    printf_log(LOG_NONE,
                               "Error: closeAllDLOpened failed for handle %zu; "
                               "stopping remaining closes\n", i + 1);
                    break;
                }
            }
    }
    actualy_closing = old_closing;
}

void finiPendingDLOpenedNoUnload(x64emu_t* emu)
{
    if (!my_context || !my_context->dlprivate)
        return;

    dlprivate_t* dl = my_context->dlprivate;
    for (size_t i = dl->lib_sz; i-- > MIN_NLIB;) {
        if (!dl->dllibs[i].full || dl->dllibs[i].count <= 0 || !dl->dllibs[i].lib)
            continue;
        elfheader_t* h = GetElf(dl->dllibs[i].lib);
        if (!h || h == my_context->elfs[0])
            continue;
        RunElfFini(h, emu);
    }
}

#ifdef STATICBUILD
//extern void* _dlfcn_hook;
#endif

#define PRE_INIT\
    if(1)                                                           \
        lib->w.lib = dlopen(NULL, RTLD_LAZY | RTLD_GLOBAL);    \
    else

/* Normal dependency unload must not close unrelated live dlopen handles.
 * Engine/context teardown explicitly calls closeAllDLOpened() at its commit
 * gate after all public handles have been drained/closed. */

// define all standard library functions
#include "wrappedlib_init.h"
