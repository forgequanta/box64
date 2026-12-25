/* Private binary protocol between Weft embedded guest-exec and weft-exec. */
#ifndef WEFT_EXEC_PROTOCOL_H
#define WEFT_EXEC_PROTOCOL_H

#include <stdint.h>

#define WEFT_EXEC_PROTO_MAGIC 0x57454658u /* "WEFX" */
#define WEFT_EXEC_PROTO_VERSION 2u
#define WEFT_EXEC_PROTO_MAX (1024u * 1024u)

#define WEFT_EXEC_FLAG_DYNAREC 1u
#define WEFT_EXEC_FLAG_TRACE 2u
#define WEFT_EXEC_FLAG_HOST_DISPATCH 4u

typedef struct weft_exec_proto_header {
    uint32_t magic;
    uint32_t version;
    uint32_t flags;
    uint32_t guest_stack_size;
    uint32_t path_len;
    uint32_t libpaths_len;
    uint32_t argv0_len;
    uint32_t argc;
    uint32_t envc;
    /* Root embedded host process ID owning the lifetime of guest helpers.
     * weft-exec binds every helper to this process: when the host process
     * exits, a parent-death watchdog terminates the helper. */
    uint32_t host_pid;
} weft_exec_proto_header_t;

typedef struct weft_exec_proto_status {
    int32_t status;
    int32_t err;
} weft_exec_proto_status_t;

#endif /* WEFT_EXEC_PROTOCOL_H */
