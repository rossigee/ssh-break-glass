/*
 * Compatibility shim for the vendored OpenSSH/OpenBSD sources in this
 * directory. This file is NOT from upstream. It only provides the type
 * names and macros the upstream files expect when they are built outside
 * the OpenSSH build system (host tests and the Flipper FAP build).
 */
#ifndef SSH_BG_VENDOR_INCLUDES_H
#define SSH_BG_VENDOR_INCLUDES_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>

typedef uint8_t u_int8_t;
typedef uint16_t u_int16_t;
typedef uint32_t u_int32_t;
typedef uint64_t u_int64_t;
typedef unsigned int u_int;

#define __BEGIN_DECLS
#define __END_DECLS

/* blowfish.c includes <blf.h> only when this is defined; it is needed for blf_ctx. */
#ifndef HAVE_BLF_H
#define HAVE_BLF_H 1
#endif

/*
 * Zeroes memory in a way the compiler may not remove. Replaces explicit_bzero,
 * which the firmware API does not provide to FAPs.
 */
static inline void ssh_bzero(void* p, size_t n) {
    volatile uint8_t* v = (volatile uint8_t*)p;
    while(n--) {
        *v++ = 0;
    }
}

/* Weak-symbol marker used by sha2.c; not needed in a single-object build. */
#ifndef DEF_WEAK
#define DEF_WEAK(x)
#endif

#endif /* SSH_BG_VENDOR_INCLUDES_H */
