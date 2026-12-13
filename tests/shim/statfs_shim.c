/* Test-only LD_PRELOAD shim (never linked into a product binary). It lets owner_channel_and_store drive the real
 * shared-file-system guard in src/trustmem.cpp (refuse_shared_fs, which calls glibc's statfs) with every refused
 * file-system type, on any host: for a path at or under $TRUSTMEM_TEST_STATFS_PATH it calls the real statfs and then
 * reports f_type = $TRUSTMEM_TEST_STATFS_TYPE (hex). Every other path, and every other call, is untouched.
 * A malformed type setting aborts, so a broken fixture cannot pass silently (rule 10). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/vfs.h>

static int faked_type(const char* path, __fsword_t* type) {
    const char* prefix = getenv("TRUSTMEM_TEST_STATFS_PATH");
    const char* hex = getenv("TRUSTMEM_TEST_STATFS_TYPE");
    if (prefix == NULL || hex == NULL || prefix[0] == '\0' || path == NULL) return 0;
    size_t n = strlen(prefix);
    if (strncmp(path, prefix, n) != 0 || (path[n] != '\0' && path[n] != '/')) return 0;
    char* end = NULL;
    unsigned long v = strtoul(hex, &end, 16);
    if (hex[0] == '\0' || end == NULL || *end != '\0') abort();
    *type = (__fsword_t)v;
    return 1;
}

int statfs(const char* path, struct statfs* buf) {
    static int (*real)(const char*, struct statfs*) = NULL;
    if (real == NULL) real = (int (*)(const char*, struct statfs*))dlsym(RTLD_NEXT, "statfs");
    if (real == NULL) abort();
    int rc = real(path, buf);
    __fsword_t t;
    if (rc == 0 && faked_type(path, &t)) buf->f_type = t;
    return rc;
}

int statfs64(const char* path, struct statfs64* buf) {
    static int (*real)(const char*, struct statfs64*) = NULL;
    if (real == NULL) real = (int (*)(const char*, struct statfs64*))dlsym(RTLD_NEXT, "statfs64");
    if (real == NULL) abort();
    int rc = real(path, buf);
    __fsword_t t;
    if (rc == 0 && faked_type(path, &t)) buf->f_type = t;
    return rc;
}
