/* Test-only LD_PRELOAD shim for QNX (never linked into a product binary), the QNX counterpart of statfs_shim.c. It
 * lets owner_channel_and_store drive the real shared-file-system guard in src/trustmem.cpp (refuse_shared_fs, which
 * on QNX calls statvfs and reads f_basetype) with every refused file-system name, on the QEMU guest: for a path at
 * or under $TRUSTMEM_TEST_STATVFS_PATH it calls the real statvfs and then reports f_basetype =
 * $TRUSTMEM_TEST_STATVFS_TYPE. Every other path, and every other call, is untouched. A name that does not fit
 * f_basetype aborts, so a broken fixture cannot pass silently (rule 10). Built by qnx/build-trustmem.sh. */
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>

static int faked_name(const char* path, char* basetype, size_t cap) {
    const char* prefix = getenv("TRUSTMEM_TEST_STATVFS_PATH");
    const char* name = getenv("TRUSTMEM_TEST_STATVFS_TYPE");
    if (prefix == NULL || name == NULL || prefix[0] == '\0' || path == NULL) return 0;
    size_t n = strlen(prefix);
    if (strncmp(path, prefix, n) != 0 || (path[n] != '\0' && path[n] != '/')) return 0;
    size_t len = strlen(name);
    if (len == 0 || len >= cap) abort();
    memset(basetype, 0, cap);
    memcpy(basetype, name, len);
    return 1;
}

int statvfs(const char* path, struct statvfs* buf) {
    static int (*real)(const char*, struct statvfs*) = NULL;
    if (real == NULL) real = (int (*)(const char*, struct statvfs*))dlsym(RTLD_NEXT, "statvfs");
    if (real == NULL) abort();
    int rc = real(path, buf);
    if (rc == 0) faked_name(path, buf->f_basetype, sizeof(buf->f_basetype));
    return rc;
}
