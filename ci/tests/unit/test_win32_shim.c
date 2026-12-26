/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit test for the small win32 shims: which error the lock, flush and
 * truncate calls report, which access the opens and the hard link ask for,
 * the store path of any length, and who may open the singleton mutex.
 *
 * The production text is sliced by extract_win32_shim.sh and runs against the
 * stand-ins below, which record what they are asked. Windows values are
 * written here as literals so a wrong constant in the header fails.
 *
 * What it does NOT prove: that Windows accepts the access masks and the
 * security descriptor. windows-build.yml runs those.
 *
 * Exit 0 = pass; non-zero on any failure.
 */

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stand-in Windows surface, LLP64 widths. wchar_t is 2 bytes there. */

typedef uint32_t       ULONG;
typedef uint32_t       DWORD;
typedef int32_t        NTSTATUS;
typedef int            BOOL;
typedef unsigned char  BYTE;
typedef unsigned char  BOOLEAN;
typedef void          *HANDLE;
typedef void          *PSID;
typedef void          *PACL;
#define wchar_t        uint16_t
#define __int64        long long
typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;
typedef unsigned int   ngx_autocert_mode_t;
typedef struct { int unused; } ngx_log_t;

typedef struct { DWORD a, b; } NGX_AUTOCERT_FILE_ATTRIBUTE_TAG_INFO;
typedef struct { NTSTATUS Status; size_t Information; }
    NGX_AUTOCERT_IO_STATUS_BLOCK;
typedef struct { int unused; } OVERLAPPED;
typedef struct { PACL dacl; int present, ready, is_protected; }
    SECURITY_DESCRIPTOR;
typedef struct { DWORD nLength; void *lpSecurityDescriptor;
                 BOOL bInheritHandle; } SECURITY_ATTRIBUTES;

#define FALSE  0
#define TRUE   1

#define ngx_inline  inline
#define NGX_OK        0
#define NGX_ERROR    -1
#define NGX_MAX_PATH  260
#define NGX_EAGAIN    10035                  /* WSAEWOULDBLOCK */
#define WIN_EWOULDBLOCK  140                 /* of the CRT */

#define ngx_memzero(p, n)    memset(p, 0, n)
#define ngx_memcpy(d, s, n)  memcpy(d, s, n)

#define NT_SUCCESS(status)  ((status) >= 0)
#define INVALID_HANDLE_VALUE  ((HANDLE) (intptr_t) -1)

#define DELETE                 0x00010000
#define READ_CONTROL           0x00020000
#define WRITE_DAC              0x00040000
#define SYNCHRONIZE            0x00100000
#define GENERIC_READ           0x80000000
#define GENERIC_WRITE          0x40000000
#define FILE_LIST_DIRECTORY    0x0001
#define FILE_TRAVERSE          0x0020
#define FILE_READ_ATTRIBUTES   0x0080
#define FILE_WRITE_ATTRIBUTES  0x0100
#define MUTEX_ALL_ACCESS       0x001F0001
#define NO_INHERITANCE         0
#define _O_RDONLY              0
#define _O_RDWR                2
#define CP_UTF8                65001
#define FILE_NAME_NORMALIZED   0
#define LOCKFILE_FAIL_IMMEDIATELY  1
#define LOCKFILE_EXCLUSIVE_LOCK    2
#define SECURITY_MAX_SID_SIZE  68
#define SECURITY_DESCRIPTOR_REVISION  1
#define SE_DACL_PROTECTED      0x1000
#define WinBuiltinAdministratorsSid  26

#define ERROR_SUCCESS            0
#define ERROR_FILE_NOT_FOUND     2
#define ERROR_PATH_NOT_FOUND     3
#define ERROR_ACCESS_DENIED      5
#define ERROR_INVALID_HANDLE     6
#define ERROR_NOT_ENOUGH_MEMORY  8
#define ERROR_GEN_FAILURE        31
#define ERROR_SHARING_VIOLATION  32
#define ERROR_LOCK_VIOLATION     33
#define ERROR_FILE_EXISTS        80
#define ERROR_CANNOT_MAKE        82
#define ERROR_INVALID_PARAMETER  87
#define ERROR_BUFFER_OVERFLOW    111
#define ERROR_DISK_FULL          112
#define ERROR_PROC_NOT_FOUND     127
#define ERROR_DIR_NOT_EMPTY      145
#define ERROR_BAD_PATHNAME       161
#define ERROR_ALREADY_EXISTS     183
#define ERROR_DIRECTORY          267
#define ERROR_TOO_MANY_LINKS     1142

#define FD       5
#define DIR_FD   7
#define BAD_FD  -1

static DWORD  last_error;
static int    open_fds;
static int    bad_closes;          /* closes of an fd not from ntopen */

static void   SetLastError(DWORD e) { last_error = e; }
static DWORD  GetLastError(void) { return last_error; }

#define ngx_autocert_fd_handle(fd)  ((HANDLE) (intptr_t) (fd))
#define ngx_autocert_close(fd)      _close(fd)

static int
_close(int fd)
{
    if (fd == FD) {
        open_fds--;

    } else {
        bad_closes++;
    }

    return 0;
}


/*
 * Lock, flush, truncate: each fails with sys_error when that is not 0;
 * truncate only if crt_error is set too.
 */

static DWORD          sys_error;
static unsigned long  _doserrno;
static int            crt_error;           /* returned by _chsize_s() */

static BOOL
sys_result(void)
{
    if (sys_error != 0) {
        last_error = sys_error;
        return FALSE;
    }

    return TRUE;
}

static BOOL
LockFileEx(HANDLE h, DWORD flags, DWORD res, DWORD lo, DWORD hi,
    OVERLAPPED *ov)
{
    (void) h; (void) res; (void) lo; (void) hi; (void) ov;
    return flags == 3 && sys_result();
}

static BOOL  FlushFileBuffers(HANDLE h) { (void) h; return sys_result(); }

static int
_chsize_s(int fd, long long len)
{
    (void) fd; (void) len;

    if (crt_error != 0 && sys_error != 0) {
        _doserrno = sys_error;
    }

    return crt_error;
}


/* The opens and the link. */

static DWORD  open_access, link_class;

static ngx_int_t
ngx_autocert_win32_resolve_ntdll(void)
{
    return NGX_OK;
}

static int
ngx_autocert_win32_ntopen(int dfd, const char *name, ULONG access,
    ULONG disposition, ULONG options, int crt_flags)
{
    (void) dfd; (void) name; (void) disposition; (void) options;
    (void) crt_flags;

    open_access = access;
    open_fds++;
    return FD;
}

static int
ngx_autocert_win32_check_reparse(HANDLE h)
{
    (void) h;
    return NGX_OK;
}

static int
MultiByteToWideChar(unsigned cp, DWORD flags, const char *in, int inlen,
    wchar_t *out, int cap)
{
    int  i;

    (void) cp; (void) flags; (void) inlen;

    for (i = 0; i < cap; i++) {
        out[i] = (unsigned char) in[i];
        if (in[i] == '\0') {
            return i + 1;
        }
    }

    return 0;
}

static NTSTATUS
set_information_file(HANDLE h, NGX_AUTOCERT_IO_STATUS_BLOCK *iosb, void *info,
    ULONG len, ULONG cls)
{
    (void) h; (void) iosb; (void) info; (void) len;
    link_class = cls;
    return 0;
}

static NTSTATUS  (*ngx_autocert_pfn_NtSetInformationFile)(HANDLE,
    NGX_AUTOCERT_IO_STATUS_BLOCK *, void *, ULONG, ULONG)
    = set_information_file;


/* The store path. */

#define PATH_MAX_UNITS  1000

static wchar_t  final_path[PATH_MAX_UNITS];
static DWORD    final_len;                 /* 0: the call fails */
static DWORD    grow;                      /* renamed after the first call */
static int      allocs, fail_alloc;

static void *
ngx_alloc(size_t size, ngx_log_t *log)
{
    (void) log;

    if (fail_alloc > 0 && --fail_alloc == 0) {
        return NULL;
    }

    allocs++;
    return malloc(size);
}

/* Changes the last error, as free() may on Windows. */
static void
ngx_free(void *p)
{
    allocs--;
    last_error = 0;
    free(p);
}

static DWORD
GetFinalPathNameByHandleW(HANDLE h, wchar_t *out, DWORD cap, DWORD flags)
{
    DWORD  len = final_len;

    (void) h; (void) flags;

    if (len == 0) {
        last_error = ERROR_ACCESS_DENIED;
        return 0;
    }

    final_len += grow;

    if (cap <= len) {
        return len + 1;
    }

    memcpy(out, final_path, len * sizeof(wchar_t));
    out[len] = 0;
    return len;
}

static int
WideCharToMultiByte(unsigned cp, DWORD flags, const wchar_t *in, int inlen,
    char *out, int cap, const char *def, BOOL *used)
{
    int  i, n = 0;

    (void) cp; (void) flags; (void) def; (void) used;

    /* 1 or 3 bytes each: the test uses ASCII and U+0800 and up. */
    for (i = 0; i < inlen; i++) {
        int  w = in[i] < 0x80 ? 1 : 3;

        if (cap != 0) {
            if (n + w > cap) {
                last_error = 122;            /* INSUFFICIENT_BUFFER */
                return 0;
            }
            if (w == 1) {
                out[n] = (char) in[i];
            } else {
                out[n] = (char) (0xE0 | in[i] >> 12);
                out[n + 1] = (char) (0x80 | (in[i] >> 6 & 0x3F));
                out[n + 2] = (char) (0x80 | (in[i] & 0x3F));
            }
        }
        n += w;
    }

    return n;
}


/* The mutex. */

static int       dacl_mem, dacls;
static DWORD     dacl_error, dacl_mask, dacl_inherit, mutex_error;
static int       dacl_for_admins, mutex_calls, mutex_closed, mutex_open;

static BOOL
CreateWellKnownSid(int type, PSID domain, PSID sid, DWORD *len)
{
    if (type != WinBuiltinAdministratorsSid || domain != NULL
        || *len != SECURITY_MAX_SID_SIZE)
    {
        last_error = ERROR_INVALID_PARAMETER;
        return FALSE;
    }

    strcpy(sid, "S-1-5-32-544");
    return TRUE;
}

/* The real one adds the token user; test_win32_owner_sid.c covers it. */
static DWORD
ngx_autocert_win32_build_owner_dacl(PSID owner, DWORD mask, DWORD inherit,
    PACL *out)
{
    *out = NULL;
    if (dacl_error != 0) {
        return dacl_error;
    }

    dacl_for_admins = strcmp(owner, "S-1-5-32-544") == 0;
    dacl_mask = mask;
    dacl_inherit = inherit;
    dacls++;
    *out = &dacl_mem;
    return ERROR_SUCCESS;
}

static void
LocalFree(void *p)
{
    if (p != NULL) {
        dacls--;
    }
    last_error = 0;
}

static BOOL
InitializeSecurityDescriptor(SECURITY_DESCRIPTOR *sd, DWORD rev)
{
    memset(sd, 0, sizeof(*sd));
    sd->ready = (rev == 1);
    return TRUE;
}

static BOOL
SetSecurityDescriptorDacl(SECURITY_DESCRIPTOR *sd, BOOL present, PACL dacl,
    BOOL defaulted)
{
    sd->present = present && !defaulted;
    sd->dacl = dacl;
    return TRUE;
}

static BOOL
SetSecurityDescriptorControl(SECURITY_DESCRIPTOR *sd, DWORD mask, DWORD bits)
{
    sd->is_protected = (mask & bits & 0x1000) != 0;
    return TRUE;
}

static const wchar_t  *mutex_name;

static HANDLE
CreateMutexW(SECURITY_ATTRIBUTES *sa, BOOL owner, const wchar_t *name)
{
    SECURITY_DESCRIPTOR  *sd;

    mutex_name = name;

    mutex_calls++;
    if (sa != NULL && !owner && !sa->bInheritHandle
        && sa->nLength == sizeof(SECURITY_ATTRIBUTES))
    {
        sd = sa->lpSecurityDescriptor;
        mutex_closed = sd != NULL && sd->ready && sd->present
                       && sd->dacl == &dacl_mem && dacls == 1
                       && sd->is_protected;
    }

    if (mutex_error != 0) {
        last_error = mutex_error;
        return NULL;
    }

    mutex_open++;
    return &mutex_open;
}

static DWORD
WaitForSingleObject(HANDLE h, DWORD ms)
{
    return h == &mutex_open && ms == 0 ? 0x102 : 0xFFFFFFFF;
}


/* ngx_autocert_openat_mode() leaves its mode to ngx_autocert_fchmod(). */
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "generated_win32_shim.inc"


static int  failures;

static void
check(int cond, const char *what)
{
    printf("%s %s\n", cond ? "ok:  " : "FAIL:", what);
    if (!cond) {
        failures++;
    }
}

static void
reset(DWORD sys)
{
    sys_error = sys;
    crt_error = 0;
    last_error = 0;
    errno = 0;
}

/* The test in ngx_autocert_driver_trylock(), with the win32 values. */
static int
driver_sees_contention(void)
{
    return last_error == 10035 || last_error == WIN_EWOULDBLOCK;
}

static void
test_errors(void)
{
    reset(ERROR_LOCK_VIOLATION);
    check(ngx_autocert_flock_ex_nb(FD) == -1 && driver_sees_contention()
          && errno == EAGAIN, "flock: a lock violation is contention");

    reset(ERROR_SHARING_VIOLATION);
    check(ngx_autocert_flock_ex_nb(FD) == -1 && driver_sees_contention()
          && errno == EAGAIN, "flock: a sharing violation is contention");

    reset(ERROR_ACCESS_DENIED);
    check(ngx_autocert_flock_ex_nb(FD) == -1 && !driver_sees_contention()
          && last_error == 5 && errno == EACCES,
          "flock: access denied is an error with its own code");

    reset(0);
    check(ngx_autocert_flock_ex_nb(FD) == 0, "flock: success");
    check(ngx_autocert_flock_ex_nb(BAD_FD) == -1 && last_error == 6
          && errno == EBADF, "flock: bad fd");

    reset(ERROR_DISK_FULL);
    check(ngx_autocert_fsync(FD) == -1 && last_error == 112 && errno == EIO,
          "fsync: disk full keeps the system code");
    reset(0);
    check(ngx_autocert_fsync(FD) == 0, "fsync: success");

    reset(ERROR_DISK_FULL);
    crt_error = ENOSPC;
    check(ngx_autocert_ftruncate(FD, 0) == -1 && last_error == 112
          && errno == ENOSPC, "ftruncate: the system code is reported");
    reset(0);
    _doserrno = ERROR_ACCESS_DENIED;
    crt_error = EBADF;
    check(ngx_autocert_ftruncate(FD, 0) == -1 && last_error == 6
          && errno == EBADF, "ftruncate: bad fd, no old system code");
    crt_error = EINVAL;
    check(ngx_autocert_ftruncate(FD, 0) == -1 && last_error == 31
          && errno == EINVAL, "ftruncate: a CRT failure is never code 0");
    reset(0);
    check(ngx_autocert_ftruncate(FD, 0) == 0, "ftruncate: success");
}

#define READ_BITS   GENERIC_READ
#define WRITE_BITS  GENERIC_WRITE
#define BASE_BITS   (FILE_READ_ATTRIBUTES | SYNCHRONIZE | READ_CONTROL)

static void
test_access(void)
{
    static const struct {
        int          flags;
        DWORD        want;
        const char  *name;
    } t[] = {
        { O_RDONLY, READ_BITS, "read-only" },
        { O_WRONLY, WRITE_BITS, "write-only" },
        { O_RDWR, READ_BITS | WRITE_BITS, "read-write" },
    };

    int     fd;
    char    what[80];
    size_t  i;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        open_access = 0;
        fd = ngx_autocert_openat(DIR_FD, "f", t[i].flags | O_NOFOLLOW);
        snprintf(what, sizeof(what), "openat: %s access", t[i].name);
        check(fd == FD && open_access == (BASE_BITS | t[i].want), what);
        (void) _close(fd);

        open_access = 0;
        fd = ngx_autocert_openat_mode(DIR_FD, "f",
                                      t[i].flags | O_CREAT | O_NOFOLLOW, 0600);
        snprintf(what, sizeof(what), "openat_mode: %s access", t[i].name);
        check(fd == FD && open_access == (BASE_BITS | t[i].want
                              | (t[i].flags != O_RDONLY ? WRITE_DAC : 0)),
              what);
        (void) _close(fd);
    }

    (void) _close(ngx_autocert_openat(DIR_FD, "d", O_RDONLY | O_DIRECTORY));
    check(open_access == (BASE_BITS | FILE_LIST_DIRECTORY | FILE_TRAVERSE),
          "openat: directory access");

    check(ngx_autocert_linkat(DIR_FD, "a", DIR_FD, "b", 0) == 0
          && link_class == 11, "linkat: link class");
    check(open_access == 0x00100100,
          "linkat: only write-attributes access, no DELETE");
    check(open_fds == 0 && bad_closes == 0, "no fd left open");
}

static int
canon_is(DWORD units, wchar_t unit, size_t bytes)
{
    char    *s;
    DWORD    i;
    int      ok;

    for (i = 0; i < units; i++) {
        final_path[i] = unit;
    }
    final_len = units;

    s = ngx_autocert_win32_canon_store_path(DIR_FD, NULL);
    if (s == NULL) {
        return 0;
    }

    ok = strlen(s) == bytes && allocs == 1
         && (unsigned char) s[0] == (unit < 0x80 ? unit : 0xE0 | unit >> 12)
         && s[bytes - 1] == (char) (unit < 0x80 ? unit : 0x80 | (unit & 0x3F));
    ngx_free(s);
    return ok && allocs == 0;
}

static void
test_canon(void)
{
    int  i;

    check(canon_is(20, 'a', 20), "store path: short");
    check(canon_is(259, 'a', 259), "store path: 259 characters");
    check(canon_is(260, 'a', 260), "store path: 260 characters");
    check(canon_is(300, 'a', 300), "store path: 300 characters");
    check(canon_is(200, 0x4E2D, 600), "store path: 200 characters, 600 bytes");

    grow = 10;
    final_len = 300;
    check(ngx_autocert_win32_canon_store_path(DIR_FD, NULL) == NULL
          && last_error == ERROR_BUFFER_OVERFLOW && errno == ENAMETOOLONG
          && allocs == 0, "store path: longer at the second call");
    grow = 0;

    final_len = 0;
    check(ngx_autocert_win32_canon_store_path(DIR_FD, NULL) == NULL
          && last_error == 5 && errno == EACCES && allocs == 0,
          "store path: system error is reported");

    for (i = 1; i <= 2; i++) {
        final_len = 300;
        fail_alloc = i;
        last_error = 0;
        errno = 0;
        check(ngx_autocert_win32_canon_store_path(DIR_FD, NULL) == NULL
              && last_error == 8 && errno == ENOMEM && allocs == 0,
              "store path: out of memory");
    }

    check(ngx_autocert_win32_canon_store_path(BAD_FD, NULL) == NULL
          && errno == EBADF, "store path: bad fd");
}

static void
test_mutex(void)
{
    static const wchar_t  name[] = { 'm', 0 };

    DWORD  rc = 0;

    check(ngx_autocert_win32_mutex_open_and_wait(name, &rc) == &mutex_open
          && rc == 0x102, "mutex: opened, wait result passed on");
    check(mutex_closed, "mutex: explicit protected DACL");
    check(mutex_name == name, "mutex: created under the given name");
    check(dacl_for_admins && dacl_mask == 0x001F0001 && dacl_inherit == 0,
          "mutex: full access for Administrators and the token user");

    mutex_error = ERROR_ACCESS_DENIED;
    check(ngx_autocert_win32_mutex_open_and_wait(name, &rc) == NULL
          && last_error == 5 && errno == EACCES && !driver_sees_contention(),
          "mutex: access denied is an error, not contention");
    mutex_error = 0;

    mutex_calls = 0;
    dacl_error = ERROR_NOT_ENOUGH_MEMORY;
    check(ngx_autocert_win32_mutex_open_and_wait(name, &rc) == NULL
          && last_error == 8 && mutex_calls == 0,
          "mutex: not created without its DACL");
    dacl_error = 0;

    check(dacls == 0, "mutex: DACL freed on every path");
}

int
main(void)
{
    _Static_assert(sizeof(HANDLE) == 8, "LLP64 layout expected");

    test_errors();
    test_access();
    test_canon();
    test_mutex();

    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }

    printf("all win32 shim checks passed\n");
    return 0;
}
