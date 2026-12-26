/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit test for the win32 ngx_autocert_renameat2(): replacing a live file
 * while a reader has it open, the fallback when Windows or the filesystem
 * refuses FileRenameInformationEx, and unchanged no-replace renames.
 *
 * The production text is sliced by extract_win32_rename.sh and runs against
 * the model of NtSetInformationFile below. The model follows Microsoft's
 * documentation for FILE_RENAME_INFORMATION: without POSIX semantics an open
 * target cannot be replaced; with them it can, provided every open handle
 * allows FILE_SHARE_DELETE. Class numbers, flags, statuses and wire offsets
 * are written here as literals so a wrong constant in the header fails.
 *
 * What it does NOT prove: that a real Windows kernel behaves like the model.
 *
 * Exit 0 = pass; non-zero on any failure.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Stand-in Windows surface, LLP64 widths. wchar_t is 2 bytes there. */

typedef uint32_t       ULONG;
typedef uint32_t       DWORD;
typedef int32_t        NTSTATUS;
typedef unsigned char  BOOLEAN;
typedef void          *HANDLE;
#define wchar_t        uint16_t
typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;

typedef struct { DWORD a, b; } NGX_AUTOCERT_FILE_ATTRIBUTE_TAG_INFO;
typedef struct { NTSTATUS Status; size_t Information; }
    NGX_AUTOCERT_IO_STATUS_BLOCK;

#define FALSE  0
#define TRUE   1

#define ngx_inline  inline
#define NGX_OK        0
#define NGX_ERROR    -1
#define NGX_DECLINED -5
#define NGX_MAX_PATH  260

#define ngx_memzero(p, n)    memset(p, 0, n)
#define ngx_memcpy(d, s, n)  memcpy(d, s, n)

#define NT_SUCCESS(status)  ((status) >= 0)

#define DELETE                0x00010000
#define SYNCHRONIZE           0x00100000
#define FILE_READ_ATTRIBUTES  0x0080
#define _O_RDONLY             0
#define CP_UTF8               65001

#define ERROR_FILE_NOT_FOUND     2
#define ERROR_PATH_NOT_FOUND     3
#define ERROR_ACCESS_DENIED      5
#define ERROR_GEN_FAILURE        31
#define ERROR_SHARING_VIOLATION  32
#define ERROR_LOCK_VIOLATION     33
#define ERROR_FILE_EXISTS        80
#define ERROR_CANNOT_MAKE        82
#define ERROR_BUFFER_OVERFLOW    111
#define ERROR_PROC_NOT_FOUND     127
#define ERROR_DIR_NOT_EMPTY      145
#define ERROR_BAD_PATHNAME       161
#define ERROR_ALREADY_EXISTS     183
#define ERROR_DIRECTORY          267
#define ERROR_TOO_MANY_LINKS     1142

#define SRC_FD  5
#define DIR_FD  7

static DWORD  last_error;
static int    open_fds;

static void  SetLastError(DWORD e) { last_error = e; }

static ngx_int_t
ngx_autocert_win32_resolve_ntdll(void)
{
    return NGX_OK;
}

static int
ngx_autocert_win32_ntopen(int dfd, const char *name, ULONG access,
    ULONG disposition, ULONG options, int crt_flags)
{
    (void) dfd; (void) name; (void) access; (void) disposition;
    (void) options; (void) crt_flags;

    open_fds++;
    return SRC_FD;
}

static int  _close(int fd) { (void) fd; open_fds--; return 0; }

#define ngx_autocert_fd_handle(fd)  ((HANDLE) (intptr_t) (fd))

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


/* The model: one staged file, and a live name that may exist and be open. */

enum { READER_NONE, READER_SHARES_DELETE, READER_NO_SHARE_DELETE };

static const char  *live;          /* contents behind the live name */
static int          staged;        /* the staging name still exists */
static int          reader;
static NTSTATUS     ex_status;     /* < 0: the Ex class answers only this */
static int          calls_ex, calls_plain, bad_request;

static NTSTATUS
set_information_file(HANDLE h, NGX_AUTOCERT_IO_STATUS_BLOCK *iosb, void *info,
    ULONG len, ULONG cls)
{
    static const unsigned char  name[] = "l\0i\0v\0e\0.\0p\0e\0m";
    const unsigned char        *p = info;
    uint64_t                    root;
    uint32_t                    flags, name_len;
    int                         replace, posix;

    (void) iosb;

    memcpy(&flags, p, 4);
    memcpy(&root, p + 8, 8);
    memcpy(&name_len, p + 16, 4);

    if (h != (HANDLE) (intptr_t) SRC_FD || root != DIR_FD
        || name_len != sizeof(name) || len != 20 + sizeof(name)
        || memcmp(p + 20, name, sizeof(name)) != 0)
    {
        bad_request++;
    }

    if (cls == 65) {
        calls_ex++;
        if (ex_status < 0) {
            return ex_status;
        }
        if (flags & ~3u) {
            bad_request++;
        }
        replace = flags & 1;
        posix = flags & 2;

    } else if (cls == 10) {
        calls_plain++;
        if (p[0] > 1) {
            bad_request++;                 /* a BOOLEAN, not a flag word */
        }
        replace = p[0];
        posix = 0;

    } else {
        bad_request++;
        return (NTSTATUS) 0xC0000003;
    }

    if (live != NULL) {
        if (!replace) {
            return (NTSTATUS) 0xC0000035;  /* OBJECT_NAME_COLLISION */
        }
        if (reader != READER_NONE && !posix) {
            return (NTSTATUS) 0xC0000022;  /* ACCESS_DENIED */
        }
        if (reader == READER_NO_SHARE_DELETE) {
            return (NTSTATUS) 0xC0000043;  /* SHARING_VIOLATION */
        }
    }

    live = "new";
    staged = 0;
    return 0;
}

static NTSTATUS  (*ngx_autocert_pfn_NtSetInformationFile)(HANDLE,
    NGX_AUTOCERT_IO_STATUS_BLOCK *, void *, ULONG, ULONG)
    = set_information_file;


/* The production code under test. glibc's stdio.h has its own RENAME_*. */

#undef RENAME_NOREPLACE
#undef RENAME_EXCHANGE
#include "generated_win32_rename.inc"


static int  failures;

static void
check(int cond, const char *name, const char *what)
{
    if (!cond) {
        printf("FAIL: %s: %s\n", name, what);
        failures++;
    }
}

/* want_err == 0 means the rename must succeed. */
static void
run(const char *name, const char *old, int open_reader, NTSTATUS ex,
    unsigned flags, DWORD want_err, int want_errno, int want_ex,
    int want_plain)
{
    int        before = failures;
    ngx_int_t  rc;

    live = old;
    reader = open_reader;
    ex_status = ex;
    staged = 1;
    calls_ex = calls_plain = bad_request = 0;
    last_error = 0;
    errno = 0;

    rc = ngx_autocert_renameat2(DIR_FD, "staging.pem", DIR_FD, "live.pem",
                                flags);

    if (want_err == 0) {
        check(rc == NGX_OK, name, "rename did not succeed");
        check(live != NULL && strcmp(live, "new") == 0, name,
              "live name does not hold the new file");
        check(!staged, name, "staging name left behind");

    } else {
        check(rc == NGX_ERROR, name, "failure not reported");
        check(last_error == want_err, name, "wrong LastError");
        check(errno == want_errno, name, "wrong errno");
        check(live == old, name, "live file changed on failure");
        check(staged, name, "staged file lost on failure");
    }

    check(calls_ex == want_ex, name, "wrong number of Ex calls");
    check(calls_plain == want_plain, name, "wrong number of plain calls");
    check(bad_request == 0, name, "malformed request buffer");
    check(open_fds == 0, name, "source handle leaked");

    if (failures == before) {
        printf("ok:   %s\n", name);
    }
}

int
main(void)
{
    size_t    i;
    char      name[80];

    static const uint32_t  rejected[] = {
        0xC0000002,    /* NOT_IMPLEMENTED */
        0xC0000003,    /* INVALID_INFO_CLASS */
        0xC000000D,    /* INVALID_PARAMETER */
        0xC0000010,    /* INVALID_DEVICE_REQUEST */
        0xC00000BB     /* NOT_SUPPORTED */
    };

    _Static_assert(sizeof(HANDLE) == 8, "LLP64 layout expected");

    run("replace, no reader", "old", READER_NONE, 0, 0, 0, 0, 1, 0);
    run("replace, reader open", "old", READER_SHARES_DELETE, 0, 0,
        0, 0, 1, 0);
    run("replace flag, target absent", NULL, READER_NONE, 0, 0, 0, 0, 1, 0);

    /* No retry and no second class: one attempt, old file kept. */
    run("replace, reader without FILE_SHARE_DELETE", "old",
        READER_NO_SHARE_DELETE, 0, 0, ERROR_SHARING_VIOLATION, EAGAIN, 1, 0);
    run("other Ex failure is final", "old", READER_NONE,
        (NTSTATUS) 0xC0000022, 0, ERROR_ACCESS_DENIED, EACCES, 1, 0);

    for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
        snprintf(name, sizeof(name), "Ex refused 0x%08X, fallback",
                 (unsigned) rejected[i]);
        run(name, "old", READER_NONE, (NTSTATUS) rejected[i], 0, 0, 0, 1, 1);
    }

    run("Ex refused, reader open keeps the old file", "old",
        READER_SHARES_DELETE, (NTSTATUS) 0xC0000003, 0,
        ERROR_ACCESS_DENIED, EACCES, 1, 1);

    /* No-replace never uses the Ex class. */
    run("no-replace, target absent", NULL, READER_NONE, 0, RENAME_NOREPLACE,
        0, 0, 0, 1);
    run("no-replace, target present", "old", READER_NONE, 0, RENAME_NOREPLACE,
        ERROR_ALREADY_EXISTS, EEXIST, 0, 1);

    /* NGX_ENOENT is 2 and NGX_ENOTDIR is 3 on win32. */
    check(ngx_autocert_win32_errno_from_ntstatus((NTSTATUS) 0xC0000103) == 3
          && ngx_autocert_win32_errno(3) == ENOTDIR,
          "status", "a file used as a directory is not ENOTDIR");
    check(ngx_autocert_win32_errno_from_ntstatus((NTSTATUS) 0xC000003A) == 2
          && ngx_autocert_win32_errno(2) == ENOENT,
          "status", "a missing parent is not ENOENT");

    calls_ex = calls_plain = 0;
    check(ngx_autocert_renameat2(DIR_FD, "a", DIR_FD, "b", RENAME_EXCHANGE)
          == NGX_DECLINED && calls_ex + calls_plain == 0,
          "exchange", "not declined");

    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }

    printf("all win32 rename-replace checks passed\n");
    return 0;
}
