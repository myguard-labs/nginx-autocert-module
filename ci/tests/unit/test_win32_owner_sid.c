/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit test for the win32 owner check of the store, the keys and the
 * snapshots (ngx_autocert_shared.h): which owner SIDs are accepted, and that
 * an owner or token that cannot be read is refused.
 *
 * ngx_autocert_win32_owner_trusted() is included as shipped. The functions
 * around it are sliced by extract_win32_owner.sh and run against the stand-in
 * Win32 calls below; files are real ones in a temp directory.
 *
 * What it does NOT prove: that Windows answers these calls as modelled here.
 *
 * Exit 0 = pass; non-zero on any failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <stdio.h>
#include <stdlib.h>

#include "../../../src/ngx_autocert_shared.h"


/* Stand-in Windows surface. */

typedef unsigned char  BYTE;
typedef uint32_t       DWORD;
typedef int            BOOL;
typedef void          *HANDLE;
typedef void          *PSID;
typedef void          *PSECURITY_DESCRIPTOR;

typedef struct { struct { PSID Sid; DWORD Attributes; } User; }  TOKEN_USER;
typedef struct { PSID Owner; }                                   TOKEN_OWNER;

enum { TokenUser = 1, TokenOwner = 4 };

#define FALSE  0
#define TRUE   1

#define INVALID_HANDLE_VALUE        ((HANDLE) (intptr_t) -1)
#define SE_KERNEL_OBJECT            6
#define OWNER_SECURITY_INFORMATION  1
#define TOKEN_QUERY                 8
#define SECURITY_MAX_SID_SIZE       68

#define ERROR_SUCCESS          0
#define ERROR_ACCESS_DENIED    5
#define ERROR_INVALID_HANDLE   6
#define ERROR_NO_TOKEN         1008
#define ERROR_INVALID_OWNER    1307
#define ERROR_INVALID_SID      1337

#define THREAD_TOKEN   ((HANDLE) (intptr_t) 0x1001)
#define PROCESS_TOKEN  ((HANDLE) (intptr_t) 0x1002)

/* SIDs as Windows stores them, written out so that a wrong constant in the
 * header fails here. */
static const BYTE  sid_user[] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0,
    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0 };
static const BYTE  sid_foreign[] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0,
    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xEA, 3, 0, 0 };
static const BYTE  sid_group[] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0,
    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x01, 2, 0, 0 };
static const BYTE  sid_impersonated[] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0,
    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xEB, 3, 0, 0 };
/* the user's SID, one sub-authority shorter */
static const BYTE  sid_domain[] = { 1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0,
    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0 };
/* S-1-5-32-544, S-1-5-18, S-1-5-32-545, S-1-5-19, S-1-1-0 */
static const BYTE  sid_admins[] = { 1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0,
    0x20, 2, 0, 0 };
static const BYTE  sid_system[] = { 1, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0 };
static const BYTE  sid_users[] = { 1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0,
    0x21, 2, 0, 0 };
static const BYTE  sid_local_service[] = { 1, 1, 0, 0, 0, 0, 0, 5,
    0x13, 0, 0, 0 };
static const BYTE  sid_everyone[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
static const BYTE  sid_malformed[] = { 9, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };

/* What the stand-ins answer; reset() gives the plain case. */
static struct {
    const BYTE  *owner;
    DWORD        owner_err;
    DWORD        thread_err;          /* 0: the thread impersonates */
    DWORD        process_err;
    BOOL         null_token;
    const BYTE  *user;
    const BYTE  *default_owner;
    int          info_fails;          /* TokenUser or TokenOwner */
    BOOL         silent;              /* failures leave GetLastError() 0 */
} w;

static DWORD  last_error;
static int    owner_reads, process_opens, open_sds, open_tokens, bad_call;
static int    logs;
static char   sd_object;

static DWORD  GetLastError(void) { return last_error; }
static HANDLE GetCurrentThread(void) { return (HANDLE) (intptr_t) -2; }
static HANDLE GetCurrentProcess(void) { return INVALID_HANDLE_VALUE; }
static BOOL   IsValidSid(PSID sid) { return *(BYTE *) sid == 1; }
static DWORD  GetLengthSid(PSID sid) { return 8 + 4 * ((BYTE *) sid)[1]; }

static BOOL
fails(DWORD err)
{
    last_error = w.silent ? 0 : err;
    return FALSE;
}

static DWORD
GetSecurityInfo(HANDLE h, int type, DWORD what, PSID *owner, PSID *group,
    void **dacl, void **sacl, PSECURITY_DESCRIPTOR *sd)
{
    owner_reads++;

    if (type != SE_KERNEL_OBJECT || what != OWNER_SECURITY_INFORMATION
        || group != NULL || dacl != NULL || sacl != NULL)
    {
        bad_call++;
    }

    /* Windows takes -1 as this process, whose owner is us. */
    if (h == INVALID_HANDLE_VALUE) {
        *owner = (PSID) sid_user;

    } else if (w.owner_err) {
        return w.owner_err;

    } else {
        *owner = (PSID) w.owner;
    }

    *sd = &sd_object;
    open_sds++;

    return ERROR_SUCCESS;
}

static void
LocalFree(void *p)
{
    if (p != &sd_object) {
        bad_call++;
    }
    open_sds--;
}

static BOOL
OpenThreadToken(HANDLE thread, DWORD access, BOOL as_self, HANDLE *token)
{
    if (thread != GetCurrentThread() || access != TOKEN_QUERY || !as_self) {
        bad_call++;
    }
    if (w.thread_err) {
        return fails(w.thread_err);
    }
    *token = THREAD_TOKEN;
    open_tokens++;
    return TRUE;
}

static BOOL
OpenProcessToken(HANDLE process, DWORD access, HANDLE *token)
{
    process_opens++;

    if (process != GetCurrentProcess() || access != TOKEN_QUERY) {
        bad_call++;
    }
    if (w.process_err) {
        return fails(w.process_err);
    }
    if (w.null_token) {
        *token = NULL;
        return TRUE;
    }
    *token = PROCESS_TOKEN;
    open_tokens++;
    return TRUE;
}

static BOOL
GetTokenInformation(HANDLE token, int cls, void *buf, DWORD size, DWORD *len)
{
    const BYTE  *sid;
    size_t       head;

    if (cls == w.info_fails) {
        return fails(ERROR_ACCESS_DENIED);
    }

    sid = cls == TokenUser ? w.user : w.default_owner;
    if (token == THREAD_TOKEN) {
        sid = sid_impersonated;
    } else if (token != PROCESS_TOKEN) {
        bad_call++;
    }

    head = cls == TokenUser ? sizeof(TOKEN_USER) : sizeof(TOKEN_OWNER);
    if (size < head + SECURITY_MAX_SID_SIZE) {
        bad_call++;
        return FALSE;
    }

    *len = (DWORD) head;
    if (sid != NULL) {
        memcpy((BYTE *) buf + head, sid, GetLengthSid((PSID) sid));
        sid = (BYTE *) buf + head;
    }
    if (cls == TokenUser) {
        ((TOKEN_USER *) buf)->User.Sid = (PSID) sid;
    } else {
        ((TOKEN_OWNER *) buf)->Owner = (PSID) sid;
    }

    return TRUE;
}

static void
CloseHandle(HANDLE h)
{
    if (h != THREAD_TOKEN && h != PROCESS_TOKEN) {
        bad_call++;
    }
    open_tokens--;
}

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) fmt;

    /* A refusal for an unreadable owner must name a cause. */
    if (err == 0) {
        bad_call++;
    }
    logs++;
}

/* As _get_osfhandle(): a bad fd gives INVALID_HANDLE_VALUE. */
#define ngx_autocert_fd_handle(fd)  ((HANDLE) (intptr_t) (fd))

/* shared.h defined the POSIX macros; the win32 functions take their place. */
#undef ngx_autocert_owner_check
#undef ngx_autocert_owner_check_at

#include "generated_win32_owner.inc"


static int        failures;
static ngx_log_t  test_log = { .log_level = NGX_LOG_DEBUG };

#define CHECK(cond, ...)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            failures++;                                                       \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);              \
            fprintf(stderr, __VA_ARGS__);                                     \
            fputc('\n', stderr);                                              \
        }                                                                     \
    } while (0)


static void
reset(const BYTE *owner)
{
    memset(&w, 0, sizeof(w));
    w.owner = owner;
    w.thread_err = ERROR_NO_TOKEN;
    w.user = sid_user;
    w.default_owner = sid_group;
    last_error = 0;
    owner_reads = 0;
    process_opens = 0;
    logs = 0;
}


/* Run the check; every path must also release what it took. */
static void
expect(const char *what, HANDLE h, ngx_int_t want, int want_logs)
{
    ngx_int_t  rc;

    rc = ngx_autocert_win32_check_owner(h, &test_log);

    CHECK(rc == want, "%s: got %ld, want %ld", what, (long) rc, (long) want);
    CHECK(logs == want_logs, "%s: %d log lines, want %d", what, logs,
          want_logs);
    CHECK(open_sds == 0 && open_tokens == 0, "%s: leaked %d descriptors, "
          "%d tokens", what, open_sds, open_tokens);
    CHECK(bad_call == 0, "%s: wrong use of a Win32 call", what);

    open_sds = 0;
    open_tokens = 0;
    bad_call = 0;
}


#define FILE_HANDLE  ((HANDLE) (intptr_t) 5)

static void
test_owners(void)
{
    ngx_uint_t  i;

    static const struct {
        const char  *what;
        const BYTE  *owner;
        ngx_int_t    want;
    } cases[] = {
        { "token user",         sid_user,          NGX_OK },
        { "default owner",      sid_group,         NGX_OK },
        { "Administrators",     sid_admins,        NGX_OK },
        { "LocalSystem",        sid_system,        NGX_OK },
        { "other user",         sid_foreign,       NGX_DECLINED },
        { "prefix of the user", sid_domain,        NGX_DECLINED },
        { "Users",              sid_users,         NGX_DECLINED },
        { "LocalService",       sid_local_service, NGX_DECLINED },
        { "Everyone",           sid_everyone,      NGX_DECLINED },
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset(cases[i].owner);
        expect(cases[i].what, FILE_HANDLE, cases[i].want, 0);
    }

    /* The user's SID is a prefix of the owner, not the owner. */
    reset(sid_user);
    w.user = sid_domain;
    expect("longer than the user", FILE_HANDLE, NGX_DECLINED, 0);
}


/* Whatever cannot be read is refused, for an owner that would pass too. */
static void
test_unreadable(void)
{
    reset(sid_user);
    w.owner_err = ERROR_ACCESS_DENIED;
    expect("owner not readable", FILE_HANDLE, NGX_ERROR, 1);

    reset(NULL);
    expect("no owner", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_malformed);
    expect("malformed owner", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_user);
    expect("INVALID_HANDLE_VALUE", INVALID_HANDLE_VALUE, NGX_ERROR, 1);
    CHECK(owner_reads == 0, "INVALID_HANDLE_VALUE reached GetSecurityInfo");

    reset(sid_user);
    expect("NULL handle", NULL, NGX_ERROR, 1);
    CHECK(owner_reads == 0, "a NULL handle reached GetSecurityInfo");

    reset(sid_admins);
    w.process_err = ERROR_ACCESS_DENIED;
    expect("process token not readable", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_admins);
    w.null_token = TRUE;
    expect("NULL process token", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_admins);
    w.info_fails = TokenUser;
    expect("token user not readable", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_admins);
    w.info_fails = TokenOwner;
    expect("default owner not readable", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_admins);
    w.info_fails = TokenOwner;
    w.silent = TRUE;
    expect("failure without an error code", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_admins);
    w.user = NULL;
    expect("token without a user", FILE_HANDLE, NGX_ERROR, 1);

    reset(sid_admins);
    w.default_owner = sid_malformed;
    expect("malformed default owner", FILE_HANDLE, NGX_ERROR, 1);
}


static void
test_token_choice(void)
{
    reset(sid_impersonated);
    w.thread_err = 0;
    expect("impersonated user", FILE_HANDLE, NGX_OK, 0);
    CHECK(process_opens == 0, "process token used while impersonating");

    reset(sid_user);
    w.thread_err = 0;
    expect("process user while impersonating", FILE_HANDLE, NGX_DECLINED, 0);

    reset(sid_user);
    expect("no thread token", FILE_HANDLE, NGX_OK, 0);
    CHECK(process_opens == 1, "no fallback to the process token");

    /* An impersonating thread whose token is closed to us: do not guess. */
    reset(sid_user);
    w.thread_err = ERROR_ACCESS_DENIED;
    expect("thread token not readable", FILE_HANDLE, NGX_ERROR, 1);
    CHECK(process_opens == 0, "fell back after ACCESS_DENIED");
}


/* An empty SID never matches, not even another empty one, and a match covers
 * the whole SID. */
static void
test_raw_sids(void)
{
    ngx_str_t  empty = ngx_null_string;
    ngx_str_t  user = { sizeof(sid_user), (u_char *) sid_user };
    ngx_str_t  admins = { sizeof(sid_admins), (u_char *) sid_admins };
    ngx_str_t  head = { sizeof(sid_user) - 4, (u_char *) sid_user };

    CHECK(ngx_autocert_win32_owner_trusted(&user, &user, &user), "own SID");
    CHECK(!ngx_autocert_win32_owner_trusted(&empty, &empty, &empty),
          "all empty accepted");
    CHECK(!ngx_autocert_win32_owner_trusted(&empty, &user, &user),
          "empty owner accepted");
    CHECK(!ngx_autocert_win32_owner_trusted(&admins, &empty, &user),
          "empty token user accepted");
    CHECK(!ngx_autocert_win32_owner_trusted(&admins, &user, &empty),
          "empty default owner accepted");

    CHECK(!ngx_autocert_win32_owner_trusted(&user, &head, &head),
          "owner with our SID as its first bytes accepted");
    CHECK(!ngx_autocert_win32_owner_trusted(&head, &user, &user),
          "first bytes of our SID accepted");
}


/* The two entry points, on real files. */
static void
test_entry_points(void)
{
    int                  dfd, fd, probe;
    char                 dir[] = "/tmp/ac-win32-owner-XXXXXX";
    ngx_autocert_stat_t  st, other;

    if (mkdtemp(dir) == NULL
        || (dfd = open(dir, O_RDONLY | O_DIRECTORY)) == -1
        || (fd = openat(dfd, "key", O_CREAT | O_RDWR, 0600)) == -1
        || fstat(fd, &st) == -1
        || close(openat(dfd, "other", O_CREAT | O_RDWR, 0600)) == -1
        || fstatat(dfd, "other", &other, 0) == -1
        || symlinkat("key", dfd, "link") == -1)
    {
        perror("test files");
        exit(2);
    }

    reset(sid_user);
    CHECK(ngx_autocert_owner_check(fd, &st, &test_log) == NGX_OK,
          "own file refused");
    CHECK(ngx_autocert_owner_check_at(dfd, "key", &st, &test_log) == NGX_OK,
          "own name refused");
    CHECK(ngx_autocert_owner_check(-1, &st, &test_log) == NGX_ERROR,
          "bad fd: not an error");
    CHECK(ngx_autocert_owner_check_at(dfd, "key", &other, &test_log)
          == NGX_ERROR, "a name that changed since its stat: not an error");
    CHECK(ngx_autocert_owner_check_at(dfd, "missing", &st, &test_log)
          == NGX_ERROR, "missing name: not an error");
    CHECK(ngx_autocert_owner_check_at(dfd, "link", &st, &test_log)
          == NGX_ERROR, "symlink followed");

    /* st_uid is ours in both: the SID decides. */
    reset(sid_foreign);
    CHECK(ngx_autocert_owner_check(fd, &st, &test_log) == NGX_DECLINED,
          "foreign file not declined");
    CHECK(ngx_autocert_owner_check_at(dfd, "key", &st, &test_log)
          == NGX_DECLINED, "foreign name not declined");

    reset(sid_user);
    w.owner_err = ERROR_ACCESS_DENIED;
    CHECK(ngx_autocert_owner_check(fd, &st, &test_log) == NGX_ERROR,
          "unreadable owner of a file: not an error");
    CHECK(ngx_autocert_owner_check_at(dfd, "key", &st, &test_log)
          == NGX_ERROR, "unreadable owner of a name: not an error");

    /* owner_check_at() closed what it opened: the next free fd is unchanged. */
    probe = dup(fd);
    CHECK(probe == fd + 1, "fd leak: next fd is %d, want %d", probe, fd + 1);

    close(probe);
    close(fd);
    unlinkat(dfd, "key", 0);
    unlinkat(dfd, "other", 0);
    unlinkat(dfd, "link", 0);
    close(dfd);
    rmdir(dir);
}


int
main(void)
{
    test_owners();
    test_unreadable();
    test_token_choice();
    test_raw_sids();
    test_entry_points();

    if (failures) {
        fprintf(stderr, "test_win32_owner_sid: %d failure(s)\n", failures);
        return 1;
    }

    printf("test_win32_owner_sid: ok\n");
    return 0;
}
