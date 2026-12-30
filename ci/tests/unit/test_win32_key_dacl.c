/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Runs on real Windows only (windows-build.yml), with the shipped header: who
 * may open a new private key file before anything is written to it, in a
 * directory that hands down read access for Users, as an operator's store may.
 *
 * The control runs every time: a 0644 file in that directory takes the
 * inherited rights, so the check the key passes must fail on it.
 *
 * The driver lock file is checked the same way: LockFileEx accepts a handle
 * with only GENERIC_READ, so with inherited rights a reader can hold the lock,
 * and with the rights of ngx_autocert_win32_set_lock_dacl() it cannot open the
 * file. The reader is this account with its own SID and Administrators turned
 * off in a restricted token, so that only the grant to Users is left.
 *
 * It also compares the reparse point status with the SDK's ntstatus.h.
 *
 * Usage: test_win32_key_dacl NEW-DIRECTORY
 * Exit 0 = pass; non-zero on any failure.
 */

/* ntstatus.h defines the values that windows.h otherwise defines in part. */
#define WIN32_NO_STATUS
#include <ngx_config.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>

#define NGX_AUTOCERT_HAVE_NTSTATUS  1
typedef LONG  NTSTATUS;

/* Keep the SDK's value, then let the header define its own. */
#ifdef STATUS_REPARSE_POINT_ENCOUNTERED
#define HAVE_SDK_STATUS  1
static const NTSTATUS  sdk_status = STATUS_REPARSE_POINT_ENCOUNTERED;
#undef STATUS_REPARSE_POINT_ENCOUNTERED
#elif defined(_MSC_VER)
#error "the Windows SDK ntstatus.h has no STATUS_REPARSE_POINT_ENCOUNTERED"
#else
#define HAVE_SDK_STATUS  0      /* MinGW-w64 does not define it */
#endif

#include <ngx_core.h>
#include "ngx_autocert_shared.h"

#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


typedef struct {
    int  is_protected;      /* takes nothing from the directory */
    int  entries;
    int  foreign;           /* not a grant to this account or its owner SID */
    int  users_read;
} dacl_t;


/* The SID each structure points to follows it in the same buffer. */
static union {
    TOKEN_USER   token;
    BYTE         space[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
} user_buf;

static union {
    TOKEN_OWNER  token;
    BYTE         space[sizeof(TOKEN_OWNER) + SECURITY_MAX_SID_SIZE];
} owner_buf;

static PSID  user_sid, owner_sid, users_sid;
static int   failures;


static __declspec(noreturn) void
die(const char *what)
{
    printf("FAIL: setup: %s (error %lu)\n", what, GetLastError());
    exit(1);
}


static void
check(int ok, const char *what)
{
    printf("%s: %s\n", ok ? "ok" : "FAIL", what);

    if (!ok) {
        failures++;
    }
}


/* Not taken from the header: the test must not trust the code it tests. */
static void
read_sids(void)
{
    DWORD   n;
    HANDLE  token;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)
        || !GetTokenInformation(token, TokenUser, &user_buf,
                                sizeof(user_buf), &n)
        || !GetTokenInformation(token, TokenOwner, &owner_buf,
                                sizeof(owner_buf), &n)
        || !ConvertStringSidToSidA("S-1-5-32-545", &users_sid))
    {
        die("read the account SIDs");
    }

    CloseHandle(token);

    user_sid = user_buf.token.User.Sid;
    owner_sid = owner_buf.token.Owner;
}


/* A directory as an operator may make it: Users may read what is in it. */
static int
make_store(const char *path)
{
    int                  fd;
    char                *sid;
    char                 sddl[256];
    HANDLE               h;
    SECURITY_ATTRIBUTES  sa;

    if (!ConvertSidToStringSidA(user_sid, &sid)) {
        die("print the user SID");
    }

    /* S-1-5-32-545 is Builtin Users. */
    (void) snprintf(sddl, sizeof(sddl),
                    "D:P(A;OICI;FA;;;%s)(A;OICI;FR;;;S-1-5-32-545)", sid);
    LocalFree(sid);

    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl,
            SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
    {
        die("build the directory rights");
    }

    /* Fails on an existing one, whose rights would be unknown. */
    if (!CreateDirectoryA(path, &sa)) {
        die("create the directory");
    }

    LocalFree(sa.lpSecurityDescriptor);

    h = CreateFileA(path, GENERIC_READ, NGX_AUTOCERT_SHARE_ALL, NULL,
                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        die("open the directory");
    }

    fd = _open_osfhandle((intptr_t) h, _O_RDONLY);
    if (fd == -1) {
        die("get a descriptor for the directory");
    }

    return fd;
}


static int
open_mode(int dir, const char *name, int flags, ngx_autocert_mode_t mode)
{
    int  fd;

    fd = ngx_autocert_openat_mode(dir, name,
                                  O_RDWR | O_CREAT | O_NOFOLLOW | flags, mode);
    if (fd == -1) {
        die(name);
    }

    return fd;
}


static dacl_t
read_dacl(int fd, const char *when)
{
    int                          present, defaulted;
    PSID                         sid;
    PACL                         acl;
    void                        *p;
    char                        *text;
    DWORD                        i, n;
    dacl_t                       d;
    ULONGLONG                    sd[256];
    ACCESS_ALLOWED_ACE          *ace;
    SECURITY_DESCRIPTOR_CONTROL  control;

    memset(&d, 0, sizeof(d));

    if (!GetKernelObjectSecurity(ngx_autocert_fd_handle(fd),
                                 DACL_SECURITY_INFORMATION, sd, sizeof(sd), &n)
        || !GetSecurityDescriptorControl(sd, &control, &n)
        || !GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted)
        || !ConvertSecurityDescriptorToStringSecurityDescriptorA(sd,
               SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, NULL))
    {
        die("read the DACL");
    }

    printf("%s: %s\n", when, text);
    LocalFree(text);

    d.is_protected = (control & SE_DACL_PROTECTED) != 0;

    if (!present || acl == NULL) {
        /* No DACL lets everyone in. */
        d.foreign = 1;
        return d;
    }

    for (i = 0; i < acl->AceCount; i++) {
        if (!GetAce(acl, i, &p)) {
            die("read an ACE");
        }

        d.entries++;
        ace = p;

        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) {
            d.foreign++;
            continue;
        }

        sid = (PSID) &ace->SidStart;

        if (!EqualSid(sid, user_sid) && !EqualSid(sid, owner_sid)) {
            d.foreign++;
        }

        if (EqualSid(sid, users_sid) && (ace->Mask & FILE_READ_DATA)) {
            d.users_read++;
        }
    }

    return d;
}


static int
owner_only(const dacl_t *d)
{
    return d->is_protected && d->entries > 0 && d->foreign == 0;
}


static HANDLE
reader_token(void)
{
    BYTE                admins[SECURITY_MAX_SID_SIZE];
    DWORD               len;
    HANDLE              token, reader;
    SID_AND_ATTRIBUTES  off[3];

    len = sizeof(admins);
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &len)
        || !OpenProcessToken(GetCurrentProcess(),
                             TOKEN_DUPLICATE|TOKEN_QUERY|TOKEN_ASSIGN_PRIMARY,
                             &token))
    {
        die("prepare the reader");
    }

    memset(off, 0, sizeof(off));
    off[0].Sid = user_sid;
    off[1].Sid = owner_sid;
    off[2].Sid = (PSID) admins;

    if (!CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE, 3, off, 0, NULL,
                               0, NULL, &reader))
    {
        die("make the reader's token");
    }

    CloseHandle(token);

    return reader;
}


/*
 * As the reader, open the file with GENERIC_READ only and take the lock the
 * driver takes. Returns ERROR_SUCCESS if the reader got the lock, or the
 * error of the open or of the lock.
 */
static DWORD
reader_lock(HANDLE reader, const char *path)
{
    DWORD       err;
    HANDLE      h;
    OVERLAPPED  ov;

    if (!ImpersonateLoggedOnUser(reader)) {
        die("become the reader");
    }

    err = ERROR_SUCCESS;

    h = CreateFileA(path, GENERIC_READ, NGX_AUTOCERT_SHARE_ALL, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();

    } else {
        memset(&ov, 0, sizeof(ov));

        if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,
                        0, 1, 0, &ov))
        {
            err = GetLastError();
        }

        CloseHandle(h);
    }

    if (!RevertToSelf()) {
        die("stop being the reader");
    }

    return err;
}


static void
check_lock_file(int dir, const char *store)
{
    int     lock;
    char    path[MAX_PATH];
    DWORD   err;
    dacl_t  d;
    HANDLE  reader;

    (void) snprintf(path, sizeof(path), "%s\\.driver.lock", store);
    reader = reader_token();

    lock = open_mode(dir, ".driver.lock", 0, 0644);
    err = reader_lock(reader, path);
    check(err == ERROR_SUCCESS,
          "control: with inherited rights a reader can lock the file");

    err = ngx_autocert_win32_set_lock_dacl(ngx_autocert_fd_handle(lock),
                                           ngx_autocert_fd_handle(dir));
    check(err == ERROR_SUCCESS, "the lock file gets its own rights");

    d = read_dacl(lock, "lock file");
    check(d.is_protected && d.users_read == 0,
          "the lock file takes nothing from the directory");

    err = reader_lock(reader, path);
    check(err == ERROR_ACCESS_DENIED, "the reader is refused");

    check(ngx_autocert_flock_ex_nb(lock) == 0, "the owner can still lock it");

    _close(lock);
    CloseHandle(reader);

    check(ngx_autocert_unlinkat(dir, ".driver.lock", 0) == 0,
          "the owner can remove the lock file");
}


int
main(int argc, char **argv)
{
    int                dir, key, other, rc;
    char               buf[32];
    dacl_t             d;
    static const char  text[] = "test data, not a key";

    if (argc != 2) {
        printf("usage: %s NEW-DIRECTORY\n", argv[0]);
        return 2;
    }

#if (HAVE_SDK_STATUS)
    check(ngx_autocert_win32_errno(
              ngx_autocert_win32_errno_from_ntstatus(sdk_status)) == ELOOP,
          "the SDK's reparse point status is ELOOP");
#endif

    read_sids();
    dir = make_store(argv[1]);

    key = open_mode(dir, "account.key", O_EXCL, 0600);
    d = read_dacl(key, "new 0600 file");
    check(owner_only(&d), "a new 0600 file is owner-only before any write");

    other = open_mode(dir, "chain.pem", O_EXCL, 0644);
    d = read_dacl(other, "new 0644 file");
    check(!owner_only(&d) && d.users_read > 0,
          "control: inherited rights fail the same check, Users can read");
    _close(other);

    /* Creation rights do not touch a file that is there already. */
    other = open_mode(dir, "chain.pem", 0, 0600);
    d = read_dacl(other, "existing file opened with 0600");
    check(!owner_only(&d) && d.users_read > 0,
          "an existing file keeps its rights when it is opened with 0600");

    rc = ngx_autocert_fchmod(other, 0600);
    d = read_dacl(other, "existing file after fchmod");
    check(rc == 0 && owner_only(&d), "fchmod makes an existing file owner-only");
    _close(other);

    rc = ngx_autocert_fchmod(key, 0600);
    d = read_dacl(key, "new file after fchmod");
    check(rc == 0 && owner_only(&d), "fchmod keeps the new file owner-only");

    rc = ngx_autocert_write(key, text, sizeof(text));
    check(rc == (int) sizeof(text), "the owner can write the new file");
    _close(key);

    key = ngx_autocert_openat(dir, "account.key", O_RDONLY | O_NOFOLLOW);
    rc = (key == -1) ? -1 : ngx_autocert_read(key, buf, sizeof(buf));
    check(rc == (int) sizeof(text) && memcmp(buf, text, sizeof(text)) == 0,
          "the owner can read it back");

    if (key != -1) {
        _close(key);
    }

    check(ngx_autocert_unlinkat(dir, "account.key", 0) == 0
          && ngx_autocert_unlinkat(dir, "chain.pem", 0) == 0,
          "the owner can remove both files");

    check_lock_file(dir, argv[1]);

    _close(dir);

    if (!RemoveDirectoryA(argv[1])) {
        die("remove the directory");
    }

    LocalFree(users_sid);

    printf("%s\n", failures ? "FAILED" : "all checks passed");

    return failures ? 1 : 0;
}
