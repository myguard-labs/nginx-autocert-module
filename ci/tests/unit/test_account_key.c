/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped account key save and load on a real directory. Every
 * file operation of a save goes through a hook, which can stop the process
 * before it (a crash), make it fail, or plant a file just before it.
 *
 * A stopped process keeps what it wrote, so the crash cases do not prove that
 * the data is flushed before the key gets its name. The call order does that.
 *
 * The keyChange reply handler runs with the real JSON parser, whose
 * allocations can be failed one at a time; what it decides is recorded.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_account.h"
#include "ngx_http_autocert_crypto.h"
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>

#define KEY      "account.key"
#define NEXT     "account.key.next"
#define STAGE    "account.key.next.tmp"
#define VICTIM   "victim"
#define NOWHERE  "nowhere"
#define KID      "https://ca.test/acct/1"

#define CRASHED  77
#define MAX_PEM  16384

volatile ngx_cycle_t *ngx_cycle;
ngx_uint_t ngx_process;

/* How a new key gets its final name. */
typedef enum { BY_RENAME, BY_LINK, PENDING } path_e;

static const char *path_name[] = { "rename", "link", "pending" };

static unsigned     failures;
static unsigned     refusals;       /* media type warnings, at log_level > 0 */
static const char  *what = "";      /* case, path and step of a failure */
static path_e       path;
static unsigned     step;
static ngx_log_t    test_log;
static char         dir[NGX_MAX_PATH - 64];
static int          dirfd_;

static unsigned     steps;          /* hooked operations so far */
static unsigned     crash_at, fault_at;
static char         fault_op;
static char         trace[256];     /* per operation; a run of 'W' once */
static int          refuse_native;  /* a file system without the rename */
static int          native_declined;
static int          stage_fd = -1;
static ssize_t      write_rc = 1;   /* 0 or -1: every write returns it */
static ngx_err_t    write_err;      /* the code logged for a failed write */
static int          fstat_fails;    /* fstat() answers EIO */
static int          fstat_extra;    /* fstat() reports one extra byte */
static int          read_fails;     /* every read() answers EIO */
static int          read_intr;      /* read() calls to interrupt */
static ngx_err_t    read_err;       /* the code logged for a failed read */
static void       (*before_create)(void);
static void       (*before_publish)(void);
static const char  *foreign;        /* this name belongs to another user */

#define CHECK(cond, ...)                                                    \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL: %s, %s, step %u: ", what, path_name[path], step); \
            printf(__VA_ARGS__);                                            \
            printf("\n");                                                   \
            failures++;                                                     \
        }                                                                   \
    } while (0)


#define LOGGED  1024
#define SAID    8192

/* Shared, so that the messages of a child process are seen too. */
static u_char  *logged;
static char    *said;            /* every message since said[0] = 0 */
static int      said_foreign, said_unknown;
static int      log_sets_errno;  /* as a failed write of the log file does */


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
#ifdef ngx_src_file
    (void) filename;
#endif
    va_list  args;
    u_char  *p;

    (void) level; (void) log;
    if (strstr(fmt, "write account key") != NULL) {
        write_err = err;
    }
    if (strstr(fmt, "fstat account key") != NULL
        || strstr(fmt, "read account key \"") != NULL)
    {
        read_err = err;
    }
    refusals += strstr(fmt, "not application/problem+json") != NULL;

    va_start(args, fmt);
    p = ngx_vslprintf(logged, logged + LOGGED - 1, fmt, args);
    va_end(args);
    *p = '\0';
    (void) snprintf(said + strlen(said), SAID - strlen(said), "%s\n",
                    (char *) logged);
    if (strstr((char *) logged, "is not owned by") != NULL) {
        said_foreign = 1;
    }
    if (strstr((char *) logged, "owner could not be checked") != NULL) {
        said_unknown = 1;
    }
    if (log_sets_errno) {
        errno = EDOM;
    }
}


/* The marker's origin check has its own test. */
ngx_uint_t
ngx_autocert_acme_same_origin(ngx_pool_t *pool, ngx_str_t *a, ngx_str_t *b)
{
    (void) pool; (void) a; (void) b;
    return 1;
}


/* Returns 1 if this operation has to fail. */
static int
hook(char op)
{
    size_t  n = strlen(trace);

    steps++;
    if (steps == crash_at) {
        _exit(CRASHED);
    }
    if (n + 1 < sizeof(trace) && !(op == 'W' && n && trace[n - 1] == 'W')) {
        trace[n] = op;
        trace[n + 1] = '\0';
    }
    if (steps == fault_at) {
        fault_op = op;
        errno = EIO;
        return 1;
    }
    return 0;
}


static void
plant(void (**f)(void))
{
    void  (*now)(void) = *f;

    *f = NULL;
    if (now != NULL) {
        now();
    }
}


static int
hook_openat_mode(int dfd, const char *name, int flags, mode_t mode)
{
    plant(&before_create);
    if (hook('C')) {
        return -1;
    }
    stage_fd = ngx_autocert_openat_mode(dfd, name, flags, mode);
    return stage_fd;
}


static int
hook_fchmod(int fd, mode_t mode)
{
    return hook('M') ? -1 : fchmod(fd, mode);
}


static ssize_t
hook_write(int fd, const void *buf, size_t n)
{
    if (write_rc <= 0) {
        /* 0 bytes leaves the code of an earlier call in place */
        errno = write_rc == 0 ? EACCES : ENOSPC;
        return write_rc;
    }
    return hook('W') ? -1 : write(fd, buf, n > 1 ? n / 2 : n);
}


static int
hook_fsync(int fd)
{
    return hook('S') ? -1 : fsync(fd);
}


static int
hook_close(int fd)
{
    int  failed;

    if (fd != stage_fd) {
        return close(fd);
    }
    failed = hook('X');
    stage_fd = -1;
    (void) close(fd);
    if (failed) {
        errno = EIO;
    }
    return failed ? -1 : 0;
}


static ngx_int_t
hook_renameat2(int ofd, const char *from, int nfd, const char *to,
    unsigned int flags)
{
    ngx_int_t  rc;

    if (path != BY_RENAME) {
        errno = EINVAL;
        return NGX_DECLINED;
    }
    plant(&before_publish);
    if (hook('R')) {
        return NGX_ERROR;
    }
    rc = refuse_native ? NGX_DECLINED
                       : ngx_autocert_renameat2(ofd, from, nfd, to, flags);
    native_declined |= (rc == NGX_DECLINED);
    return rc;
}


static int
hook_linkat(int ofd, const char *from, int nfd, const char *to, int flags)
{
    plant(&before_publish);
    return hook('L') ? -1 : ngx_autocert_linkat(ofd, from, nfd, to, flags);
}


static int
hook_unlinkat(int dfd, const char *name, int flags)
{
    return hook('U') ? -1 : ngx_autocert_unlinkat(dfd, name, flags);
}


static int
hook_fsync_dir(int fd)
{
    return hook('D') ? -1 : fsync(fd);
}


static int
hook_fstatat(int dfd, const char *name, ngx_autocert_stat_t *st, int flags)
{
    int  rc = ngx_autocert_fstatat(dfd, name, st, flags);

    if (rc == 0 && foreign != NULL && strcmp(name, foreign) == 0) {
        st->st_uid = geteuid() + 1;
    }
    return rc;
}


static int  observed_fd = -1, observe_fd;

static int
hook_fstat(int fd, ngx_autocert_stat_t *st)
{
    int  rc;

    if (observe_fd) {
        observed_fd = fd;
    }
    if (fstat_fails) {
        errno = EIO;
        return -1;
    }
    rc = ngx_autocert_fstat(fd, st);
    if (rc == 0 && fstat_extra) {
        st->st_size++;
    }
    return rc;
}


static ssize_t
hook_read(int fd, void *buf, size_t n)
{
    if (read_intr > 0) {
        read_intr--;
        errno = EINTR;
        return -1;
    }
    if (read_fails) {
        errno = EIO;
        return -1;
    }
    return read(fd, buf, n);
}


#define ngx_autocert_fstat        hook_fstat
#undef ngx_autocert_read
#define ngx_autocert_read         hook_read
#define ngx_autocert_openat_mode  hook_openat_mode
#define ngx_autocert_renameat2    hook_renameat2
#define ngx_autocert_linkat       hook_linkat
#define ngx_autocert_unlinkat     hook_unlinkat
#define ngx_autocert_fstatat      hook_fstatat
#undef ngx_autocert_fchmod
#define ngx_autocert_fchmod       hook_fchmod
#undef ngx_autocert_write
#define ngx_autocert_write        hook_write
#undef ngx_autocert_fsync
#define ngx_autocert_fsync        hook_fsync
#undef ngx_autocert_fsync_dir
#define ngx_autocert_fsync_dir    hook_fsync_dir
#undef ngx_autocert_close
#define ngx_autocert_close        hook_close
/* A pending key is P-384 here, so the test runs without ML-DSA as well. */
#define EVP_PKEY_is_a(key, name)  1

static ngx_int_t ngx_autocert_account_save_key(ngx_autocert_account_t *acct,
    int dfd, const char *leaf, EVP_PKEY *key, ngx_file_uniq_t *pending_ino);

/* The parser of a keyChange reply, with allocations that can fail. */
static unsigned     json_allocs, json_fail_at;

static void *
hook_pcalloc(ngx_pool_t *pool, size_t size)
{
    return ++json_allocs == json_fail_at ? NULL : ngx_pcalloc(pool, size);
}


static void *
hook_pnalloc(ngx_pool_t *pool, size_t size)
{
    return ++json_allocs == json_fail_at ? NULL : ngx_pnalloc(pool, size);
}


#define ngx_pcalloc  hook_pcalloc
#define ngx_pnalloc  hook_pnalloc
#include "ngx_autocert_json.c"
#undef ngx_pcalloc
#undef ngx_pnalloc


/* What the reply handler did. */
typedef enum { NOTHING, PROBE, PROMOTE, DISCARD, SEVERAL } outcome_e;

static const char  *outcome_name[] = {
    "nothing", "probe", "promote", "discard", "several things"
};

static outcome_e    outcome;

static void
decided(outcome_e o)
{
    outcome = outcome == NOTHING ? o : SEVERAL;
}


static void
ngx_autocert_account_note_reply(ngx_autocert_account_t *acct,
    ngx_autocert_acme_request_t *req)
{
    (void) acct; (void) req;
}


static ngx_int_t
ngx_autocert_account_resolve_pending(ngx_autocert_account_t *acct,
    ngx_uint_t promote)
{
    (void) acct;
    decided(promote ? PROMOTE : DISCARD);
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_account_fetch_register_nonce(ngx_autocert_account_t *acct)
{
    (void) acct;
    decided(PROBE);
    return NGX_OK;
}


static void must(int rc);


/* The last request the account code wanted to send; nothing goes out. */
static struct {
    unsigned                      count;
    char                          url[128];
    char                          body[16384];
    ngx_autocert_acme_handler_pt  handler;
} sent;


static ngx_int_t
ngx_autocert_account_start(ngx_autocert_account_t *acct, ngx_str_t *method,
    ngx_str_t *url, ngx_str_t *body, ngx_str_t *ctype,
    ngx_autocert_acme_handler_pt handler)
{
    (void) acct; (void) method; (void) ctype;
    must(url->len < sizeof(sent.url) && body->len < sizeof(sent.body)
         ? 0 : -1);
    sent.count++;
    memcpy(sent.url, url->data, url->len);
    sent.url[url->len] = '\0';
    if (body->len != 0) {
        memcpy(sent.body, body->data, body->len);
    }
    sent.body[body->len] = '\0';
    sent.handler = handler;
    return NGX_OK;
}


/* The test stands in for the newNonce and recovery replies. */
static void
ngx_autocert_account_nonce_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    (void) req; (void) rc;
}


static void
ngx_autocert_account_recover_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    (void) req; (void) rc;
}


#if (NGX_THREADS)
static ngx_autocert_account_t  *ngx_autocert_rollover_account;


static ngx_int_t
ngx_autocert_account_rollover(ngx_autocert_account_t *acct,
    ngx_autocert_acme_request_t *req)
{
    (void) acct; (void) req;
    return NGX_ERROR;
}
#endif


static void ngx_autocert_account_register_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static void ngx_autocert_account_finish(ngx_autocert_account_t *acct,
    ngx_int_t rc);


/* The comparison has its own test. */
ngx_int_t
ngx_autocert_acme_compare_resource(ngx_pool_t *pool, ngx_str_t *a,
    ngx_str_t *b)
{
    (void) pool;
    return a->len == b->len && ngx_memcmp(a->data, b->data, a->len) == 0
           ? NGX_OK : NGX_DECLINED;
}


/* A signed POST stops here: nothing is sent. */
static ngx_int_t
ngx_autocert_account_fetch_post_nonce(ngx_autocert_account_t *acct)
{
    (void) acct;
    return NGX_OK;
}


static ngx_int_t  send_post_rc = NGX_OK;
static unsigned   post_fails, posts;

static ngx_int_t
ngx_autocert_account_send_post(ngx_autocert_account_t *acct)
{
    (void) acct;
    posts++;
    return send_post_rc;
}


static void
ngx_autocert_account_post_fail(ngx_autocert_account_t *acct,
    ngx_uint_t bad_nonce_retry_not_sent)
{
    (void) acct; (void) bad_nonce_retry_not_sent;
    post_fails++;
}


ngx_int_t
ngx_autocert_order_retry_delay(ngx_str_t *value, time_t now)
{
    (void) value; (void) now;
    return NGX_ERROR;
}


/* The origin of a directory URL has its own test. */
ngx_uint_t
ngx_autocert_acme_url_allowed(ngx_autocert_acme_client_t *client,
    ngx_pool_t *pool, ngx_str_t *url)
{
    (void) client; (void) pool; (void) url;
    return 1;
}


#define NGX_AUTOCERT_TEST_ROLLOVER_FAULT(name)  0
/* The owner check of this inode answers owner_rc: NGX_ERROR is an owner that
 * cannot be read (win32 only). */
static ino_t      unknown_ino;
static ngx_int_t  owner_rc = NGX_ERROR;
#undef ngx_autocert_owner_check
#define ngx_autocert_owner_check(fd, st, log)                                 \
    ((void) (fd), (void) (log),                                               \
     unknown_ino != 0 && (st)->st_ino == unknown_ino ? owner_rc               \
     : (st)->st_uid == geteuid() ? NGX_OK : NGX_DECLINED)


/* Copies of a URL of the directory reply, and the one to fail. */
static unsigned     dups, dup_fail_at;

static void *
hook_dup(ngx_pool_t *pool, size_t size)
{
    return ++dups == dup_fail_at ? NULL : ngx_pnalloc(pool, size);
}


/* The process that checks an operator's key, and the memory of its bytes. */
static enum { FORK_OK, FORK_FAILS, CHILD_KILLED, CHILD_EXITS } fork_does;
static unsigned   forks;
static unsigned   interrupts;           /* waitpid() calls to interrupt */
static int        lost_child;           /* another waitpid() took the result */
static int        waited_child;         /* caller consumed its child status */
static unsigned   parses;               /* keys parsed in this process */
static int        alloc_fails;
static u_char    *key_mem;
static size_t     key_mem_len;


static pid_t
hook_fork(void)
{
    pid_t  pid;

    forks++;
    if (fork_does == FORK_FAILS) {
        errno = EAGAIN;
        return -1;
    }
    (void) fflush(stdout);
    pid = fork();
    if (pid == 0 && fork_does == CHILD_KILLED) {
        (void) raise(SIGKILL);
    }
    if (pid == 0 && fork_does == CHILD_EXITS) {
        _exit(3);
    }
    return pid;
}


static pid_t
hook_waitpid(pid_t pid, int *status, int options)
{
    siginfo_t  info;
    pid_t      result;

    if (interrupts != 0) {
        interrupts--;
        errno = EINTR;
        return -1;
    }
    /* The child ends before the wait: a handler that may run does so first. */
    (void) waitid(P_PID, (id_t) pid, &info, WEXITED | WNOWAIT);
    if (lost_child) {
        (void) waitpid(pid, NULL, 0);
    }
    result = waitpid(pid, status, options);
    waited_child = (result == pid);
    return result;
}


static int        ctx_fails;            /* EVP_PKEY_CTX_new() fails */


static EVP_PKEY_CTX *
hook_ctx_new(EVP_PKEY *key, ENGINE *engine)
{
    return ctx_fails ? NULL : EVP_PKEY_CTX_new(key, engine);
}


static ngx_int_t
hook_key_from_pem(ngx_str_t *pem, EVP_PKEY **key)
{
    parses++;
    return ngx_http_autocert_key_from_pem(pem, key);
}


static void *
hook_alloc(size_t size, ngx_log_t *log)
{
    if (alloc_fails) {
        return NULL;
    }
    key_mem = ngx_alloc(size, log);
    key_mem_len = size;
    return key_mem;
}


static void
hook_free(void *p)
{
    size_t  i;

    if (p != NULL && p == key_mem) {
        for (i = 0; i < key_mem_len; i++) {
            if (key_mem[i] != 0) {
                CHECK(0, "PEM left in freed memory");
                break;
            }
        }
        key_mem = NULL;
    }
    free(p);
}


#undef ngx_free
#define ngx_free                        hook_free
#define ngx_alloc                       hook_alloc
#define ngx_http_autocert_key_from_pem  hook_key_from_pem
#define fork                            hook_fork
#define waitpid                         hook_waitpid
#define ngx_pnalloc                     hook_dup
#define EVP_PKEY_CTX_new                hook_ctx_new
#include "account_key.inc"
#undef EVP_PKEY_CTX_new
#undef ngx_pnalloc
#undef waitpid
#undef fork
#undef ngx_http_autocert_key_from_pem
#undef ngx_alloc
#undef ngx_free
#define ngx_free                        free


typedef struct {
    struct stat  st;
    ssize_t      len;               /* -1: absent */
    char         data[MAX_PEM];     /* bytes, or the target of a symlink */
} file_t;


static void
snap(const char *name, file_t *f)
{
    int  fd;

    memset(f, 0, sizeof(*f));
    f->len = -1;
    if (fstatat(dirfd_, name, &f->st, AT_SYMLINK_NOFOLLOW) != 0) {
        return;
    }
    f->len = 0;
    if (S_ISLNK(f->st.st_mode)) {
        f->len = readlinkat(dirfd_, name, f->data, sizeof(f->data));

    } else if (S_ISREG(f->st.st_mode) && (f->st.st_mode & S_IRUSR)) {
        fd = openat(dirfd_, name, O_RDONLY | O_NOFOLLOW);
        if (fd != -1) {
            f->len = read(fd, f->data, sizeof(f->data));
            (void) close(fd);
        }
    }
}


static int
exists(const char *name)
{
    struct stat  st;

    return fstatat(dirfd_, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
}


static int
same_bytes(file_t *a, file_t *b)
{
    return a->len == b->len
           && (a->len <= 0 || memcmp(a->data, b->data, (size_t) a->len) == 0);
}


static int
same_file(file_t *a, file_t *b)
{
    /* Size and time, too: snap() does not read an unreadable file. */
    return same_bytes(a, b) && a->st.st_ino == b->st.st_ino
           && a->st.st_mode == b->st.st_mode
           && a->st.st_size == b->st.st_size
           && a->st.st_mtim.tv_sec == b->st.st_mtim.tv_sec
           && a->st.st_mtim.tv_nsec == b->st.st_mtim.tv_nsec;
}


static int
complete(file_t *f)
{
    static const char  end[] = "-----END PRIVATE KEY-----\n";
    size_t             n = sizeof(end) - 1;
    BIO               *bio;
    EVP_PKEY          *key;
    int                ok;

    if (f->len < (ssize_t) n || !S_ISREG(f->st.st_mode)
        || (f->st.st_mode & 07777) != 0600
        || memcmp(f->data + f->len - n, end, n) != 0)
    {
        return 0;
    }
    bio = BIO_new_mem_buf(f->data, (int) f->len);
    key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    ok = key != NULL;
    EVP_PKEY_free(key);
    return ok;
}


static void
put(const char *name, const char *data, size_t len, mode_t mode)
{
    int  fd = openat(dirfd_, name, O_WRONLY | O_CREAT | O_EXCL, 0600);

    if (fd == -1 || write(fd, data, len) != (ssize_t) len
        || fchmod(fd, mode) != 0 || close(fd) != 0)
    {
        perror("put");
        exit(2);
    }
}


static void
must(int rc)
{
    if (rc != 0) {
        perror("setup");
        exit(2);
    }
}


static void
reset(void)
{
    static const char  *names[] = { KEY, NEXT, STAGE, VICTIM, NOWHERE };
    unsigned            i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (unlinkat(dirfd_, names[i], 0) != 0 && errno != ENOENT) {
            must(unlinkat(dirfd_, names[i], AT_REMOVEDIR));
        }
    }
    /* A save that opens a planted fifo would wait for ever. Per case: the many
     * flushes of all cases together can take minutes on a busy disk. */
    (void) alarm(60);
    steps = crash_at = fault_at = 0;
    fault_op = 0;
    trace[0] = '\0';
    native_declined = 0;
    stage_fd = -1;
    before_create = before_publish = NULL;
    foreign = NULL;
}


/* The start of a worker: load account.key, or make it. */
static ngx_int_t
load(void)
{
    char                    name[NGX_MAX_PATH];
    ngx_int_t               rc;
    ngx_autocert_account_t  acct;

    memset(&acct, 0, sizeof(acct));
    acct.log = &test_log;
    acct.pool = ngx_create_pool(4096, &test_log);
    acct.key_type = NGX_HTTP_AUTOCERT_CRYPTO_P384;
    acct.key_path.len = (size_t) snprintf(name, sizeof(name), "%s/" KEY, dir);
    acct.key_path.data = (u_char *) name;

    rc = ngx_autocert_account_load_key(&acct);

    CHECK(rc != NGX_OK || acct.key != NULL, "loaded no key");
    if (acct.recovery != NULL) {
        ngx_http_autocert_key_free(acct.recovery->next_key);
        (void) close(acct.recovery->dfd);
    }
    ngx_http_autocert_key_free(acct.key);
    ngx_destroy_pool(acct.pool);
    return rc;
}


/* The start of a rollover: save a second key beside account.key. */
static ngx_int_t
save_pending(void)
{
    char                    name[NGX_MAX_PATH], norm[NGX_MAX_PATH];
    const char             *leaf;
    int                     dfd;
    ngx_int_t               rc;
    EVP_PKEY               *key;
    ngx_file_uniq_t         ino = 0;
    struct stat             st;
    ngx_autocert_account_t  acct;

    memset(&acct, 0, sizeof(acct));
    acct.log = &test_log;
    acct.pool = ngx_create_pool(4096, &test_log);
    ngx_str_set(&acct.kid, KID);
    acct.key_path.len = (size_t) snprintf(name, sizeof(name), "%s/" KEY, dir);
    acct.key_path.data = (u_char *) name;

    dfd = ngx_autocert_account_open_keydir(&acct, norm, sizeof(norm), &leaf, 0);
    key = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P384);
    if (dfd == -1 || key == NULL) {
        must(-1);
    }
    rc = ngx_autocert_account_save_key(&acct, dfd, NEXT, key, &ino);
    if (rc == NGX_OK) {
        CHECK(fstatat(dirfd_, NEXT, &st, AT_SYMLINK_NOFOLLOW) == 0
              && st.st_ino == ino, "wrong inode reported");
    }
    (void) close(dfd);
    ngx_http_autocert_key_free(key);
    ngx_destroy_pool(acct.pool);
    return rc;
}


/* Clean directory, with the account.key that a rollover starts from. */
static void
prepare(file_t *old)
{
    path_e  p = path;

    reset();
    if (path == PENDING) {
        path = BY_RENAME;
        CHECK(load() == NGX_OK, "no first key");
        path = p;
        steps = 0;
        trace[0] = '\0';
    }
    snap(KEY, old);
}


static ngx_int_t
save(void)
{
    return path == PENDING ? save_pending() : load();
}


static const char *
leaf_of(void)
{
    return path == PENDING ? NEXT : KEY;
}


static void
test_order(void)
{
    static const char  *want[] = { "CMWSXRD", "CMWSXLUD", "CMWSXLUD" };
    file_t              old, key, again;
    const char         *expect;

    what = "order";
    prepare(&old);
    native_declined = 0;
    CHECK(save() == NGX_OK, "save failed");
    /* A file system without the native rename takes the link, after the try. */
    expect = path == BY_RENAME && native_declined ? "CMWSXRLUD" : want[path];
    CHECK(strcmp(trace, expect) == 0, "calls %s, want %s", trace, expect);
    snap(leaf_of(), &key);
    CHECK(complete(&key), "key is not complete at 0600");
    CHECK(key.st.st_nlink == 1, "key has another name");
    CHECK(!exists(STAGE), "stage left");

    trace[0] = '\0';
    CHECK(load() == NGX_OK, "load failed");
    CHECK(trace[0] == '\0', "a load changed files: %s", trace);
    snap(leaf_of(), &again);
    CHECK(same_file(&key, &again), "a load changed the key");
    if (path == PENDING) {
        snap(KEY, &again);
        CHECK(same_file(&old, &again), "account.key changed");
    }
}


static void
test_crash(void)
{
    int       status;
    pid_t     pid;
    file_t    old, key, again;
    unsigned  absent = 0, present = 0;

    what = "crash";
    for (step = 1; step < 200; step++) {
        prepare(&old);
        (void) fflush(stdout);
        pid = fork();
        if (pid == 0) {
            crash_at = step;
            _exit(save() == NGX_OK ? 0 : 1);
        }
        if (pid == -1 || waitpid(pid, &status, 0) != pid) {
            must(-1);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != CRASHED) {
            CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "child status %d", status);
            break;
        }

        snap(leaf_of(), &key);
        if (key.len == -1) {
            absent++;
        } else {
            present++;
            CHECK(complete(&key), "partial key, %zd bytes, mode %o", key.len,
                  (unsigned) key.st.st_mode & 07777);
        }

        CHECK(load() == NGX_OK, "the next start failed");
        CHECK(!exists(STAGE), "stage left");
        snap(leaf_of(), &again);
        if (key.len != -1) {
            CHECK(same_bytes(&key, &again), "the next start changed the key");
        }
        if (path == PENDING) {
            CHECK(key.len != -1 || again.len == -1, "a pending key appeared");
            snap(KEY, &again);
            CHECK(same_file(&old, &again), "account.key changed");
        } else {
            CHECK(complete(&again), "no complete key after the next start");
        }
    }
    CHECK(step < 200, "the save never ended");
    CHECK(absent >= 5 && present >= 1, "%u crashes before and %u after the "
          "key was in place", absent, present);
    step = 0;
}


static void
test_fault(void)
{
    file_t     old, key, now;
    unsigned   refused = 0;
    ngx_int_t  rc;

    what = "fault";
    for (step = 1; step < 200; step++) {
        prepare(&old);
        fault_at = step;
        rc = save();
        fault_at = 0;
        if (fault_op == 0) {
            CHECK(rc == NGX_OK, "save without a fault failed");
            break;
        }

        CHECK(stage_fd == -1, "stage fd leaked after %c", fault_op);
        snap(leaf_of(), &key);
        if (rc == NGX_OK) {
            CHECK(complete(&key), "success without a complete key after %c",
                  fault_op);
            CHECK(path != PENDING, "pending key accepted after %c", fault_op);
            CHECK(strchr("UD", fault_op) != NULL, "failed %c ignored",
                  fault_op);
        } else {
            refused++;
            CHECK(key.len == -1, "key left after a failed %c", fault_op);
        }
        /* The one stage that may stay is the one that could not be removed. */
        CHECK(!exists(STAGE) || fault_op == 'U', "stage left after %c",
              fault_op);

        if (path == PENDING) {
            snap(KEY, &now);
            CHECK(same_file(&old, &now), "account.key changed");
        }
        CHECK(load() == NGX_OK, "the next start failed");
        CHECK(!exists(STAGE), "the next start left the stage");
    }
    CHECK(step < 200, "the save never ended");
    CHECK(refused >= 6, "only %u faults refused", refused);
    step = 0;
}


static const char  *plant_at;

static void
plant_file(void)
{
    put(plant_at, "planted", 7, 0600);
}


static void
plant_symlink(void)
{
    must(symlinkat(VICTIM, dirfd_, plant_at));
}


static void
plant_dangling(void)
{
    must(symlinkat(NOWHERE, dirfd_, plant_at));
}


static void
plant_fifo(void)
{
    must(mkfifoat(dirfd_, plant_at, 0600));
}


static void
plant_dir(void)
{
    must(mkdirat(dirfd_, plant_at, 0700));
}


static file_t  planted;
static void  (*planter)(void);

static void
plant_and_snap(void)
{
    planter();
    snap(plant_at, &planted);
}


static const struct {
    const char  *what;
    void       (*plant)(void);
} plants[] = {
    { "planted file", plant_file },
    { "planted symlink", plant_symlink },
    { "planted dangling symlink", plant_dangling },
    { "planted fifo", plant_fifo },
    { "planted directory", plant_dir }
};


static void
check_untouched(file_t *victim)
{
    file_t  now;

    CHECK(planted.len != -1, "nothing planted");
    snap(plant_at, &now);
    CHECK(same_file(&planted, &now), "%s was changed", plant_at);
    snap(VICTIM, &now);
    CHECK(same_file(victim, &now), "symlink target changed");
    CHECK(!exists(NOWHERE), "file made through a dangling symlink");
}


/* Someone else makes the key between our check and our publish. */
static void
test_planted_key(void)
{
    file_t    old, victim;
    unsigned  i;

    for (i = 0; i < 3; i++) {
        what = plants[i].what;
        prepare(&old);
        put(VICTIM, "victim", 6, 0600);
        snap(VICTIM, &victim);
        plant_at = leaf_of();
        planter = plants[i].plant;
        planted.len = -1;
        before_publish = plant_and_snap;

        CHECK(save() == NGX_ERROR, "save did not fail");
        check_untouched(&victim);
        CHECK(!exists(STAGE), "stage left");
    }
}


/* An object at the stage name that is not our own leftover. */
static void
test_stage_object(void)
{
    file_t    victim;
    unsigned  i, late;

    for (i = 0; i < sizeof(plants) / sizeof(plants[0]); i++) {
        for (late = 0; late < 2; late++) {
            what = plants[i].what;
            step = late;                    /* 1: after the load's cleanup */
            reset();
            put(VICTIM, "victim", 6, 0600);
            snap(VICTIM, &victim);
            plant_at = STAGE;
            planter = plants[i].plant;
            planted.len = -1;
            if (late) {
                before_create = plant_and_snap;
            } else {
                plant_and_snap();
                foreign = planter == plant_file ? STAGE : NULL;
            }

            CHECK(load() == NGX_ERROR, "load did not fail");
            CHECK(!exists(KEY), "account.key made");
            check_untouched(&victim);
        }

        /* It only blocks a new key, not the use of an existing one. */
        step = 2;
        reset();
        CHECK(load() == NGX_OK, "no first key");
        put(VICTIM, "victim", 6, 0600);
        snap(VICTIM, &victim);
        plant_and_snap();
        foreign = planter == plant_file ? STAGE : NULL;
        CHECK(load() == NGX_OK, "existing key refused");
        check_untouched(&victim);
    }
    step = 0;
}


/* What a crash can leave at the stage name, with any permissions. */
static void
test_leftover(void)
{
    static const struct {
        const char  *what;
        int          len;           /* -1: the whole key */
        mode_t       mode;
        int          linked;
    } cases[] = {
        { "empty stage", 0, 0600, 0 },
        { "partial stage", 40, 0600, 0 },
        { "open stage", 40, 0644, 0 },
        { "unreadable stage", 40, 0000, 0 },
        { "complete stage", -1, 0600, 0 },
        { "hard linked stage", -1, 0600, 1 }
    };
    file_t    left, key, victim, now;
    unsigned  i;

    reset();
    what = "leftover";
    CHECK(load() == NGX_OK, "no first key");
    snap(KEY, &left);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        what = cases[i].what;
        reset();
        put(cases[i].linked ? VICTIM : STAGE, left.data,
            cases[i].len < 0 ? (size_t) left.len : (size_t) cases[i].len,
            cases[i].mode);
        if (cases[i].linked) {
            must(linkat(dirfd_, VICTIM, dirfd_, STAGE, 0));
        }
        snap(VICTIM, &victim);

        CHECK(load() == NGX_OK, "load failed");
        CHECK(!exists(STAGE), "stage left");
        snap(KEY, &key);
        CHECK(complete(&key), "no complete key");
        CHECK(!same_bytes(&key, &left), "the leftover key was adopted");
        snap(VICTIM, &now);
        CHECK(same_bytes(&victim, &now)
              && victim.st.st_ino == now.st.st_ino,
              "the other name of the stage changed");
    }
}


#define OTHER    "https://ca.test/acct/2"
#define PROBLEM  "application/problem+json"
#define ERR(t)   "{\"type\":\"urn:ietf:params:acme:error:" t "\"}"

typedef struct {
    const char  *what;
    ngx_uint_t   status;
    const char  *body;
    const char  *type;          /* Content-Type, NULL: none */
    const char  *type2;         /* a second Content-Type */
    const char  *location;
    ngx_uint_t   from_disk;
    outcome_e    want;
} reply_t;


/* Gives one keyChange reply to the shipped handler. */
static outcome_e
answer(const reply_t *r)
{
    ngx_autocert_account_t           acct;
    ngx_autocert_account_recovery_t  recovery;
    ngx_autocert_acme_request_t      req;
    ngx_autocert_acme_header_t       h[3];
    ngx_array_t                      headers;
    const char                      *names[3], *values[3];
    unsigned                         i;

    memset(&acct, 0, sizeof(acct));
    memset(&recovery, 0, sizeof(recovery));
    memset(&req, 0, sizeof(req));
    memset(&headers, 0, sizeof(headers));
    acct.log = &test_log;
    acct.recovery = &recovery;
    ngx_str_set(&acct.kid, KID);
    ngx_str_set(&acct.directory_url, "https://ca.test/directory");
    recovery.from_disk = r->from_disk;
    recovery.dfd = -2;              /* finish() closes it: none open */

    names[0] = names[1] = "Content-Type";
    names[2] = "Location";
    values[0] = r->type;
    values[1] = r->type2;
    values[2] = r->location;
    for (i = 0; i < 3; i++) {
        if (values[i] != NULL) {
            h[headers.nelts].name.data = (u_char *) names[i];
            h[headers.nelts].name.len = strlen(names[i]);
            h[headers.nelts].value.data = (u_char *) values[i];
            h[headers.nelts].value.len = strlen(values[i]);
            headers.nelts++;
        }
    }
    headers.elts = h;

    req.pool = ngx_create_pool(4096, &test_log);
    if (req.pool == NULL) {
        must(-1);
    }
    req.data = &acct;
    req.status = r->status;
    req.body_out.data = (u_char *) r->body;
    req.body_out.len = strlen(r->body);
    req.headers = &headers;

    outcome = NOTHING;
    json_allocs = 0;
    ngx_autocert_account_rollover_done(&req, NGX_OK);     /* frees the pool */
    return outcome;
}


static void
expect(const reply_t *r, outcome_e want)
{
    outcome_e  got = answer(r);

    if (got != want) {
        printf("FAIL: keyChange %s, failed allocation %u: %s, want %s\n",
               r->what, json_fail_at, outcome_name[got], outcome_name[want]);
        failures++;
    }
}


static void
test_replies(void)
{
    static const reply_t  cases[] = {
        { "403 problem", 403, ERR("malformed"), PROBLEM,
          NULL, NULL, 0, DISCARD },
        { "403 problem, charset", 403, ERR("malformed"),
          PROBLEM "; charset=utf-8", NULL, NULL, 0, DISCARD },
        { "403 problem, space", 403, ERR("malformed"), PROBLEM " ;a=b",
          NULL, NULL, 0, DISCARD },
        { "403 problem, tab", 403, ERR("malformed"), PROBLEM "\t;a=b",
          NULL, NULL, 0, DISCARD },
        { "403 problem, upper case", 403, ERR("malformed"),
          "APPLICATION/PROBLEM+JSON", NULL, NULL, 0, DISCARD },
        { "403 json", 403, ERR("malformed"), "application/json",
          NULL, NULL, 0, PROBE },
        { "403 no media type", 403, ERR("malformed"), NULL,
          NULL, NULL, 0, PROBE },
        { "403 longer media type", 403, ERR("malformed"), PROBLEM "x",
          NULL, NULL, 0, PROBE },
        { "403 shorter media type", 403, ERR("malformed"),
          "application/problem+jso", NULL, NULL, 0, PROBE },
        { "403 two media types", 403, ERR("malformed"), PROBLEM,
          PROBLEM, NULL, 0, PROBE },
        { "400 badPublicKey", 400, ERR("badPublicKey"), PROBLEM,
          NULL, NULL, 0, DISCARD },
        { "400 badPublicKey, json", 400, ERR("badPublicKey"),
          "application/json", NULL, NULL, 0, PROBE },
        { "400 badSignatureAlgorithm", 400, ERR("badSignatureAlgorithm"),
          PROBLEM, NULL, NULL, 0, DISCARD },
        { "400 badSignatureAlgorithm, json", 400,
          ERR("badSignatureAlgorithm"), "application/json",
          NULL, NULL, 0, PROBE },
        { "408 problem", 408, ERR("malformed"), PROBLEM,
          NULL, NULL, 0, PROBE },
        { "replayed 403 problem", 403, ERR("malformed"), PROBLEM,
          NULL, NULL, 1, PROBE },
        { "409 {} same account", 409, "{}", PROBLEM,
          NULL, KID, 0, PROMOTE },
        { "409 { same account", 409, "{", PROBLEM, NULL, KID, 0, PROMOTE },
        { "409 {} same account, json", 409, "{}", "application/json",
          NULL, KID, 0, PROMOTE },
        { "409 { same account, json", 409, "{", "application/json",
          NULL, KID, 0, PROMOTE },
        { "409 {} other account", 409, "{}", PROBLEM,
          NULL, OTHER, 0, DISCARD },
        { "409 badNonce same account", 409, ERR("badNonce"), PROBLEM,
          NULL, KID, 0, PROBE },
        /* Only an ACME type (RFC 8555 s6.7) can be a refusal by the CA. */
        { "403 generic type", 403, "{\"type\":\"about:blank\"}", PROBLEM,
          NULL, NULL, 0, PROBE },
        { "403 URL type", 403,
          "{\"type\":\"https://proxy.test/malformed\"}", PROBLEM,
          NULL, NULL, 0, PROBE },
        { "403 cut prefix", 403,
          "{\"type\":\"urn:ietf:params:acme:error\"}", PROBLEM,
          NULL, NULL, 0, PROBE },
        { "403 bare prefix", 403, ERR(""), PROBLEM, NULL, NULL, 0, PROBE },
        { "403 one more byte", 403, ERR("x"), PROBLEM,
          NULL, NULL, 0, DISCARD },
        { "409 generic type other account", 409,
          "{\"type\":\"about:blank\"}", PROBLEM, NULL, OTHER, 0, PROBE },
        { "409 malformed other account", 409, ERR("malformed"), PROBLEM,
          NULL, OTHER, 0, DISCARD },
        /* An internal error can follow an applied change. */
        { "400 serverInternal", 400, ERR("serverInternal"), PROBLEM,
          NULL, NULL, 0, PROBE },
        { "400 longer serverInternal", 400, ERR("serverInternalx"), PROBLEM,
          NULL, NULL, 0, DISCARD },
        { "409 serverInternal other account", 409, ERR("serverInternal"),
          PROBLEM, NULL, OTHER, 0, PROBE },
        { "500 serverInternal", 500, ERR("serverInternal"), PROBLEM,
          NULL, NULL, 0, PROBE },
        { "503 malformed", 503, ERR("malformed"), PROBLEM,
          NULL, NULL, 0, PROBE }
    };
    /* Every allocation of the parse of these fails in turn. */
    static const reply_t  starved[] = {
        { "409 badNonce same account", 409, ERR("badNonce"), PROBLEM,
          NULL, KID, 0, PROBE },
        { "409 {} other account", 409, "{}", PROBLEM,
          NULL, OTHER, 0, DISCARD },
        { "403 problem", 403, ERR("malformed"), PROBLEM,
          NULL, NULL, 0, DISCARD }
    };
    unsigned  i, n, total;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        expect(&cases[i], cases[i].want);
    }

    /* The media type refusal says why, and only that refusal does. */
    test_log.log_level = NGX_LOG_WARN;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        refusals = 0;
        expect(&cases[i], cases[i].want);
        n = cases[i].status < 500 && cases[i].status != 409
            && cases[i].status != 408
            && (cases[i].type == NULL || cases[i].type2 != NULL
                || strncasecmp(cases[i].type, PROBLEM, strlen(PROBLEM)) != 0
                || strcmp(cases[i].type, PROBLEM "x") == 0);
        if (refusals != n) {
            printf("FAIL: keyChange %s: %u media type warnings, want %u\n",
                   cases[i].what, refusals, n);
            failures++;
        }
    }
    test_log.log_level = 0;

    for (i = 0; i < sizeof(starved) / sizeof(starved[0]); i++) {
        json_fail_at = 0;
        expect(&starved[i], starved[i].want);
        total = json_allocs;
        if (total == 0) {
            printf("FAIL: keyChange %s: no allocation\n", starved[i].what);
            failures++;
        }
        for (n = 1; n <= total; n++) {
            json_fail_at = n;
            expect(&starved[i], PROBE);
        }
        json_fail_at = 0;
        expect(&starved[i], starved[i].want);
    }
}


/* A POST-as-GET has an empty body with no data pointer; SANITIZE=1 refuses a
 * memcpy() from it. */
static void
test_submit(void)
{
    static char             body[] = "{}";
    ngx_str_t               url = ngx_string("https://ca.test/order/1");
    ngx_str_t               accept = ngx_null_string;
    ngx_str_t               payload;
    ngx_autocert_account_t  acct;
    ngx_int_t               rc;
    unsigned                i;

    for (i = 0; i < 2; i++) {
        memset(&acct, 0, sizeof(acct));
        acct.log = &test_log;
        acct.key = (EVP_PKEY *) &acct;              /* only tested for NULL */
        ngx_str_set(&acct.kid, KID);
        payload.data = i ? (u_char *) body : NULL;
        payload.len = i ? sizeof(body) - 1 : 0;

        rc = ngx_autocert_account_submit(&acct, &url, &payload, &accept,
                                         NULL, NULL);
        if (rc != NGX_OK || acct.post_payload.len != payload.len
            || (payload.len != 0
                && memcmp(acct.post_payload.data, body, payload.len) != 0))
        {
            printf("FAIL: signed POST with %u body bytes: rc %d\n",
                   (unsigned) payload.len, (int) rc);
            failures++;
        }
        if (rc == NGX_OK) {
            ngx_destroy_pool(acct.post_fail_pool);
            ngx_destroy_pool(acct.post_pool);
        }
    }
}


/* A failed allocation is not a malformed document, at any of the sites. */
static void
test_parse_nomem(void)
{
    static u_char  doc[] = "{\"a\":[1,\"b\",{\"c\":true}],\"d\":null}";
    ngx_autocert_json_value_t  *root;
    ngx_pool_t                 *pool;
    ngx_int_t                   rc;
    unsigned                    n, total = 0;

    for (n = 0; n == 0 || n <= total; n++) {
        pool = ngx_create_pool(4096, &test_log);
        if (pool == NULL) {
            must(-1);
        }
        json_allocs = 0;
        json_fail_at = n;
        root = (ngx_autocert_json_value_t *) doc;
        rc = ngx_autocert_json_parse_status(pool, doc, sizeof(doc) - 1, &root);
        if (n == 0) {
            total = json_allocs;
        }
        if (n == 0 ? (rc != NGX_OK || root == NULL || total < 8)
                   : (rc != NGX_ERROR || root != NULL))
        {
            printf("FAIL: parse_status, failed allocation %u of %u: rc %d\n",
                   n, total, (int) rc);
            failures++;
        }
        ngx_destroy_pool(pool);
    }
    json_fail_at = 0;
}


/* An unreadable file rewritten in place is not the same file, and a failed
 * key directory walk names the component. */
static void
test_snap_and_walk(void)
{
    static const struct timespec  old[2] = { { 1, 0 }, { 1, 0 } };
    int                           fd;
    char                          norm[NGX_MAX_PATH], full[sizeof(dir) + 32];
    const char                   *leaf;
    file_t                        a, b;
    ngx_autocert_account_t        acct;

    what = "unreadable rewrite";
    reset();
    put(VICTIM, "one", 3, 0200);
    must(utimensat(dirfd_, VICTIM, old, 0));
    snap(VICTIM, &a);
    fd = openat(dirfd_, VICTIM, O_WRONLY);
    must(fd != -1 && write(fd, "two", 3) == 3 && close(fd) == 0 ? 0 : -1);
    snap(VICTIM, &b);
    CHECK(!same_file(&a, &b), "rewrite not seen");

    what = "key dir walk";
    ngx_memzero(&acct, sizeof(ngx_autocert_account_t));
    acct.log = &test_log;
    (void) snprintf(full, sizeof(full), "%s/absent/key", dir);
    acct.key_path.data = (u_char *) full;
    acct.key_path.len = strlen(full);
    said[0] = '\0';
    CHECK(ngx_autocert_account_open_keydir(&acct, norm, sizeof(norm), &leaf, 0)
          == -1, "a missing directory opened");
    CHECK(strstr(said, "component failed: open \"absent\"") != NULL,
          "log: %s", said);

    /* The log can change errno; the caller gets the cause of the failure. */
    what = "errno of a failed walk";
    log_sets_errno = 1;
    errno = 0;
    CHECK(ngx_autocert_account_open_keydir(&acct, norm, sizeof(norm), &leaf, 0)
          == -1 && errno == ENOENT, "component: errno %d", errno);
    errno = 0;
    CHECK(ngx_autocert_account_open_keydir(&acct, norm, 1, &leaf, 0) == -1
          && errno != 0 && errno != EDOM, "root: errno %d", errno);
    log_sets_errno = 0;

    what = "stat of a missing key";
    said[0] = '\0';
    CHECK(ngx_autocert_account_key_unchanged(dirfd_, "absent", 1, &test_log)
          == 0, "taken as unchanged");
    CHECK(strstr(said, "stat of \"absent\" failed") != NULL, "log: %s", said);
}


/* A key or leftover with an unreadable or foreign owner: refused, and nothing
 * is made, replaced or removed. */
static void
test_owner(void)
{
    file_t  key, next, now;

    what = "owner";
    path = BY_RENAME;
    test_log.log_level = NGX_LOG_DEBUG;
    reset();
    CHECK(load() == NGX_OK, "no first key");
    snap(KEY, &key);

    unknown_ino = key.st.st_ino;
    owner_rc = NGX_ERROR;
    said_foreign = said_unknown = 0;
    trace[0] = '\0';
    CHECK(load() == NGX_ERROR, "key with an unreadable owner loaded");
    CHECK(said_unknown && !said_foreign, "unreadable owner called foreign");
    CHECK(trace[0] == '\0', "files changed: %s", trace);
    CHECK(ngx_autocert_account_key_unchanged(dirfd_, KEY, key.st.st_ino,
                                             &test_log) == 0,
          "unreadable owner taken as unchanged");
    snap(KEY, &now);
    CHECK(same_file(&key, &now), "key changed");

    owner_rc = NGX_DECLINED;
    said_foreign = said_unknown = 0;
    trace[0] = '\0';
    CHECK(load() == NGX_ERROR, "foreign key loaded");
    CHECK(said_foreign && !said_unknown, "foreign owner not named");
    CHECK(trace[0] == '\0', "files changed: %s", trace);
    unknown_ino = 0;
    CHECK(ngx_autocert_account_key_unchanged(dirfd_, KEY, key.st.st_ino,
                                             &test_log) == 1,
          "own key not unchanged");

    /* A pending key stays. */
    path = PENDING;
    CHECK(save_pending() == NGX_OK, "no pending key");
    snap(NEXT, &next);
    unknown_ino = next.st.st_ino;
    owner_rc = NGX_ERROR;
    said_foreign = said_unknown = 0;
    trace[0] = '\0';
    CHECK(load() == NGX_ERROR, "unreadable pending key accepted");
    CHECK(said_unknown && !said_foreign, "unreadable owner called foreign");
    CHECK(trace[0] == '\0', "files changed: %s", trace);
    snap(NEXT, &now);
    CHECK(same_file(&next, &now), "pending key changed");

    /* So does a leftover stage: it may not be ours. */
    reset();
    path = BY_RENAME;
    CHECK(load() == NGX_OK, "no first key");
    put(STAGE, "partial", 7, 0600);
    snap(STAGE, &next);
    unknown_ino = next.st.st_ino;
    trace[0] = '\0';
    CHECK(load() == NGX_OK, "existing key refused");
    CHECK(exists(STAGE), "stage with an unreadable owner removed");
    CHECK(trace[0] == '\0', "files changed: %s", trace);
    snap(STAGE, &now);
    CHECK(same_file(&next, &now), "leftover stage changed");
    unknown_ino = 0;
}


/* A failed write logs its code; a write of 0 bytes has none to log. */
static void
test_write_code(void)
{
    static const struct { ssize_t rc; ngx_err_t err; const char *name; }
    cases[] = { { 0, 0, "write of 0 bytes" }, { -1, ENOSPC, "disk full" } };
    unsigned  i;

    path = BY_RENAME;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        what = cases[i].name;
        reset();
        test_log.log_level = NGX_LOG_WARN;
        write_rc = cases[i].rc;
        write_err = (ngx_err_t) -1;
        CHECK(save() == NGX_ERROR, "save did not fail");
        write_rc = 1;
        test_log.log_level = 0;
        CHECK(write_err == cases[i].err, "logged code %d, want %d",
              (int) write_err, (int) cases[i].err);
        CHECK(!exists(STAGE) && !exists(KEY), "a file is left");
    }

    /* A pending key whose inode cannot be read: the log names the key. */
    what = "stat of pending key fails";
    path = PENDING;
    reset();
    said[0] = '\0';
    test_log.log_level = NGX_LOG_WARN;
    fstat_fails = 1;
    CHECK(save_pending() == NGX_ERROR, "save did not fail");
    fstat_fails = 0;
    test_log.log_level = 0;
    CHECK(strstr(said, "stat pending account key failed: \"") != NULL
          && strstr(said, "/" KEY "\"") != NULL, "said \"%s\"", said);
    CHECK(!exists(STAGE) && !exists(NEXT), "a file is left");
}


static EVP_PKEY *read_file(const char *name);


/* The check before recovery changes a name; a context that cannot be made
 * is named, not only taken as a changed file. */
static void
test_contents_unchanged(void)
{
    struct stat                      st;
    ngx_autocert_account_t           acct;
    ngx_autocert_account_recovery_t  recovery;
    char                             name[NGX_MAX_PATH];
    EVP_PKEY                        *key;

    what = "key contents";
    path = BY_RENAME;
    reset();
    CHECK(load() == NGX_OK, "no first key");
    must(fstatat(dirfd_, KEY, &st, AT_SYMLINK_NOFOLLOW));
    key = read_file(KEY);
    must(key != NULL ? 0 : -1);

    memset(&acct, 0, sizeof(acct));
    memset(&recovery, 0, sizeof(recovery));
    acct.log = &test_log;
    acct.key_path.len = (size_t) snprintf(name, sizeof(name), "%s/" KEY, dir);
    acct.key_path.data = (u_char *) name;
    acct.key = key;
    acct.recovery = &recovery;
    recovery.dfd = dirfd_;
    recovery.key_ino = st.st_ino;
    acct.pool = ngx_create_pool(4096, &test_log);
    must(acct.pool != NULL ? 0 : -1);

    said[0] = '\0';
    test_log.log_level = NGX_LOG_WARN;
    CHECK(ngx_autocert_account_key_contents_unchanged(&acct, 0) == 1,
          "own key changed: %s", said);
    CHECK(strstr(said, "pairwise check") == NULL, "said \"%s\"", said);

    ctx_fails = 1;
    CHECK(ngx_autocert_account_key_contents_unchanged(&acct, 0) == 0,
          "unchecked key taken as unchanged");
    ctx_fails = 0;
    test_log.log_level = 0;
    CHECK(strstr(said, "pairwise check of account key \"") != NULL,
          "said \"%s\"", said);

    ngx_destroy_pool(acct.pool);
    ngx_http_autocert_key_free(key);
}


/* PEM of a new key; the length is returned. */
static size_t
new_pem(char *buf, const char *type, const char *curve, const char *pass,
    int public)
{
    int        n;
    BIO       *bio = BIO_new(BIO_s_mem());
    EVP_PKEY  *key;

    key = curve != NULL ? EVP_PKEY_Q_keygen(NULL, NULL, type, curve)
          : strcmp(type, "RSA") == 0
          ? EVP_PKEY_Q_keygen(NULL, NULL, type, (size_t) 2048)
          : EVP_PKEY_Q_keygen(NULL, NULL, type);
    if (key == NULL) {
        BIO_free(bio);
        return 0;
    }
    must((public ? PEM_write_bio_PUBKEY(bio, key)
          : PEM_write_bio_PrivateKey(bio, key, pass ? EVP_aes_256_cbc() : NULL,
                                     (const unsigned char *) pass,
                                     pass ? (int) strlen(pass) : 0, NULL, NULL))
         == 1 ? 0 : -1);
    n = BIO_read(bio, buf, MAX_PEM);
    must(n > 0 && n < MAX_PEM ? 0 : -1);
    BIO_free(bio);
    EVP_PKEY_free(key);
    return (size_t) n;
}


/* Read an operator's key file and check where it was parsed. */
static ngx_int_t  read_rc;

static EVP_PKEY *
read_file_with_parses(const char *name, unsigned expected_parses)
{
    char       buf[NGX_MAX_PATH];
    BIO       *bio;
    EVP_PKEY  *key = NULL;
    ngx_str_t  file, pem = ngx_null_string;

    file.len = (size_t) snprintf(buf, sizeof(buf), "%s/%s", dir, name);
    file.data = (u_char *) buf;
    logged[0] = '\0';
    said[0] = '\0';
    parses = 0;
    forks = 0;

    read_rc = ngx_autocert_account_read_file(&file, &pem, &test_log);

    CHECK(parses == expected_parses, "%s: parsed here %u times, expected %u",
          name, parses, expected_parses);
    CHECK(strstr(said, "PRIVATE KEY-") == NULL, "%s: key logged", name);
    CHECK((read_rc == NGX_OK) == (pem.data != NULL)
          && pem.data == key_mem, "%s: rc %d, memory %p", name, (int) read_rc,
          (void *) pem.data);
    if (read_rc == NGX_OK) {
        bio = BIO_new_mem_buf(pem.data, (int) pem.len);
        key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        BIO_free(bio);
        CHECK(key != NULL, "%s: not the bytes of a key", name);
    }
    ngx_autocert_account_free_pem(&pem);
    CHECK(pem.data == NULL && pem.len == 0 && key_mem == NULL,
          "%s: not freed", name);
    ngx_autocert_account_free_pem(&pem);
    return key;
}


static EVP_PKEY *
read_file(const char *name)
{
    return read_file_with_parses(name, 0);
}


static void
check_read_failure(const char *reason, ngx_int_t expected)
{
    EVP_PKEY  *key = read_file(VICTIM);

    CHECK(key == NULL && read_rc == expected, "rc %d, want %d",
          (int) read_rc, (int) expected);
    CHECK(strstr((char *) logged, reason) != NULL, "said \"%s\", want \"%s\"",
          logged, reason);
    EVP_PKEY_free(key);
}


static void
refused(const char *reason)
{
    check_read_failure(reason, NGX_DECLINED);
}


/* What nginx's own handler does, and the shell's "trap '' CHLD". */
static volatile sig_atomic_t  reaped, chld_calls;

static void
reap_all(int signo)
{
    int  err = errno;

    (void) signo;
    chld_calls++;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
        reaped++;
    }
    errno = err;
}


/* The child that checks the key. VICTIM holds a good one. */
static void
test_check_process(void)
{
    static const struct {
        const char  *what, *reason;
        int          does, lost;
    } faults[] = {
        { "fork fails", "fork() failed", FORK_FAILS, 0 },
        { "child killed", "ended with signal 9", CHILD_KILLED, 0 },
        { "child exits early", "ended with code 3", CHILD_EXITS, 0 },
        { "result lost", "waitpid() failed", FORK_OK, 1 },
    };
    static const struct {
        const char  *what;
        void       (*handler)(int);
        int          flags, fork_result;
    } dispositions[] = {
        { "handler that reaps every child", reap_all, 0, FORK_OK },
        { "SIGCHLD ignored", SIG_IGN, 0, FORK_OK },
#ifdef SA_NOCLDWAIT
        { "handler with SA_NOCLDWAIT", reap_all, SA_NOCLDWAIT, FORK_OK },
        { "default with SA_NOCLDWAIT", SIG_DFL, SA_NOCLDWAIT, FORK_OK },
        { "fork fails with blocked SA_NOCLDWAIT", reap_all, SA_NOCLDWAIT,
          FORK_FAILS },
#endif
    };
    struct sigaction  sa, old, now;
    sigset_t          mask, blocked, previous_mask;
    EVP_PKEY         *key;
    unsigned          i;

    for (i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
        what = faults[i].what;
        fork_does = faults[i].does;
        lost_child = faults[i].lost;
        key = read_file(VICTIM);
        CHECK(key == NULL && read_rc == NGX_ERROR, "rc %d", (int) read_rc);
        CHECK(strstr((char *) logged, faults[i].reason) != NULL, "said \"%s\"",
              logged);
    }
    fork_does = FORK_OK;
    lost_child = 0;

    what = "waitpid interrupted";
    interrupts = 3;
    key = read_file(VICTIM);
    CHECK(key != NULL && interrupts == 0, "refused: %s", logged);
    EVP_PKEY_free(key);

    memset(&sa, 0, sizeof(sa));
    (void) sigemptyset(&sa.sa_mask);
    must(sigemptyset(&blocked));
    must(sigaddset(&blocked, SIGCHLD));
    for (i = 0; i < sizeof(dispositions) / sizeof(dispositions[0]); i++) {
        what = dispositions[i].what;
        sa.sa_handler = dispositions[i].handler;
        sa.sa_flags = dispositions[i].flags;
        fork_does = dispositions[i].fork_result;
        must(sigprocmask(fork_does == FORK_FAILS ? SIG_BLOCK : SIG_UNBLOCK,
                         &blocked, &previous_mask));
        must(sigaction(SIGCHLD, &sa, &old));
        waited_child = 0;
        reaped = 0;
        key = read_file(VICTIM);
        must(sigaction(SIGCHLD, NULL, &now));
        if (fork_does == FORK_FAILS) {
            CHECK(key == NULL && read_rc == NGX_ERROR, "accepted without child");
            CHECK(strstr((char *) logged, "fork() failed") != NULL,
                  "missing fork error: %s", logged);

        } else {
            CHECK(key != NULL, "refused: %s", logged);
            CHECK(waited_child, "caller did not consume child status");
        }
        CHECK(now.sa_handler == sa.sa_handler, "handler not restored");
#ifdef SA_NOCLDWAIT
        CHECK((now.sa_flags & SA_NOCLDWAIT) == sa.sa_flags,
              "auto-reaping flag not restored");
#endif
        must(sigprocmask(SIG_BLOCK, NULL, &mask));
        CHECK(sigismember(&mask, SIGCHLD) == (fork_does == FORK_FAILS),
              "SIGCHLD mask not restored");
        CHECK(reaped == 0, "handler reaped %d children", (int) reaped);
        if (sa.sa_handler == reap_all) {
            /* Delivery after waitpid is platform dependent; signal explicitly. */
            must(sigprocmask(SIG_UNBLOCK, &blocked, NULL));
            chld_calls = 0;
            must(raise(SIGCHLD));
            CHECK(chld_calls == 1 && reaped == 0,
                  "handler: %d calls, %d reaped", (int) chld_calls,
                  (int) reaped);
        }
        must(sigaction(SIGCHLD, &old, NULL));
        must(sigprocmask(SIG_SETMASK, &previous_mask, NULL));
        EVP_PKEY_free(key);
    }
    fork_does = FORK_OK;
}


static void
test_check_process_mode(const char *good, size_t good_len)
{
    ngx_cycle_t  init_cycle = { 0 }, live_cycle = { 0 };
    void      ***conf_ctx = NULL;
    const struct {
        const char   *what;
        ngx_uint_t    process;
        ngx_cycle_t  *cycle;
        unsigned      inline_parses;
    } cases[] = {
        { "initial configuration", NGX_PROCESS_SINGLE, &init_cycle, 0 },
        { "master reload", NGX_PROCESS_MASTER, &live_cycle, 0 },
        { "single-process reload", NGX_PROCESS_SINGLE, &live_cycle, 1 },
    };
    EVP_PKEY  *key;
    unsigned   i, expected_forks;

    live_cycle.conf_ctx = &conf_ctx;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        what = cases[i].what;
        ngx_process = cases[i].process;
        ngx_cycle = cases[i].cycle;
        expected_forks = 1 - cases[i].inline_parses;

        reset();
        put(VICTIM, good, good_len, 0600);
        key = read_file_with_parses(VICTIM, cases[i].inline_parses);
        CHECK(forks == expected_forks, "valid key: %u forks, expected %u",
              forks, expected_forks);
        CHECK(key != NULL && read_rc == NGX_OK, "valid key refused: %s", logged);
        EVP_PKEY_free(key);

        reset();
        put(VICTIM, "invalid", sizeof("invalid") - 1, 0600);
        key = read_file_with_parses(VICTIM, cases[i].inline_parses);
        CHECK(forks == expected_forks, "invalid key: %u forks, expected %u",
              forks, expected_forks);
        CHECK(key == NULL && read_rc == NGX_DECLINED, "invalid key: rc %d",
              (int) read_rc);
        CHECK(strstr((char *) logged, "parse account key") != NULL,
              "missing parse error: %s", logged);
        EVP_PKEY_free(key);
    }
    ngx_process = NGX_PROCESS_SINGLE;
    ngx_cycle = NULL;
}


/* autocert_account_key: what the reader takes, and what it refuses. */
static void
test_read_file(void)
{
    static const struct {
        const char  *type, *curve;
        int          ok;
    } types[] = {
        { "EC", "P-256", 1 }, { "EC", "P-384", 1 }, { "ML-DSA-65", NULL, 1 },
        { "EC", "P-521", 0 }, { "RSA", NULL, 0 }, { "ED25519", NULL, 0 }
    };
    static char  good[MAX_PEM], pem[MAX_PEM];
    static char  big[NGX_AUTOCERT_ACCOUNT_KEY_LIMIT + 1];
    size_t       good_len, n;
    unsigned     i;
    file_t       before, after;
    EVP_PKEY    *key, *want;
    BIO         *bio;

    test_log.log_level = NGX_LOG_DEBUG;
    path = BY_RENAME;
    good_len = new_pem(good, "EC", "P-384", NULL, 0);
    must(good_len != 0 ? 0 : -1);

    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        what = types[i].curve ? types[i].curve : types[i].type;
        n = new_pem(pem, types[i].type, types[i].curve, NULL, 0);
        if (n == 0) {
            if (types[i].curve != NULL && types[i].ok) {
                fprintf(stderr, "cannot generate required %s key fixture\n",
                        what);
                exit(2);
            }
            ERR_clear_error();
            printf("test_account_key: no %s here, not run\n", what);
            continue;
        }
        reset();
        put(VICTIM, pem, n, 0600);
        if (!types[i].ok) {
            refused("parse account key");
            continue;
        }
        snap(VICTIM, &before);
        key = read_file(VICTIM);
        bio = BIO_new_mem_buf(pem, (int) n);
        want = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        BIO_free(bio);
        CHECK(key != NULL && EVP_PKEY_eq(key, want) == 1, "not read: %s",
              logged);
        EVP_PKEY_free(want);
        EVP_PKEY_free(key);
        snap(VICTIM, &after);
        CHECK(same_file(&before, &after), "file changed");
    }

    reset();
    put(VICTIM, good, good_len, 0600);
    test_check_process();
    test_check_process_mode(good, good_len);

    what = "read-only file";
    reset();
    put(VICTIM, good, good_len, 0400);
    key = read_file(VICTIM);
    CHECK(key != NULL, "refused: %s", logged);
    EVP_PKEY_free(key);

    for (i = 1; i <= 077; i <<= 1) {
        what = "open mode";
        reset();
        put(VICTIM, good, good_len, 0600 | i);
        refused("has group/other permissions");
    }

    what = "owner";
    reset();
    put(VICTIM, good, good_len, 0600);
    snap(VICTIM, &before);
    unknown_ino = before.st.st_ino;
    owner_rc = NGX_DECLINED;
    refused("is not owned by");
    what = "owner check fails";
    owner_rc = NGX_ERROR;
    check_read_failure("owner could not be checked", NGX_ERROR);
    unknown_ino = 0;

    what = "size";
    reset();
    put(VICTIM, "", 0, 0600);
    refused("bad size");
    reset();
    memset(big, '\n', sizeof(big));
    memcpy(big, good, good_len);
    put(VICTIM, big, NGX_AUTOCERT_ACCOUNT_KEY_LIMIT, 0600);
    key = read_file(VICTIM);
    CHECK(key != NULL, "refused at the limit: %s", logged);
    EVP_PKEY_free(key);
    reset();
    put(VICTIM, big, NGX_AUTOCERT_ACCOUNT_KEY_LIMIT + 1, 0600);
    refused("bad size");

    what = "content";
    reset();
    put(VICTIM, "not a key\n", 10, 0600);
    refused("parse account key");
    reset();
    put(VICTIM, good, good_len / 2, 0600);
    refused("parse account key");
    reset();
    n = new_pem(pem, "EC", "P-256", NULL, 1);
    put(VICTIM, pem, n, 0600);
    refused("parse account key");
    reset();
    n = new_pem(pem, "EC", "P-256", "test", 0);
    put(VICTIM, pem, n, 0600);
    refused("parse account key");

    what = "fstat fails";
    reset();
    put(VICTIM, good, good_len, 0600);
    read_err = 0;
    fstat_fails = 1;
    check_read_failure("fstat account key", NGX_ERROR);
    fstat_fails = 0;
    CHECK(read_err == EIO, "logged code %d", (int) read_err);

    what = "read fails";
    read_err = 0;
    read_fails = 1;
    check_read_failure("read account key", NGX_ERROR);
    read_fails = 0;
    CHECK(read_err == EIO, "logged code %d", (int) read_err);

    what = "allocation fails";
    alloc_fails = 1;
    key = read_file(VICTIM);
    alloc_fails = 0;
    CHECK(key == NULL && read_rc == NGX_ERROR, "rc %d, want %d",
          (int) read_rc, NGX_ERROR);
    EVP_PKEY_free(key);

    what = "short read";
    fstat_extra = 1;
    check_read_failure("short read on account key", NGX_ERROR);
    fstat_extra = 0;

    what = "read interrupted";
    read_intr = 1;
    key = read_file(VICTIM);
    CHECK(key != NULL && read_intr == 0, "refused: %s", logged);
    EVP_PKEY_free(key);

    what = "object";
    reset();
    refused("open account key");
    must(mkfifoat(dirfd_, VICTIM, 0600));
    refused("is not a regular file");
    reset();
    put(KEY, good, good_len, 0600);
    must(symlinkat(KEY, dirfd_, VICTIM));
    refused("open account key");
    reset();
    put(KEY, good, good_len, 0600);
    must(symlinkat(".", dirfd_, VICTIM));
    CHECK(read_file(VICTIM "/" KEY) == NULL, "symlinked directory followed");

    what = "handles";
    observe_fd = 1;
    observed_fd = -1;
    key = read_file(KEY);
    CHECK(key != NULL && read_rc == NGX_OK, "valid key refused: %s", logged);
    EVP_PKEY_free(key);
    CHECK(observed_fd >= 0 && fcntl(observed_fd, F_GETFD) == -1
          && errno == EBADF, "descriptor left after a good key");
    must(fchmodat(dirfd_, KEY, 0640, 0));
    observed_fd = -1;
    CHECK(read_file(KEY) == NULL, "accepted");
    CHECK(observed_fd >= 0 && fcntl(observed_fd, F_GETFD) == -1
          && errno == EBADF, "descriptor left after a refused key");
    observe_fd = 0;
    reset();
}


#define NONCE(n)  "bm9uY2U" n
#define LOOKUP    "{\"onlyReturnExisting\":true}"

static unsigned   ends;                 /* calls of the account's handler */
static ngx_int_t  end_rc;


static void
ended(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    (void) acct;
    ends++;
    end_rc = rc;
}


/* A decoded member of the JWS sent last, "" when it has none. */
static const char *
sent_part(const char *name)
{
    static u_char  out[16384];
    const char    *p, *e;
    char           head[32];
    ngx_str_t      src, dst;

    (void) snprintf(head, sizeof(head), "\"%s\":\"", name);
    p = strstr(sent.body, head);
    e = p != NULL ? strchr(p + strlen(head), '"') : NULL;
    if (e == NULL) {
        return "";
    }
    src.data = (u_char *) p + strlen(head);
    src.len = (size_t) (e - p) - strlen(head);
    dst.data = out;
    if (ngx_decode_base64url(&dst, &src) != NGX_OK) {
        return "";
    }
    out[dst.len] = '\0';
    return (char *) out;
}


static int
sent_eab(void)
{
    const char  *p = sent_part("payload");

    return strstr(p, "\"termsOfServiceAgreed\":true") != NULL
           && strstr(p, "\"externalAccountBinding\":{") != NULL
           && strstr(p, "onlyReturnExisting") == NULL;
}


static int
sent_nonce(const char *nonce)
{
    char  member[64];

    (void) snprintf(member, sizeof(member), "\"nonce\":\"%s\"", nonce);
    return strstr(sent_part("protected"), member) != NULL;
}


/* Check the public JWK's x coordinate in the protected header.
 * ci/tests/e2e/mock-account-key.sh verifies the JWS signature. */
static int
sent_protected_jwk_x_matches(EVP_PKEY *key)
{
    ngx_pool_t  *pool = ngx_create_pool(4096, &test_log);
    ngx_str_t    jwk;
    char         x[128];
    const char  *p, *e;
    int          found = 0;

    must(pool != NULL
         && ngx_http_autocert_jwk_public(pool, key, &jwk) == NGX_OK ? 0 : -1);
    p = (const char *) ngx_strnstr(jwk.data, "\"x\":\"", jwk.len);
    e = p != NULL ? memchr(p + 5, '"', (size_t) ((char *) jwk.data + jwk.len
                                                 - p - 5))
                  : NULL;
    if (e != NULL && (size_t) (e - p) + 1 < sizeof(x)) {
        memcpy(x, p, (size_t) (e - p) + 1);
        x[e - p + 1] = '\0';
        found = strstr(sent_part("protected"), x) != NULL;
    }
    ngx_destroy_pool(pool);
    return found;
}


static u_char     fixed[MAX_PEM], fixed_was[MAX_PEM];
static ngx_str_t  fixed_pem = { 0, fixed };


/* register(), then what the directory and newNonce replies lead to. The key
 * is the operator's one, or NULL for account.key of the store. */
static void
begin(ngx_autocert_account_t *acct, EVP_PKEY *key, int eab)
{
    static char  name[NGX_MAX_PATH];
    ngx_str_t    nonce = ngx_string(NONCE("x"));

    memset(acct, 0, sizeof(*acct));
    memset(&sent, 0, sizeof(sent));
    said[0] = '\0';
    outcome = NOTHING;
    ends = 0;
    end_rc = NGX_ABORT;

    acct->log = &test_log;
    acct->handler = ended;
    if (key != NULL) {
        acct->fixed_pem = fixed_pem;
    }
    acct->key_type = NGX_HTTP_AUTOCERT_CRYPTO_P384;
    acct->key_path.len = (size_t) snprintf(name, sizeof(name), "%s/" KEY, dir);
    acct->key_path.data = (u_char *) name;
    ngx_str_set(&acct->directory_url, "https://ca.test/directory");
    if (eab) {
        ngx_str_set(&acct->eab_kid, "eab-1");
        ngx_str_set(&acct->eab_hmac_key,
                    "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY");
    }

    must(ngx_autocert_account_register(acct) == NGX_OK ? 0 : -1);
    CHECK(sent.count == 1
          && strcmp(sent.url, "https://ca.test/directory") == 0,
          "%u requests, first to %s", sent.count, sent.url);

    ngx_str_set(&acct->new_nonce_url, "https://ca.test/nonce");
    ngx_str_set(&acct->new_account_url, "https://ca.test/account");
    must(ngx_autocert_account_set_nonce(acct, &nonce) == NGX_OK ? 0 : -1);
    must(ngx_autocert_account_post_account(acct) == NGX_OK ? 0 : -1);
    CHECK(sent.count == 2 && sent.handler == ngx_autocert_account_register_done,
          "%u requests after newAccount", sent.count);
}


/* One reply to this shipped handler. */
static void
reply_to(ngx_autocert_acme_handler_pt handler, ngx_autocert_account_t *acct,
    ngx_int_t rc, ngx_uint_t status, const char *body, const char *nonce,
    const char *location)
{
    const char                   *names[3], *values[3];
    unsigned                      i;
    ngx_pool_t                   *pool = ngx_create_pool(4096, &test_log);
    ngx_array_t                  *headers;
    ngx_autocert_acme_header_t   *h;
    ngx_autocert_acme_request_t  *req;

    must(pool != NULL ? 0 : -1);
    req = ngx_pcalloc(pool, sizeof(*req));
    headers = ngx_array_create(pool, 3, sizeof(*h));
    must(req != NULL && headers != NULL ? 0 : -1);

    names[0] = "Content-Type";
    names[1] = "Replay-Nonce";
    names[2] = "Location";
    values[0] = status >= 400 ? PROBLEM : "application/json";
    values[1] = nonce;
    values[2] = location;
    for (i = 0; i < 3; i++) {
        if (values[i] != NULL) {
            h = ngx_array_push(headers);
            must(h != NULL ? 0 : -1);
            h->name.data = (u_char *) names[i];
            h->name.len = strlen(names[i]);
            h->value.data = (u_char *) values[i];
            h->value.len = strlen(values[i]);
        }
    }

    req->pool = pool;
    req->data = acct;
    req->status = status;
    req->body_out.data = (u_char *) body;
    req->body_out.len = strlen(body);
    req->headers = headers;
    handler(req, rc);                                     /* frees the pool */
}


/* One newAccount reply. */
static void
reply(ngx_autocert_account_t *acct, ngx_int_t rc, ngx_uint_t status,
    const char *body, const char *nonce, const char *location)
{
    reply_to(ngx_autocert_account_register_done, acct, rc, status, body, nonce,
             location);
}


static void
found(ngx_autocert_account_t *acct, ngx_uint_t status)
{
    reply(acct, NGX_OK, status, "{}", NONCE("z"), KID);
    CHECK(ends == 1 && end_rc == NGX_OK && acct->kid.len == sizeof(KID) - 1
          && memcmp(acct->kid.data, KID, acct->kid.len) == 0,
          "%u ends, rc %d, kid \"%.*s\"", ends, (int) end_rc,
          (int) acct->kid.len, acct->kid.len ? (char *) acct->kid.data : "");
}


static void
failed(unsigned requests)
{
    CHECK(ends == 1 && end_rc == NGX_ERROR, "%u ends, rc %d", ends,
          (int) end_rc);
    CHECK(sent.count == requests && outcome == NOTHING,
          "%u requests, want %u; then %s", sent.count, requests,
          outcome_name[outcome]);
}


#if (NGX_THREADS)
/* A rollover that is asked for at a CA without keyChange is said, and the
 * account goes on with its key; with the URL the rollover starts. */
static void
test_rollover_url(void)
{
    static const struct {
        ngx_uint_t  rollover, url;
        ngx_int_t   rc;         /* the stub of the rollover fails */
        unsigned    warned;
    } c[] = {
        { 1, 0, NGX_OK, 1 },
        { 1, 1, NGX_ERROR, 0 },
        { 0, 0, NGX_OK, 0 },
    };
    ngx_autocert_account_t  acct;

    test_log.log_level = NGX_LOG_WARN;
    what = "rollover without keyChange";
    for (step = 0; step < sizeof(c) / sizeof(c[0]); step++) {
        reset();
        begin(&acct, NULL, 0);
        acct.rollover = c[step].rollover;
        acct.rollover_new = 1;
        if (c[step].url) {
            ngx_str_set(&acct.key_change_url, "https://ca.test/key");
        }
        said[0] = '\0';
        reply(&acct, NGX_OK, 200, "{}", NONCE("z"), KID);
        CHECK(ends == 1 && end_rc == c[step].rc, "%u ends, rc %d", ends,
              (int) end_rc);
        CHECK((strstr(said, "no usable keyChange URL") != NULL)
              == c[step].warned, "log: %s", said);
        ngx_autocert_account_free(&acct);
    }
    step = 0;
    test_log.log_level = 0;
}
#endif


/* A directory reply, with each copy of a URL failed in turn: no memory is not
 * a CA without that endpoint. */
static void
test_directory(void)
{
    static const char  body[] =
        "{\"newNonce\":\"https://ca.test/nonce\","
        "\"newAccount\":\"https://ca.test/account\","
        "\"keyChange\":\"https://ca.test/key\","
        "\"renewalInfo\":\"https://ca.test/ari\"}";
    unsigned                n;
    ngx_autocert_account_t  acct;

    what = "directory";
    for (n = 0; n <= 5; n++) {
        step = n;
        memset(&acct, 0, sizeof(acct));
        memset(&sent, 0, sizeof(sent));
        ends = 0;
        acct.log = &test_log;
        acct.handler = ended;
        acct.rollover = 1;
        acct.pool = ngx_create_pool(4096, &test_log);
        must(acct.pool != NULL ? 0 : -1);
        dups = 0;
        dup_fail_at = n;
        reply_to(ngx_autocert_account_directory_done, &acct, NGX_OK, 200, body,
                 NULL, NULL);
        dup_fail_at = 0;
        if (n >= 1 && n <= 4) {
            CHECK(ends == 1 && end_rc == NGX_ERROR && sent.count == 0,
                  "copy %u of %u failed: %u ends, rc %d, %u requests", n, dups,
                  ends, (int) end_rc, sent.count);
            ngx_autocert_account_free(&acct);
            continue;
        }
        CHECK(dups == 4 && ends == 0 && sent.count == 1
              && strcmp(sent.url, "https://ca.test/nonce") == 0,
              "%u copies, %u ends, %u requests", dups, ends, sent.count);
        CHECK(acct.key_change_url.len == sizeof("https://ca.test/key") - 1
              && memcmp(acct.key_change_url.data, "https://ca.test/key",
                        acct.key_change_url.len) == 0,
              "wrong keyChange URL");
        CHECK(acct.renewal_info_url.len == sizeof("https://ca.test/ari") - 1
              && memcmp(acct.renewal_info_url.data, "https://ca.test/ari",
                        acct.renewal_info_url.len) == 0,
              "wrong renewalInfo URL");
        ngx_autocert_account_free(&acct);
    }
    step = 0;
}


/* The newNonce reply before a signed POST: the log names what failed. */
static void
test_renonce(void)
{
    static const struct {
        ngx_uint_t   status;
        ngx_int_t    send_rc;
        unsigned     retried;
        const char  *want;      /* NULL: the POST was sent */
    } c[] = {
        { 204, NGX_OK, 0, NULL },
        { 204, NGX_ERROR, 0, "autocert: sending a POST failed\n" },
        { 204, NGX_ERROR, 1,
          "autocert: sending a POST (badNonce retry) failed\n" },
        { 500, NGX_OK, 0, "autocert: nonce request for a POST failed\n" },
        { 500, NGX_OK, 1,
          "autocert: nonce request for a POST (badNonce retry) failed\n" },
    };
    ngx_autocert_account_t  acct;

    what = "nonce for a POST";
    test_log.log_level = NGX_LOG_DEBUG;
    for (step = 0; step < sizeof(c) / sizeof(c[0]); step++) {
        memset(&acct, 0, sizeof(acct));
        acct.log = &test_log;
        acct.post_retried = c[step].retried;
        acct.pool = ngx_create_pool(4096, &test_log);
        must(acct.pool != NULL ? 0 : -1);
        send_post_rc = c[step].send_rc;
        post_fails = 0;
        posts = 0;
        said[0] = '\0';
        reply_to(ngx_autocert_account_renonce_done, &acct, NGX_OK,
                 c[step].status, "", NONCE("p"), NULL);
        CHECK(post_fails == (c[step].want != NULL), "%u failures", post_fails);
        CHECK(posts == (c[step].status == 204), "%u POSTs", posts);
        CHECK(strcmp(said, c[step].want ? c[step].want : "") == 0, "log: %s",
              said);
        ngx_autocert_account_free(&acct);
    }
    send_post_rc = NGX_OK;
    step = 0;
}


/* autocert_account_key at the CA: the lookup, then at most one registration
 * with the EAB credential; the operator's key and the store stay as they
 * are. */
static void
test_account_option(void)
{
    static const struct {
        const char  *what;
        ngx_int_t    rc;
        ngx_uint_t   status;
        const char  *body;
    } refusals_[] = {
        { "lookup: longer binding type", NGX_OK, 403,
          ERR("externalAccountRequired2") },
        { "lookup: shorter binding type", NGX_OK, 403,
          ERR("externalAccountRequire") },
        { "lookup: unauthorized", NGX_OK, 403, ERR("unauthorized") },
        { "lookup: server error", NGX_OK, 500, ERR("serverInternal") },
        { "lookup: no-account type on server error", NGX_OK, 500,
          ERR("accountDoesNotExist") },
        { "lookup: binding type on server error", NGX_OK, 503,
          ERR("externalAccountRequired") },
        { "lookup: no reply", NGX_ERROR, 0, "" },
        { "lookup: broken reply", NGX_ERROR, 400, ERR("accountDoesNotExist") },
        { "lookup: longer type", NGX_OK, 400, ERR("accountDoesNotExist2") },
        { "lookup: shorter type", NGX_OK, 400, ERR("accountDoesNotExis") },
        { "lookup: no type", NGX_OK, 400, "{}" },
        { "lookup: 200 without Location", NGX_OK, 200, "{}" },
    };
    static file_t           before[3], after;
    static const char      *names[] = { KEY, NEXT, STAGE };
    EVP_PKEY               *key;
    ngx_autocert_account_t  acct;
    unsigned                i;

    fixed_pem.len = new_pem((char *) fixed, "EC", "P-384", NULL, 0);
    must(fixed_pem.len != 0 ? 0 : -1);
    memcpy(fixed_was, fixed, sizeof(fixed));
    must(ngx_http_autocert_key_from_pem(&fixed_pem, &key) == NGX_OK ? 0 : -1);
    path = BY_RENAME;
    step = 0;
    test_log.log_level = NGX_LOG_DEBUG;

    what = "lookup finds the account";
    reset();
    begin(&acct, key, 1);
    CHECK(strcmp(sent_part("payload"), LOOKUP) == 0, "sent %s",
          sent_part("payload"));
    CHECK(sent_protected_jwk_x_matches(key), "wrong x in the protected JWK");
    CHECK(sent_nonce(NONCE("x")), "nonce not used: %s",
          sent_part("protected"));
    CHECK(strstr(said, "using account key") != NULL, "key source not logged");
    found(&acct, 200);
    CHECK(sent.count == 2, "%u requests", sent.count);
    CHECK(strstr(said, "for \"accounturi\" in a CAA record") != NULL,
          "no accounturi hint: %s", said);
    CHECK(!exists(KEY) && !exists(NEXT) && !exists(STAGE), "a key file made");
    ngx_autocert_account_free(&acct);

    what = "no account, nonce in the reply";
    begin(&acct, key, 1);
    reply(&acct, NGX_OK, 400, ERR("accountDoesNotExist"), NONCE("y"), NULL);
    CHECK(sent.count == 3 && ends == 0 && outcome == NOTHING,
          "%u requests, %u ends", sent.count, ends);
    CHECK(sent_eab() && sent_protected_jwk_x_matches(key)
          && sent_nonce(NONCE("y")),
          "registration: %s", sent_part("payload"));
    CHECK(strstr(said, "registering one") != NULL, "not logged");
    found(&acct, 201);
    ngx_autocert_account_free(&acct);

    for (i = 0; i < 2; i++) {
        ngx_str_t  nonce = ngx_string(NONCE("n"));

        what = i ? "no account, unusable nonce" : "no account, no nonce";
        begin(&acct, key, 1);
        reply(&acct, NGX_OK, 400, ERR("accountDoesNotExist"),
              i ? "not a nonce" : NULL, NULL);
        CHECK(sent.count == 2 && ends == 0 && outcome == PROBE,
              "%u requests, %u ends, %s", sent.count, ends,
              outcome_name[outcome]);
        /* What the newNonce reply does. */
        must(ngx_autocert_account_set_nonce(&acct, &nonce) == NGX_OK ? 0 : -1);
        must(ngx_autocert_account_post_account(&acct) == NGX_OK ? 0 : -1);
        CHECK(sent_eab() && sent_nonce(NONCE("n")), "registration: %s",
              sent_part("payload"));
        found(&acct, 201);
        ngx_autocert_account_free(&acct);
    }

    what = "badNonce in the lookup and in the registration";
    begin(&acct, key, 1);
    reply(&acct, NGX_OK, 400, ERR("badNonce"), NONCE("a"), NULL);
    CHECK(sent.count == 3 && strcmp(sent_part("payload"), LOOKUP) == 0
          && sent_nonce(NONCE("a")), "lookup not sent again");
    reply(&acct, NGX_OK, 400, ERR("accountDoesNotExist"), NONCE("b"), NULL);
    CHECK(sent.count == 4 && sent_eab() && sent_nonce(NONCE("b")),
          "%u requests, no registration", sent.count);
    reply(&acct, NGX_OK, 400, ERR("badNonce"), NONCE("c"), NULL);
    CHECK(sent.count == 5 && ends == 0 && sent_eab() && sent_nonce(NONCE("c")),
          "%u requests, %u ends: registration not sent again", sent.count,
          ends);
    reply(&acct, NGX_OK, 400, ERR("badNonce"), NONCE("d"), NULL);
    failed(5);
    ngx_autocert_account_free(&acct);

    what = "no account after the lookup, again";
    begin(&acct, key, 1);
    reply(&acct, NGX_OK, 400, ERR("accountDoesNotExist"), NONCE("y"), NULL);
    reply(&acct, NGX_OK, 400, ERR("accountDoesNotExist"), NONCE("z"), NULL);
    failed(3);
    ngx_autocert_account_free(&acct);

    for (i = 0; i < 2; i++) {
        what = i ? "lookup: externalAccountRequired, 403"
                 : "lookup: externalAccountRequired, 400";
        begin(&acct, key, 1);
        reply(&acct, NGX_OK, i ? 403 : 400, ERR("externalAccountRequired"),
              NONCE("y"), NULL);
        CHECK(sent.count == 3 && ends == 0 && sent_eab()
              && sent_protected_jwk_x_matches(key)
              && sent_nonce(NONCE("y")),
              "%u requests, %u ends: no registration", sent.count, ends);
        CHECK(strstr(said, "registering one") != NULL, "not logged");
        if (sent.count == 3) {
            reply(&acct, NGX_OK, 403, ERR("externalAccountRequired"),
                  NONCE("z"), NULL);
            failed(3);
        }
        ngx_autocert_account_free(&acct);
    }

    for (i = 0; i < sizeof(refusals_) / sizeof(refusals_[0]); i++) {
        what = refusals_[i].what;
        begin(&acct, key, 1);
        reply(&acct, refusals_[i].rc, refusals_[i].status, refusals_[i].body,
              NONCE("y"), NULL);
        failed(2);
        CHECK(strstr(said, "registering one") == NULL, "EAB used");
        ngx_autocert_account_free(&acct);
    }

    what = "operator's key without EAB";
    begin(&acct, key, 0);
    CHECK(strcmp(sent_part("payload"), "{\"termsOfServiceAgreed\":true}") == 0
          && sent_protected_jwk_x_matches(key),
          "wrong protected JWK or payload was %s", sent_part("payload"));
    found(&acct, 201);
    CHECK(strstr(said, "accounturi") != NULL, "no accounturi hint");
    ngx_autocert_account_free(&acct);

    begin(&acct, key, 0);
    reply(&acct, NGX_OK, 400, ERR("accountDoesNotExist"), NONCE("y"), NULL);
    failed(2);
    ngx_autocert_account_free(&acct);

    what = "own key with EAB";
    reset();
    begin(&acct, NULL, 1);
    CHECK(sent_eab(), "sent %s", sent_part("payload"));
    CHECK(exists(KEY), "no account.key");
    found(&acct, 201);
    CHECK(strstr(said, "account registered, kid") != NULL
          && strstr(said, "accounturi") == NULL, "log: %s", said);
    ngx_autocert_account_free(&acct);

    begin(&acct, NULL, 1);
    reply(&acct, NGX_OK, 400, ERR("accountDoesNotExist"), NONCE("y"), NULL);
    failed(2);
    ngx_autocert_account_free(&acct);

    what = "operator's key beside the store's files";
    reset();
    for (i = 0; i < 3; i++) {
        put(names[i], names[i], strlen(names[i]), 0600);
        snap(names[i], &before[i]);
    }
    begin(&acct, key, 1);
    CHECK(sent_protected_jwk_x_matches(key) && acct.recovery == NULL,
          "wrong protected JWK or unexpected recovery");
    found(&acct, 200);
    CHECK(steps == 0, "%u file operations", steps);
    for (i = 0; i < 3; i++) {
        snap(names[i], &after);
        CHECK(same_file(&before[i], &after), "%s changed", names[i]);
    }
    ngx_autocert_account_free(&acct);

    /* The next account, after a retry, needs the same bytes again. */
    what = "borrowed key";
    CHECK(memcmp(fixed, fixed_was, sizeof(fixed)) == 0, "bytes changed");

    what = "operator's key not readable";
    memset(&acct, 0, sizeof(acct));
    memset(&sent, 0, sizeof(sent));
    acct.log = &test_log;
    acct.handler = ended;
    acct.fixed_pem = fixed_pem;
    acct.fixed_pem.len /= 2;
    ngx_str_set(&acct.key_path, "account.pem");
    CHECK(ngx_autocert_account_register(&acct) == NGX_ERROR
          && acct.key == NULL && sent.count == 0, "%u requests", sent.count);
    CHECK(strstr((char *) logged, "parse account key \"account.pem\"") != NULL,
          "said \"%s\"", logged);

    EVP_PKEY_free(key);
    test_log.log_level = 0;
}


int
main(int argc, char **argv)
{
    int    p;
    char  *resolved;

    logged = mmap(NULL, LOGGED + SAID, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    must(logged == MAP_FAILED ? -1 : 0);
    said = (char *) logged + LOGGED;

    /* A fortified realpath() aborts on a buffer under PATH_MAX. */
    resolved = argc == 2 ? realpath(argv[1], NULL) : NULL;
    if (resolved == NULL || strlen(resolved) >= sizeof(dir)) {
        fprintf(stderr, "usage: test_account_key <empty directory>\n");
        free(resolved);
        return 2;
    }
    memcpy(dir, resolved, strlen(resolved) + 1);
    free(resolved);
    dirfd_ = open(dir, O_RDONLY | O_DIRECTORY);
    must(dirfd_ == -1 ? -1 : 0);
    (void) umask(0);
    (void) setvbuf(stdout, NULL, _IOLBF, 0);
    ngx_pagesize = (ngx_uint_t) getpagesize();

    for (p = BY_RENAME; p <= PENDING; p++) {
        path = (path_e) p;
        test_order();
        test_crash();
        test_fault();
        test_planted_key();
        if (path != PENDING) {
            test_stage_object();
            test_leftover();
        }
    }
    /* Again with the native rename refused. */
    refuse_native = 1;
    path = BY_RENAME;
    test_order();
    test_crash();
    test_fault();
    test_planted_key();
    test_stage_object();
    test_leftover();
    refuse_native = 0;
    test_owner();
    test_snap_and_walk();
    test_write_code();
    test_read_file();
    test_contents_unchanged();
    test_account_option();
#if (NGX_THREADS)
    test_rollover_url();
#endif
    reset();
    (void) close(dirfd_);
    test_replies();
    test_directory();
    test_renonce();
    test_parse_nomem();
    test_submit();

    if (failures != 0) {
        printf("test_account_key: %u failures\n", failures);
        return 1;
    }
    printf("test_account_key: OK\n");
    return 0;
}
