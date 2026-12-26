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
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
static char         trace[256];     /* one letter per operation */
static int          refuse_native;  /* a file system without the rename */
static int          native_declined;
static int          stage_fd = -1;
static ssize_t      write_rc = 1;   /* 0 or -1: every write returns it */
static ngx_err_t    write_err;      /* the code logged for a failed write */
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


static u_char  logged[1024];
static int     said_foreign, said_unknown;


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
    refusals += strstr(fmt, "not application/problem+json") != NULL;

    va_start(args, fmt);
    p = ngx_vslprintf(logged, logged + sizeof(logged) - 1, fmt, args);
    va_end(args);
    *p = '\0';
    if (strstr((char *) logged, "is not owned by") != NULL) {
        said_foreign = 1;
    }
    if (strstr((char *) logged, "owner could not be checked") != NULL) {
        said_unknown = 1;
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


/* Follows a decision, so it records none of its own. */
static void
ngx_autocert_account_finish(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    (void) acct; (void) rc;
}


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


static ngx_int_t
ngx_autocert_account_send_post(ngx_autocert_account_t *acct)
{
    (void) acct;
    return NGX_OK;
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

#include "account_key.inc"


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
    return same_bytes(a, b) && a->st.st_ino == b->st.st_ino
           && a->st.st_mode == b->st.st_mode;
}


static int
complete(file_t *f)
{
    static const char  end[] = "-----END PRIVATE KEY-----\n";
    size_t             n = sizeof(end) - 1;
    BIO               *bio;
    EVP_PKEY          *key;

    if (f->len < (ssize_t) n || !S_ISREG(f->st.st_mode)
        || (f->st.st_mode & 07777) != 0600
        || memcmp(f->data + f->len - n, end, n) != 0)
    {
        return 0;
    }
    bio = BIO_new_mem_buf(f->data, (int) f->len);
    key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    EVP_PKEY_free(key);
    return key != NULL;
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
    CHECK(load() == NGX_ERROR, "foreign key loaded");
    CHECK(said_foreign && !said_unknown, "foreign owner not named");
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
}


int
main(int argc, char **argv)
{
    int    p;
    char  *resolved;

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
    test_write_code();
    reset();
    (void) close(dirfd_);
    test_replies();
    test_parse_nomem();
    test_submit();

    if (failures != 0) {
        printf("test_account_key: %u failures\n", failures);
        return 1;
    }
    printf("test_account_key: OK\n");
    return 0;
}
