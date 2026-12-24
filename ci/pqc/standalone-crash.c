/*
 * Inject PQ publication faults in the fixture's nginx. Crash cases use the
 * child process exit; the unsupported-rename case uses seccomp after staging.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>


static int  crash_before, crash_after, crash_stage, fail_flush;
static int  expire_clock, chainexpire_clock, notyet_clock, atstart_clock;
static int  installed, stage_synced, cleanup_failed, clean_unlinked;
static int  installed_fd = -1;
static time_t  atstart_time;
static int  no_replace, no_replace_crash, no_replace_race;
static int  no_replace_alt_crash;
static int  fail_cleanup, fail_cleanup_flush, cleanup_case;
static int  no_replace_filter, no_replace_requested;


static void __attribute__((constructor))
read_crash_point(void)
{
    const char  *point;

    /* nginx replaces environ during startup. */
    point = getenv("PQC_FIXTURE_CRASH");
    crash_before = point != NULL && strcmp(point, "before") == 0;
    crash_after = point != NULL && strcmp(point, "after") == 0;
    crash_stage = point != NULL && strcmp(point, "stage") == 0;
    fail_flush = point != NULL && strcmp(point, "flush") == 0;
    expire_clock = point != NULL && strcmp(point, "expire") == 0;
    chainexpire_clock = point != NULL && strcmp(point, "chainexpire") == 0;
    notyet_clock = point != NULL && strcmp(point, "notyet") == 0;
    atstart_clock = point != NULL && strcmp(point, "atstart") == 0;
    no_replace = point != NULL && strcmp(point, "noreplace") == 0;
    no_replace_crash = point != NULL && strcmp(point, "noreplace-crash") == 0;
    no_replace_race = point != NULL && strcmp(point, "noreplace-race") == 0;
    no_replace_alt_crash = point != NULL
                           && strcmp(point, "noreplace-alt-crash") == 0;
    fail_cleanup = point != NULL
                   && strncmp(point, "noreplace-cleanup", 17) == 0;
    fail_cleanup_flush = point != NULL
                         && strcmp(point, "noreplace-cleanup-flush") == 0;
    cleanup_case = fail_cleanup;
    no_replace_requested = point != NULL
                           && strncmp(point, "noreplace", 9) == 0;
}


/* Apply only after the PQ stage is flushed, so classical store setup is
 * unaffected. The kernel then reports ENOSYS to the real renameat2 syscall. */
static void
install_no_replace_filter(void)
{
    typedef struct seccomp_data  data_t;
    struct sock_filter  filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(data_t, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_renameat2, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog  program = {
        sizeof(filter) / sizeof(filter[0]), filter
    };

    if (no_replace_filter) {
        return;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
        || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == -1)
    {
        _exit(72);
    }
    no_replace_filter = 1;
}


int
linkat(int oldfd, const char *oldpath, int newfd, const char *newpath,
    int flags)
{
    int  (*next)(int, const char *, int, const char *, int);
    int  fd, rc;

    next = (int (*)(int, const char *, int, const char *, int))
           dlsym(RTLD_NEXT, "linkat");
    if (next == NULL) {
        _exit(72);
    }
    if (oldfd == newfd && strcmp(oldpath, "standalone.tmp") == 0
        && strcmp(newpath, "standalone") == 0 && flags == 0)
    {
        fd = openat(newfd, ".fallback-tested", O_WRONLY | O_CREAT | O_EXCL,
                    0600);
        if (fd == -1 || close(fd) == -1) {
            _exit(72);
        }
        if (no_replace_race) {
            fd = openat(newfd, newpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd == -1 || write(fd, "sentinel", 8) != 8 || close(fd) == -1) {
                _exit(72);
            }
        }
        rc = next(oldfd, oldpath, newfd, newpath, flags);
        if (rc == 0) {
            installed = 1;
            installed_fd = newfd;
        }
        if (rc == 0 && no_replace_crash) {
            _exit(74);
        }
        return rc;
    }
    if (no_replace_alt_crash && oldfd == newfd
        && strcmp(oldpath, "alternate-1.tmp") == 0
        && strcmp(newpath, "alternate-1") == 0 && flags == 0)
    {
        /* Both names now hold the complete alternate: crash before the
         * staging name is removed. */
        rc = next(oldfd, oldpath, newfd, newpath, flags);
        if (rc == 0) {
            _exit(75);
        }
        return rc;
    }
    return next(oldfd, oldpath, newfd, newpath, flags);
}


static int
stage_fd(int fd)
{
    char     link[64], target[512];
    char     header[1280], *field;
    struct tm  start = {0};
    int      source;
    ssize_t  len;

    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    len = readlink(link, target, sizeof(target) - 1);
    if (len < (ssize_t) sizeof("/standalone.tmp") - 1) {
        return 0;
    }
    target[len] = '\0';
    if (strcmp(target + len - (sizeof("/standalone.tmp") - 1),
               "/standalone.tmp") != 0)
    {
        return 0;
    }
    if (atstart_clock) {
        source = open(target, O_RDONLY | O_CLOEXEC);
        if (source == -1) {
            _exit(72);
        }
        len = read(source, header, sizeof(header) - 1);
        close(source);
        if (len <= 0) {
            _exit(72);
        }
        header[len] = '\0';
        field = strstr(header, "not_before=");
        if (field == NULL
            || strptime(field + sizeof("not_before=") - 1,
                        "%Y-%m-%dT%H:%M:%SZ", &start) == NULL)
        {
            _exit(72);
        }
        atstart_time = timegm(&start);
        if (atstart_time == (time_t) -1) {
            _exit(72);
        }
    }
    return 1;
}


int
unlinkat(int dirfd, const char *path, int flags)
{
    int  (*next)(int, const char *, int);
    int  rc;

    next = (int (*)(int, const char *, int)) dlsym(RTLD_NEXT, "unlinkat");
    if (next == NULL) {
        _exit(72);
    }
    if (fail_cleanup && installed && dirfd == installed_fd
        && strcmp(path, "standalone.tmp") == 0 && flags == 0)
    {
        fail_cleanup = 0;
        cleanup_failed = 1;
        errno = EIO;
        return -1;
    }
    rc = next(dirfd, path, flags);
    if (rc == 0 && installed && dirfd == installed_fd
        && strcmp(path, "standalone.tmp") == 0 && flags == 0)
    {
        clean_unlinked = 1;
    }
    return rc;
}


static int
record_post_link_flush(int fd)
{
    int  marker;

    if (!cleanup_failed) {
        return 0;
    }

    marker = openat(fd, ".post-link-flush", O_WRONLY | O_CREAT | O_EXCL,
                    0600);
    if (marker == -1 || close(marker) == -1) {
        _exit(72);
    }
    cleanup_case = 0;
    if (fail_cleanup_flush) {
        fail_cleanup_flush = 0;
        errno = EIO;
        return -1;
    }
    return 0;
}


static int
post_install_fsync(int fd)
{
    if (!installed || fd != installed_fd) {
        return 0;
    }
    if (fail_flush) {
        fail_flush = 0;
        errno = EIO;
        return -1;
    }
    if (cleanup_case) {
        return record_post_link_flush(fd);
    }
    return 0;
}


int
fsync(int fd)
{
    int  (*next)(int);
    int  marker;

    next = (int (*)(int)) dlsym(RTLD_NEXT, "fsync");
    if (next == NULL) {
        _exit(72);
    }
    if (post_install_fsync(fd) == -1) {
        return -1;
    }
    if (next(fd) != 0) {
        return -1;
    }
    if (installed && fd == installed_fd && clean_unlinked) {
        marker = openat(fd, ".clean-link-flush",
                        O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (marker == -1 || close(marker) == -1) {
            _exit(72);
        }
        clean_unlinked = 0;
    }
    if (stage_fd(fd)) {
        if (no_replace_requested) {
            install_no_replace_filter();
        }
        if (crash_stage) {
            _exit(73);
        }
        if (expire_clock || chainexpire_clock || notyet_clock || atstart_clock) {
            stage_synced = 1;
        }
    }
    return 0;
}


time_t
time(time_t *value)
{
    time_t  (*next)(time_t *);
    time_t    result;

    next = (time_t (*)(time_t *)) dlsym(RTLD_NEXT, "time");
    if (next == NULL) {
        _exit(72);
    }
    result = next(NULL);
    if ((expire_clock || chainexpire_clock || notyet_clock || atstart_clock)
        && stage_synced
        && result != (time_t) -1)
    {
        result = atstart_clock ? atstart_time
                 : result + (chainexpire_clock ? 36 : expire_clock ? 72 : -72)
                            * 60 * 60;
    }
    if (value != NULL) {
        *value = result;
    }
    return result;
}


int
renameat(int oldfd, const char *oldpath, int newfd, const char *newpath)
{
    int          rc, standalone;
    int        (*next)(int, const char *, int, const char *);

    next = (int (*)(int, const char *, int, const char *))
           dlsym(RTLD_NEXT, "renameat");
    if (next == NULL) {
        _exit(72);
    }

    standalone = oldfd == newfd
                 && strcmp(oldpath, "standalone.tmp") == 0
                 && strcmp(newpath, "standalone") == 0;

    if (standalone && crash_before) {
        _exit(70);
    }

    rc = next(oldfd, oldpath, newfd, newpath);

    if (rc == 0 && standalone) {
        installed = 1;
        installed_fd = newfd;
    }

    if (rc == 0 && standalone && crash_after) {
        _exit(71);
    }

    return rc;
}
