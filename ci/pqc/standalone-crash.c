/*
 * Stop only the fixture's nginx at the regular-file replacement boundary.
 * The parent observes the exit through the child process handle.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>


static int  crash_before, crash_after, crash_stage, fail_flush;
static int  expire_clock, chainexpire_clock, notyet_clock, atstart_clock;
static int  installed, stage_synced;
static int  installed_fd = -1;
static time_t  atstart_time;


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
}


static int
stage_fd(int fd)
{
    char     link[64], target[512];
    char     header[512], *field;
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
fsync(int fd)
{
    int  (*next)(int);

    next = (int (*)(int)) dlsym(RTLD_NEXT, "fsync");
    if (next == NULL) {
        _exit(72);
    }
    if (installed && fail_flush && fd == installed_fd) {
        fail_flush = 0;
        errno = EIO;
        return -1;
    }
    if (next(fd) != 0) {
        return -1;
    }
    if (stage_fd(fd)) {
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
