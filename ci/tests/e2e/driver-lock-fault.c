/*
 * LD_PRELOAD shim for driver-idle-lock.py: fail taking the driver lock while
 * the file named by AC_LOCK_FAULT exists. The file holds the call to fail,
 * "openat" (EMFILE) or "flock" (ENOLCK). Every injected failure appends one
 * byte to <file>.hits.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static char  control[4096];
static char  hits[4096 + 8];

/* nginx replaces the environment later, so read it at load time. */
__attribute__((constructor)) static void
init(void)
{
    const char  *path = getenv("AC_LOCK_FAULT");

    if (path != NULL) {
        snprintf(control, sizeof(control), "%s", path);
        snprintf(hits, sizeof(hits), "%s.hits", control);
    }
}

static int
inject(const char *call, int err)
{
    char     buf[16] = "";
    int      fd;
    ssize_t  n;

    fd = open(control, O_RDONLY | O_CLOEXEC);
    if (fd == -1) {
        return 0;
    }
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0 || strcmp(buf, call) != 0) {
        return 0;
    }

    fd = open(hits, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd == -1 || write(fd, "x", 1) != 1) {
        abort();
    }
    close(fd);

    errno = err;
    return 1;
}

#define WRAP_OPENAT(name)                                                     \
    int                                                                       \
    name(int dfd, const char *path, int flags, ...)                           \
    {                                                                         \
        static int  (*next)(int, const char *, int, ...);                     \
        int           mode = 0;                                               \
        va_list       ap;                                                     \
                                                                              \
        if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {          \
            va_start(ap, flags);                                              \
            mode = va_arg(ap, int);                                           \
            va_end(ap);                                                       \
        }                                                                     \
        if (strcmp(path, ".driver.lock") == 0 && inject("openat", EMFILE)) {  \
            return -1;                                                        \
        }                                                                     \
        if (next == NULL) {                                                   \
            *(void **) &next = dlsym(RTLD_NEXT, #name);                       \
        }                                                                     \
        return next(dfd, path, flags, mode);                                  \
    }

WRAP_OPENAT(openat)
WRAP_OPENAT(openat64)

int
flock(int fd, int operation)
{
    static int  (*next)(int, int);

    if (inject("flock", ENOLCK)) {
        return -1;
    }
    if (next == NULL) {
        *(void **) &next = dlsym(RTLD_NEXT, "flock");
    }
    return next(fd, operation);
}
