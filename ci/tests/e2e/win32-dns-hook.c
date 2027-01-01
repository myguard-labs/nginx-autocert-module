/*
 * dns-01 hook for win32-dns-hook-timeout-reset.py.  Copied to add.exe and
 * remove.exe: the file name picks the role.  Records go beside the exe, as
 * the hook's stdout is NUL.
 *
 * Both first record their arguments in <role>.args, one per line.
 *
 * add:    starts a child, records both pids, then sleeps past the hook timeout.
 * remove: records whether the add hook and its child are gone, exits 0.
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


static char  dir[MAX_PATH];


static void
record(const char *file, const char *mode, const char *text)
{
    char   path[MAX_PATH + 32];
    FILE  *f;

    snprintf(path, sizeof(path), "%s\\%s", dir, file);

    f = fopen(path, mode);
    if (f == NULL) {
        exit(2);
    }

    fprintf(f, "%s\n", text);
    fclose(f);
}


/* "dead" if the recorded process has exited, or exits within 2s */

static const char *
state(const char *file)
{
    char    path[MAX_PATH + 32], line[32];
    FILE   *f;
    DWORD   pid, rc;
    HANDLE  h;

    snprintf(path, sizeof(path), "%s\\%s", dir, file);

    f = fopen(path, "r");
    if (f == NULL) {
        return "unknown";
    }

    if (fgets(line, sizeof(line), f) == NULL) {
        fclose(f);
        return "unknown";
    }

    fclose(f);
    pid = (DWORD) strtoul(line, NULL, 10);

    h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (h == NULL) {
        return GetLastError() == ERROR_INVALID_PARAMETER ? "dead" : "unknown";
    }

    rc = WaitForSingleObject(h, 2000);
    CloseHandle(h);

    return rc == WAIT_OBJECT_0 ? "dead" : "alive";
}


int
main(int argc, char **argv)
{
    char                 self[MAX_PATH] = {0};
    char                 cmd[MAX_PATH + 16], text[64];
    char                *name;
    int                  n;
    STARTUPINFOA         si;
    PROCESS_INFORMATION  pi;

    if (argc > 1 && strcmp(argv[1], "--child") == 0) {
        Sleep(120000);
        return 0;
    }

    if (GetModuleFileNameA(NULL, self, sizeof(self)) == 0) {
        return 2;
    }

    memcpy(dir, self, sizeof(dir));

    name = strrchr(dir, '\\');
    if (name == NULL) {
        return 2;
    }

    *name++ = '\0';

    snprintf(text, sizeof(text), "%.32s.args", name);
    for (n = 1; n < argc; n++) {
        record(text, n == 1 ? "w" : "a", argv[n]);
    }

    if (_stricmp(name, "remove.exe") == 0) {
        snprintf(text, sizeof(text), "remove add=%s child=%s",
                 state("add.pid"), state("child.pid"));
        record("events.log", "a", text);
        return 0;
    }

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    snprintf(cmd, sizeof(cmd), "\"%s\" --child", self);

    if (!CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
    {
        return 2;
    }

    snprintf(text, sizeof(text), "%lu", (unsigned long) pi.dwProcessId);
    record("child.pid", "w", text);

    snprintf(text, sizeof(text), "%lu", (unsigned long) GetCurrentProcessId());
    record("add.pid", "w", text);

    record("events.log", "a", "add start");
    Sleep(120000);
    record("events.log", "a", "add finished-without-being-killed");

    return 0;
}
