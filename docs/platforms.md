# Platforms and compatibility

This file says on which systems, servers and TLS libraries the module runs, what
differs between them, and what CI tests. It is part of the
[Technical README](README.md), which has the summary, the design story and the
[glossary](README.md#glossary).

## Contents

- [Operating systems](#operating-systems)
- [nginx and Angie](#nginx-and-angie)
- [Compilers](#compilers)
- [TLS libraries](#tls-libraries)

## Operating systems

**Problem.** The code for the store, the processes and the DNS hooks depends on
what the operating system offers.

**Choice.** There is one source tree. A difference is handled where the system
differs, mainly in how a new certificate goes live and how a hook is run. The
Windows types are declared in `src/ngx_autocert_win32.h`. The store operations
are in `src/ngx_autocert_shared.h`, next to the POSIX ones.

**Consequence.** The guarantees differ by platform.

| Platform | How a renewed pair goes live | Differences | Tested by |
|---|---|---|---|
| Linux 3.15 or later | the directory is swapped in one `renameat2` call | the reference platform | `build-test.yml` and others |
| FreeBSD (amd64) | two renames; for a short time there is no live directory | other BSDs are untested | `ci.yml`, on FreeBSD 14.5 and 15.2 |
| Windows (x64) | file by file, key before chain | static linking only; hooks run in a Job Object | `windows-build.yml`, with MinGW-w64 and MSVC |

What a crash can leave on each platform, and the rules that follow from it, are
in [Store layout and crash safety](runtime.md#store-layout-and-crash-safety).

## nginx and Angie

- Both are supported, on Linux as a dynamic module (`--with-compat`,
  `--add-dynamic-module`). HTTP SSL support is required; `configure` rejects a
  build without it.
- Angie has its own native `acme` module. The `autocert` directives do not depend
  on it, and both can run side by side.
- CI builds nginx mainline and Angie on pull requests, and nginx stable weekly or
  on request. The exact versions and their checksums are in
  `.github/versions.env`, so that a move to a new release is a reviewed change
  (see [Version pins](ci.md#version-pins)).
- The full ACME test suite runs against nginx on pull requests, and against Angie
  monthly. On pull requests Angie is also built, and its module load and serve
  tests run.
- Hybrid key exchange needs stock nginx 1.29.2 or later, or Angie 1.12.0 or
  later.

## Compilers

GCC is the default compiler. Clang is supported, and both can build with
link-time optimization (LTO). These builds have to work; no promise is made that
they are faster.

## TLS libraries

The module needs OpenSSL 3.0.0 or later. A library that reports an older version
number stops the build. CI does not build against BoringSSL, LibreSSL or AWS-LC.

Which PQC features work depends on the library. `nginx -t` and the log of the
configuration report it (see
[PQC](issuance.md#post-quantum-cryptography-pqc)).
