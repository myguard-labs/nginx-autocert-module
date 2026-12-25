# Technical README

This document is for engineers who are new to this code, and for maintainers
who want to know why something is the way it is. It explains how the module
works, why, and what it does not do.

It is not the user manual. For that and for the reference material, see:

- [README.md](../README.md): installation, directives and daily use.
- [API.md](API.md): the runtime certificate API for other modules.
- [metrics.md](metrics.md): the metrics the module exposes.
- [.github/CI.md](../.github/CI.md): the list of CI jobs and check names.
- [ci/linter/README.md](../ci/linter/README.md): the project's own linters.

## Contents

- [Overview](#overview)
- [Source map](#source-map)
- [Runtime](#runtime)
- [Security](#security)
- [Platforms and compatibility](#platforms-and-compatibility)
- [CI](#ci)
- [Keeping this file current](#keeping-this-file-current)

## Overview

<!-- part: Overview -->

## Source map

All sources are in `src/`. `.c` files with a header have their contract in that header.

| File | Contents |
|---|---|
| `ngx_http_autocert_module.c` | Module definition: directives, configuration merge, shared zones, process hooks. |
| `ngx_http_autocert_conf.h` | Configuration structures shared by the module and the accessor. |
| `ngx_autocert_conf.c` | Accessor that gives the driver the settings it needs from the HTTP configuration. |
| `ngx_autocert_shared.h` | The flat interface between configuration and driver, plus shared helpers for store access. |
| `ngx_autocert_driver.c` | The ACME driver on worker 0: singleton lock, scheduler, retries, per-CA state. |
| `ngx_autocert_driver.h` | Entry points of the driver (start, exit, reload). |
| `ngx_autocert_account.c` | ACME account bootstrap and registration. |
| `ngx_autocert_account.h` | Account contract. |
| `ngx_autocert_order.c` | Order, authorisation, finalise, download and storage. |
| `ngx_autocert_order.h` | Order contract. |
| `ngx_autocert_acme.c` | Outbound HTTP/1.1 over TLS client for the CA. |
| `ngx_autocert_acme.h` | Client contract. |
| `ngx_autocert_json.c` | Small JSON reader for ACME responses. |
| `ngx_autocert_json.h` | Reader contract. |
| `ngx_http_autocert_crypto.c` | JOSE/ACME crypto on OpenSSL: keys, signing, thumbprint, CSR. |
| `ngx_http_autocert_crypto.h` | Crypto contract. |
| `ngx_autocert_challenge.c` | Shared-memory store of HTTP-01 tokens. |
| `ngx_autocert_challenge.h` | Token store contract. |
| `ngx_autocert_alpn.c` | Shared-memory store of TLS-ALPN-01 challenge certificates. |
| `ngx_autocert_alpn.h` | Challenge certificate store contract. |
| `ngx_autocert_requests.c` | Shared-memory registry of certificate requests made at run time. |
| `ngx_autocert_requests.h` | Registry contract used by other modules. |
| `ngx_autocert_serve.c` | Per-SNI certificate selection and loading on the handshake. |
| `ngx_autocert_serve.h` | Serving contract. |
| `ngx_autocert_metrics.c` | `autocert_metrics` handler and the order table behind it. |
| `ngx_autocert_metrics.h` | Metrics contract. |
| `ngx_autocert_metrics_fmt.h` | Prometheus text writer, free of HTTP types so it can be unit tested. |
| `ngx_autocert_ident.h` | Classifies names and IP addresses and maps them to store directory names. |
| `ngx_autocert_ratecap.h` | Pure rate-limit and wildcard-cover helpers used by the driver. |
| `ngx_autocert_loadcap.h` | Cap on certificate loads per second per worker on the handshake path. |
| `ngx_autocert_ari.h` | ACME Renewal Information (RFC 9773) helpers for ML-DSA-65 snapshots. |
| `ngx_autocert_pqdue.h` | Renewal-window arithmetic for ML-DSA-65 snapshots. |
| `ngx_autocert_tls_caps.c` | Detects which post-quantum features the TLS library offers. |
| `ngx_autocert_tls_caps.h` | Feature flags and the report of the above. |
| `ngx_autocert_strict_session.h` | Session settings that force a full handshake on strict connections. |
| `ngx_autocert_resolvconf.h` | Parses `nameserver` lines for the default resolver. |
| `ngx_autocert_timeconv.h` | Overflow-safe seconds-to-milliseconds conversion. |
| `ngx_autocert_win32.h` | Windows versions of the file operations the store relies on. |

## Runtime

<!-- part: Runtime -->

## Security

<!-- part: Security -->

## Platforms and compatibility

<!-- part: Platforms and compatibility -->

## CI

### What runs when, and what blocks a merge

`ci.yml` is the only entry point for pull requests. It calls `build-test.yml`,
`security-scanners.yml`, `fuzzing.yml`, `lint.yml` and `codeql.yml` as reusable
workflows, and adds its own PQC and FreeBSD jobs. A called workflow has no
`pull_request:` trigger of its own, because it would then run twice for one
change. `ci.yml` has no `push:` trigger: the branch has to be up to date before
merging, so the merge commit holds the tree that was already tested.

Only one check is required for a merge: `Build&Test / Validation`. Every other
check is advisory to GitHub, but a failure is still expected to be
investigated before merging (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
Job names that contain an nginx or Angie version change with each version bump,
so they cannot be required checks.

| Workflow | Runs on | Why it is where it is |
|---|---|---|
| `ci.yml` | pull request, manual | the single pull request gate |
| `build-test.yml` | via `ci.yml`, push to `master`, daily, weekly, manual | build and behaviour tests on every change |
| `security-scanners.yml` | via `ci.yml`, push to `master`, manual | static analysis on every change |
| `fuzzing.yml` | via `ci.yml`, manual | short parser fuzzing on every change |
| `lint.yml` | via `ci.yml` | the same checks as the pre-commit hook |
| `codeql.yml` | via `ci.yml`, push to `master`, monthly, manual | data flow analysis |
| `magnolia-live.yml` | pull request, daily | separate, so an outside service cannot fail required validation |
| `windows-build.yml` | pull request (path filter), push to `master`, manual | separate, so a red result reads as "the Windows port broke" |
| `ci-deep.yml` | release, monthly, manual | the slow checks |
| `valgrind.yml` | manual | kept off pull requests so it does not occupy the shared runners |
| `asan.yml` | weekly, manual | weekly because it builds from scratch on a shared runner |
| `bump.yml` | weekly, manual | not a gate: it proposes new version pins |
| `notify-scheduled-failure.yml` | after a scheduled `build-test.yml` run fails | separate, so pull request jobs never get `issues: write` |
| `dependabot-automerge.yml` | every 30 minutes, manual | verifies dependency updates; never merges |

Pull requests from forks run on GitHub-hosted runners. The self-hosted runners
keep their state between jobs and are shared with the Debian package builds, so
untrusted code must not run on them.

### `ci.yml`: PQC and FreeBSD jobs

| Jobs | What they prove | Negative control |
|---|---|---|
| PQC shards 1 to 3, PQC fixture | the experimental post-quantum build works against a local test CA; the fixture job is one stable check name that is red unless every shard passed | shard 1 runs `ci/pqc/test-controls.sh`: a wrong checksum and invalid shard or job counts must be rejected |
| PQC package | the shared package backend works with nginx | `ci/pqc/test-package-controls.sh` |
| PQC distro policy | the acceptance policy holds against the OpenSSL of Ubuntu 26.04 | none separate |
| FreeBSD 14.5 and 15.2 | the module builds, loads and issues and renews in a real FreeBSD VM; FreeBSD has no `renameat2`, so the store takes its other commit path | a broken store must make the run fail |

The PQC jobs do not prove interoperability with other implementations, browser
trust, or issuance from a real CA (see `ci/pqc/README.md`).

Local equivalent: `bash ci/pqc/run.sh`, with `PQC_SHARD`, `PQC_JOBS` and
`PQC_SOURCE_DIR` to narrow it. The other commit path of the store can be
exercised on Linux with `AUTOCERT_TEST_NO_RENAMEAT2=1`.

### `build-test.yml`

On every change it runs:

- **Validation**: `bash -n`, `shellcheck`, the sync stamp check, a NUL byte
  check, cppcheck, `git diff --check` and actionlint.
- **Build and load** for nginx and Angie: the module builds, loads and passes
  serve, lifecycle and binary upgrade tests without network access.
- **Guard suite**: a module built for a matching ABI is accepted and one with a
  changed struct layout is refused (a production crash came from a patched
  struct); a production build rejects the `autocert_test_*` directives, hides
  its helper symbols from other modules and exports the certificate hook;
  timeouts for slow clients, QUIC cases, and the HTTP-01 authority check.
- **Unit tests**, once plain and once with ASan and UBSan, so that sanitizer
  findings show on the pull request and not only in the weekly soak.
- **End-to-end tests** of nginx against the Pebble test CA. The cases run one
  after another because their port ranges overlap.

The daily run does Validation only, to catch changes in the runner toolchain.
The Monday run also builds against the stable nginx version, which moves once
a week at most. A manual run can ask for that build with `build_stable`.

What it does not prove: nothing is issued by a real CA. Angie gets a build and
load test on pull requests; its end-to-end tests are in `ci-deep.yml`, because
they took about 11.5 minutes and exercise the same module logic.

Negative controls include the mismatched ABI, the refused test directives and
a second run of the HTTP-01 authority test with `autocert on` also set on the
comparison server (`AC_AUTHORITY_AUTOCERT_ON=1`). Its "must not leak"
assertions then have to flip, which shows that they are wired to something.

Local equivalent: `bash ci/tests/unit/run.sh` (add `SANITIZE=1` for ASan and
UBSan), `bash ci/tests/e2e/run-all.sh` with `SERVER_BIN` set (needs Docker for Pebble).

### `security-scanners.yml`

flawfinder (fails at level 4 and above), Semgrep (`p/c` and
`p/security-audit`, warnings and errors fail), clang-tidy (`cert-*` and the
security analyzer checks) and gitleaks over the full history. gitleaks runs on
a GitHub-hosted runner.

These read the code and do not run it, so they prove nothing about behaviour at
run time. clang-tidy exists only in CI because it needs a configured nginx
tree.

Local equivalent: `ci/linter/lint-c.sh` and the pre-commit hook for gitleaks.

### `fuzzing.yml`

Builds libFuzzer targets for the JSON, HTTP and base64url parsers with clang
and runs each for 30 seconds. Inputs are limited to 32768 bytes so that the
allocation budget checks can trigger. A short run finds regressions, not deep
bugs; the long run is in `ci-deep.yml`. A reusable workflow that nothing calls
never goes red, which is why `ci.yml` calls it on every pull request.

Local equivalent: `bash ci/fuzz/build.sh`. It compiles every harness with
`-Werror` and checks that the fuzzing dictionary is current.

### `lint.yml`

Installs the linters, runs `ci/linter/selftest.sh`, the unit tests of the
Dependabot tool, and then `ci/linter/run-all.sh` for every checker except `c`,
which `security-scanners.yml` covers. The self-test is the negative control: it
checks that the checkers go red on known bad input. A missing tool is an error,
not a skip, and so is a selection that runs nothing.

It is the same entry point as the pre-commit hook
(`git config core.hooksPath .githooks`). See
[ci/linter/README.md](../ci/linter/README.md).

### `codeql.yml`

CodeQL with the `security-extended` queries over `src/`. It does not use
ccache, because CodeQL has to see every compilation. The analyze step succeeds
even when it finds something, so `ci/linter/codeql-sarif-verdict.sh` fails the
job on error-level results; `selftest.sh` checks both directions of that
script. There is no local equivalent of the analysis itself.

### `magnolia-live.yml`

Requests EC and RSA certificates from a public test CA. It is advisory: when
the service cannot be reached it skips and succeeds, unless `MAGNOLIA_STRICT=1`
is set. The test CA validates nothing, so this does not prove that validation
works. Local equivalent: `bash ci/tests/e2e/magnolia-live.sh` with
`SERVER_BIN` set.

### `windows-build.yml`

Builds on Windows with MSVC and with MinGW. It runs on GitHub-hosted runners
and is not a required check. It runs on pull requests only when a file that can
break the Windows build changes.

The MSVC job builds the module statically into nginx and then runs it: HTTP-01,
DNS hook paths and timeout, store permissions and owner, the single-worker
guarantee, and issuance and renewal for an IPv4 address against a native
Pebble. The MinGW job builds, checks the TLS API lookup and does a directive
smoke test. Negative control: `nginx -t` must reject a bogus directive. No
local equivalent is recorded.

### `ci-deep.yml`

Never runs on pull requests. It holds the slow checks:

| Job | What it does |
|---|---|
| fuzz | long fuzzing, 3600 seconds per target by default (`fuzz_seconds`) |
| memcheck, helgrind | Valgrind soak tests of 600 seconds; `ci/tools/helgrind-selftest.sh` first proves that the semaphore suppression does not hide real races |
| scanners | the static analysis gate again |
| coverage | measures test coverage; no threshold, and a failure does not fail the run |
| e2e-angie | the Pebble end-to-end tests on Angie |
| build-clang | clang builds of nginx and Angie, dynamic and static, a dynamic nginx build with `-flto` under GCC and clang (checking that the objects really hold LTO code), module load and unit tests |
| e2e-clang | the Pebble tests on the clang build; it waits for `e2e-angie` only so their ports do not collide |

Clang and LTO builds are supported and have to work. No performance promise is
made for either. Why these builds are checked here and not on every pull
request is not recorded.

Local equivalent: `ci/tools/soak.sh`, `ci/tools/coverage.sh` and
`ci/tools/ci-build.sh`.

### `valgrind.yml` and `asan.yml`

`valgrind.yml` runs a 30 second Memcheck soak of HTTP-01 serving and of the
worker cache across disconnect and reload. `asan.yml` first runs
`ci/tools/soak-selftest.sh`, the control for the test harness, and then a
30 second ASan and UBSan soak. Leak detection and ODR checking are off there;
Valgrind is the tool that looks for leaks (see `ci/tools/sanitizer-env.sh`).
Neither run covers more than the paths it drives.

### `bump.yml`, `notify-scheduled-failure.yml`, `dependabot-automerge.yml`

- `bump.yml` rewrites `.github/versions.env` with
  `ci/tools/bump-versions.sh` and opens a pull request, so a new upstream
  release arrives as a reviewable commit. It uses an organization token because
  `GITHUB_TOKEN` cannot open pull requests there. Preview locally with
  `--dry-run`.
- `notify-scheduled-failure.yml` opens or comments on an issue labelled
  `ci-scheduled-failure` when a scheduled "Build & Test" run fails or times
  out.
- `dependabot-automerge.yml` verifies pending updates of pinned actions and,
  when enabled, repairs their sync stamps. It never merges. The reason is in
  [.github/CI.md](../.github/CI.md). Its tool is
  `ci/tools/dependabot_automerge.py`, tested by
  `test_dependabot_automerge.py` in `lint.yml`.

### Own linters

[ci/linter/README.md](../ci/linter/README.md) lists each checker. Besides
general linters there are checks of rules that only this repository knows:
runner labels, port ranges, triggers and secrets of reusable workflows,
documentation drift and sync stamps. Shared files under `.github/` carry a
content hash (`ci/tools/sync-stamp.sh`) so that drift from the common project
skeleton is visible.

### Version pins

| What | Pinned in |
|---|---|
| nginx and Angie versions and tarball checksums | `.github/versions.env`, moved by `bump.yml`; before this, a new upstream release could turn a green pull request red without any change in it |
| GitHub actions | by commit SHA; Dependabot checks weekly with a 7 day cooldown (`.github/dependabot.yml`) |
| ruff, Semgrep, actionlint | `ci/linter/install-linters.sh`; Semgrep also in the scanner jobs, actionlint also in Validation |
| zizmor, codespell | deliberately not pinned (`install-linters.sh`) |
| gitleaks | `security-scanners.yml` |
| Pebble images | by digest in `ci/tests/e2e/image-pins.sh` |
| PCRE2, zlib, OpenSSL for Windows | `windows-build.yml`; change `DEPS_KEY` with them |
| PQC source archives | by checksum in `ci/pqc` |

## Keeping this file current

A pull request that changes design, behaviour, limits or CI updates this file
in the same pull request (see [CONTRIBUTING.md](../CONTRIBUTING.md)).

`ci/linter/lint-docs-drift.sh` checks that every file in `.github/workflows/`
and in `src/` is named here, and that every relative link in this file points
at something that exists. It cannot tell whether an explanation is still right:
that is for the reviewer. Refer to code by file and function name, not by line
number, because line numbers go stale.
