# CI: what each check proves

This file explains what runs in CI, what each check proves and does not prove,
which check blocks a merge, and how to run the same thing locally. It is part of
the [Technical README](README.md). The list of jobs and check names on GitHub is
in [.github/CI.md](../.github/CI.md).

## Contents

- [Stages](#stages)
- [What runs when, and what blocks a merge](#what-runs-when-and-what-blocks-a-merge)
- [`build-test.yml`](#build-testyml)
- [`e2e.yml`](#e2eyml)
- [`asan.yml` and `valgrind.yml`](#asanyml-and-valgrindyml)
- [`fuzzing.yml`](#fuzzingyml)
- [`security-scanners.yml`](#security-scannersyml)
- [`lint.yml`](#lintyml)
- [`codeql.yml`](#codeqlyml)
- [`pqc.yml`](#pqcyml)
- [`magnolia-live.yml`](#magnolia-liveyml)
- [`windows-build.yml`](#windows-buildyml)
- [Jobs in `ci-deep.yml`](#jobs-in-ci-deepyml)
- [`bump.yml`, `notify-scheduled-failure.yml`, `dependabot-automerge.yml`](#bumpyml-notify-scheduled-failureyml-dependabot-automergeyml)
- [Own linters](#own-linters)
- [Version pins](#version-pins)

## Stages

```mermaid
flowchart TD
    dev[Commit] --> hook[Pre-commit hook: linters]
    hook --> pr[Pull request]
    pr --> ci[ci.yml: quick checks of what the change touches]
    ci --> gate[gate, repeated as Build&Test / Validation]
    gate -->|required| merge[Merge to master]
    hand[By hand, on a branch] --> deep[ci-deep.yml: everything slow, every server and platform]
    month[Monthly] --> deep
    deep -.->|before a release or a risky merge| merge
    week[Weekly] --> bump[bump.yml: pull request with newer versions]
```

One verdict blocks a merge: every quick check that the change needs has passed. The
slow checks never start on a pull request or after a merge, so a change that can
break one of them needs a run of that part by hand.

## What runs when, and what blocks a merge

`ci.yml` starts on a pull request and calls the workflows below with small settings.
`ci-deep.yml` starts monthly or by hand and calls the same files with large ones. A
called workflow has no trigger of its own, because it would then run twice for one
change. Nothing starts after a merge: the branch has to be up to date before it, so the
merge commit holds the tree that was already tested.

| Workflow | Started by | Why it is where it is |
|---|---|---|
| `ci.yml` | pull request | the only pull request gate |
| `lint.yml` | `ci.yml`, always | the same checks as the pre-commit hook |
| `build-test.yml` | `ci.yml` and `ci-deep.yml` | nginx mainline finds most faults; the other servers follow in CI Deep |
| `security-scanners.yml` | `ci.yml` and `ci-deep.yml` | static analysis is quick |
| `asan.yml` | `ci.yml`, when a source changed, and `ci-deep.yml` | memory faults must show on the pull request; the storm takes longer |
| `fuzzing.yml` | `ci.yml`, when a source changed, and `ci-deep.yml` | a known crash must not come back; finding new ones takes hours |
| `ci-deep.yml` | monthly, manual | the slow checks |
| `e2e.yml` | `ci-deep.yml` | over an hour of tests per server |
| `valgrind.yml` | `ci-deep.yml` | twenty to fifty times slower than a normal run |
| `pqc.yml` | `ci-deep.yml` | builds OpenSSL from source, about an hour together |
| `codeql.yml` | `ci-deep.yml` | the other scanners cover a pull request |
| `windows-build.yml` | `ci-deep.yml` | another platform |
| `magnolia-live.yml` | `ci-deep.yml` | a service on the internet must not decide about a pull request |
| `bump.yml` | weekly, manual | not a gate: it proposes new version pins |
| `notify-scheduled-failure.yml` | after a watched scheduled run fails | separate, so other jobs never get `issues: write` |
| `dependabot-automerge.yml` | every 30 minutes, manual | verifies dependency updates; never merges |

Which runners the jobs use, also for a pull request from a fork, is in
[.github/CI.md](../.github/CI.md).

## `build-test.yml`

One job per server, with one build of the module under `-Wall -Wextra -Werror`:

- **The module works** (`ci/tools/check-module.sh`): it loads, refuses bad
  configuration and accepts good, worker 0 drives the renewals through reloads, and
  it serves HTTP-01 and TLS-ALPN-01 challenges and certificates, without network
  access.
- **Unit tests**, nginx only, because they link its objects. They start a Redis server
  (`SHARED_STORE_REDIS=1`), so the Lua scripts of the shared store run against it.
  Without Redis the job fails. The seal test runs once more as root, for files of
  another owner.
- **Production build**: a build without `AUTOCERT_TEST` rejects the `autocert_test_*`
  directives, hides its helper symbols from other modules and exports the certificate
  hook.
- **Quick e2e tests** (`run-all.sh --quick`): one task of each kind against the Pebble
  test CA, the list `QUICK` in that script.

A pull request does this for nginx mainline; CI Deep also for nginx stable and Angie.

What it does not prove: nothing is issued by a real CA, and most failure paths of the
ACME client are in `e2e.yml` only.

Negative controls include the refused directives and a second run of the HTTP-01
authority test with `autocert on` also set on the comparison server
(`AC_AUTHORITY_AUTOCERT_ON=1`). Its "must not leak" assertions then have to flip, which
shows that they are wired to something.

Local equivalent, with the versions of `.github/versions.env` in the environment:
`ci/tools/build-server.sh nginx "$NGINX_VERSION"`, and then with the `SERVER_BIN` and
`NGX_BUILD_DIR` it prints `ci/tools/check-module.sh`,
`bash ci/tests/unit/run.sh` (add `SHARED_STORE_REDIS=1` for the Lua scripts, which
needs `redis-server`; add `SANITIZE=1` for ASan and UBSan) and
`bash ci/tests/e2e/run-all.sh --quick` (needs Docker for Pebble).

## `e2e.yml`

The complete suite against Pebble, on nginx, on Angie and on a clang build of nginx,
one server after the other. Four jobs divide it by measured duration
(`ci/tests/e2e/weights.tsv`). The job "Every task ran" is red unless every task ran
exactly once and none failed.

Local equivalent: `bash ci/tests/e2e/run-all.sh` with `SERVER_BIN` and `NGX_BUILD_DIR`
set. It needs Docker and `redis-server`; `AC_E2E_SHARD=1/4` runs one of four parts.

## `asan.yml` and `valgrind.yml`

`asan.yml` runs the unit tests under ASan and UBSan. On a pull request `UNIT_QUICK=1`
leaves out the three slowest: the end time of a certificate chain with every
allocation failing once, the runtime store, and the strict worker cache cases. They
still run without a sanitizer there, and with one in CI Deep. CI Deep also reloads a server with a shared store under
ASan, and sends requests to a server for 600 seconds, after
`ci/tools/soak-selftest.sh` showed that this storm can fail. Leak detection and ODR
checking are off; Valgrind is the tool that looks for leaks (see
`ci/tools/sanitizer-env.sh`).

`valgrind.yml` sends the same storm under Memcheck and under Helgrind. Memcheck also
covers the worker cache across disconnect and reload.
`ci/tools/helgrind-selftest.sh` first proves that the semaphore suppression does not
hide real races.

No run covers more than the paths it drives.

## `fuzzing.yml`

Builds libFuzzer targets for the JSON, HTTP and base64url parsers and for the shared
store records and replies. On a pull request it replays past crashes and the corpus;
in CI Deep it fuzzes each target for 3600 seconds (`fuzz_seconds`). Inputs are limited
to 32768 bytes, which is long enough for the allocation budget checks to trigger.

Local equivalent: `bash ci/fuzz/build.sh`, which compiles every harness with `-Werror`
and checks that the fuzzing dictionary is current, and then `ci/fuzz/run.sh`
(see [ci/fuzz/README.md](../ci/fuzz/README.md)).

## `security-scanners.yml`

cppcheck, flawfinder (fails at level 4 and above), Semgrep (`p/c` and
`p/security-audit`, warnings and errors fail) and clang-tidy (`cert-*` and the
security analyzer checks, over every file of `src/`).

These read the code and do not run it, so they prove nothing about behaviour at
run time. clang-tidy needs a configured nginx tree, so no commit hook runs it. Local
equivalent: `ci/tools/ci-build.sh debug none`, then `ci/tools/clang-tidy.sh TREE`.

## `lint.yml`

Installs the linters, runs `ci/linter/selftest.sh`, the tests of the CI tooling
(`ci/tests/tools/run.sh`, the Dependabot tool, the coverage workload), and then
`ci/linter/run-all.sh` for every checker except `c`, which `security-scanners.yml`
covers. The self-test is the negative control: it checks that the checkers go red on
known bad input. A missing tool is an error, not a skip, and so is a selection that
runs nothing. A second job runs gitleaks over the full history.

It is the same entry point as the pre-commit hook
(`git config core.hooksPath .githooks`). See
[ci/linter/README.md](../ci/linter/README.md).

## `codeql.yml`

CodeQL with the `security-extended` queries over `src/`. It does not use
ccache, because CodeQL has to see every compilation. The analyze step succeeds
even when it finds something, so `ci/linter/codeql-sarif-verdict.sh` fails the
job on error-level results; `selftest.sh` checks both directions of that
script. There is no local equivalent of the analysis itself.

## `pqc.yml`

| Jobs | What they prove | Negative control |
|---|---|---|
| Fixture, in three parts | the experimental post-quantum build works against a local test CA | part 1 runs `ci/pqc/test-controls.sh`: a wrong checksum and invalid shard or job counts must be rejected |
| Package fixture | the shared package backend works with nginx | `ci/pqc/test-package-controls.sh` |
| Distro OpenSSL policy | the acceptance policy holds against the OpenSSL of Ubuntu 26.04 | none separate |

They do not prove interoperability with other implementations, browser trust, or
issuance from a real CA (see `ci/pqc/README.md`).

Local equivalent: `bash ci/pqc/run.sh`, with `PQC_SHARD`, `PQC_JOBS` and
`PQC_SOURCE_DIR` to narrow it.

## `magnolia-live.yml`

Requests EC and RSA certificates from a public test CA. When
the service cannot be reached it skips and succeeds, unless `MAGNOLIA_STRICT=1`
is set. The test CA validates nothing, so this does not prove that validation
works. Local equivalent: `bash ci/tests/e2e/magnolia-live.sh` with
`SERVER_BIN` set.

After issuance it compares the directory, certificate and renewalInfo origins.
A warning says when the certificate and renewalInfo URLs do not use the preset's
second origin; the job still passes. Other URLs, such as newNonce, are not
checked, so the warning alone does not show that the preset can drop it. The
certificate URL comes from the debug log, so the server needs `--with-debug`.

## `windows-build.yml`

Builds on Windows with MSVC and with MinGW, on GitHub-hosted runners. Run this part
on a branch that changes the store, the hooks or the process handling.

The MSVC job builds the module statically into nginx and then runs it: HTTP-01,
DNS hook paths and timeout, store permissions and owner, the single-worker
guarantee, and issuance and renewal for an IPv4 address against a native
Pebble. The MinGW job builds, checks the TLS API lookup and does a directive
smoke test. Negative control: `nginx -t` must reject a bogus directive. No
local equivalent is recorded.

## Jobs in `ci-deep.yml`

| Part | What it does |
|---|---|
| guards | a module built for a matching ABI is accepted and one with a changed struct layout is refused (a production crash came from a patched struct); the configuration checks of the experimental directives, on nginx and Angie; an ACME server that sends one byte at a time; the cases that need HTTP/3; renewal without `renameat2` |
| clang | clang builds of nginx and Angie, dynamic and static, a dynamic nginx build with `-flto` under GCC and clang (checking that the objects really hold LTO code), module load and unit tests |
| coverage | measures line coverage; no threshold, but a failed unit test fails it |
| freebsd | 14.5 and 15.2, in a virtual machine: the module builds, loads, issues and renews. FreeBSD has no `renameat2`, so the store takes its other commit path. A broken store must make the run fail |

"Complete run" is green only when every part ran and passed.

Clang and LTO builds are supported and have to work. No performance promise is
made for either.

Local equivalent: `ci/tools/guard-suite.sh abi experimental slow-drip quic no-renameat2`,
`ci/tools/build-clang.sh`, `ci/tools/coverage.sh`; `AUTOCERT_TEST_NO_RENAMEAT2=1` builds the store code of FreeBSD
on Linux.

## `bump.yml`, `notify-scheduled-failure.yml`, `dependabot-automerge.yml`

- `bump.yml` rewrites `.github/versions.env` with
  `ci/tools/bump-versions.sh`, after it verified the signature of each release, and
  opens a pull request, so a new upstream release arrives as a reviewable commit. It
  uses an organization token, because no checks start on a pull request of
  `GITHUB_TOKEN`. Preview locally with
  `--dry-run`.
- `notify-scheduled-failure.yml` opens or comments on an issue labelled
  `ci-scheduled-failure` when a scheduled run of a watched workflow fails or
  times out. The watched list is in the workflow file; see
  [.github/CI.md](../.github/CI.md#notifications).
- `dependabot-automerge.yml` verifies pending updates of pinned actions and,
  when enabled, repairs their sync stamps. It never merges. The reason is in
  [.github/CI.md](../.github/CI.md). Its tool is
  `ci/tools/dependabot_automerge.py`, tested by
  `test_dependabot_automerge.py` in `lint.yml`.

## Own linters

[ci/linter/README.md](../ci/linter/README.md) lists each checker. Besides
general linters there are checks of rules that only this repository knows:
runner labels, port ranges, triggers and secrets of reusable workflows,
reporting of scheduled failures,
documentation drift and sync stamps. Shared files under `.github/` carry a
content hash (`ci/tools/sync-stamp.sh`) so that drift from the common project
skeleton is visible.

PQC CI aggregates completed-case manifests from each fixture shard and the
separate package run in a terminal acceptance job. That job enforces required
case completion and fails when the evidence is missing.

## Version pins

| What | Pinned in |
|---|---|
| nginx and Angie versions and tarball checksums | `.github/versions.env`, moved by `bump.yml`; before this, a new upstream release could turn a green pull request red without any change in it |
| GitHub actions | by commit SHA; Dependabot checks weekly with a 7 day cooldown (`.github/dependabot.yml`) |
| ruff, Semgrep, actionlint | `ci/linter/install-linters.sh`; Semgrep also in the scanner job |
| zizmor, codespell | deliberately not pinned (`install-linters.sh`) |
| gitleaks | `lint.yml` |
| Pebble images | by digest in `ci/tests/e2e/image-pins.sh` |
| PCRE2, zlib, OpenSSL for Windows | `windows-build.yml`; change `DEPS_KEY` with them |
| PQC source archives | by checksum in `ci/pqc` |
