# Continuous integration

`ci.yml` is the main pull request entry point. It calls `build-test.yml`,
`security-scanners.yml`, `fuzzing.yml`, `lint.yml` and `codeql.yml` once
per PR.

GitHub enforces one check on `master`: `Build&Test / Validation`, bound to
the GitHub Actions App (`integration_id: 15368`). A check with the same name
from another app does not satisfy it. The branch
must also be up to date with `master` before it can merge. GitHub does not
block a merge on any other check, so look at the full list and fix failures
before you merge.

## Notifications

- A failed run shows as a red check and uploads its artifacts. Nothing else
  notifies on pull request failures.
- `ci-deep.yml` posts to Discord when a job of a scheduled run fails, except
  the `scanners` job, which has no such step. Manual and release runs do not
  post.
- `notify-scheduled-failure.yml` opens or comments on a tracking issue labelled
  `ci-scheduled-failure` when a scheduled run of `build-test.yml`,
  `ci-deep.yml`, `asan.yml`, `codeql.yml`, `bump.yml` or `magnolia-live.yml`
  fails or times out (cancelled runs are skipped). It also reports a lost
  runner, where no step in the job can. `dependabot-automerge.yml` is not
  watched: it runs every half hour and a held update stays visible as an open
  pull request. `ci/linter/lint-ci-schedules.sh` fails on a scheduled workflow
  that is neither watched nor listed. It is a separate `workflow_run` workflow,
  so its `issues: write` never reaches the jobs it watches.

## Runs on every PR (via ci.yml)

| Workflow | Check name on GitHub | Coverage |
|---|---|---|
| `build-test.yml` | `Build&Test / Validation` (required) | shell syntax, ShellCheck, cppcheck, whitespace, workflow lint; also runs daily at 03:17 UTC |
| `build-test.yml` | `Build&Test / Resolve nginx + angie versions` | output plumbing only — pins the mainline nginx and Angie versions the build jobs consume |
| `build-test.yml` | `Build&Test / Build & load (nginx …)` † | latest mainline nginx build, module load, config rejection, no-network serve/lifecycle tests |
| `build-test.yml` | `Build&Test / Build & load (angie …)` † | latest Angie API compile drift guard |
| `build-test.yml` | `Build&Test / Guard suite` | config-rejection and lifecycle guard assertions, ABI-drift guard, `-Werror` strict compile, hidden-symbol check, experimental directive config checks on nginx and Angie |
| `build-test.yml` | `Build&Test / Unit tests` | JOSE, JWK, thumbprint, JWS signing, ACME JSON parser happy paths and malformed-input rejection |
| `build-test.yml` | `Build&Test / Unit tests (ASan+UBSan)` | the same unit suite under AddressSanitizer and UBSan |
| `build-test.yml` | `Build&Test / e2e suite (Pebble) [nginx 1/3]` to `[nginx 3/3]` | Pebble account/order/issuance/renewal/backoff/rate-limit flows, divided over three jobs |
| `build-test.yml` | `Build&Test / e2e shards complete` | every e2e task ran exactly once and none failed |
| `security-scanners.yml` | `Security scanners / Security scanners`, `Security scanners / gitleaks (full history)` | flawfinder gate (`--error-level=4`, so only level 4 and above fails), Semgrep gate (WARNING and ERROR fail) and clang-tidy report |
| `fuzzing.yml` | `Fuzzing / Fuzz regression (30s/target)` | 30s/target libFuzzer run of the JSON/HTTP/base64url ACME parsers and the shared store sealed records and replies |
| `lint.yml` | `Lint / Linters` | ci/linter/ shell, nginx-convention and workflow-syntax checks (excludes the C lens; that's `security-scanners.yml`'s job) |
| `codeql.yml` | `CodeQL / Analyze C` | CodeQL security-extended C/C++ queries, SARIF uploaded to code scanning; also runs monthly (2nd of the month, 04:47 UTC) |
| `ci.yml` | `Experimental PQC shard (1)`, `(2)`, `(3)` | isolated pinned OpenSSL and nginx build with a local test CA, one third of the module-order scenarios each (shard 1 also the other fixtures); no MTC interoperability claim |
| `ci.yml` | `Experimental PQC fixture` | red unless every PQC shard succeeded |
| `ci.yml` | `Experimental PQC package fixture` | pinned shared package backend, nginx and local interoperability controls |
| `ci.yml` | `PQC distro OpenSSL policy` | the unverified-MTC acceptance policy against Ubuntu 26.04's OpenSSL |
| `ci.yml` | `FreeBSD (14.5)`, `FreeBSD (15.2)` | in a FreeBSD VM: build and load the module, store unit tests, issue and renew against Pebble, and a broken store must fail |

† These two job names contain the resolved nginx or Angie version, so the
check name changes with the pin. A ruleset cannot match a name that moves, so
do not add them as required checks.

`build-test.yml`, `codeql.yml` and `security-scanners.yml` also carry their own
bounded `push:`/`schedule:` triggers for direct master coverage; they
deliberately do not carry a standalone `pull_request:` since `ci.yml` already
calls them.

## Outside the `ci.yml` PR gate

| Workflow | Cadence | Coverage |
|---|---|---|
| `magnolia-live.yml` | PRs to `master` + daily 04:17 UTC | Advisory EC and RSA issuance |
| `ci-deep.yml` | monthly (day 2, 03:30 UTC) + release/dispatch | exhaustive fuzz (`FUZZ_SECS`, 3600s default), memcheck/helgrind soak, scanners, non-blocking coverage, angie Pebble e2e, clang (nginx and Angie, dynamic and static, module load, unit suite; dynamic nginx with `-flto` under GCC and clang) and Pebble e2e on the clang build of nginx |
| `valgrind.yml` | manual dispatch | 30s Memcheck-lite soak of the HTTP-01 serve path |
| `asan.yml` | weekly (Sunday 03:45 UTC) + manual | 30s ASan/UBSan soak of the HTTP-01 serve path. ODR and LSan are off: nginx generates `ngx_module_names` into both the binary and the `.so`, and worker shutdown orphans stock event arrays, while the self-hosted LXC runner blocks LSan's `ptrace`. Valgrind owns leak detection; UAF, overflow and all UBSan checks stay armed. The settings are in `ci/tools/sanitizer-env.sh` |
| `bump.yml` | weekly (Monday 04:00 UTC), manual | regenerates the pins in [`versions.env`](versions.env) and opens a PR. Not a gate: it produces a reviewable change instead of letting builds drift onto a new upstream on their own |
| `dependabot-automerge.yml` | every 30 minutes (13 and 43 past the hour), manual | verifies pending Dependabot action-pin updates and repairs their stamps. Never merges (see below) |
| `windows-build.yml` | PRs touching `src/**`, `config`, `ci/tests/unit/test_tls_caps_windows.*`, `ci/tests/unit/test_win32_key_dacl.c`, `ci/tests/e2e/win32-dns-hook*`, the workflow or `.github/versions.env`; push to `master`; manual | native win32 gate, not a required check. MSVC x64 static link against the pinned nginx, then the module must reach `objs/ngx_modules.c`, `nginx -t` must accept `autocert_store_path` and reject a bogus directive. Then `nginx.exe` is started and checked: HTTP-01 challenge serve (exact key authorization, 404s for unknown and nested tokens, `Content-Length`, keepalive framing after a GET with a body), the multi-worker singleton guarantee, RFC 8738 IPv4-literal issuance and a second-issuance renewal that requires a changed certificate serial. All of it runs against a native `pebble-windows-amd64` binary, no Docker. win32 has no `RENAME_EXCHANGE`, so the renewal commit path differs from POSIX and has its own lane. A dns-01 lane lets the add hook overrun `autocert_dns_hook_timeout`: it must be killed with its child, and the remove hook must still succeed. A separate test program checks that a new private key file is owner-only before anything is written to it, in a directory that lets Users read |

The PR gate runs `fuzzing.yml` for 30 seconds per target. The long
campaign runs in `ci-deep.yml`, with `FUZZ_SECS` set to 3600 seconds by
default.

## Dependabot verification

The verification workflow never merges pull requests. GitHub's PR merge APIs
can require an exact head commit, but cannot require the destination branch to
still be `master` when the merge happens. A maintainer merges the verified
update through the normal PR process. Human PRs always use the normal review
process.

The workflow is read-only until the repository variable
`DEPENDABOT_AUTOMERGE_ENABLED` is set to `true`. Stamp repairs need a
dedicated GitHub App installed on this repository only, with Contents and
Workflows write access and no bypass permissions. In a `dependabot-automerge`
Actions environment restricted to the `master` branch, add the App client ID as
the variable `DEPENDABOT_AUTOMERGE_APP_CLIENT_ID` and its private key as the
environment secret `DEPENDABOT_AUTOMERGE_PRIVATE_KEY`. Set the repository
variable `DEPENDABOT_AUTOMERGE_APP_SLUG` to the installed App's slug. Do not put
the private key in a repository-wide secret.

Before setting the enable variable, verify in a disposable repository that an
App-created stamp commit has the matching bot author in REST and GraphQL and a
verified GitHub `web-flow` signature. The next verification run holds a repair
if that provenance does not match.

The readiness check requires an active `master` branch ruleset with the pull
request rule, merge commits allowed, and strict `Build&Test / Validation`
bound to the GitHub Actions App (`integration_id: 15368`). A name match
without that binding is not enough. The repair App must not bypass branch
rules.

The workflow handles only the admitted action pins and does not change the
organization's action allowlist. It waits for fresh CI after a stamp repair,
including the Windows jobs when the Windows workflow changes. A held update
stays open for a maintainer. If `master` moves after the App repairs a stamp,
ask Dependabot to recreate the PR after verifying that it contains no
contributor changes to preserve. If CI was retried with only failed jobs,
rerun all jobs so the latest attempt contains the full job roster.

Missing upstream release tags hold only the affected PR. Other API failures
stop the scan, because a status such as 403 or 503 does not establish that the
failure is limited to one PR.

## Action pins

Third-party actions are pinned to immutable commit SHAs. Check the
`uses:` lines in `.github/workflows/` and `.github/actions/*` for the
effective pins. The settings in `.github/dependabot.yml` control the
update PRs.

## Version pins

[`versions.env`](versions.env) is the single source of truth for the nginx and
Angie versions and their tarball sha256 digests. `build-test.yml` (`resolve`),
the angie and clang jobs of `ci-deep.yml` and `ci/tools/ci-build.sh` all read it, and
every fetch is checked against the recorded digest. Builds therefore no longer
track whatever upstream happens to be serving: an upstream release used to turn
a green PR red with no diff, and two jobs in one run could disagree about the
version. Read the file for the current values; this page does not repeat them.

The file holds three nginx keys: the single version used by every
single-version job, which tracks mainline; stable, which only the
`build-nginx-stable` job of `build-test.yml` builds (weekly or on request); and
mainline, which `compute-versions.sh` writes and no job reads. Angie is pinned to the
tarball from download.angie.software, not the GitHub tag archive, so its digest
is not interchangeable with a github.com one. `bump.yml` owns moving the pins,
using `.github/scripts/compute-versions.sh`.

## Port bands

`ci/tests/e2e/run-all.sh` takes one of twelve blocks of 1000 ports, from 20000 to
31999, below the Linux ephemeral range that starts at 32768. Where a run starts
looking follows from its run ID and shard; `ci/tests/e2e/port-lane.py` passes
over a block that another run holds or in which something listens, before the
first test, and keeps the block until the run ends. `PORT_BASES` in `run-all.sh`
lists the names scripts use for their ports, and every name maps to a port in
the block. Two concurrent jobs on one host therefore do not share a port.

Three scripts need the real ports 80 or 443. They hold port 19999 as a lock, so
they wait for each other. `ci/tests/e2e/shard-selftest.sh` tests all of this, and
the division of the suite, at the start of every e2e job.

## Permissions

Workflows default to `contents: read`. Write scopes are limited to these:

- `codeql.yml` and the CodeQL job in `ci.yml`: `security-events: write`, to
  upload SARIF to code scanning.
- `notify-scheduled-failure.yml`: `issues: write`, in its own workflow.
- `dependabot-automerge.yml`: the App token is minted only in the `apply` job,
  inside the `dependabot-automerge` environment, with `contents` and
  `workflows` write.

`bump.yml` opens its PR with the organization secret `GH_SUBMODULE_TOKEN`, not
with the workflow token.

## Windows builds

CI builds two toolchains (`windows-build.yml`):

- **MinGW-w64 x64:** builds OpenSSL 3.5.4, PCRE2 10.44 and zlib 1.3.1 from pinned
  tarballs with `gcc` and `--crossbuild=win32`, and produces a static
  `nginx.exe`.
- **MSVC x64:** uses vcpkg's `openssl:x64-windows-static`, staged into an
  `openssl/{include,lib}` tree for `configure`. It links with `cl` and `nmake`
  under `-W4 -WX`, then runs `nginx.exe`.

Both use `configure --crossbuild=win32` to avoid MSYS2's `uname` output. Both check
that the module reached `objs/ngx_modules.c` and that `nginx -t` accepts
`autocert_store_path` and rejects a bogus directive.

The MSVC job runs `nginx.exe` end to end. It seeds a token with the test-only
`autocert_test_challenge` directive (only under `AUTOCERT_TEST=1`) and checks the
HTTP-01 answer: the exact key authorization, 404 for unknown and nested tokens,
`Content-Length`, and keepalive framing after a GET with a body. It issues a real
certificate for an IPv4 address against a native `pebble-windows-amd64` (no
Docker) over http-01: the identifier is `ip`, the leaf has an `iPAddress` SAN and
no DNS SAN, and its key matches the stored one. It then issues again over the live
files and checks that the serial changed: on Windows the publish path differs from
Linux (see [Store layout](../README.md#store-layout)).

## Test build

For the tests, configure with `AUTOCERT_TEST=1` in the environment:

```sh
AUTOCERT_TEST=1 ./configure --with-compat --with-debug --with-http_ssl_module \
    --add-dynamic-module=/path/to/nginx-autocert-module
make
```

`AUTOCERT_TEST=1` is read by `./configure` only (it writes
`-DNGX_AUTOCERT_TEST=1` into the Makefile), so do not repeat it on `make`. Use a
full `make`, not `make modules`: the e2e tests in `ci/tests/e2e/*.sh` run the
server binary (`objs/nginx` or `objs/angie`). The harness uses
[Pebble](https://github.com/letsencrypt/pebble) as a local ACME server. The
backoff test reads retry times from the debug log. The experimental directives
need `AUTOCERT_EXPERIMENTAL=1`, set the same way.

The opt-in `ci/tests/e2e/magnolia-live.sh` fixture checks live EC and RSA
issuance, then tries a TLS handshake with each certificate. A library with MTC
support must present it. One without (for example OpenSSL 3.5) must end the
handshake, which the job reports as a warning and never as served. It needs
outbound HTTPS and Python 3 with the `cryptography` package.
nginx sends DNS queries to the literal nameservers in the runner's
`/etc/resolv.conf`; they must resolve the CA hosts and be reachable. Set
`MAGNOLIA_RESOLV_CONF` to another resolver file when needed. The fixture asks
for IPv4 answers and is not part of the default test suite.

## Local validation

```bash
bash -n ci/tests/e2e/*.sh ci/fuzz/*.sh ci/tests/unit/*.sh
shellcheck ci/tests/e2e/*.sh ci/fuzz/*.sh ci/tests/unit/*.sh
cppcheck \
  --enable=warning,performance,portability \
  --error-exitcode=1 \
  --suppress=missingIncludeSystem \
  --suppress=normalCheckLevelMaxBranches \
  --suppress=unusedFunction \
  src/*.c
git diff --check
```

Or run the same checks the pre-commit hook and `lint.yml` run:
`ci/linter/run-all.sh` (enable it locally with
`git config core.hooksPath .githooks`). The linter table is in
[`../ci/linter/README.md`](../ci/linter/README.md).
