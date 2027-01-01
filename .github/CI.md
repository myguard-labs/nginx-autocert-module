# CI

Two workflows start on their own, plus the weekly version bump and two helpers.
Everything else is a `workflow_call` file that both of them use, so no job exists
twice.

- **`ci.yml`, on a pull request:** quick checks of what the change touches, on nginx
  mainline. A documentation change runs only the linters.
- **`ci-deep.yml`, monthly and by hand:** everything slow, on every supported
  server and platform. Run it on a branch before a release or a risky merge:
  `gh workflow run ci-deep.yml --ref BRANCH`, with `-f part=e2e` for one part.

| Workflow | Pull request | CI Deep |
|---|---|---|
| `lint.yml` | always: the `ci/linter/` checks, the tests of the CI tooling and gitleaks over the full history | |
| `build-test.yml` | nginx mainline: strict `-Werror` build, the module loads, bad config is refused, unit tests, a production build has no test directives, ten e2e tests against Pebble | also nginx stable and Angie |
| `security-scanners.yml` | cppcheck, flawfinder (4 and up), clang-tidy, semgrep (WARNING and up); all block | the same, with newer rules |
| `asan.yml` | source changes: the unit tests under ASan and UBSan, without the three slowest | all unit tests, the shared store reload cases and a 600s request storm |
| `fuzzing.yml` | source changes: replay past crashes and the corpus, seconds | and an hour per target |
| `e2e.yml` | | the complete Pebble suite on nginx, on Angie and on a clang build of nginx |
| `valgrind.yml` | | 600s request storms under Memcheck and Helgrind, and a worker cache reload under Memcheck |
| `pqc.yml` | | the experimental post-quantum support against newer OpenSSL versions |
| `codeql.yml` | | CodeQL, the module's own sources only |
| `windows-build.yml` | | MSVC and MinGW-w64 builds; the MSVC build also issues and renews |
| `magnolia-live.yml` | | EC and RSA issuance from a live test service |
| in `ci-deep.yml` | | guard suite (ABI drift, experimental directives, slow ACME server, QUIC, renewal without `renameat2`), clang and LTO builds, FreeBSD, coverage report |
| `bump.yml` | | weekly instead: opens a pull request with newer pins |
| `notify-scheduled-failure.yml` | | opens an issue when a scheduled run fails |
| `dependabot-automerge.yml` | | every half hour: verifies updates of action pins, see below |

What each check proves, and how to run it locally, is in
[docs/ci.md](../docs/ci.md).

`ci/tools/ci-changes.sh` decides what a change touches; a path it does not know runs
everything. The check `gate` is red when a selected job did not pass or did not run,
and its name stays when jobs change. Branch protection requires
`Build&Test / Validation`, which repeats the verdict of `gate` and always runs,
because GitHub counts a skipped check as passed. The branch must also be up to date
with `master`.

Nothing slow runs on a pull request or on `master`. So run the part of CI Deep that a
change can break: `windows` or `freebsd` for the store and the hooks, `e2e` for the
ACME client, `pqc` for key exchange and certificate selection.

### Strict `require` test builds

The standalone authentication test build accepts supported `require` over TCP
only and rejects a managed `require` server on a QUIC listener, including one
configured for TCP and QUIC. In strict TLS test builds, a managed `require`
connection always does a full TLS 1.3 handshake. It issues no session tickets,
cannot resume a session and disables early data even when the listener enables
it. Other servers on the listener keep their settings.

## Runners

`runs-on` is a hosted runner, or the pool in the organization variable `POOL`. A pull
request from a fork gets a hosted runner as long as it leaves the workflows alone:
GitHub runs its copy of them. So the repository must require approval for all external
contributors, and a reviewer reads workflow changes before approving a run. The pool
runners keep their state between jobs and also build packages.

A hosted runner has OpenSSL 3.0. The strict worker cache cases need 3.5, so a pull
request from a fork leaves them out.

## Notifications

A failed run is red and uploads its logs. In addition:

- A scheduled run of CI Deep that fails posts one message to Discord.
- `notify-scheduled-failure.yml` opens or comments on an issue labelled
  `ci-scheduled-failure` when a scheduled run of `ci-deep.yml` or `bump.yml` fails or
  times out. It also reports a lost runner, where no step in the job can. It is a
  separate workflow, so its `issues: write` never reaches the jobs it watches.
  `ci/linter/lint-ci-schedules.sh` fails on a scheduled workflow that is neither
  watched nor listed.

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
organization's action allowlist. It waits for fresh CI after a stamp repair.
Some pins are used only in CI Deep, such as those of the Windows workflow. Then it
also waits for a run of that part by hand on the same commit, and says which one. A
held update stays open for a maintainer. If `master` moves after the App repairs a stamp,
ask Dependabot to recreate the PR after verifying that it contains no
contributor changes to preserve. If CI was retried with only failed jobs,
rerun all jobs so the latest attempt contains the full job roster.

Missing upstream release tags hold only the affected PR. Other API failures
stop the scan, because a status such as 403 or 503 does not establish that the
failure is limited to one PR.

## Version pins

[`versions.env`](versions.env) is the only place with the nginx and Angie versions and
their digests: `NGINX_VERSION` (mainline), `NGINX_STABLE` and `ANGIE_VERSION`. Every
download is checked against its digest. `bump.yml` moves the pins once a week, after
it verified the signature of the release with the keys in
[`scripts/release-keys/`](scripts/release-keys/), and opens a pull request. That run
tests nginx mainline only; run CI Deep on the branch when the change is more than a
patch release.

Actions are pinned to commit SHAs, and `.github/dependabot.yml` updates them. A file
under `.github/` with a `# sync-sha:` line needs `ci/tools/sync-stamp.sh` after an
edit.

The PQC workflow's terminal acceptance job aggregates completed-case manifests
from every fixture shard and the independent package fixture. Required-case
acceptance fails if a manifest is absent or a required case did not complete.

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

- the CodeQL job: `security-events: write`, to upload SARIF to code scanning.
- `notify-scheduled-failure.yml`: `issues: write`, in its own workflow.
- `dependabot-automerge.yml`: the App token is minted only in the `apply` job,
  inside the `dependabot-automerge` environment, with `contents` and
  `workflows` write.

`bump.yml` opens its PR with the organization secret `GH_SUBMODULE_TOKEN`, not
with the workflow token: checks do not start on a pull request of the latter.

## Traps

Each of these hid a real failure once. Change them only on purpose.

**A number of a manual run is text.** Pass it on as one `${{ fromJSON(...) }}`, or the
called workflow never starts. `ci/linter/lint-ci-inputs.sh` checks this.

**UBSan of GCC writes to stderr, not to `log_path`.** `ci/tools/sanitizer-env.sh` sets
the options and `ci/tools/soak.sh` also reads the error log of the server. A missing
log is a failure there.

**The unit tests link objects of nginx without a sanitizer.** nginx calls `memcpy()`
with NULL and a length of zero, which UBSan stops at. So `asan.yml` has two builds, and
`NGX_BUILD_DIR` must name the right one: with the wrong one the server under ASan loads
a module without it.

**Test binaries need `AUTOCERT_TEST=1` at configure time,** and a release must not have
it. `ci/tools/guard-suite.sh production` checks that build.

**A test that does not apply exits 77.** `run-all.sh` counts it as skipped, and
`ci/tests/e2e/shard.py check` compares the records of all jobs with the declared
tasks, so a task cannot drop out silently.

**Leak detection is off under ASan.** Valgrind looks for leaks. ODR checks are off too:
nginx puts `ngx_module_names` in both the binary and the module.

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
ci/linter/run-all.sh                 # what the pre-commit hook and lint.yml run
bash ci/tests/tools/run.sh           # tests of the CI tooling
ci/tools/build-server.sh nginx "$NGINX_VERSION"   # then check-module.sh and guard-suite.sh
```

The scripts read the versions from the environment:
`set -a; . .github/versions.env; set +a`. The linter table is in
[`../ci/linter/README.md`](../ci/linter/README.md).
