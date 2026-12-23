# Continuous integration

`ci.yml` is the main pull request entry point. It calls `build-test.yml`,
`security-scanners.yml`, `fuzzing.yml`, `lint.yml` and `codeql.yml` once
per PR.

GitHub enforces one check on `master`: `Build&Test / Validation`. The branch
must also be up to date with `master` before it can merge. GitHub does not
block a merge on any other check, so look at the full list and fix failures
before you merge.

## Runs on every PR (via ci.yml)

| Workflow | Check name on GitHub | Coverage |
|---|---|---|
| `build-test.yml` | `Build&Test / Validation` (required) | shell syntax, ShellCheck, cppcheck, whitespace, workflow lint |
| `build-test.yml` | `Build&Test / Resolve nginx + angie versions` | output plumbing only — pins the mainline nginx and Angie versions the build jobs consume |
| `build-test.yml` | `Build&Test / Build & load (nginx …)` † | latest mainline nginx build, module load, config rejection, no-network serve/lifecycle tests |
| `build-test.yml` | `Build&Test / Build & load (angie …)` † | latest Angie API compile drift guard |
| `build-test.yml` | `Build&Test / Guard suite` | config-rejection and lifecycle guard assertions |
| `build-test.yml` | `Build&Test / Unit tests` | JOSE, JWK, thumbprint, JWS signing, ACME JSON parser happy paths and malformed-input rejection |
| `build-test.yml` | `Build&Test / Unit tests (ASan+UBSan)` | the same unit suite under AddressSanitizer and UBSan |
| `build-test.yml` | `Build&Test / e2e suite (Pebble) [nginx]` | Pebble account/order/issuance/renewal/backoff/rate-limit flows |
| `security-scanners.yml` | `Security scanners / Security scanners`, `Security scanners / gitleaks (full history)` | flawfinder gate plus clang-tidy and Semgrep reports |
| `fuzzing.yml` | `Fuzzing / Fuzz regression (30s/target)` | 30s/target libFuzzer run of the JSON/HTTP/base64url ACME parsers |
| `lint.yml` | `Lint / Linters` | ci/linter/ shell, nginx-convention and workflow-syntax checks (excludes the C lens; that's `security-scanners.yml`'s job) |
| `codeql.yml` | `CodeQL / Analyze C` | CodeQL security-extended C/C++ queries, SARIF uploaded to code scanning |
| `ci.yml` | `Experimental PQC shard (1)`, `(2)`, `(3)` | isolated pinned OpenSSL and nginx build with a local test CA, one third of the module-order scenarios each (shard 1 also the other fixtures); no MTC interoperability claim |
| `ci.yml` | `Experimental PQC fixture` | red unless every PQC shard succeeded |
| `ci.yml` | `Experimental PQC package fixture` | pinned shared package backend, nginx and local interoperability controls |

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
| `magnolia-live.yml` | PRs + daily | Advisory EC and RSA issuance |
| `ci-deep.yml` | monthly (day 2) + release/dispatch | exhaustive fuzz (`FUZZ_SECS`, 3600s default), memcheck/helgrind soak, scanners, non-blocking coverage, angie Pebble e2e |
| `valgrind.yml` | manual dispatch | 30s Memcheck-lite soak of the HTTP-01 serve path |
| `asan.yml` | weekly (Sunday 03:45 UTC) + manual | 30s ASan/UBSan soak of the HTTP-01 serve path |
| `bump.yml` | weekly | checks nginx.org/angie.software for newer pins, opens a PR against `.github/versions.env` |
| `windows-build.yml` | every PR touching win32 paths + push | MSVC compile/link and a runtime HTTP-01 challenge-serve smoke test on Windows; runs through its own path filter, not `ci.yml`, and is not a required check |

The PR gate runs `fuzzing.yml` for 30 seconds per target. The long
campaign runs in `ci-deep.yml`, with `FUZZ_SECS` set to 3600 seconds by
default.

## Action pins

Third-party actions are pinned to immutable commit SHAs. Check the
`uses:` lines in `.github/workflows/` and `.github/actions/*` for the
effective pins. The settings in `.github/dependabot.yml` control the
update PRs.

Workflows use read-only permissions for the repository, except for CodeQL/SARIF
upload jobs, which also use `security-events: write`.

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
`git config core.hooksPath .githooks`).
