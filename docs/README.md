# Technical README

How nginx-autocert works inside, why it is built this way, and what it does not
do. The [README](../README.md) in the root of the repository is the user manual:
installation, directives and daily use.

## Summary

**The problem.** A server that speaks TLS needs a certificate signed by a CA, and
that certificate expires. With a separate ACME client, several things have to
fit together: the client and its schedule, the way the server answers the check
of the CA, the files both sides use, and usually a reload after each
renewal.

**The approach.** nginx-autocert is one module for nginx and Angie that does the
whole job inside the server. You write `autocert on;` in a `server` block. The
module takes the names from `server_name`, proves to the CA that the server
controls them, stores the certificates on disk, serves them, and renews them
before they expire. One worker process talks to the CA. All workers serve the
certificates.

**What sets it apart.**

- *Nothing beside the server.* There is no second program and no scheduled job.
- *No reload after a renewal.* Workers notice the new files and use them on a
  later handshake.
- *A key and its chain stay together.* A crash during a renewal never leads to a
  key being served with the wrong chain. On Linux both files change in one step.
- *Restraint towards the CA.* A failed name waits longer after each failure. An
  accepted order that the CA delays is normally finished later, not requested
  again.
- *Names can arrive while the server runs.* Another module can ask for a
  certificate for a host that is not in the configuration.
- *Post-quantum beside classical.* Hybrid key exchange can be preferred, and
  experimental builds can add an ML-DSA-65 certificate. In `auto`, a client
  without support keeps getting the classical certificate. The authentication
  test build's `require` mode uses PQ certificates with a version 3 snapshot
  that records a fresh TLS-ALPN-01 validation over hybrid TLS. The CA must
  validate a new challenge for each strict order, including renewal.

**What it does not do.**

- It works on one order at a time, over all names and CAs. A slow CA or DNS wait
  delays the orders behind it.
- It does not fetch or staple OCSP responses and does not revoke certificates.
- It does not speak to DNS providers. Validation over DNS, which wildcards need,
  runs a program that you supply.
- It does not encrypt private keys on disk.
- On FreeBSD and Windows the two files do not change in one step. A crash there
  can cost a repair or a new certificate.

All limits are in one [table](#limits).

**How it is checked.** Each pull request builds the module for nginx and Angie
and runs unit tests, the same tests with memory checks, and on nginx complete
issuance against a local test CA. It also runs static analysis, short fuzzing and a build
on FreeBSD. [ci.md](ci.md) says for each check what it proves and what it does
not.

## Contents

- [Summary](#summary)
- [Reading guide](#reading-guide)
- [Design](#design)
- [Limits](#limits)
- [If you change this, also check that](#if-you-change-this-also-check-that)
- [Source map](#source-map)
- [Glossary](#glossary)
- [Keeping these files current](#keeping-these-files-current)

The parts, each in its own file:

| File | Subject |
|---|---|
| [runtime.md](runtime.md) | Processes, scheduling, locks, shared memory, the store, serving, metrics, the API for other modules |
| [issuance.md](issuance.md) | Challenges, DNS hooks, retries, renewal information, account keys, post-quantum certificates, OCSP and revocation, [certificate-chain validation](issuance.md#downloaded-certificate-chains) |
| [security.md](security.md) | Trust boundaries, and what is not protected |
| [platforms.md](platforms.md) | Operating systems, nginx and Angie, compilers, TLS libraries |
| [ci.md](ci.md) | Workflow checks, merge gates and [required PQC fixture coverage](ci.md#pqcyml) |

Reference material: [API.md](API.md) for modules that ask for certificates,
[metrics.md](metrics.md) for the metrics, [.github/CI.md](../.github/CI.md) for
the CI jobs and their check names, and
[ci/linter/README.md](../ci/linter/README.md) for the linters of the project.

## Reading guide

| You are | Read |
|---|---|
| deciding whether to use the module | [Summary](#summary), [Limits](#limits), [What is not protected](security.md#what-is-not-protected), [platforms.md](platforms.md) |
| an engineer who is new to this code | [Design](#design), [Source map](#source-map), then the part you work on |
| a maintainer who asks why something is so | the section of that part; rejected designs and their reasons are there |
| a coding agent | [Glossary](#glossary), the change [table](#if-you-change-this-also-check-that), then the rules in the section you change |

In the parts, a rule has the word *must* or *never*, with its reason where one is
recorded. "Not recorded" means that no source
gives the reason; it is not an invitation to guess one.

## Design

Each section starts with a problem and ends with what the choice costs. The
details are in the parts.

### One worker talks to the CA

A certificate order takes many network round trips and can wait for minutes. All
workers need the result, but only one of them should do the work.

The module runs its ACME client, the *driver*, in the event loop of worker 0. It
needs no extra process and no extra privileges. The other workers do not take
part; they only read what the driver produces.

The ACME client accepts HTTP/1.0 and HTTP/1.1 response status lines. The
three-digit code can end the line. A reason phrase must be separated from
the code by a space.

A reload or a binary upgrade makes this harder, because for a while two workers
have the number 0. A lock file in the store decides which one is the driver. The
kernel drops that lock when its owner dies, so a crash leaves nothing to clean
up.

The cost: ACME work and traffic share one event loop, so nothing in the driver
may block. That is why work that could block, such as RSA key generation, goes to
a thread pool where there is one.

Details: [Processes](runtime.md#processes) and
[One driver per store](runtime.md#one-driver-per-store).

### Two paths between the workers

The driver has two kinds of results, and each kind has its own path.

```mermaid
flowchart LR
    CA[ACME CA]
    client[TLS client]
    subgraph server [nginx or Angie]
        other[Consumer module]
        w0[Worker 0: driver]
        wn[All workers, also worker 0]
        shm[(Shared memory)]
    end
    store[(Store on disk)]
    w0 <-->|orders over HTTPS| CA
    w0 -->|challenge answers| shm
    w0 -->|key and chain| store
    shm --> wn
    store --> wn
    other -->|asks for a runtime name| shm
    shm --> w0
    CA -->|validation| wn
    client -->|handshake| wn
```

The point of the diagram: the driver never sends a worker a message. Short-lived
state goes through shared memory, and certificates go through files.

Challenge answers are short-lived and must be visible to every worker at once,
because the CA can reach any of them. They go into shared memory. Certificates
live for days or months and must survive a restart. They go into the store.

The cost: a worker has to find out by itself that a file changed.

Details: [Shared memory zones](runtime.md#shared-memory-zones) and
[Challenges](issuance.md#challenges).

### From a name to a handshake

```mermaid
flowchart TD
    conf[Configuration: autocert on, server_name] --> sweep[Sweep: is a certificate due?]
    api[Consumer module: runtime name] --> sweep
    sweep -->|no| later[Look again at the next sweep]
    later --> sweep
    sweep -->|yes| order[New order at the CA]
    order --> chal[Publish the challenge answer, CA validates]
    chal --> fin[Make key and CSR, finalize the order]
    fin --> down[Download and check the chain]
    down --> stage[Write key and chain to the staging directory]
    stage --> live[Put the pair in the live directory]
    live --> hs[A later handshake sees new files and loads them]
    live --> later
```

The point of the diagram: the first certificate and every renewal take the same
path, and a certificate goes live only after it was downloaded, checked and
written completely.

Until the first certificate of a name exists, the server still has to start. It
uses a self-signed bootstrap certificate, or the certificate that you configured.

Details: [Scheduling and ordering](runtime.md#scheduling-and-ordering).

### Shared renewal claims

With a Redis store configured, the driver acquires a claim for a classical
certificate slot before it reads the shared record or starts an ACME order.
It validates an import before installing the pair in the local store. A
successful local issuance publishes an encrypted record to Redis. A failed
order can leave a retry hold that applies across hosts and survives reload.
The handshake still reads certificates from local storage.

For HTTP-01 and TLS-ALPN-01, the driver publishes an encrypted challenge
answer and gives peers five seconds to load it before asking the CA to
validate. For a claimed order, Redis must then confirm the answer is still
available. If confirmation fails, the driver holds the order without
notifying the CA or recording a failed order. Each peer serves the answer
through its enabled ACME listener.
On successful validation the driver removes the answer, and peers drop it
on their next read. If the ordering process crashes, the answer expires
with its Redis lease. Configured DNS-01 names use the local hooks. Runtime
names under DNS-01 use the shared HTTP-01 path.

TLS endpoints require a password file, a client certificate, or both. Redis
server verification also applies to connections authenticated by a client
certificate. The configuration loader reads the client chain and private key
before the worker starts. Setup and directive details are in the
[shared Redis store guide](../README.md#shared-redis-store).

### A pair must never be split

A certificate is useless without its key, and the two are separate files. An
early version replaced them one after the other, and a crash in between left a
pair that did not match.

The module now prepares the complete pair in a staging directory and swaps the
directories. Where the file system of a Linux server cannot swap, the renewal
waits and the old certificate stays, because a late renewal was judged better
than a pair that does not match.

The cost: the guarantee depends on the platform. FreeBSD and Windows cannot swap
two directories, so each has its own sequence. A crash there can leave something
to repair or to issue again, but a pair that does not match is never served.

Details: [Store layout and crash safety](runtime.md#store-layout-and-crash-safety).

### The handshake decides nothing expensive

The handshake is where strangers meet the module. A client chooses the name it
asks for, and it can ask for a different one each time.

So a handshake never starts an order. It looks a name up, uses what the cache of
the worker holds, and reads files at most once per second per name and a limited
number of times per second in each worker. When the limit is reached, the client
gets what the cache holds or the bootstrap certificate, and the load follows later.

The cost: a renewed certificate can appear about a second late, and a load blocks
its worker for the time it takes.

Details: [Serving on the handshake path](runtime.md#serving-on-the-handshake-path).

### Failing without hurting the account

A CA limits how often an account may order. A name with broken DNS that is tried
without pause uses up that limit for the names that work.

```mermaid
flowchart TD
    due[Certificate is due] --> order[Order: challenge, finalize, download]
    order -->|success| clear[Clear the hold of this name and key type]
    order -->|long wait at the CA after finalize| keep[Keep order and key]
    keep --> cont[Wait, then continue the same order]
    cont --> order
    order -->|failure| grow[Hold: 60 s, doubled per failure, at most 1 h]
    grow --> ra{Retry-After on 429 or 503?}
    ra -->|yes| longer[Hold until the later of the two times]
    ra -->|no| wait[Wait out the hold]
    longer --> due
    wait --> due
```

The point of the diagram, for a configured name: a failed order comes back only
after the later of the module's own hold and the time the CA asked for, and an
accepted order is continued, not replaced.

The hold is kept per name and key type, so one broken name does not hold the
others.

The cost: after you repair a name, it can take a while before the module tries
again: up to an hour for a configured name, up to a day for a runtime name, and
up to 24 hours when the CA asked for that wait.

Details: [Retries, holds and Retry-After](issuance.md#retries-holds-and-retry-after)
and [Kept orders](issuance.md#kept-orders-a-long-wait-at-the-ca).

### Names that are not in the configuration

A gateway for containers learns its host names while it runs. Another module
knows those names; this one knows how to get certificates.

The two share a zone in memory with a fixed, versioned layout. The other module
writes a name and reads its state. It never sees a key, a path or a certificate.
A version difference turns the integration off, instead of letting one module
misread the memory of the other.

The cost: these names can come from input that nobody reviewed, so they have
limits that configured names do not have, and DNS validation is not used for
them.

Details:
[Runtime names and the API for other modules](runtime.md#runtime-names-and-the-api-for-other-modules).

### New cryptography beside the old

Most clients and CAs cannot use post-quantum certificates yet. A server that
replaced its classical certificate would lock them out.

So post-quantum support is always an addition. Its order is separate, has a lower
priority, and may fail without effect on the classical certificate. The same care
applies to the account key: when the module moves an account to a new type of key,
it keeps both keys until the CA has confirmed which one it uses.

Per-server PQC policy applies to managed servers on SSL or QUIC listeners.
HTTP-only server blocks skip this policy and its startup notice. A block
sharing an SSL listener participates even when another block sets `ssl` on
the shared address. The default `auto` mode prefers the hybrid group over
nginx group directives while retaining the system `openssl.cnf` group policy.
Explicit `hybrid` honors operator group directives.

The cost: a second order, and a feature that stays experimental while CAs do not
issue such certificates.

Details:
[Post-quantum cryptography (PQC)](issuance.md#post-quantum-cryptography-pqc) and
[Account key rollover](issuance.md#account-key-rollover-to-ml-dsa-65).

### Checks that have to be able to fail

A check that cannot go red proves nothing. Important checks in CI therefore have
a negative control: the same check on something broken, which has to fail. The
FreeBSD job, for example, also runs with a broken store.

The cost is time, so the slow checks run on a schedule and not on each pull
request.

The final compatibility job records the tested checkout for reviewed conflict
resolutions.

Details: [ci.md](ci.md).

## Limits

| Subject | Limit | Details |
|---|---|---|
| Orders | One at a time, over all names and CAs | [Scheduling](runtime.md#scheduling-and-ordering) |
| Orders | A hook or DNS wait holds up every other order | [DNS hooks](issuance.md#dns-hooks) |
| Retries | A repaired name can wait up to 1 hour, a runtime name up to 1 day, or up to 24 hours when the CA asks | [Retries](issuance.md#retries-holds-and-retry-after) |
| Retries | A reload forgets local holds for configured names and all kept orders | [Retries](issuance.md#retries-holds-and-retry-after) |
| Kept orders | At most 32, for at most 48 hours, classical only | [Kept orders](issuance.md#kept-orders-a-long-wait-at-the-ca) |
| Challenges | One type for the whole instance; no other type after a failed validation | [Challenges](issuance.md#challenges) |
| Challenges | Wildcards only with `dns-01`; `tls-alpn-01` not behind a proxy that ends TLS | [Challenges](issuance.md#challenges) |
| DNS hooks | Fixed propagation delay; the record is not checked | [DNS hooks](issuance.md#dns-hooks) |
| Renewal hints (ARI) | Can only bring a renewal forward, never past the local renewal window | [ARI](issuance.md#renewal-information-ari) |
| OCSP, revocation | Not supported | [OCSP and revocation](issuance.md#ocsp-and-revocation) |
| PQC certificates | Experimental builds only, ML-DSA-65 only; no preset CA is known to issue them (December 2026) | [PQC](issuance.md#post-quantum-cryptography-pqc) |
| Key exchange | Hybrid needs nginx 1.29.2 or Angie 1.12.0, and TLS 1.3 | [PQC](issuance.md#post-quantum-cryptography-pqc) |
| Runtime names | At most 64; no wildcards or IP addresses; removed after 7 idle days; 300 orders per 3 hours; 5 failures per name per hour | [Runtime names](runtime.md#runtime-names-and-the-api-for-other-modules) |
| Serving | A change on disk can take about a second; a load blocks its worker | [Serving](runtime.md#serving-on-the-handshake-path) |
| Store | The one-driver lock needs a file system where `flock` works | [One driver per store](runtime.md#one-driver-per-store) |
| Store | A Linux file system without directory exchange defers renewals | [Store](runtime.md#store-layout-and-crash-safety) |
| Store | Weaker crash guarantees on FreeBSD and Windows | [Store](runtime.md#store-layout-and-crash-safety) |
| Keys | Not encrypted on disk; readable by `root`, the worker user and every module in nginx | [Security](security.md#what-is-not-protected) |
| Metrics | Capped per-name entries and fixed handshake labels; counters reset on restart | [Metrics](metrics.md#post-quantum-status) |
| `master_process off` | No issuance after a reload until a restart | [Processes](runtime.md#processes) |
| Platforms | FreeBSD on amd64 only; Windows x64 with static linking only | [Operating systems](platforms.md#operating-systems) |
| TLS library | OpenSSL 3.0.0 or later; other libraries are not built in CI | [TLS libraries](platforms.md#tls-libraries) |

## If you change this, also check that

Unit tests are in `ci/tests/unit/` and run with `bash ci/tests/unit/run.sh`.
End-to-end (e2e) tests are in `ci/tests/e2e/`. The CI jobs are described in
[ci.md](ci.md). Read the rules in the linked section first.

| If you change | Also check | Tests | CI |
|---|---|---|---|
| [Scheduling](runtime.md#scheduling-and-ordering) in `ngx_autocert_driver.c` | the order of work, and that a hold still wakes the next sweep | `test_sched_rearm.c`, `test_runtime_pump.c`, `test_cert_read_due.c`, `test_ratecap.c`; `backoff.sh`, `renewal.sh`, `multi-ca.sh`, `runtime-scheduler.sh` | unit tests, e2e suite |
| [Driver start, lock or reload](runtime.md#one-driver-per-store) | reload, crash and binary upgrade, `master_process off`, the Windows mutex | `test_win32_mutex_verdict.c`, `test_win32_singleton_name.c`; `worker0-driver.sh`, `single-process-reload.sh`, `reload-inflight.sh`, `reload-inflight-overlap.sh` | build and load, e2e suite, `windows-build.yml` |
| [Claims](runtime.md#who-owns-a-claim) | both users of claims: the registry and the TLS-ALPN-01 store | `test_requests.c`, `test_alpn.c`; `runtime-pending-recovery.sh` | unit tests, e2e suite |
| The layout or functions in `ngx_autocert_requests.h` | `NGX_AUTOCERT_API_VERSION`, [API.md](API.md), and modules that hold a copy | `test_requests.c`; `callback-cycle.sh`, `runtime-reload-path.sh` | guard suite, e2e suite |
| [Store](runtime.md#store-layout-and-crash-safety) writes or paths | the sequence without `renameat2`, Windows, [Store layout](../README.md#store-layout) in the user manual | `test_runtime_store.c`, `test_driver_recover.c`, `test_store_open.c`, `test_owner_mode.c`, `test_win32_key_dacl.c`; `store-certbot.sh`, `store-symlink-swap.sh` | unit tests, FreeBSD jobs, `windows-build.yml` |
| [Challenges](issuance.md#challenges) | the default choice, HTTP/2 and HTTP/3, the ALPN choice for ordinary clients | `test_challenge.c`, `test_alpn.c`; `http01-challenge.sh`, `http01-authority.sh`, `tls-alpn-challenge.sh`, `tls-alpn-issue.sh`, `challenge-fallback.sh` | build and load, guard suite, e2e suite |
| [DNS hooks](issuance.md#dns-hooks) | the hook contract in the user manual, stuck hooks, the Windows command line | `test_dns_notice.c`, `test_orphan_reap.c`, `test_win32_quote_arg.c`; `dns01-exec-hook.sh`, `mock-dns-hook-timeout-reset.sh` | unit tests, e2e suite, `windows-build.yml` |
| [Retries, `Retry-After` or kept orders](issuance.md#retries-holds-and-retry-after) | configured names, runtime names and registrations each have their own rule | `test_http_date.c`, `test_bootstrap_delay.c`, `test_order_challenges.c`, `test_parked.c`; `retry-after.sh`, `mock-account-backoff.sh` | unit tests, e2e suite |
| [Account keys](issuance.md#account-keys) or rollover | a crash at each step, a lost answer, an account that the CA forgot | `test_account_key.c`; `account-migration.sh`, `mock-account-key.sh`, `mock-account-lost.sh`, `eab-account.sh`; `ci/pqc/test-module-order.py` | unit tests, e2e suite, PQC shards |
| [Checks of a new certificate](security.md#the-issued-certificate) | classical and PQC orders both use them | `test_validate_cert.c`; `cert-validate-reject.sh` | unit tests, e2e suite |
| The HTTP client or a parser | log lines with values from the CA, and the fuzz targets, which cut the parser code from the sources | `test_http.c`, `test_json.c`, `test_acme_urlcmp.c`, `test_acme_logsafe.c`; `mock-origin-pin.sh`, `slowloris-read.sh` | unit tests, guard suite, e2e suite, `fuzzing.yml`, `lint.yml` |
| [Serving](runtime.md#serving-on-the-handshake-path) | references held over a reload, two key types, the load limit | `test_worker_cache.c`, `test_slot_fresh.c`, `test_loadcap.c`; `tls-serve.sh`, `dual-cert-serve.sh`, `worker-cache-reload.sh` | build and load, e2e suite, `valgrind.yml`, `asan.yml` |
| [PQC](issuance.md#post-quantum-cryptography-pqc) | that the classical certificate and its hold do not change | `test_ari.c`, `test_pqdue.c`, `test_pqpolicy.c`, `test_pqc_groups.c`, `test_pq_sched.c`, `test_pq_publish.c`, `test_pq_hooks.c`; `pqc-policy.sh`; `ci/pqc/run.sh` | unit tests, e2e suite, PQC jobs |
| [Metrics](runtime.md#metrics) | [metrics.md](metrics.md), [the dashboard](grafana-autocert-dashboard.json), the fixed size of the order table | `test_metrics.c`; `metrics-endpoint.sh` | unit tests, e2e suite |
| A directive or a default | the [directive reference](../README.md#directive-reference) and `CHANGES` | `config-rejects.sh`, `zero-config.sh` | guard suite, e2e suite |
| The name or shape of a function | unit tests and fuzz targets cut some functions from the sources by name (`extract_*.sh`) | `test_slicer_guards.sh` | unit tests, `fuzzing.yml` |
| The list of files in `src/` | the lists in `config`, and the [source map](#source-map) | `ci/linter/lint-docs-drift.sh` | `lint.yml` |
| A workflow | [.github/CI.md](../.github/CI.md), [ci.md](ci.md), and the sync stamp of a shared file | `ci/linter/run-all.sh`, `ci/linter/selftest.sh` | `lint.yml`, Validation |
| Versions of nginx, Angie or a tool | [Version pins](ci.md#version-pins) | `ci/tools/bump-versions.sh --dry-run` | all build jobs |

## Source map

All sources are in `src/`. A `.c` file with a header has its contract in that header.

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
| `ngx_autocert_order.c` | Order, authorization, finalize, download and storage. |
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
| `ngx_autocert_pqc_status.h` | Post-quantum state names for the metrics series and the handshake counters. |
| `ngx_autocert_ident.h` | Classifies names and IP addresses and maps them to store directory names. |
| `ngx_autocert_ratecap.h` | Pure rate-limit and wildcard-cover helpers used by the driver. |
| `ngx_autocert_loadcap.h` | Cap on certificate loads per second per worker on the handshake path. |
| `ngx_autocert_ari.h` | RFC 9773 helpers for EC, RSA and ML-DSA-65 renewals. |
| `ngx_autocert_pqdue.h` | Renewal-window arithmetic for ML-DSA-65 snapshots. |
| `ngx_autocert_pqpolicy.h` | Decides which validation of a name counts as post-quantum. |
| `ngx_autocert_tls_caps.c` | Detects which post-quantum features the TLS library offers. |
| `ngx_autocert_tls_caps.h` | Feature flags and the report of the above. |
| `ngx_autocert_tls_policy.c` | Managed host native cert order; TLS reports. |
| `ngx_autocert_tls_policy.h` | Cert order and TLS diagnostic config hooks. |
| `ngx_autocert_strict_session.h` | Session settings that force a full handshake on strict connections. |
| `ngx_autocert_kv.c` | Small Redis client on nginx events, for a certificate store that several hosts share. |
| `ngx_autocert_kv.h` | Client contract. |
| `ngx_autocert_seal.c` | Sealed records of such a store and the key file they are sealed with. |
| `ngx_autocert_seal.h` | Record format and contract. |
| `ngx_autocert_shared_store.c` | Shared renewal claims, certificate records and leased challenge answers. |
| `ngx_autocert_shared_store.h` | Session contract and the settings of the shared store. |
| `ngx_autocert_answers.c` | Copies peer answers into the local HTTP-01 and TLS-ALPN-01 zones. |
| `ngx_autocert_answers.h` | Contract for applying and retiring the local copies. |
| `ngx_autocert_resolvconf.h` | Parses `nameserver` lines for the default resolver. |
| `ngx_autocert_timeconv.h` | Overflow-safe seconds-to-milliseconds conversion. |
| `ngx_autocert_win32.h` | Windows versions of the file operations the store relies on. |

## Glossary

| Term | Meaning here |
|---|---|
| ARI | ACME Renewal Information (RFC 9773): the CA says when it wants a certificate replaced. |
| Bootstrap certificate | A self-signed certificate that lets a server start before its first real certificate exists. |
| CA group | A CA with the configured names that use it. |
| Challenge | How the CA checks control of a name: `tls-alpn-01`, `http-01` or `dns-01`. |
| Claim | An entry in shared memory that says which process works on a name. |
| Configured name | A name from `server_name` in the configuration. |
| Consumer module | Another nginx module that asks for certificates through the API. |
| Driver | The ACME client of the module. It runs in worker 0. |
| Hold | A time before which a failed name or registration is not tried again. |
| Incarnation | A value from the start time of a process, used to tell apart two processes with the same ID. |
| Kept order | An accepted order that is continued after a long wait at the CA. |
| Key type | The kind of certificate key: P-384, P-256 or RSA. |
| Live directory | The directory in the store that holds the pair in use. |
| Order | One request for a certificate at the CA (RFC 8555). |
| Order slot | The place for the one order that can run at a time. |
| Order table | The shared zone with the results of orders, for the metrics. |
| Pair | A private key and its certificate chain. |
| PQC | Post-quantum cryptography: here `X25519MLKEM768` for key exchange and ML-DSA-65 for certificates and account keys. |
| Registry | The shared zone with the runtime names and their states. |
| Renewal window | The time before expiry in which a certificate is due for renewal. |
| Rollover | Replacing the account key at the CA. |
| Runtime name | A name that a consumer module asked for while nginx runs. |
| Snapshot | The stored ML-DSA-65 certificate with its header. |
| Staging directory | `<domain>.tmp`, where a new pair is written before it goes live. |
| Store | The directory with keys, certificates and account keys (`autocert_store_path`). |
| Sweep | One pass of the driver over the names, looking for certificates that are due. |

## Keeping these files current

A pull request that changes design, behaviour, limits or CI updates these files in
the same pull request (see [CONTRIBUTING.md](../CONTRIBUTING.md)).

`ci/linter/lint-docs-drift.sh` checks three things: this file names every file in
`src/`, [ci.md](ci.md) names every workflow in `.github/workflows/`, and every
relative link in the Markdown files of `docs/` points at a file that exists. It
cannot tell whether an explanation is still right. That is for the reviewer.

Refer to code by file and function name, not by line number, because line numbers
go stale. Give a reason only when it has a source, such as a comment, a commit or
`CHANGES`. Otherwise write that it is not recorded.
