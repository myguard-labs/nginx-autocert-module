# Runtime: processes, scheduling, store and serving

This file explains how the module works inside a running server: which process
does what, how work is scheduled, how state crosses between workers, how
certificates are stored and how they reach a TLS client. It is part of the
[Technical README](README.md), which has the summary, the design story and the
[glossary](README.md#glossary). How a certificate is obtained from a CA is in
[issuance.md](issuance.md).

## Contents

- [Processes](#processes)
- [Scheduling and ordering](#scheduling-and-ordering)
- [One driver per store](#one-driver-per-store)
- [Who owns a claim](#who-owns-a-claim)
- [Shared memory zones](#shared-memory-zones)
- [Store layout and crash safety](#store-layout-and-crash-safety)
- [Serving on the handshake path](#serving-on-the-handshake-path)
- [Metrics](#metrics)
- [Runtime names and the API for other modules](#runtime-names-and-the-api-for-other-modules)

## Processes

| Process | What it does for autocert |
|---|---|
| Master | Parses the configuration. At start and at every reload, when it runs as root and the default store directory is missing, it creates that directory for the worker user (not on Windows). Runs no ACME logic. |
| Worker 0, or the single process with `master_process off` | Runs the driver: accounts, orders and renewals. Also serves traffic like any worker. |
| Other workers | Serve certificates during the handshake and answer challenges from shared memory. |

The driver starts from the module's `init_process` hook, and only in worker 0.
With a master process, the files in the store, the account keys among them, are
therefore written by the worker user, not by root. With `master_process off`
nothing drops privileges, so a start as root writes them as root.

**Earlier design.** The same ACME code once ran in a separate process that the
master started. It moved to worker 0 for two reasons: Angie's built-in ACME
support and the official nginx-acme module both work that way, and the separate
process caused a crash problem at cold start.

**A server without a certificate of its own.** The module gives each autocert
server with a TLS listener a usable `SSL_CTX` with a certificate callback. When
there is no `ssl_certificate`, it adds a self-signed bootstrap certificate. The
module has to build this `SSL_CTX` itself: nginx's SSL module is built in,
merges its configuration before any dynamic module, and creates no context when
there is no `ssl_certificate`. Hooking in earlier would have needed a patch to
nginx.

**`master_process off`.** In this mode a reload does not run `init_process`
again. The module uses `init_module` as the reload hook instead, and binds the
driver and the serving state to the new configuration.

Limits of `master_process off`:

- Thread pools are only started by `init_process`, so key generation in the
  background is off after a reload. The log says so.
- After a reload nginx can open no connections, so nothing is issued until a
  restart (see [How it works](../README.md#how-it-works)).

## Scheduling and ordering

**Choice.** All ACME work runs from timers and network events in the event loop
of worker 0. A periodic *sweep* looks at the names and starts at most one order.
When that order ends, the sweep goes on where it stopped.

**Order of work.** A sweep goes through CAs, then names, then key types. Each
combination of name and key type is checked, ordered and held on its own, so an
ECDSA and an RSA certificate for one name renew on their own clocks. A sweep
serves, in this order:

1. configured names;
2. [runtime names](#runtime-names-and-the-api-for-other-modules);
3. ML-DSA-65 certificates, where they are configured
   (see [PQC](issuance.md#post-quantum-cryptography-pqc)).

**When a sweep runs.** The interval is half the renewal window, at least 60
seconds and at most 12 hours. The next sweep comes earlier when a hold ends
earlier. The queue of runtime names is checked every 5 seconds, so a new name
does not wait for a full sweep.

**When an order starts.** A certificate is ordered when it is near its end, when
a [renewal hint](issuance.md#renewal-information-ari) from the CA asks for it
earlier, or when one of its files is missing or unusable. A temporary error
while reading the stored pair does not start an order; the next sweep looks
again.

**After a restart.** A worker that takes over the driver (at start, reload or
binary upgrade) rebuilds the registry of runtime names from marker files in the
store.

- The walk is done in chunks, so that a large store does not stall the event
  loop.
- The scheduler does not wait for the walk, because the rebuild is a warm start
  and not a condition for starting.
- A second rebuild request during a walk starts the walk again. It may be
  filling a fresh shared zone that the older walk would cover only in part.

Limits:

- One order runs at a time, over all names and CAs. A slow CA, a DNS wait or a
  slow hook delays everything behind it. Why it is one and not several is not
  recorded.
- A retiring worker starts no new order.

What happens after a failure, and which state survives a reload, is in
[Retries, holds and Retry-After](issuance.md#retries-holds-and-retry-after).

## One driver per store

**Problem.** During a reload or a binary upgrade the old worker 0 and the new
one exist at the same time. Only one of them may write the store.

**Choice.** Before the driver does anything, worker 0 takes a non-blocking
exclusive lock on `<path>/.driver.lock`. It keeps the file open for as long as
it lives.

**Consequence.** The kernel drops the lock when the process exits or crashes, so
there is no stale lock to clean up. The new worker tries again every 5 seconds.
A retiring worker starts no new order and drops the lock when it exits. While it
still serves long connections it keeps the lock and the new worker cannot issue;
`worker_shutdown_timeout` bounds that wait. An error other
than "somebody else has the lock" is retried every 30 seconds. The same error
(same step and error code) is logged at most once an hour, a different one at
once. The last eight different errors are remembered.

Rules:

- The owner and mode of the store directory must be checked before the lock is
  taken. Otherwise a directory that another local user created or swapped in
  could be adopted, with planted certificate files in it.
- The directory and the lock file must never be opened through a symbolic link.

**Windows.** A named mutex is taken first. nginx declares the worker number on
Windows but never sets it, so every worker passes the "worker 0" test. The name
of the mutex comes from the resolved path of the open directory, so that two
spellings of one store cannot start two drivers.

Limit: the lock depends on `flock` working on the file system of the store.

## Who owns a claim

**Problem.** Some entries in shared memory are claims: "this process is working
on this name". The registry of runtime names and the store of TLS-ALPN-01
challenge certificates both hold them. A process ID alone does not name the
owner: after the owner dies, the system can give the same number to another
process, and the claim would look alive.

**Choice.** A claim records the process ID and an *incarnation*, a value derived
from the start time of the process.

Rules:

- Two different incarnations prove two different processes. Two equal values
  prove nothing.
- An unknown incarnation, or a lookup that the system refuses, must be treated
  as "maybe alive". The owner is declared gone only when that is certain.
- On Linux, `/proc` must only be trusted when it shows the process's own PID
  namespace.
- The owner test runs while the zone's mutex is held, so it must not allocate
  memory or write a log line.

The incarnation was added without a change to the shared-memory layout, the zone
sizes or the API version.

## Shared memory zones

**Problem.** Worker 0 produces state that the other workers need.

**Choice.** That state is kept in named nginx slab zones. The mutex of its slab
pool guards each zone.

| Zone | Size | Exists when | Holds | Written by | Read by |
|---|---|---|---|---|---|
| `autocert_challenges` | 128 KiB | autocert is enabled on a server | HTTP-01 token and key authorization | the driver | all workers, on port 80 |
| `autocert_tls_alpn` | 256 KiB | enabled, and the challenge is TLS-ALPN-01 | challenge certificate and key per name | the driver | all workers, during the handshake |
| `autocert_requests` | 128 KiB | autocert is enabled on a server | registry of runtime names, at most 64 | the driver and other modules | the driver, other modules, and all workers during the handshake |
| `autocert_metrics` | 512 KiB | enabled, and `autocert_metrics` is used | order table for metrics | the driver | any worker that answers a scrape |

The zones exist even when the configuration has no name that can be issued. A
server with only regex or catch-all names learns its names while it runs. It
still needs a place to queue them and to answer challenges.

**Reload.** A zone keeps its contents across a reload, so a challenge in flight
or a waiting request survives.

Rule: the code must recognise a reused zone by the header pointer inside the zone
itself, never by nginx's `shm.exists` flag. That flag is not set on this path on
Linux. Relying on it once made every reload throw the contents away and break
the order in progress.

Limits: the zone sizes are fixed when the module is built, and the registry
holds at most 64 names.

## Store layout and crash safety

Directory names, file names, modes, both layouts and the differences per
platform are in the user manual under
[Store layout](../README.md#store-layout). This section says why the store is
written the way it is.

**Problem.** A certificate is two files, a key and a chain, that only work as a
pair. An early version renamed the new key into place and then the new chain. A
crash between the two left a new key beside an old chain.

**Choice.** Both files are written and flushed into a staging directory,
`<domain>.tmp`.

- The first certificate of a name renames the staging directory into place.
- A renewal swaps the staging directory and the live directory in one
  `renameat2(RENAME_EXCHANGE)` call, so the whole pair changes at once.
- The store directory is flushed around the swap. The old pair is removed only
  after the swap is on disk.

**Consequence.** What a crash can leave depends on the platform:

| Platform | How a renewed pair goes live | What a crash can leave |
|---|---|---|
| Linux | the two directories are exchanged | the old or the new pair |
| FreeBSD (no `renameat2`) | the live directory is renamed aside and the staging directory is renamed in, under a store lock | for a moment no live directory; the recovery step repairs it |
| Windows (NTFS cannot swap a directory) | file by file, key before chain | a mismatched pair, which the server rejects and the module issues again |

Rules:

- A mismatched pair must never be served, on any platform. It is rejected, then
  repaired at the next start or issued again.
- Where a Linux file system has no exchange (some network, FUSE and overlay file
  systems), a renewal must be deferred and the old certificate stays. A
  mismatched pair was judged worse than a late renewal.
- The first certificate needs one rename that never replaces an existing entry.
  A file system without that defers it too.
- On FreeBSD the store directory must be flushed between putting the new pair in
  place and moving the old one to the staging name. Otherwise a file system can
  keep the later step and lose the earlier one, and the next write to the store
  would empty the only good old pair.
- The store code must open the containing directory once, without following
  symbolic links, and do every create, rename and delete relative to that handle
  on a single file name. A path component that is swapped between two steps
  then cannot send a write outside the store.
- Files that somebody else put in the directory must never be deleted. A renewal
  replaces the directory, moves such files back afterwards, and keeps aside what
  it cannot move.

Limits:

- The guarantees are weaker on FreeBSD and Windows, as the table shows.
- The FreeBSD store lock binds only this module. Other tools must not change the
  store while nginx runs.
- When all numbered keep-aside directories of a name are in use, renewal of that
  name stops until the operator clears them.

## Serving on the handshake path

**Choice.** Worker 0 writes certificate files and every worker reads them. The
driver sends the workers no message.

**Consequence.** A renewal takes effect on a later handshake, without a reload.

The certificate callback, `ngx_http_autocert_cert_cb`, does this for each
handshake:

1. It answers an `acme-tls/1` validation connection with the challenge
   certificate. A registered module never sees such a connection.
2. It gives a module that registered with the callback interface the first say
   (see [API.md](API.md)).
3. It matches the SNI against a configured name, then a configured wildcard that
   covers exactly one label, then a runtime name.
4. It finds or creates the entry of that name in the cache of the worker.
5. It loads the files again if they changed.
6. It attaches the ECDSA pair, the RSA pair or both, and OpenSSL picks one. Where
   it is configured, an ML-DSA-65 certificate replaces them for a client that can
   use it.

A name that cannot be issued, or that has no certificate yet, gets what the
server already has: the bootstrap certificate or the configured one.

**Noticing a change.** A file counts as unchanged only if its modification time,
size and file identity all match, with sub-second time and change time where the
system reports them. Modification time alone can have a resolution of one second.
Two renewals in one second would then look like one, and a stale certificate
would stay in use.

Rules:

- The check and the read must use the same open file handle, so that they
  describe the same file even if a renewal replaces the directory in between.
- A new leaf, chain and key must be read and checked, including that the key
  matches the leaf, before they replace the pair in the cache.
- The load limit below must never fail a handshake and never use the certificate
  of another name.

**Bounding disk work.** A load is synchronous on the event loop of the worker:
open, stat, read and PEM parsing. Two limits keep that small.

| Limit | Why |
|---|---|
| Each name is checked at most once per second | a busy name, or a name without a certificate, does not cause a `stat` per handshake |
| Each worker loads at most a configured number per second, over all names | the limit per name does nothing against a client that goes through many configured or runtime names, each with its own entry |

Over the limit, the handshake uses what the cache holds or the bootstrap
certificate, and the load is tried again later. Part of the budget of each second
is reserved for names that were deferred, so a flood of new names cannot starve
them indefinitely. Tuning is in
[Handshake load limit](../README.md#handshake-load-limit).

**Bounding memory.** The configuration bounds the entries for configured names
and wildcards: all subdomains of a wildcard share one entry and one directory.
Runtime names are kept in a least-recently-used list of at most 64.

Limits:

- A change on disk can take about a second to be seen, and longer while the
  load limit is reached.
- A load blocks the worker while it runs.

## Metrics

**Problem.** An operator needs to see that a certificate is not renewing before
it expires. Any worker can get the request, and handshakes must not become
slower.

**Choice.** `autocert_metrics` is a location handler that serves Prometheus
text. It is off until a location names it. It reads only state that every worker
can read; the one value that depends on the answering worker is the validity of
an ML-DSA-65 snapshot (see the limits below).

**Consequence.** Any worker can answer a scrape, and the handshake path does no
extra work. A scrape itself reads files.

| Data | Source | Cost per scrape |
|---|---|---|
| Expiry of the stored certificates | the store | one small file read per name and key type |
| Validity of the ML-DSA-65 snapshot | the snapshot header | one file read per name |
| Registry of runtime names | shared memory, copied under its mutex | the lock is held for the copy only |
| Order results and ARI windows | the order table that the driver writes | one short lock per lookup |

Rules:

- A scrape must never open a private key.
- The handshake path must never change for metrics.
- The order table must keep a fixed size, because nginx keeps a shared zone
  across a reload only while its size is unchanged.

Limits:

- The number of entries is capped. The rest are counted in
  `autocert_metrics_names_omitted`.
- Counters start again at 0 after a restart of the server, or when a reload
  removes the last `autocert_metrics` location.
- Only the worker that runs renewals checks the chain and key of a stored
  ML-DSA-65 certificate. Another worker can report a damaged snapshot as `valid`
  until it is replaced.
- The output lists the managed names, up to the cap, so restrict access to the
  location.

Metric names and alert examples are in [metrics.md](metrics.md).

## Runtime names and the API for other modules

**Problem.** Another module can learn host names while nginx runs, for example
from container labels. Those names are not in the configuration.

**Choice.** For names, the two modules do not call each other. They share the
zone `autocert_requests`. The contract is the zone name, a null tag and a
versioned layout. Each module compiles its own hidden copy of
`src/ngx_autocert_requests.h` and `src/ngx_autocert_requests.c`.

**Why hidden copies.** nginx loads modules with `RTLD_GLOBAL`. Two visible copies
of the same helpers would bind to the module that loaded first, and one module
could read the layout of the other wrongly. With hidden copies the load order
does not matter, a missing autocert is not a link error, and a version
difference turns the integration off instead of reading a foreign layout.

**Consequence.** The other module, the *consumer*, only asks and reads. Issuing,
storing and serving stay in autocert. For the names that autocert manages, the
consumer never touches certificates, paths or PEM data.

A runtime name has one of five states: `REQUESTED`, `PENDING`, `ISSUED`,
`FAILED` (tried again after a hold) or `DENIED`.

Rules for a consumer:

- Of the registry functions it must only call `ngx_autocert_requests_ensure` and
  `ngx_autocert_requests_state`. State changes belong to the driver.
- It must never call `SSL_CTX_set_cert_cb` on a server that autocert manages,
  because that replaces the callback of autocert. A consumer that serves
  certificates itself registers with `ngx_autocert_cert_cb_register`. It looks
  this one exported function up while nginx runs, so nginx still starts when
  autocert is not loaded.
- It must hold the mutex of the zone for any walk over the tree.
- It must copy both files again when `NGX_AUTOCERT_API_VERSION` or the files
  change. An incompatible change needs a full stop and start.

Limits of runtime names:

- At most 64 names. A name that is idle for 7 days is removed.
- No wildcards and no IP addresses.
- They are ordered from the first CA group with the first `autocert_key_type`,
  classical only.
- They are validated with HTTP-01 or TLS-ALPN-01, never with DNS-01. ACME
  validation decides which runtime names are allowed. Under DNS-01 a stray
  `CNAME` would let anyone obtain a certificate for an arbitrary name.
- They have two rolling limits that protect the CA account against a flood of
  names, because they can come from untrusted input such as container labels:
  300 new orders per 3 hours, and 5 failures per name per hour. A request over a
  limit is put back with a hold, not dropped. Configured names have no such
  limits, because the operator chose them.

The guide with code is [API.md](API.md).
