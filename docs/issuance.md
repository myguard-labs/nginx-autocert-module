# Issuance: challenges, retries, account keys and PQC

This file explains how the module obtains a certificate from a CA: how it proves
control of a name, what it does when something fails, how it keeps its account
at the CA, and how post-quantum certificates are added. It is part of the
[Technical README](README.md), which has the summary, the design story and the
[glossary](README.md#glossary). Scheduling, storing and serving are in
[runtime.md](runtime.md).

## Contents

- [Challenges](#challenges)
- [DNS hooks](#dns-hooks)
- [Retries, holds and Retry-After](#retries-holds-and-retry-after)
- [Kept orders: a long wait at the CA](#kept-orders-a-long-wait-at-the-ca)
- [Renewal information (ARI)](#renewal-information-ari)
- [Certificates in the shared store](#certificates-in-the-shared-store)
- [Downloaded certificate chains](#downloaded-certificate-chains)
- [Certificate keys when a CA refuses one](#certificate-keys-when-a-ca-refuses-one)
- [Account keys](#account-keys)
- [Account key rollover to ML-DSA-65](#account-key-rollover-to-ml-dsa-65)
- [Post-quantum cryptography (PQC)](#post-quantum-cryptography-pqc)
- [OCSP and revocation](#ocsp-and-revocation)

## Challenges

A challenge is how the CA checks that the requester controls a name. What each
type needs from your network, and how the default is picked, is in the user
manual under [Challenges](../README.md#challenges).

**Choice.** The driver learns the token from the CA, publishes the answer, and
only then tells the CA to validate. The CA can reach any worker, so the answer
goes into shared memory or, for DNS, outside the server.

| Type | Where the answer is | Who answers |
|---|---|---|
| `tls-alpn-01` (RFC 8737) | a self-signed challenge certificate and key in the zone `autocert_tls_alpn` | any worker, during the handshake |
| `http-01` | token and key authorization in the zone `autocert_challenges` | any worker, on port 80 |
| `dns-01` | a TXT record | your DNS, set up by your hook |

One challenge type applies to the whole instance. A failed validation is never
tried again with another type. There is one fallback, and it comes before
validation: when the directive is not set and the CA offers no `tls-alpn-01` for
a name, the order answers `http-01`.

**HTTP-01.** The handler runs in the post-read phase of nginx, the first phase
of a request. It used to be a content handler, and the configuration of a server
could hide it. `proxy_pass` or `fastcgi_pass` replaced the content handler, and a
catch-all `return 301` ended the request even earlier. The CA then got a redirect
or a wrong body, and the module logged nothing. In the first phase no separate
`location` is needed. The price is that location settings do not apply to
challenge answers; [HTTP-01 handling](../README.md#http-01-handling) lists which.

**TLS-ALPN-01.** The module notes at ClientHello that the client offered
`acme-tls/1`. The certificate callback then presents the challenge certificate.
To select that protocol the module installs its own ALPN callback. For ordinary
clients it passes the choice to a copy of nginx's HTTP/1.1 and HTTP/2
negotiation.

Rule: a validation connection must never see the bootstrap certificate. Without a
name, or without a challenge certificate for it, the handshake fails.

**Default.** When the directive is not set, the module picks `tls-alpn-01` if
every name of a server with autocert on has a `443 ssl` listener and no such
server uses the `magnolia` preset. Otherwise it picks `http-01`. The full rules
are in the
[user manual](../README.md#challenge-tls-alpn-01-by-default). Why TLS-ALPN-01 is
preferred is not recorded.

Limits:

- TLS-ALPN-01 cannot work behind a load balancer or CDN that ends TLS. Set the
  challenge explicitly there.
- Only `dns-01` can issue wildcards.
- The HTTP-01 handler answers only on servers with `autocert` on.

## DNS hooks

The arguments, environment, timeout and the meaning of a failure are in the user
manual under [DNS-01 hook contract](../README.md#dns-01-hook-contract).

**Choice.** The module does not speak to DNS providers. For `dns-01` it computes
the TXT value and runs a program that you name: once to add the record and once
to remove it. After the add hook succeeds, it waits for the configured
propagation delay and then asks the CA to validate.

Rules:

- A hook must never go through a shell, so that the record name and value are
  never read as shell text. It is started with `fork` and `execve`, on Windows
  with `CreateProcessW` in a Job Object.
- A hook must never block the worker. It is a child of worker 0, and timers check
  its exit with a non-blocking `waitpid`. An earlier version waited, blocking,
  after it killed a stuck hook. A child that hangs in uninterruptible I/O, for
  example on a dead network file system, does not die from `SIGKILL`. That wait
  stalled the worker and blocked reload and shutdown. A child that cannot be
  reaped at once is now set aside and reaped later.
- `SIGCHLD` must be blocked while a hook runs, so that nginx's own child reaper
  cannot take the exit status first.
- On Unix the hook must start clean. The signal settings that nginx changed are
  restored, standard input and output go to `/dev/null`, and other file
  descriptors are closed. The hook does not inherit the sockets of the server.

Limits:

- The propagation delay is a fixed wait. The module does not check that the
  record is visible.
- The order in flight holds up all other orders in the meantime.
- When the remove hook fails, the record stays in the DNS zone.

## Retries, holds and Retry-After

**Problem.** A name can fail for a long time: wrong DNS, a closed port 80, a rate
limit or an outage at the CA. Trying again at once would use up the limits of
the CA and repair nothing.

**Choice.** A failed order or registration gets a *hold*: a time before which it
is not tried again. The hold grows with repeated failures, up to a cap.

**Consequence.** A repaired name is not tried again at once. It can wait up to
one hour, a runtime name up to one day, or as long as the CA asked, at most 24
hours.

| What failed | Hold | A wait that the CA names | Cleared by |
|---|---|---|---|
| Order for one configured name and key type | 60 seconds, doubling, at most 1 hour (`ngx_autocert_backoff_update`) | `Retry-After` on `429` or `503` can make it longer | a successful order |
| Order for one runtime name | 5 minutes, doubling, at most 1 day (`ngx_autocert_requests_set_state`) | a wait named on `429` or `503` replaces it | a successful order |
| Order whose issued certificate was refused, one name and key type | 2 days per key type of the name, stored in `<store>/.autocert-refused/<name>` (`.autocert-refused.rsa` for RSA) | none | a successful order, or removing the file and restarting |
| ML-DSA order whose issued certificate was refused, one name and algorithm | 2 days per classical key type of the name, stored in `<store>/.autocert-refused.ML-DSA-44/<name>` or `<store>/.autocert-refused.ML-DSA-65/<name>` | none | a successful order for that algorithm, or removing the file and restarting |
| Registration of an account at one CA | 30 seconds, doubling, at most 1 hour; at most 60 seconds while the CA sends no HTTP answer | `Retry-After` in the error of the CA can make it longer | an issued certificate |

Rules:

- For a configured name or a registration, a `Retry-After` must never make the
  module's own hold shorter. `ngx_autocert_backoff_hold` keeps the later time.
- A `Retry-After` must be capped at 24 hours (`ngx_autocert_order_retry_delay`).
  A number too large to parse counts as 24 hours. A malformed date is ignored.
- A `429` without a usable `Retry-After` must still hold the name for 60 seconds,
  so that a CA that limits the rate is not hammered. A `503` without one keeps
  the normal hold (`ngx_autocert_order_note_retry_after`).
- The same applies when the answer to a `newNonce` request is `429` or `503`.
- A certificate that the CA issued and the module refused counts against the
  limits of the CA, so the wait for it must survive a restart. To end it early,
  repair the cause, remove the file named in the error log, remove the
  shared-store hold if there is one, and restart.
- The wait for a refused ML-DSA certificate must hold only that name and
  algorithm. It must not delay the other algorithm, the classical certificates
  of the name or other names of the CA, and it has no shared-store hold. An
  ML-DSA order that fails before the CA has issued must keep the ordinary hold.
- An outage must not push the hold of a registration to an hour, because a retry
  that gets no answer costs the CA little.

**One CA does not block another.** The driver keeps an account and an HTTPS
client per CA and registers the accounts one after the other. A CA that fails is
skipped and tried again later. A hold that a CA asks for on any order also holds
the [PQC](#post-quantum-cryptography-pqc) orders of that CA. It does not hold its
other classical names, because each of those has its own hold.

**Waits on successful answers.** A CA can also send `Retry-After` on a
successful answer, while a challenge, an authorization or an order is not
decided yet. This is a hint about the next poll, not a failure.

- Such a wait counts for at most 300 seconds
  (`NGX_AUTOCERT_PROCESSING_WAIT_MAX`), because a CA can name far more than the
  certificate needs.
- A wait of up to 10 seconds sets the time of the next poll.
- A longer wait of a classical order in `processing`, whose certificate request
  the CA has accepted, makes it a [kept order](#kept-orders-a-long-wait-at-the-ca).
- A classical authorization is polled again after at most 10 seconds, because
  its challenge must stay published.
- A PQC order sits out the whole wait outside the order slot.
- A wait of a classical order counts against its
  [polls](#retries-holds-and-retry-after): 10 seconds spend ten of the 180. So
  an authorization, or an order the CA has not accepted yet, gives up the slot
  after about three minutes, as with one-second polls.
- No other ML-DSA order starts while a PQC order waits, so its waits count
  too: 20 seconds, begun or full, spend one of the 180 polls. Hinted waits thus
  end a poll phase after at most about one hour. A hold from `429` or `503`
  spends one poll, whatever its length.
- A wait that would leave no poll is skipped: the order ends a second later.
- A missing or malformed value leaves the poll at one second.

**Within one order.** Each HTTP request has a total deadline of 150 seconds. An
order asks for the state of an authorization, and later of the finalized order,
up to 180 times. The polls are one second apart, or further when the CA names a
wait. A classical order that stays in `processing` with long waits is bounded by
the rules for [kept orders](#kept-orders-a-long-wait-at-the-ca), a PQC order by
its polls.

Which state survives:

| State | Reload | Restart |
|---|---|---|
| Holds of configured names and registrations, in the memory of worker 0 | lost | lost |
| Rolling limits of runtime names, in the memory of worker 0 | lost | lost |
| [Kept orders](#kept-orders-a-long-wait-at-the-ca), in the memory of worker 0 | lost | lost |
| Holds of runtime names, in the shared zone | kept | lost |

## Kept orders: a long wait at the CA

**Problem.** After the CA has accepted the certificate request (finalize), it can
ask for a long wait. A new order would spend the limits of the CA and request a
certificate that the CA may already be making.

**Choice.** When that wait is longer than 10 seconds, at the finalize request,
the order poll or the certificate download, a classical order ends its attempt
but is *kept*: worker 0 keeps the order URL and the private key. After the wait, the next attempt for the
name continues the same order with the same key (`ngx_autocert_order_resume`).

**Consequence.** The wait does not occupy the order slot, so other names go on,
and no second `newOrder` is needed. The name gets a hold, but the wait does not
count as a failure, neither in the [metrics](runtime.md#metrics) nor for the
limits of runtime names. Continuing does not count against those limits either.

Rules:

- A kept order must only be continued with the account that created it.
- A kept order must not start another wait later than 24 hours after its first
  one, and must be dropped after 48 hours.
- At most 32 orders are kept at once. When there is no free place, the attempt
  fails as usual.
- A kept order that the CA no longer has (`404`) ends.

Limits:

- A reload or restart drops all kept orders, and a new order follows.
- ML-DSA orders are not kept this way.

## Renewal information (ARI)

**Problem.** A CA can want a certificate replaced before the
[renewal window](../README.md#renewal-window) of the module opens. ACME Renewal
Information (ARI, RFC 9773) is how it says so.

**Choice.** The scheduler fetches ARI for stored classical certificates and
for the ML-DSA certificate of the separate
[PQC](#post-quantum-cryptography-pqc) order. Classical hints are tracked
separately for each CA, name and key family.

**Consequence.** A usable hint can bring renewal forward. The local renewal
window remains the deadline used by the scheduler.

Rules:

- The renewal time must be the earlier of the hint and the local time.
- A hint must be used only for the certificate named in the request (the RFC 9773
  certificate identifier), not for a later certificate with the same validity.
- Any error must fall back to the local window.

How it works (`ngx_autocert_ari_fetch` and `ngx_autocert_ari_done` in
`src/ngx_autocert_driver.c`; parsing in `src/ngx_autocert_ari.h`):

1. The fetch needs a `renewalInfo` URL in the directory of the CA.
2. From an accepted `suggestedWindow` the module takes a time derived from the
   name, so that names spread over the window.
3. The `Retry-After` of the answer sets the next fetch, kept between 1 and 24
   hours, or 6 hours without a usable one. The minimum of one hour keeps a long
   list of names from polling the CA hard. The next fetch is never later than the
   local renewal time.
4. An answer that cannot be used and is not `429` or `5xx`, such as a `404` or an
   invalid window, is tried again after 6 hours whatever its `Retry-After` says.
   RFC 9773 treats it as a long-term error.
5. A transport error, `429` or `5xx` concerns the CA as a whole and holds further
   `renewalInfo` fetches to it.

For a classical replacement order, the module includes `replaces` when the CA
advertises ARI and the stored predecessor was issued by the same CA and account
for that name and key family. The module checks this against its publication
record for the stored chain. A certificate taken over from the shared store has
no such record, because another account may have ordered it. First issuance, an
unavailable or mismatched record, or insufficient runtime order budget uses an
ordinary `newOrder`.
On ACME `409 alreadyReplaced`, the module sends one more `newOrder` without
`replaces`. Both POSTs count against the runtime order budget when it applies.
If a `newOrder` with `replaces` fails with a server error, or with a
`malformed` or `unauthorized` problem, no extra request is sent: the next
scheduled attempt omits `replaces`, and the one after it may send it again.
The CA's `Retry-After` and the retry backoff apply as usual.

## Certificates in the shared store

An order looks in the shared store before it contacts the CA, and publishes its
certificate there. Apart from orders, each host compares its classical
certificates with the store at start, every ten minutes and when the store is back
after an outage. It takes a certificate that is newer than its own at once, also
when its own is not due yet. When a record is missing, older or damaged, the host
replaces it with its own valid certificate after a random wait of at most 30
seconds. None of this needs an order or a reachable CA.

The comparison reads only the start of each record. To find damage behind it, the
host opens one record per 64 names completely, chosen at random at each
comparison. With many names it can therefore take hours before such a record is
replaced.

Newer means a later start date. With the same start date, as after a repair of
the chain, the certificate whose chain ends later is newer. A certificate that is
due for renewal never replaces one that is not due, neither on disk nor in the
store. "Due" is the rule of the renewal scheduler: the window counts back from
the first end on the chain, and the hold for an early chain end applies. See
[Renewal window](../README.md#renewal-window). A CA can give a replacement an
earlier start date than the certificate it replaces. An earlier renewal that only
renewal information (ARI) asks for does not count as due here.

A certificate that has ended, or whose chain has ended, is not uploaded by the
comparison and not taken from the store. When the pair on disk cannot be used,
for example because it is not valid yet, the host takes any usable certificate
from the store.

A certificate that the TLS library of a host refuses to present stays on that
host when it has nothing better, but is not uploaded. A refused certificate from
the store does not replace a working one. A certificate from the store that the
library accepts replaces the refused one on disk, also when it is older. When
several servers use the name, one that refuses the certificate is enough. Hosts
with different TLS settings do not replace each other's certificates in turn:
a host does not go back to a refused certificate while the one it has works, and
an accepted older one does not replace a newer record.

Use the same `autocert_renew_before` and the same key types on all hosts. With
different values, two hosts can disagree about which certificate is due and
replace each other's record at every comparison, until it is due for both. The
certificates on disk stay as they are.

When a CA sends a chain that ends early, the hosts share the hold: all of them
together send at most 4 orders in seven days for a name.

Limit: when a CA sends a chain that has already ended, hosts cannot share the
certificate. Each host orders for itself, at most 4 orders in seven days for a
name. Four hosts can then send 16, which is above the five a week a CA can
allow.

Limit: the files of a certificate do not tell which CA it came from. After you
change `autocert_ca`, a host shares its still valid certificate of the old CA
under the new one, and other hosts can take it from there. To prevent this, set
`autocert_ca_issuance_certificate` to the anchor of the new CA. A certificate that
does not verify against it is then neither shared nor taken.

## Downloaded certificate chains

Without a configured issuance anchor, the module logs a warning if it confirms
a broken link between non-MTC certificates in the downloaded chain. This warning
is suppressed for MTC certificates. The certificate remains admissible. The
renewal bound uses the leaf and relevant issuers, so a broken link cannot extend
it.

## Certificate keys when a CA refuses one

**Problem.** ACME has no way to ask a CA which types of certificate key it
accepts. A client can only try and be refused.

**Choice.** The default is P-384. When a CA refuses that default key, the order
is finalized once more with a P-256 key. The log gives the reason of the CA.

Rule: a key type that is set with `autocert_key_type` must never be replaced,
because the operator chose it.

## Account keys

**Problem.** The account key is the identity of the module at a CA. Losing it,
mixing it between CAs or leaving half a file behind stops issuance.

**Choice.** There is one account key per CA, in its own directory under the
store. It is created once and replaced only by a confirmed
[rollover](#account-key-rollover-to-ml-dsa-65). New keys are ECDSA P-384. The
operator can [bring a key](#a-key-of-the-operator) instead.

**Consequence.** Autocert generates a separate stored key for each CA. The key
survives reloads and restarts as long as the store does. An operator can name
the same file for several CAs with `autocert_account_key`. Each CA still has
its own account record. Paths and permissions are in the user manual under
[Account keys](../README.md#account-keys).

Rules:

- A crash must never leave a partial `account.key`. A new key is written and
  flushed as `account.key.next.tmp` and only then renamed.
- A key file must be a regular file, owned by the user of the worker, without
  group or other permissions. Otherwise it is rejected. Windows has its own
  [owner rule](security.md#the-store).
- A key of an unsupported type is a load error and must never be overwritten.
- An existing EC key on another supported curve keeps working. It is reported,
  not replaced.

When a CA answers `accountDoesNotExist`, the module registers again with the same
key, after the [holds of a registration](#retries-holds-and-retry-after).
External Account Binding is set with `autocert_eab_kid` and
`autocert_eab_hmac_key`. If the directory advertises
`meta.externalAccountRequired: true` and those directives are unset, the
bootstrap logs the missing configuration and sends an existing-account lookup
with `onlyReturnExisting`. A successful lookup supplies the account URL for
orders. Pending key rollover uses its own recovery checks.

An existing ML-DSA-65 `account.key` is used as such (RFC 9964). The module does
not create one, except during a rollover.

### A key of the operator

**Problem.** Each host makes its own key, so several hosts have several accounts
at one CA. A CAA record with `accounturi` then needs an entry per host, and an
External Account Binding that is good for one account is not enough.

**Choice.** `autocert_account_key` names a key file that is used instead of the
`account.key` in the store. The master reads and checks it while the
configuration loads, because the worker user may not be able to read it.

Rules:

- The module must never write to that file, and does not touch an `account.key`
  in the store while the directive is set. That is why the directive cannot be
  combined with the rollover, which replaces the key.
- With External Account Binding, the module must first ask the CA for the account
  of the key (`onlyReturnExisting`). It sends the binding only after a `4xx`
  reply with `accountDoesNotExist` or `externalAccountRequired`, because the
  credential may be good for one use.
- The account URL is logged after registration, for the CAA record.

**Consequence.** Hosts with a copy of the key share one account, and with it the
limits that the CA sets per account. Each host still has its own store and orders
its own certificates. A new key in the file is used after a reload. The user
manual has the steps under
[Your own account key](../README.md#your-own-account-key).

## Account key rollover to ML-DSA-65

`autocert_pqc_account_rollover` is off by default and exists only in lab builds
(`AUTOCERT_EXPERIMENTAL=1`). It uses ACME `keyChange` to move a P-256 or P-384
account to ML-DSA-65. The account URL and any External Account Binding stay. The
conditions and the recovery procedure are in the user manual under
[Lab: account key rollover](../README.md#lab-account-key-rollover).

**Problem.** The request can reach the CA while its answer is lost. The module
then does not know which key the CA has.

**Choice.**

1. The new key is saved durably as `account.key.next`, with the account URL,
   **before** `keyChange` is sent.
2. A definitive rejection keeps the old key in use.
3. Every answer that does not prove one outcome is *uncertain*. Both keys are
   kept, and orders for that CA wait until the CA confirms which key it has.
4. The new key replaces `account.key` only after the CA confirmed it.

Rule: the module must never discard a key while the CA might have bound the
account to it.

**Consequence.** A rollover that cannot start for a local reason (making, saving
or sending the key) also holds the orders of that CA. It is tried again after 30
seconds, with growing holds up to one hour. Without a thread pool it waits for a
restart. Certificates that are already issued stay in use.

Limits:

- A change that the CA never applied can stay pending until an operator follows
  the manual recovery.
- Turning the directive off does not release the waiting orders.
- A changed contact address is not sent to an existing account.

## Post-quantum cryptography (PQC)

**Problem.** Support for post-quantum cryptography differs by TLS library, by
client and by CA. Most clients and CAs still need classical keys.

**Choice.** Classical ECDSA and RSA certificates stay the base. PQC is added
beside them: hybrid key exchange, and in experimental builds a second, separate
ML-DSA order.

**Consequence.** A client without PQC support keeps getting the classical
certificate. A PQC order that fails does not replace the classical certificate
and does not add to its hold.

|`autocert_pqc`|Effect|
|---|---|
|`auto` (default)|Prefer hybrid for managed HTTPS and preserve system `openssl.cnf` groups. Classical fallback.|
|`off`|Disable module PQC policy. Keep library and operator groups.|
|`hybrid`|Prefer hybrid while retaining operator group directives. Classical fallback.|
|`require`|Local test builds only. Ordinary builds reject managed HTTPS servers.|

Rules:

- `require` must never fall back to classical for a managed certificate. This is
  why it is refused when it cannot be enforced.
- HTTP-only server blocks skip PQC policy. On HTTPS servers a server-level
  `autocert_pqc` overrides the `http` value. The default `auto` mode prefers
  hybrid over nginx group directives (`ssl_ecdh_curve` and `ssl_conf_command
  Groups`, `Curves` or `ECDHParameters`). Other SSL directives keep their usual
  effect. `ECDHParameters automatic` and `+automatic` set no group. When
  `openssl.cnf` sets system groups, `auto` leaves the native group configuration
  in effect, including nginx group directives. Explicit `hybrid` honors nginx
  group directives and otherwise replaces the system groups. If the library
  lacks the hybrid, `auto` logs a notice and `hybrid` warns. Both keep the
  library's groups.
  `off` leaves group policy untouched.
- A PQC order has a lower priority than an ordinary renewal. While it waits on a
  timer it must release the order slot, and it must not send a second `newOrder`
  when it goes on (`ngx_autocert_order_pause`).
- A PQC certificate must only be served to a TLS 1.3 client that supports its
  ML-DSA algorithm and signals trust in the path, and only while the certificate is
  valid and covers the name. In `auto` and `hybrid`, every other case uses
  EC or RSA. `require` fails closed and never serves a classical fallback.

**What the library offers.** `nginx -t` fails when the library lacks what a
setting needs. `hybrid` without `X25519MLKEM768` only warns, and `auto` only
logs a notice. When a server has `autocert on`, each load of the configuration
logs what the library offers (`ngx_http_autocert_log_tls_report`; the probe is
`src/ngx_autocert_tls_caps.c`).

Check a configuration before reloading it. For example, with the module already
loaded by the normal nginx configuration:

```sh
sudo nginx -t -c /etc/nginx/nginx.conf &&
    sudo nginx -s reload -c /etc/nginx/nginx.conf
```

The test checks configuration and backend capabilities. The module's notice
and `autocert_pqc_servers` report configured mode and key-exchange status.
The notice also reports the associated CA, certificate policy and configured
key types. Runtime availability and active authentication remain unobserved
at configuration time. Use handshake telemetry and a compatible client to
confirm the negotiated group and served certificate.
For a disposable static candidate built against a backend offering
`X25519MLKEM768`, these config-only fixture cases exercise the modes and
inheritance. Set `SERVER_BIN` to that candidate. The fixture creates its own
local certificate and store and runs `nginx -t`.

```sh
export SERVER_BIN=/absolute/path/to/nginx
export PQC_POLICY_STATIC=1 PQC_POLICY_HYBRID=1
PQC_POLICY_CASE=explicit-auto ci/tests/e2e/pqc-policy.sh
PQC_POLICY_CASE=server-hybrid ci/tests/e2e/pqc-policy.sh
PQC_POLICY_CASE=report-all-off ci/tests/e2e/pqc-policy.sh
PQC_POLICY_CASE=inherited-require-fails-closed ci/tests/e2e/pqc-policy.sh
PQC_POLICY_CASE=unknown-mode ci/tests/e2e/pqc-policy.sh
```

The last two cases pass when the ordinary build rejects the configurations.
The [local fixture guide](../ci/pqc/README.md#experimental-local-pqc-fixture)
describes the pinned OpenSSL backend. The
[TLS group fixture](../ci/pqc/README.md#tls-groups-on-real-vhosts) covers the
distro OpenSSL policy. The [hosted Deep PQC run](https://github.com/myguard-labs/nginx-autocert-module/actions/runs/53047492506)
records the exact backends and the passing fixture and package jobs. These
checks use local certificates and loopback services.

Keep `require` in local test builds until production acceptance (PQC-18b).
The key-exchange fixture uses `AUTOCERT_TEST=1` and
`AUTOCERT_TEST_PQC_REQUIRE=1`. Authentication fixtures use a separate opt-in.
Production acceptance needs published packages built against `libssl-myguard4`,
a production CA with a proven PQ validator, and tests on those packages. Public
landmark coverage (PQC-20b) needs a staging CA that offers landmark-relative
certificates and a browser release that can test them.

**PQC certificates (experimental).** The directives `autocert_pqc_profile`,
`autocert_pqc_account_rollover` and `autocert_pqc_mtc_ca` exist only in a module
configured with `AUTOCERT_EXPERIMENTAL=1`. `autocert_pqc_profile` names one ACME
directory, one profile and `ML-DSA-44` or `ML-DSA-65`. After a change of the
algorithm, every stored certificate of the other one is due at once.

- The order needs a build with threads and a CA that advertises the profile.
- The certificate itself is stored first. Up to two alternate chains, offered
  with `Link: rel="alternate"`, are fetched afterwards. They have their own
  request budget and come only from the host and port of the CA directory.
- Renewal follows the lifetime of the stored certificate and
  [ARI](#renewal-information-ari), not `autocert_renew_before`.
- A CA that declines the profile is not asked again for that name for 12 hours.
  When its directory does not list the profile, the log says so at `notice`,
  with the CA and the profile.

Check the served certificate's expiry through the same certificate inspection
and monitoring used for classical certificates. For a local PEM copy, for
example, check whether it expires within the next 30 days. A zero exit status
means the certificate has more than 30 days left before expiry.

```sh
openssl x509 -in /path/to/certificate.pem -noout -checkend 2592000
```

PQ renewal follows the stored certificate lifetime and ARI. Keep alerts for
expiry and failed renewal. Verify that the classical certificate is available
before returning a strict server to a mode that can use it. Set
`autocert_pqc auto;` (or `hybrid` or `off`, as appropriate) at server scope.
Remove the `autocert_pqc_profile` for the affected CA to stop PQ orders. Set
`autocert_pqc_account_rollover off;` and remove `autocert_pqc_mtc_ca` plus any
`landmarks=` and `subtrees=` file arguments when they depend on that profile.
Turning rollover off does not convert an account key that has already rolled
over. Keep both the classical certificate and account credential stores. To
disable the hybrid preference too, set `autocert_pqc off;`. Library and operator
group settings still apply. Run `nginx -t` before reload.

Limits:

- The module orders ML-DSA-44 and ML-DSA-65, not ML-DSA-87.
- At the time of writing (December 2026), none of the preset CAs is known to
  issue ML-DSA certificates.
- Runtime names stay classical.
- Hybrid key exchange needs stock nginx 1.29.2 or later, or Angie 1.12.0 or
  later. It does not change TLS 1.2.

Details and the rules for choosing a certificate per client are in the user
manual under [Post-quantum (PQC)](../README.md#post-quantum-pqc).

## OCSP and revocation

The module has no OCSP code: it does not fetch or staple OCSP responses for the
certificates it issues. It does not revoke certificates either. The reason is not
recorded.

To revoke a certificate, use another ACME client (RFC 8555 section 7.6) or the
tools of the CA.
