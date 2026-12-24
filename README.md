# nginx-autocert-module

[![Build&Test](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/build-test.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/build-test.yml)
[![Security Scanners](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/security-scanners.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/security-scanners.yml)
[![Fuzzing](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/fuzzing.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/fuzzing.yml)
[![Valgrind](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/valgrind.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/valgrind.yml)
[![CodeQL](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/codeql.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/codeql.yml)
[![A/UBSan](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/asan.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/asan.yml)
[![CI Deep](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/ci-deep.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/ci-deep.yml)
[![Windows build](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/windows-build.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/windows-build.yml)

See [.github/CI.md](.github/CI.md) for details on what each workflow gates and
when it runs.

**Automatic TLS certificates inside nginx and Angie.**

`nginx-autocert-module` obtains, serves and renews certificates using
[ACME](https://datatracker.ietf.org/doc/html/rfc8555). Enable it with
`autocert on;` in a `server` block. The module reads the names to request
from `server_name` and uses Let's Encrypt by default. You can point it at
another compatible ACME CA.

The module supports wildcard and IP-address certificates. It defaults to
an ECDSA P-384 certificate and can also issue RSA or one EC and one RSA
certificate for the same host. OpenSSL picks a certificate the client
supports. The module can run alongside Angie's native `acme` module.

> 📖 New here? Start with the walkthrough:
> **[Automatic TLS Certs, No Certbot](https://deb.myguard.nl/articles/nginx-autocert-module/)**
> on deb.myguard.nl.

---

## Quick start — set and forget

Enable `autocert on;` in the virtual host. The CA is looked up through your
[resolver](#default-resolver) and, unless you choose another
[challenge](#challenges), validates over `tls-alpn-01` on port 443. Point the
public names at this listener and make port 443 reachable. No port-80 listener
is needed. Use the example inside a configuration with an `events` block.

```nginx
load_module modules/ngx_http_autocert_module.so;

http {
    server {
        listen 443 ssl;                # CA validates here over TLS-ALPN-01
        server_name example.com www.example.com;

        autocert on;                   # enable ACME for this virtual host
        # no ssl_certificate / ssl_certificate_key: autocert supplies them
    }
}
```

> **TLS terminator in front?** A load balancer, CDN or reverse proxy that ends
> TLS before nginx breaks `tls-alpn-01`. Set `autocert_challenge http-01;` or
> `autocert_challenge dns-01;` there. TCP passthrough is fine.

Worker 0 schedules issuance at startup. While issuance is pending, nginx
may present a self-signed bootstrap certificate. Check from outside that
nginx serves the issued certificate before you rely on it.

The certificate becomes eligible for renewal seven days before expiry by
default. Workers pick up the replacement during normal operation.

### Challenge: TLS-ALPN-01 by default

With `autocert_challenge` unset, the module looks at the listeners:

- If every name of every server with autocert on has a `443 ssl` listener, it
  uses `tls-alpn-01` ([RFC 8737](https://datatracker.ietf.org/doc/html/rfc8737)),
  which validates inside a TLS handshake on port 443. A name can be split over
  two server blocks, such as a port-80 redirect and a `443 ssl` block: that
  counts. A port-80 listener does not change the choice, `443 quic` alone does
  not count, and a server with autocert off does not count.
- An IP address counts only if the default server that answers it on port 443
  has `443 ssl`, autocert on and no `ssl_reject_handshake on`: the CA sends the
  reverse name as SNI, which matches no `server_name`. If no listener matches
  the address (NAT), every `443 ssl` default server must qualify; set
  `autocert_challenge` explicitly if that does not fit your setup.
- If any name does not count, it uses `http-01` for the whole instance and logs a
  notice that names it. If nothing listens on port 80 either, nginx also logs a
  warning.
- If any server with autocert on uses the [`magnolia` preset](#magnolia-test-ca),
  it uses `http-01` for the whole instance and logs a notice.

With that `http-01` default, a name that listens only on `443 ssl` is validated
over port 80 too. Give it a port-80 listener, or set `autocert_challenge`.

The choice is made at start and reload. One thing can still change it for a
single order: if the default is `tls-alpn-01` and the CA offers `http-01` but no
`tls-alpn-01` for the name, the module answers `http-01` and logs a notice that
names the CA. Other servers and CAs stay on `tls-alpn-01`. The name then has to
be reachable on port 80; without a listener there, nginx also logs a warning.

This is not a retry: a failed validation does not switch to another challenge.
An explicit `autocert_challenge` always wins and is never replaced.

To validate over plain HTTP with a `443 ssl` listener present, set `http-01` and add a port-80 listener:

```nginx
load_module modules/ngx_http_autocert_module.so;

events {}

http {
    autocert_challenge http-01;        # http{} context, instance-wide

    server {
        listen 80;                     # CA fetches the token here
        listen 443 ssl;
        server_name example.com www.example.com;
        autocert on;
    }
}
```

Check these points before you pick a challenge.

- [Let's Encrypt](https://letsencrypt.org/docs/challenge-types/) and
  [Google Trust Services](https://docs.cloud.google.com/certificate-manager/docs/public-ca)
  offer `http-01`, `dns-01` and `tls-alpn-01`, and neither issues a wildcard
  without DNS validation. `tls-alpn-01` is optional in ACME, so check any other
  CA. The Magnolia test CA offers only `http-01` and `dns-01`. An order fails if
  the CA omits the configured challenge.
- For `tls-alpn-01`, the CA connects to port 443 and asks for ALPN `acme-tls/1`.
  That handshake has to reach this nginx. A load balancer, CDN or reverse proxy
  that ends TLS in front of nginx answers it first, so set `http-01` or
  `dns-01` there. TCP passthrough is fine. The module cannot detect the proxy.
- The CA always uses public port 443 for `tls-alpn-01`
  ([RFC 8737, section 3](https://datatracker.ietf.org/doc/html/rfc8737#section-3)).
  nginx may listen on another port, such as 8443, if public port 443 is
  forwarded to it as plain TCP. The default cannot see a forward and picks
  `http-01`, so set `autocert_challenge tls-alpn-01;` there.
- Wildcards need `autocert_challenge dns-01;` set explicitly.
- Set one challenge type for the instance in `http{}`. Changing
  `autocert_challenge` switches every enabled virtual host.
- With `autocert_challenge tls-alpn-01` set, a name that listens only on port
  80 is validated on port 443 too. That works if the default server of the 443 listener has autocert
  on. If that server has autocert off, or the name points to an IP address
  without a 443 listener, validation of that name fails. Give the name its own
  `listen 443 ssl`, or set `http-01`.

### Default resolver

To reach the CA the module uses `autocert_resolver`, else the `resolver` set in
`http{}`, else the first three usable `nameserver` entries of `/etc/resolv.conf`.
That file is read at start and reload only. If it gives no usable server, nginx
logs a warning and still loads. A `resolver` set only inside `server{}` is not
used. Angie 1.12 and later reads resolv.conf itself (`resolver conf` is its
default); `resolver off` is respected there with a warning. On Windows, set one
of the two directives.

---

## Why

- The running server orders, renews and serves certificates. Worker 0
  handles ACME while every worker can serve the resulting certificate.
- Choose `http-01`, `tls-alpn-01`
  ([RFC 8737](https://datatracker.ietf.org/doc/html/rfc8737)), or `dns-01`.
  The default is `tls-alpn-01`, or `http-01` when a name has no `443 ssl`
  listener.
  Wildcards require `dns-01` and your DNS hooks.
- Set `autocert_key_type` to choose ECDSA P-384 (the default), P-256,
  RSA-2048, RSA-3072 or RSA-4096. A dual configuration issues one EC and
  one RSA certificate and lets OpenSSL select a compatible one.
- Use External Account Binding (EAB) if the CA requires a key ID and HMAC
  key for `newAccount`. ZeroSSL, Sectigo and Google are examples.
- Choose the default store layout or the certbot-compatible
  `live/<domain>/` layout.
- Select a CA per virtual host. Each CA has its own account and key.
- The module selects the certificate by SNI. It serves a self-signed
  bootstrap certificate while first issuance is pending.

---

## Full syntax — one annotated config

Every production directive below, with realistic values. Each line carries a
`# context | default: …` comment. `http{}`-only directives live in `http{}`;
the rest may also appear per-`server{}`.

```nginx
http {
    resolver 127.0.0.1 [::1] valid=300s;        # core nginx; optional, used if autocert_resolver is unset

    # ---- instance-wide defaults (folded into every server) ----
    autocert            on;                      # http,server | default: off
    autocert_contact    admin@example.com;       # http,server | ACME account email (optional)
                                                 #   BARE address -- the module prepends "mailto:".
                                                 #   "mailto:admin@example.com" passes config parse
                                                 #   (one '@', text both sides) and is then sent as
                                                 #   "mailto:mailto:..." -> the CA rejects the account
                                                 #   with a 400 invalidContact.
    autocert_ca         https://acme-v02.api.letsencrypt.org/directory;
                                                 # http,server | default: LE production (a URL, or letsencrypt, google, magnolia)
    autocert_staging    off;                     # http,server | default: off (on = staging of the CA named above, else LE; or letsencrypt, google, magnolia)
    autocert_store_path       /var/lib/autocert;       # http only   | default: autocert     (relative → resolved against the directory of nginx.conf)
    autocert_store_layout      default;                 # http only   | default: default       (default | certbot)
    autocert_key_type   p384;                     # http only   | default: p384          (p384 | p256 | rsa2048 | rsa3072(=rsa) | rsa4096; list up to one EC + one RSA for a dual cert)
    autocert_challenge  tls-alpn-01;              # http only   | default: tls-alpn-01, or http-01 if a name has no 443 ssl or on magnolia  (tls-alpn-01 | http-01 | dns-01)
    autocert_renew_before 7d;                     # http only   | default: 7d           (renew this long before notAfter)

    # ---- resolver used to REACH the CA (not for dns-01 validation) ----
    autocert_resolver         127.0.0.1 [::1];    # http only   | default: core `resolver`, else resolv.conf
    autocert_resolver_timeout 30s;                # http only   | default: 30s

    # =====================================================================
    # 1) Ordinary vhost. tls-alpn-01 validates on the 443 listener. With
    #    http-01, the `listen 80;` is where the CA fetches the token from
    #    /.well-known/acme-challenge/<token>.
    # =====================================================================
    server {
        listen 80;
        listen 443 ssl;
        server_name www.example.com example.com;
        autocert on;                              # http,server | default: off
        # no ssl_certificate / ssl_certificate_key — autocert supplies them
    }

    # =====================================================================
    # 2) DNS-01 wildcard vhost. Requires dns-01 + both hooks (below).
    #    Wildcards are ONLY issuable under dns-01. Two ways to ask for one:
    #
    #    (a) put the wildcard directly in server_name (this vhost then also
    #        ROUTES every subdomain — fine for a single catch-all vhost):
    server {
        listen 443 ssl;
        server_name example.org *.example.org;
        autocert on;                              # http,server | default: off
    }
    #    (b) keep concrete per-subdomain vhosts and SHARE one wildcard cert via
    #        autocert_wildcard — no wildcard in server_name, no catch-all, and
    #        the covered concrete names are NOT issued separately:
    server {
        listen 443 ssl;
        server_name a.example.net;
        autocert on;
        autocert_wildcard *.example.net;          # http,server | served from the wildcard
    }
    server {
        listen 443 ssl;
        server_name b.example.net;
        autocert on;
        autocert_wildcard *.example.net;          # same cert; declared once in http{} also works
    }

    # =====================================================================
    # 3) A second CA with EAB (e.g. ZeroSSL). This vhost OWNS its CA
    #    selector, so it inherits NO trust bundle / EAB from http{} —
    #    everything CA-bound must be set here explicitly.
    # =====================================================================
    server {
        listen 80;
        listen 443 ssl;
        server_name shop.example.com;
        autocert on;                              # http,server | default: off
        autocert_contact billing@example.com;     # this CA's account email
        autocert_ca https://acme.zerossl.com/v2/DV90;
                                                  # http,server | default: LE production
        autocert_eab_kid       AbCdEf0123456789;  # http,server | default: (none)  (both EAB lines or neither)
        autocert_eab_hmac_key  bX9...base64url...; # http,server | default: (none)
        # autocert_ca_trusted_certificate /etc/ssl/internal-ca.pem;  # http,server | default: (none)  — only for a private CA
        # autocert_ca_issuance_certificate /etc/ssl/issuing-ca.pem;  # http,server | default: (none)  — verify the ISSUED chain (not the TLS endpoint)
    }

    # =====================================================================
    # 4) DNS-01 hooks — http{}-global, mandatory when challenge is dns-01.
    #    Absolute paths only. argv = {hook, _acme-challenge.<domain>, <txt>}.
    # =====================================================================
    autocert_challenge             dns-01;        # http only   | never chosen by default
    autocert_dns_hook_add          /etc/nginx/acme/dns-add.sh;    # http only | default: (none)  (absolute path)
    autocert_dns_hook_remove       /etc/nginx/acme/dns-del.sh;    # http only | default: (none)  (absolute path)
    autocert_dns_propagation_delay 10s;           # http only   | default: 10s, effective max: 3600s
    autocert_dns_hook_timeout      30s;           # http only   | default: 30s, effective max: 3600s (must be > 0)
}
```

> The four `autocert_dns_*` lines and the wildcard server only make sense together —
> the snippet shows them in one block for reference. A real config picks one
> challenge type via the single `autocert_challenge` directive.

---

## Directive reference

`http` = `http{}` (main) context; `server` = `server{}`. `http,server` directives
set an instance-wide default in `http{}` that each `server{}` may override.

| Directive | Context | Default | Description |
|---|---|---|---|
| `autocert on\|off` | http, server | `off` | Master switch. Set in `http{}` or `server{}`, it lets a `listen ... ssl` vhost without `ssl_certificate` load. |
| `autocert_contact <email>` | http, server | (none) | ACME account contact email — a **bare** address, no `mailto:` prefix (the module adds one). One `@`, non-empty both sides. Picked per CA group — the first non-empty contact from a vhost in that group. Sent only when the account is created: a later change does not update an existing account (RFC 8555 s7.3.1). Update it at the CA with another ACME client that uses the same `account.key`, or start a new account: stop nginx, move that CA's `account.key` out of its directory and start again. A CA that requires EAB may want new EAB credentials for that. None of this applies while `account.key.next` exists: then follow the pending-rollover steps under `autocert_pqc_account_rollover` below instead. (Was the optional 2nd arg of `autocert on`.) |
| `autocert_wildcard *.rest [*.rest …]` | http, server | (none) | Declare wildcard SAN(s) for this scope **without** putting `*.` in `server_name` (which would also make the vhost a subdomain catch-all). In `http{}` it applies to every enabled vhost; a `server{}` occurrence adds to that vhost. **dns-01 only.** A concrete `server_name` the wildcard covers (one leading label, e.g. `a.example.com` under `*.example.com`) is served from the wildcard cert, not issued separately. Repeatable; sole-leading-label form only. |
| `autocert_ca <url\|name>` | http, server | `letsencrypt` | ACME directory URL, or one of the [CA names](#ca-names) `letsencrypt`, `google`, `magnolia`. Each distinct directory is its own CA group. A URL keeps the single-origin pin and cannot be combined with `autocert_staging` other than `off`. |
| `autocert_staging off\|on\|letsencrypt\|google\|magnolia` | http, server | `off` | Use a test directory. `on` means the CA named in `autocert_ca`, or Let's Encrypt without one. A name selects that CA's staging directory and must match a name in `autocert_ca`. |
| `autocert_ca_trusted_certificate <file>` | http, server | (none) | PEM trust bundle verifying a private CA's TLS endpoint. CA-bound: a server that overrides the CA does **not** inherit it. Made absolute against the nginx prefix. |
| `autocert_ca_issuance_certificate <file>` | http, server | (none) | PEM trust anchor the **issued certificate chain** must verify against, checked before a new cert can replace the live one. Defence in depth against a buggy or compromised CA. Unset = no chain verification (the default; the check is opt-in). **Not** the same as `autocert_ca_trusted_certificate` — that anchors the CA's TLS *endpoint*, and a CA may serve its API under one root while signing certificates under another, in which case pointing this at the transport bundle rejects every issuance. Point it at the CA's issuing certificate or its root; an intermediate is accepted as the terminating anchor. CA-bound; made absolute against the nginx prefix. |
| `autocert_eab_kid <key-id>` | http, server | (none) | EAB key identifier ([RFC 8555 §7.3.4](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.4)) for CAs requiring External Account Binding. Both-or-neither with `autocert_eab_hmac_key`. CA-bound. |
| `autocert_eab_hmac_key <b64url>` | http, server | (none) | EAB HMAC key (base64url). Paired with `autocert_eab_kid`. CA-bound. |
| `autocert_store_path <path>` | http | `autocert` (→ `autocert` beside `nginx.conf`) | Root of the cert / account-key store. Relative paths resolve against the directory of `nginx.conf`, not the CWD. The default directory is [created at start](#default-store-directory). |
| `autocert_store_layout default\|certbot` | http | `default` | On-disk layout: the module's own hardened layout, or a certbot-compatible `live/` layout. (`secure` accepted as an alias for `default`.) |
| `autocert_key_type <type> [type …]` | http | `p384` | Key type(s) for issued leaf certs. Accepts `p384`, `p256`, `rsa2048`, `rsa3072` (alias `rsa`), `rsa4096` — case-insensitive, with the OpenSSL/long aliases (`secp384r1`, `prime256v1`/`secp256r1`, `ecdsa-p384`/`ecdsa-p256`, `rsa-2048`, …) also accepted. List up to **one EC + one RSA** type (max 2 effective; ≥3 args or two of the same family is rejected) to issue and serve a **dual** EC+RSA pair per vhost — OpenSSL then picks the cert each client's handshake supports. The ACME account key stays ECDSA P-384 regardless. **RSA keygen runs on nginx's shared `default` thread pool** so the multi-hundred-millisecond prime search does not stall the worker's event loop; configuring an RSA type provisions that pool at nginx's built-in 32 threads / 65536-entry queue **in every worker**. Declare it explicitly to size it down (`thread_pool default threads=2 max_queue=64;`) — but note the pool is shared with `aio threads` and the file cache, so shrinking it reduces their capacity too. Without threads, without that pool, or if the pool refuses the task, the key is generated inline exactly as before: one stall, never a failed renewal. EC types provision no threads at all. |
| `autocert_challenge http-01\|tls-alpn-01\|dns-01` | http | `tls-alpn-01`, or `http-01` when a name has no `443 ssl` listener or a server uses `magnolia` (see [TLS-ALPN-01 by default](#challenge-tls-alpn-01-by-default)) | ACME challenge type. `dns-01` is required for wildcards and requires both DNS hooks. |
| `autocert_renew_before <time>` | http | `7d` | Renew this long before a cert's `notAfter`, or one third of the certificate's own lifetime before it if that is less. Must be `> 0` and `≤ 89d`, or config load fails: public certificates live at most about 90 days, so a larger value is a mistake. |
| `autocert_runtime_ttl <time>` | http | `7d` | Idle TTL for **runtime-requested** names (the bounded shared registry a consumer module fills — see [Runtime cert requests](#runtime-cert-api-for-other-modules)). A node idle longer than this is evicted, freeing its cap slot and closing its SNI serve gate; its on-disk cert is kept (a re-learned host reuses it). "Idle" means no consumer `ensure()` and no certificate issued, renewed or reused — a failed order does not count, so a de-labelled host ages out even while its orders keep failing. `0` disables eviction (learned hosts persist until restart; the 64-name cap can then wedge). Config names are never swept. |
| `autocert_handshake_load_limit <n>` | http | `64` | Per-worker **budget of synchronous certificate loads on the TLS handshake path per second**, across all names; a budget, not a hard cap (see below). Serving a cached certificate costs nothing and is not charged; only a name whose cache entry has not been refreshed this second is, and such a refresh is charged **one unit per config-enabled key type** — a dual-key (EC + RSA) deployment therefore spends 2 units per name, so `64` admits at most 32 name refreshes a second, not 64: 24 in a second of first attempts, which cannot use the 16-unit reserve, and up to 32 in a second of retries (see below). Beyond the budget the load is **deferred**: the handshake installs the certificate already cached for that exact name (or, if it has none, lets nginx serve the server's configured/bootstrap certificate, as it does before issuance) and retries on the next handshake in the next second. Another name's certificate is never served and the handshake is never failed. This exists because the per-name once-per-second reload throttle cannot bound a flood of **distinct** SNIs — each is a fresh cache entry and so a fresh open + read + PEM parse on the event loop, with the client choosing how many. Each worker enforces its own independent budget. It is not a hard cap: a refresh batch that does not fit the general share is still admitted once a second, using that whole second's budget (the below-threshold rule under **Fairness**), even when the batch is larger than the limit. On a PQ-enabled server that batch can include one owed PQ snapshot read, so at limit 1 with one key type a classical load and a PQ read run in the same second; the limit does not bound that extra read. A worker therefore performs at most the larger of the limit and the enabled key types + 1 loads a second (the larger of the limit and the enabled key types when no PQ read is owed), and the instance-wide estimate is `worker_processes` × that. `0` disables the cap (unbounded, pre-1.x behaviour). A worker with more configured names than the budget allows serves the bootstrap certificate for not-yet-warmed names after start or reload, until each name's first load is admitted. Under sustained traffic above the budget, with every name handshaking each second in the same order, the names warmed first spend the general share again every second, so a name that arrives late can stay deferred, serving the bootstrap certificate, for as long as that traffic lasts. This is a real behavior change from the old unbounded default; size the limit by the rule under **Fairness** to stay out of that regime. For a classical-only deployment (`autocert_pqc off`) a refresh batch is indivisible and a first attempt cannot use the reserve, so `floor((limit - reserve) / enabled key types)` is the first-attempt throughput: how many not-yet-deferred names one second can warm. It is not a bound on the whole warm-up time. From the next second the names it deferred are retries, which take the general share first and then the reserve, one whole batch at a time, so a second of retries can warm up to `floor((limit - reserve) / enabled key types) + floor(reserve / enabled key types)` names. Limit 8 with 2 key types (general share 6, reserve 2) warms seven names in 2 seconds when the 3 names warmed first do not handshake again in the second: 3 in the first, then 3 deferred names in the general share and a fourth in the reserve. If those 3 handshake every second, they spend the general share each time, and the deferred names share the single reserve batch. Limit 3 with 2 key types (general share 2, reserve 1, which fits no batch) warms one name a second, so 3 names take 3 seconds when the names warmed first do not handshake again in the next seconds. If a warmed name handshakes first every second, it spends the general share each time and the deferred names stay deferred for as long as that traffic lasts. When the general share fits no whole batch (limit 2 with 2 key types, or any limit below the enabled key-type count) the first-attempt throughput is zero, yet nothing stalls: one name is still admitted each second, using that whole second's budget (the below-threshold rule under **Fairness**). On a PQ-enabled server these figures are only upper bounds: concurrent PQ snapshot reads and PQ-only seconds (below) take units from the same budget, and the unit paid for a refresh is not refunded when no read follows. **Fairness:** a quarter of each second's budget (at least one unit, whenever the limit is 2 or more) is reserved for names a previous second's budget already deferred. In the second a flood starts, its names have never been loaded and so are all first attempts: they can only spend the other three quarters and cannot touch the reserve at all. From the next second onward the flood's own names have themselves been deferred and do compete for the reserve — but only a name this server is configured to serve (directly, by wildcard, or already issued at runtime) ever gets a cache entry, so the set of deferred names is bounded by **your** configured name set and cannot be inflated by however many distinct SNIs a client invents. A deferred name is therefore retried within a small number of seconds, rather than being pushed back for as long as the flood lasts at any size. The guarantee weakens once the deferred set exceeds what one second's budget can refresh: past that point a name that consistently arrives last in each second can still be pushed back, so, on a classical-only deployment, **size the limit above your configured name count times the number of enabled key types** if you want the strong property. On a PQ-enabled server that rule is not enough: PQ snapshot reads and the non-refundable unit paid for PQ work draw on the same general share, so leave headroom for them. At limit 8 with three dual-key names (6 units), one name's refresh plus three new PQ snapshot reads takes 5 of the 6 general units; the other two names then fit neither the unit left nor, both at once, the 2-unit reserve, so at least one of them is deferred. A deferred name that draws on the reserve is not charged twice, and the units charged per second never exceed the configured limit. On a worker that is not at its budget the reserve is never reached, so the split has no effect. This retry-only split itself only holds when the limit can fit one whole batch beside the reserve — `limit >= (enabled key types) + reserve`, i.e. `limit >= 3` for a dual EC+RSA deployment (2 key types + 1-unit reserve). Below that threshold a single name's refresh batch does not fit in the general share alone, so it is admitted once per second charged against **both** pools regardless of retry status, and there is no fairness split at that limit. **PQ snapshots:** on a server whose `autocert_pqc` policy is not `off`, the worker loads a name's PQ standalone snapshot and up to two alternates (`alternate-1`, `alternate-2`). Every actual read of a new or changed snapshot costs one more unit, taken only from the non-reserved share, never from the reserve: the unit paid for the refresh covers the first read, each further read in that second costs one more unit, and a read the budget denies waits for a later second, whose paid unit goes first to the snapshot the last scan denied first, then on in scan order; a denied snapshot waits for at most two reads of that name's other snapshots, so a snapshot that keeps changing cannot hold back the others. An unchanged or absent snapshot adds no unit of its own. The unit paid for the refresh is charged when that refresh is admitted, whenever the name's snapshots have not been checked yet or an earlier read was denied, and is not refunded when no read follows (every snapshot absent, unchanged, backing off or refused by the byte cap below), so count it when sizing a small limit. At limit = enabled key types + reserve (`2` with one key type, `3` with two) one name's classical refresh fills that share by itself, so once that name serves a usable certificate such a PQ read takes its own second; PQ-only and classical seconds for that name then strictly alternate, so a PQ-only second is always followed by a classical refresh of that name. When the limit cannot fit a batch beside a reserve (`1`, or `2` with two key types), the read rides that name's next once-per-second refresh. Each worker holds at most 32 MiB of PQ snapshots, enough for a full set of any one name; a snapshot that would exceed it is refused with a "PQ cache byte budget full" warning, adds no unit of its own, keeps that variant's last good generation and is retried with backoff (1, 2, 4 ... 64 s). Other names' valid snapshots are never evicted to make room; expired ones are released, also for names without traffic, while the worker serves other names. |
| `autocert_profile <name>` | http | (none) | ACME issuance profile requested in the order (ACME Profiles draft). Let's Encrypt requires `shortlived` to issue an IP-address certificate. Omitted when unset (CA default profile). Restricted to `A-Z a-z 0-9 . _ -`. |
| `autocert_pqc auto\|off\|require` | http, server | `auto` | Draft policy. |
| `autocert_pqc_prefer_hybrid on\|off` | http, server | `off` | TLS opt-in. |
| `autocert_pqc_profile <url> <profile> ML-DSA-65` | http | (none) | Lab only. |
| `autocert_pqc_account_rollover on\|off` | http | `off` | Lab only. |
| `autocert_pqc_mtc_ca <file> [landmarks=<file> subtrees=<file>]` | http | (none) | Lab only. MTC CA anchors and optional landmark trust for a PQ Merkle Tree Certificate proof. Requires `autocert_pqc_profile`. Built with the MTC API, the module needs the same libcrypto at run time. |
| `autocert_resolver <addr> [addr…]` | http | core `resolver`, else `/etc/resolv.conf` (see [Default resolver](#default-resolver)) | DNS resolver(s) used to reach the CA host. Same `address[:port] valid= ipv6=` syntax as core `resolver`. |
| `autocert_resolver_timeout <time>` | http | `30s` | Timeout for that DNS resolution. Must be `<= 3600s` — rejected at config load rather than silently capped at runtime. |
| `autocert_dns_hook_add <path>` | http | (none) | Absolute path to the executable that **publishes** the dns-01 TXT record. Required when challenge is `dns-01`. |
| `autocert_dns_hook_remove <path>` | http | (none) | Absolute path to the executable that **removes** the TXT record after validation. Required when challenge is `dns-01`. |
| `autocert_dns_propagation_delay <time>` | http | `10s` | Wait after add-hook before CA validation. `0` = no wait; cap: `3600s`. |
| `autocert_dns_hook_timeout <time>` | http | `30s` | Per-hook timeout; must be `> 0`; cap: `3600s`. |
| `autocert_metrics` | location | (off) | Serve Prometheus text metrics (certificate expiry and state per name, runtime registry) from this location. No arguments. Exposes every managed name: restrict it with `allow`/`deny`. See [Metrics](#metrics). |

**Config-time rejections to know about:**

- A URL in `autocert_ca` with `autocert_staging` other than `off` → emerg (mutually exclusive).
- Different CA names in `autocert_ca` and `autocert_staging` → emerg.
- A word in `autocert_ca` that is neither a URL nor a CA name → emerg.
- An `autocert_ca` URL that is not `https://` → emerg.
- An `autocert_eab_hmac_key` that is not base64url without padding → emerg.
- An `autocert_ca_trusted_certificate` or `autocert_ca_issuance_certificate` file that is missing or holds neither a certificate nor a CRL → emerg. A reload is refused too; the running workers keep their configuration.
- `google` without both EAB directives → emerg.
- With a CA name or `google` staging involved, a `server` block with only one of `autocert_ca` / `autocert_staging`, where inheriting the other one from `http` would select a different CA directory → emerg. Set both in the `server` block.
- `dns-01` selected but a hook missing → emerg (`requires both …`).
- `autocert_eab_kid` / `autocert_eab_hmac_key` — one set without the other → emerg.
- `autocert_wildcard` with a non `*.`-form argument → emerg (sole-leading-label only).
- `autocert_wildcard` under a non-dns-01 challenge → emerg (a wildcard is unissuable over http-01/tls-alpn-01).
- `autocert_key_type` with more than 4 args, a duplicate type, two ECDSA types, or two RSA types → emerg (at most one EC + one RSA).
- Two vhosts naming the **same CA URL** with different trust bundle / EAB / account
  email → emerg (one CA URL = one trust bundle, one EAB, one account).
- One `server_name` claimed by two vhosts pinned to different CAs → emerg
  (one name = one cert from one CA).
- A `server_name` that is neither an IP address nor a valid hostname
  (`exa..mple.com`, `_foo`) → emerg, except the catch-all placeholders below.
- `autocert on` inside a `server{}` whose `server_name` includes `_` but has no
  name to issue (only placeholders, regex names, leading-dot names such as
  `.example.com`, or wildcard names under a non-dns-01 challenge), and that
  declares no `autocert_wildcard` → emerg (nothing to issue). With only `""`,
  or no `server_name`, it loads with the notice below.

**Catch-all servers (`server_name _` or `""`):**

With `autocert on` in `http{}`, a server named `_` or `""`, or with no
`server_name`, still loads. Autocert requests no certificate for the
placeholder and logs one notice per such server, naming its listen addresses.
Other names on the same server are issued as usual. The server stays enabled
for runtime-issued certificates. Catch-all matching comes from
`listen ... default_server`, not from `_`, so you can add the listen IP address
to `server_name` and it stays the catch-all. Autocert then issues an
[IP-address certificate](#ip-address-certificates) for direct-IP clients
without SNI.

**PQC policy in this draft:**

A server setting overrides the inherited `http` setting. With the default
`autocert_pqc_prefer_hybrid off`, `autocert_pqc auto` leaves native OpenSSL
group selection unchanged, even when `auto` is set explicitly.
On a managed server in `auto` mode, set `autocert_pqc_prefer_hybrid on;`
to prefer `X25519MLKEM768` for TLS 1.3 when supported by the OpenSSL backend
and the ClientHello hook (stock nginx 1.29.2+ or Angie 1.12.0+).
The opt-in replaces the connection's group list with the hybrid preference
plus OpenSSL's built-in `DEFAULT` list, so classical-only clients can still
connect. It does not preserve OpenSSL-wide group tuning such as a `Groups`
setting in `openssl.cnf`. The preference follows the SNI-selected server,
or the listener default without SNI. It leaves TLS 1.2 unchanged.
A non-`auto` `ssl_ecdh_curve` or `ssl_conf_command Groups`/`Curves` setting on
the listener default or the selected server takes precedence, including
settings inherited from `http`. Unsupported backends, `autocert_pqc off`
and unmanaged servers keep their original group settings. `off` does
not disable any hybrid groups already enabled by the operator or backend.

At notice log level, the module reports configuration status per managed
server and CA group, not the algorithms negotiated by a connection. TLS
group selection does not switch CA directories, change `autocert_profile`
(the classical ACME profile), or require a post-quantum certificate.

For local interoperability testing, `autocert_pqc_profile <directory-url>
<profile> ML-DSA-65;` in `http` opts one exact HTTPS ACME directory into an
independent leaf order. Configure it only after verifying that the CA accepts
that algorithm for the profile, account and identifiers. The profile must
differ from any explicit `autocert_profile`. The module needs a threaded build,
a working ML-DSA-65 provider and an advertisement from the authenticated
directory. It uses nginx's shared `default` thread pool for PQ key and CSR
generation. It does not fetch the profile description. CA groups shared by
`auto` and `off` servers, and dynamically requested names, stay classical.
After finalize, the PQ order polls the order and downloads the certificate
over the same authenticated CA connection. It then checks the certificate
like a classical one: the leaf key matches the ML-DSA-65 order key, the leaf
covers the name and is currently valid, and the chain verifies against
`autocert_ca_issuance_certificate` when one is configured. If the
certificate response names alternates with `Link: <url>;rel="alternate"`, the
order fetches at most two of them after the standalone certificate passes.
An alternate must be an `https` URL on the CA directory's host and port; an
absolute path such as `</cert/1/alt>` resolves against the certificate URL.
A link with an `anchor` parameter describes another resource and is
skipped. A target with a fragment, a `.` or `..` path segment, an invalid
percent escape or a character that a URI cannot hold is ignored.
Another spelling of the certificate URL or of an earlier alternate, such as an
escaped unreserved character, takes no slot.
Each alternate has its own poll budget of six requests. A `202` waits for its
`Retry-After`, or five seconds without one, plus up to 10% jitter. An invalid
`Retry-After`, a `4xx` answer including `429` or a certificate that fails the
same checks quarantines that alternate. A wait longer than an hour, or a spent
budget, abandons it. A CA hold longer than an hour (`Retry-After` on a `429`
or `503`) abandons every alternate still pending. The module publishes the validated standalone certificate
to a private snapshot before polling any alternate. A publication failure stops
that order's alternate polls. If memory runs out while
the links are read, the order skips alternates and keeps the standalone
certificate. Each validated alternate is published to its own private snapshot.
The order releases the shared slot between polls so classical renewals keep
running. Configure the CA mapping explicitly.

With `autocert_pqc auto`, a TLS 1.3 client can get a current ML-DSA-65
credential if it supports that signature algorithm and signals trust in the
certificate path. Annotated X.509 paths need compatible algorithms for every
certificate signature the client verifies. The module checks ECDSA using the
issuer keys in the stored path. An ECDSA issuer omitted from that path,
including an omitted trust anchor, leaves that signature's curve unknown
and triggers classical fallback. RSASSA-PSS and other unrecognized signature
schemes also use classical fallback. On a shared TLS backend with
per-connection Trust Anchor Identifier support, the CA response can include
a leading `CERTIFICATE PROPERTIES` block for a single certification path.
A matching TAI request prefers a verified MTC alternate for that name, then
an annotated standalone credential. A client can also signal trust in the
standalone chain by naming an issuer with `certificate_authorities`. EC/RSA
remains available when no eligible PQ path matches. Selection uses the
validated per-name cache and needs no additional file reads. This
experimental path has a local package-backed interoperability fixture.

The stored standalone snapshot decides when a name gets its next PQ order;
`autocert_renew_before` does not apply. Here notAfter is the earliest expiry of
the leaf and the intermediates stored with it. With the snapshot's lifetime
L = notAfter - notBefore, the renewal window is W = L/3, clamped to 60
seconds .. 30 days. A name is due at notAfter - W, moved earlier by a
per-name jitter of up to W/10, and never later than five minutes (300
seconds) before notAfter. An absent or unusable snapshot is due at once. A
snapshot whose notBefore lies more than five minutes in the future is not
renewed before it becomes valid. A restart reads the snapshot again rather
than ordering. An order that fails, or that leaves the name still due, takes
the next backoff step. When the CA declines the PQ order (profile not
advertised or `invalidProfile`), the name is not asked again for 12 hours.

Set `autocert_pqc_account_rollover on;` in `http` to migrate a P-256 or P-384
ACME account to ML-DSA-65 before the module starts any orders. The directive
requires `autocert_pqc_profile` and applies to its exact HTTPS directory when
every managed vhost in that CA group uses `auto`, nginx is built with
`--with-threads`, the backend supports ML-DSA-65, and the directory advertises
`keyChange` on its own origin. A
`keyChange` URL on another origin, or one that is not a plain request target
(a fragment, an invalid `%` escape, a dot segment or a non-URI byte), counts
as missing. Enable it for a CA that
accepts ML-DSA-65 ACME signatures. A fresh store registers with P-384 first.
Rollover keeps the original ACME account URL and any External Account Binding.

The module records the original account URL in the pending PEM and durably
saves it as `account.key.next` before it sends the change. A definitive
rejection of the initial request leaves the classical account available.
If the module cannot start the change locally (it cannot generate, encode or
save the replacement key, cannot send the request, or cannot verify the
account URL), nothing reaches the CA: it removes any pending key, keeps the
classical account in service and starts orders. If it cannot remove that key
or rule out another pending key, orders for that CA wait instead. The next
nginx start or reload tries again.
A rejection is definitive when it is a 4xx response sent as
`application/problem+json` whose document has one non-empty string `type`, or
a 409 whose problem type is neither badNonce nor ambiguous (an empty,
duplicate or non-string `type` member) and whose
`Location` is one safe, same-origin URL of another account, when both it and
the account URL are well-formed: only URI characters, valid percent escapes,
no dot segment and no fragment. 408, other 409 responses, badNonce or
ambiguous problem types of any status (a 400 badNonce is retried once first),
5xx, transport failures and 4xx responses without that media type or without
such a type are uncertain.
A 409 whose problem type is neither badNonce nor ambiguous and whose
`Location` is exactly the account URL shows that the CA already bound the
replacement key to the
account, so the module promotes that key; another spelling of that URL stays
uncertain. After an interrupted or uncertain change, orders wait until the
CA confirms the replacement key for the original account. The next eligible bootstrap can retry with that same
pending key if the CA still accepts the old key. A rejected retry never
settles the earlier request, so both keys stay. If the CA rejects the old
key's algorithm or the old public key itself (`badPublicKey`) during
recovery, or the old key names another account URL, the module checks the
pending key instead, without a retry.
A recovery probe accepts another spelling of the account URL when both URLs
are well-formed.
If the CA rejects the pending key's algorithm as well, nginx stops
registering with that CA and keeps both files until it is reloaded or
restarted.
Keep both files and use a build with rollover recovery while the change is
pending.
A change the CA never applied can stay pending: each bootstrap then logs
`pending account rollover unresolved` and orders for that CA keep waiting.
Setting the directive to `off` stops keyChange retries but does not release
orders. To move the pending key aside, first stop nginx and wait until every
worker process that can use this account has exited, so no further change can
be sent. Then obtain the CA's confirmation both that the original key still
controls the account and that no change sent with the pending key can still
take effect. Only then move `account.key.next` out of the key directory and
start nginx again. With the directive still `on`, the new
process generates another replacement key and sends a new change; set
`autocert_pqc_account_rollover off;` before starting nginx when no new
attempt is wanted. A lookup with the old key alone is not
enough, because the CA can still apply a delayed change, and the pending key
is then the only key for the account. Without both confirmations, keep both
files: once the change takes effect, the module promotes the pending key when
the CA confirms it for the original account URL.

After confirmation, the module durably promotes `account.key.next` to
`account.key`. A successful migration persists across reloads even with the
directive set to `off`. A build without ML-DSA-65 support refuses the migrated
key file.

A Merkle Tree Certificate (MTC) is checked against the MTC CA anchors in
`autocert_pqc_mtc_ca <file>;`. The file holds one or more PEM `CERTIFICATE`
blocks, each an MTC CA certificate that carries the critical MTC CA
extension, under its experimental OID `1.3.6.1.4.1.44363.47.4` or its id-pe OID
`1.3.6.1.5.5.7.1.38`. `nginx -t` rejects the directive without `autocert_pqc_profile`, and
rejects a file that is unreadable, is not a regular file, holds no certificate,
holds a malformed block or holds a block that is not an MTC CA certificate.
The module recognizes the draft proof signature algorithm OID
`1.3.6.1.5.5.7.6.67` and the experimental OID `1.3.6.1.4.1.44363.47.0`.
When the TLS library can verify MTC proofs (the experimental
OpenSSL MTC branch with `OSSL_PROOF_verify`), `nginx -t` also loads every CA
as a trusted MTC CA, and an MTC certificate is accepted only when its proof
verifies against one of them. For each such verification, the worker re-reads
the anchor and checks its shape before loading the CAs from the same bytes;
the nginx worker user must be able to read the file. A verified proof replaces the
`autocert_ca_issuance_certificate` chain check, because an MTC is not signed
by an issuing certificate. Without `autocert_pqc_mtc_ca`, or with a proof that
does not verify, that library fails the order. A library with the MTC CA
trust API but without the proof API cannot verify the proof either, so it
fails the order too. A library without MTC support, such as OpenSSL 4.1.1,
accepts the certificate after the other checks and logs a warning to upgrade
it; a configured
`autocert_ca_issuance_certificate` still rejects it, because an MTC has no
issuing chain. BoringSSL verifies MTCs
inside `X509_verify_cert` but exports no proof API, and this module does not
support BoringSSL, so it cannot verify MTC proofs there.

Landmark-relative proofs require vetted landmark and subtree files for one
MTC CA and issuance log. Set both options on the same directive.

```nginx
autocert_pqc_mtc_ca mtc-ca.pem landmarks=mtc-landmarks.txt subtrees=mtc-subtrees.txt;
```

- `landmarks=` takes the OpenSSL PLANTS landmark description. The first
  line is the latest landmark number. The following lines hold a tree
  size and Unix expiry time, newest first, separated by a space. The
  older tree size bounds each landmark's interval. OpenSSL applies the
  current time when it loads the active window. Expiry is checked when a
  certificate is validated, directly before it is stored; a stored
  certificate then follows its own dates and is not withdrawn when a
  landmark expires later.
- `subtrees=` takes one row per trusted subtree with five space-separated
  fields in order. Supply the CA's relative dotted OID, log number, inclusive
  start index, exclusive end index, and standard padded Base64 hash. Every row
  must name the same CA and log, and its range must be a subtree of the active
  landmark window. The CA must be present in the PEM anchor file.

Use newline-terminated text files smaller than 1 MiB. Relative paths resolve
from the nginx configuration directory. `nginx -t` checks the pair and
requires the OpenSSL MTC proof and landmark trust APIs. The worker re-reads both
files for each MTC verification, so its user needs read access. When updating
the files, keep the subtree rows within the active landmark window.

A module built against headers that provide the MTC and proof API
(`<openssl/mtc.h>` and `<openssl/proof.h>`) calls those functions directly, so
it must run with the libcrypto it was built against, the same one as the nginx
binary. Loading such a dynamic module with a libcrypto that lacks them fails at
load time with an unresolved symbol; it does not fall back to the unverified
path. A module built against headers without the proof API never calls it: it
fails the order when the library has the MTC CA trust API, and otherwise takes
the unverified path above.

`require` fails `nginx -t` for managed servers because this draft cannot enforce
strict PQC on HTTPS and ACME. It never allows an autocert-managed fallback to
a classical credential. The directive has no effect on servers with
`autocert off`, including their static TLS certificates.

The standalone authentication test build accepts supported `require`
configurations over TCP only. It rejects a managed `require` server on a
QUIC listener at configuration validation, including a server configured
for both TCP and QUIC.

In strict TLS test builds, a managed `require` connection always performs a
full TLS 1.3 handshake. It issues no session tickets, cannot resume a cached
session, and disables early data even when the listener enables it. Other
vhosts on the listener keep their configured session and early-data settings.

---

## Challenges

Pick one with `autocert_challenge` (it is `http{}`-global, one type per instance).
Unset, it is `tls-alpn-01` when every name of a server with autocert on has a
`443 ssl` listener and no such server uses the `magnolia` preset, else
`http-01`. A load balancer, CDN or reverse proxy that ends TLS
in front of nginx breaks `tls-alpn-01`: set `autocert_challenge http-01` or
`dns-01` there. TCP passthrough is fine. The module answers only the
configured type and fails the order if the CA does not offer it. With the
directive unset, it answers `http-01` if the CA offers that but no `tls-alpn-01`.

| Type | What it needs | Wildcards |
|---|---|---|
| `tls-alpn-01` (default) | A `listen 443 ssl;` vhost. Validation is a TLS handshake with ALPN `acme-tls/1` + SNI. The module serves a challenge cert in-handshake. | No |
| `http-01` | A `listen 80;` vhost. The CA fetches the token over **plain HTTP** at `/.well-known/acme-challenge/<token>`. | No |
| `dns-01` | Both DNS hooks (below). No `:80`/`:443` needed for validation itself. | **Yes** — the only type that can issue `*.example.com`. |

The HTTP-01 handler is registered once in the post-read phase for the whole
`http{}` block, matches the `/.well-known/acme-challenge/` URI prefix, and serves
the token only when the resolved server has autocert enabled. The `:80` vhost that
answers the CA must therefore be (or inherit) an autocert-enabled server — a bare
`listen 80;` vhost with autocert disabled will decline the challenge. The `:80` /
`:443` requirements above are the ACME protocol's, not enforced by the module,
which only logs when the listener it expects is missing.

> **No `location` carve-out is needed.** The handler runs in the post-read
> phase, which is the first phase of every request — before location matching,
> before `rewrite`/`return`, and before the content phase short-circuits to a
> location's own content handler. A catch-all
> `location / { return 301 https://$host$request_uri; }`, a `root` plus the
> static handler, a `proxy_pass` or a `fastcgi_pass` on the `:80` vhost
> therefore no longer shadows the challenge:
>
> ```nginx
> server {
>     listen 80;
>     server_name example.com;
>     autocert on;
>
>     # No carve-out for /.well-known/acme-challenge/ required; the challenge
>     # is answered before this location is ever matched.
>     location / { return 301 https://$host$request_uri; }
> }
> ```
>
> Requests outside the `/.well-known/acme-challenge/` prefix are declined
> untouched and take their normal path through every later phase, so for them
> this costs one prefix comparison and changes nothing else. An explicit
> `location ^~ /.well-known/acme-challenge/ { }` carve-out remains harmless if
> you already have one.
>
> **Challenge responses are served before location configuration is updated.**
> No `location` has been selected when the token is written, so location and
> `limit_except` selection are skipped and location-level directives such as
> `server_tokens`, `access_log off`, `error_page`, and `client_max_body_size` do
> not apply. On a reused connection, the connection's `sendfile` setting can
> retain its value from the prior request; that is harmless for this tiny
> in-memory response. The request's initial keepalive decision follows its HTTP
> version and `Connection` header. Skipping
> `ngx_http_update_location_config()` omits the `keepalive_requests` and
> `keepalive_time` counter checks. For HTTP/1.x, final request handling still
> consults the server/default location's `keepalive_timeout` to decide whether
> to keep the connection open and to set its idle timer. The module discards
> any request body as a stream, so an oversized body costs bandwidth, not memory.
> This applies only to `/.well-known/acme-challenge/` URIs; every other request
> is configured exactly as before.

### DNS-01 hook contract

When `autocert_challenge dns-01` is active you must supply **both**
`autocert_dns_hook_add` and `autocert_dns_hook_remove`, each an **absolute path**.
On Windows, use a fully-qualified drive path (`C:/...` or `C:\\...`) or a UNC
path (`//server/share/...` or `\\\\server\\share\\...`); drive-relative (`C:...`)
and current-drive-rooted (`/...` or `\\...`) paths are rejected.
The module runs them with **`fork` + `execve`** — no shell, no `system()`. Both
hooks receive the **same positional argv**:

```
argv[0] = <hook path>                 # the configured absolute path
argv[1] = "_acme-challenge.<domain>"  # record name; a leading "*." is stripped
argv[2] = "<txt-value>"               # 43-char base64url(SHA-256(keyauth))
argv[3] = NULL
```

**argv layout:** The positional arguments start immediately after argv[0] with no `--`
separator. This is deliberate: inserting `--` would change argv[1] for every
existing hook and is a breaking change to this contract, so it is not done here.
`argv[1]` always starts with `_` (`_acme-challenge.<name>`), so it can never be
mistaken for an option. **`argv[2]` cannot make the same guarantee** — it is
`base64url(SHA-256(keyauth))`, a uniformly-distributed 43-character string over
the alphabet `[A-Za-z0-9_-]` (RFC 8555 §8.4), and that alphabet includes `-`.
Roughly **1 in 64** DNS-01 challenges will therefore produce a value whose first
character is `-`, which a `getopt`-based hook can misparse as an option flag.

Hook authors MUST NOT feed `argv[1]`/`argv[2]` to `getopt` or to any command
that treats a leading `-` as an option. Instead:

- Read the positionals directly — `name="$1"; value="$2"` — never via `getopt`
  or `getopts`.
- Before forwarding either value to another command (`dig`, `curl`, a DNS
  provider's CLI), place `--` yourself immediately before the positional
  arguments, e.g. `provider-cli set-txt -- "$name" "$value"`, so the command
  being invoked cannot reinterpret a leading `-` as one of its own flags.

**No environment variables are added by the module** — the hook inherits the
worker's environment verbatim. This is the certbot-manual convention: pass your
DNS-provider credentials in the worker's environment; the domain and value arrive
as `argv[1]` / `argv[2]`, *not* as `CERTBOT_DOMAIN` / `CERTBOT_VALIDATION`.

Flow and timing:

1. Add-hook runs, publishing the TXT record. Must exit `0`; a non-zero exit or a
   signal fails the order.
2. The module waits `autocert_dns_propagation_delay` (default `10s`, capped at
   an effective maximum of `3600s`) for DNS to propagate, then asks the CA to
   validate. `0` means no wait.
3. After validation the remove-hook runs (same argv). A remove failure is
   non-fatal — the record expires by TTL.

Each hook exec is bounded by `autocert_dns_hook_timeout` (default `30s`, must be
`> 0`, capped at an effective maximum of `3600s`); on timeout the whole hook
process group is SIGKILLed. Worker 0 starts each hook as a child process. The
order waits for completion or the timeout while the worker continues processing
events.

For a wildcard `*.example.org` the ACME identifier is `*.example.org`, but the
hook is called with the base — `argv[1] = "_acme-challenge.example.org"`.

A tiny add-hook (RFC 2136 `nsupdate` flavour):

```sh
#!/bin/sh
# argv: $1 = _acme-challenge.<domain>   $2 = <txt-value>
nsupdate -k /etc/nginx/acme/tsig.key <<EOF
server 192.0.2.53
update add $1 60 IN TXT "$2"
send
EOF
```

The matching remove-hook is identical with `update delete $1 IN TXT "$2"`.

---

## IP-address certificates

If a vhost's `server_name` is an IP-address literal (IPv4 or IPv6), autocert
issues a certificate for that **address** rather than a hostname (RFC 8738) —
the SAN is an `iPAddress`, not a `dNSName`. Everything else is automatic; the
address in `server_name` *is* the identifier.

```nginx
http {
    autocert_challenge tls-alpn-01;   # the default here; or http-01, see below
    autocert_profile   shortlived;    # required by Let's Encrypt for IP certs
    autocert_renew_before 2d;         # IP certs are short-lived (~6 days)

    server {
        listen 443 ssl;
        server_name 192.0.2.10;       # IPv4 literal
        autocert on;
    }
    server {
        listen [2001:db8::10]:443 ssl;
        server_name 2001:db8::10;      # IPv6 literal (unbracketed)
        autocert on;
    }
}
```

Constraints, all enforced at config load or issuance:

- **Challenge:** `http-01` or `tls-alpn-01` only. `dns-01` is meaningless for an
  address (no zone, no CAA) and is **rejected at config load** for an IP
  `server_name`. This is also why an IP cannot be a wildcard. For
  `tls-alpn-01`, the CA sends the address's `in-addr.arpa` or `ip6.arpa`
  reverse name as SNI. The challenge certificate identifies the original
  address in its `iPAddress` SAN.
- **Default server for `tls-alpn-01`:** the reverse name reaches the default
  server of the 443 listener. If no managed vhost on that listener matches the
  reverse name, that default must be managed: `443 ssl`, autocert on and no
  `ssl_reject_handshake on`. An unmanaged default skips autocert's certificate
  and ALPN selection, so validation fails. See
  [TLS-ALPN-01 by default](#challenge-tls-alpn-01-by-default).
- **Profile:** Let's Encrypt only issues IP certs under its `shortlived`
  profile, so set `autocert_profile shortlived;`. The profile is sent in the
  ACME `newOrder` (ACME Profiles draft); leave it unset for CAs that don't
  require one.
- **Short validity:** LE IP certs live ~6 days. No extra setting is needed:
  each certificate's renewal window is the smaller of `autocert_renew_before`
  and one third of its own lifetime (about 2 days here). The renewal sweep
  runs at most half that window apart, never more than 12h and never less than
  60s, so lifetimes under about 6 minutes are not covered.

On disk an IPv6 address is stored under a normalized, filesystem-safe segment
(`2001:db8::10` → `_ip6_2001-0db8-0000-0000-0000-0000-0000-0010`); IPv4 is
stored verbatim.

For a direct TCP TLS connection without SNI, autocert looks up the connection's
local IP in the default server for that address and port. Set `autocert on` and
list the IP in that server's `server_name`. The listener uses its fallback
certificate while a matching managed certificate is unavailable.

---

## CA names

| Name | Production directory | Staging directory | EAB |
|---|---|---|---|
| `letsencrypt` | `https://acme-v02.api.letsencrypt.org/directory` | `https://acme-staging-v02.api.letsencrypt.org/directory` | no |
| `google` | `https://dv.acme-v02.api.pki.goog/directory` | `https://dv.acme-v02.test-api.pki.goog/directory` | required |
| `magnolia` | none | `https://acme.insecure.exp.magnolia-ca.dev/directory` | no |

```nginx
autocert_ca           google;
autocert_eab_kid      <keyId>;
autocert_eab_hmac_key <b64MacKey>;
```

A server's `autocert_ca` or `autocert_staging` replaces both settings from
`http`. If a CA name or `google` staging is involved and keeping the other
`http` setting would select a different directory, the configuration is
rejected: set both in the `server` block. A server that replaces them also
needs its own EAB lines. A name and its URL share
one CA group and account, except `magnolia` (see [below](#magnolia-test-ca)).

Google Trust Services needs an External Account Binding key. Enable the Public
CA API in your Google Cloud project, get the role
`roles/publicca.externalAccountKeyCreator`, and run
`gcloud publicca external-account-keys create`. It prints `keyId` and
`b64MacKey` once. Staging needs its own key from the Public CA preprod endpoint.

---

## Magnolia test CA

`autocert_ca magnolia;` or `autocert_staging magnolia;` selects the Insecure service of the Magnolia
experimental Merkle Tree Certificate (MTC) CA run by Geomys
(`https://acme.insecure.exp.magnolia-ca.dev/directory`). Use this service
only for tests. The service skips domain validation, so the test name needs
no public address or DNS records.

The service offers `http-01` and `dns-01`, not `tls-alpn-01`. With
`autocert_challenge` unset, a server with autocert on that uses this preset
makes `http-01` the default for the whole instance, including servers on other
CAs. nginx logs a notice, and a warning if nothing listens on port 80. An
explicit `autocert_challenge` is kept: with `tls-alpn-01`, orders on this CA
fail. An explicit `autocert_ca` URL does not change the default. With
`autocert_challenge` unset, orders there use `http-01` because the CA offers no
`tls-alpn-01`.

```nginx
autocert_staging      magnolia;
autocert_renew_before 2d;
```

The preset permits ACME requests to its directory origin and to
`https://insecure.exp.magnolia-ca.dev:443`, which serves resources such as
certificates and `renewalInfo`. TLS endpoint verification applies to both
origins. An explicit `autocert_ca` using the same directory URL keeps the
directory-only pin and uses a separate ACME client and account. A certificate
name can belong to only one group.

The opt-in `ci/tests/e2e/magnolia-live.sh` fixture checks live EC and RSA
issuance. It requires outbound HTTPS and Python 3 with the `cryptography`
package. nginx sends DNS queries directly to literal nameservers from the runner’s
`/etc/resolv.conf`; those servers must resolve the CA hosts and be reachable from
the runner. Set `MAGNOLIA_RESOLV_CONF` to an alternate resolver file when needed.
The fixture requests IPv4 answers and stays outside the default test suite.

## Store layout

The store root is `autocert_store_path` (default `autocert`, resolved against the
directory of `nginx.conf`). On disk a domain maps to a segment: literal names use themselves; a
wildcard `*.rest` uses `_wildcard_.rest` while that name fits a 255-byte
filesystem component, then uses `_wildcard_sha256_<digest>` for longer names.
The writer shortens only the staging sibling when `.tmp` would overflow;
existing wildcard live directories keep their names.
After a crash during a renewal, files the module did not write can stay in
`<domain>.tmp` until the next renewal of that certificate. That renewal removes
the module's own files there. If anything else remains, it moves the directory
aside to `<domain>.~N~` (up to `.~9~`). For a long wildcard name, these `.~N~`
names start with the hashed name of the `.tmp` directory, also when the live
directory keeps its unhashed name. An IPv6
address is stored under
`_ip6_<normalized-hex>` (IPv4 verbatim). Certificates are committed
atomically via `renameat2` on Linux ≥ 3.15: the whole per-domain directory is
swapped in one syscall, so a half-written pair is never served. On a POSIX
filesystem lacking `RENAME_EXCHANGE` / `RENAME_NOREPLACE` the commit is
deferred (the existing cert is kept and renewal retries) rather than risking a
mismatched pair.

The old files are deleted only after the swap is flushed to disk. If that flush
fails, the new certificate is in use and the order counts as a success, but the
error log says that it is published and not flushed, and the old files stay in
the sibling directory `<domain>.tmp`. The next renewal flushes again and then
removes them; while the flush keeps failing it is deferred. If files of the
other key type were left out as well, the old files stay in `<domain>.~1~` (up
to `.~9~`) until you remove them.

On Windows there is no `RENAME_EXCHANGE`, and NTFS cannot rename over an
existing directory at all, so the directory swap is impossible and deferring
would break renewal permanently. There the staging pair is written and
`fsync`ed first, then published into the live directory one file at a time —
each individual rename is atomic on NTFS, and the private key is published
before the chain (the serve path arms a reload off `fullchain.pem`'s mtime, so
the matching key is already in place when it does). A reader that catches the
brief window between the two renames sees a key/cert mismatch, which is
rejected and retried rather than served; a crash in that window self-heals,
because a corrupt stored cert is treated as due for reissue.

Other files, subdirectories and symlinks in a `<domain>/` directory survive a
renewal: right after the swap they are moved from the old directory back into the
new one. An entry that cannot be moved back, for example a subdirectory owned by
another user, is never deleted. It stays in a sibling directory `<domain>.~1~`
(up to `<domain>.~9~`) and the error log names it. For a wildcard name longer
than 242 characters a short hashed name takes the place of `<domain>`. Move
or remove these directories yourself: once all nine exist, the next leftover
blocks renewal of that certificate and an error is logged at every attempt.

For a wildcard the cache entry, store dir, and the ≤1 stat/sec throttle use
the same mapped segment — one entry for all subdomains, not per concrete SNI.

**`default`** — files live directly under `<path>` (the module's own hardened layout):

| Path | Mode |
|---|---|
| `<path>/<domain>/` | `0700` |
| `<path>/<domain>/privkey.pem` | `0600` |
| `<path>/<domain>/fullchain.pem` | `0644` |

**`certbot`** — certbot-compatible `live/` tree:

| Path | Mode |
|---|---|
| `<path>/live/` | `0755` |
| `<path>/live/<domain>/` | `0700` |
| `<path>/live/<domain>/privkey.pem` | `0600` |
| `<path>/live/<domain>/fullchain.pem` | `0644` |
| `<path>/live/<domain>/cert.pem` | `0644` (leaf only) |
| `<path>/live/<domain>/chain.pem` | `0644` (intermediates; may be empty) |

`cert.pem` / `chain.pem` exist for certbot-tool compatibility; the serve path only
reads `fullchain.pem` + `privkey.pem`.

**RSA and dual certs.** The filenames above hold the **ECDSA** leaf. An RSA leaf is
stored alongside it with a `.rsa.` infix — `privkey.rsa.pem` / `fullchain.rsa.pem`
(and `cert.rsa.pem` / `chain.rsa.pem` under `certbot`) — in the same `<domain>/`
directory. A single `autocert_key_type rsa…;` writes only the `.rsa.` files; a dual
EC+RSA config writes both sets side by side. The suffix is keyed on the key type,
not on single-vs-dual.

**PQ snapshots.** Both layouts use
`<path>/.pqc/<domain>/standalone` (`0600`, inside `0700` directories), under
the existing store singleton lock. The private file contains a versioned
header, the downloaded PEM chain with any embedded proof, and its matching
PKCS#8 private key. The header records a random id for this snapshot, the
leaf's UTC validity interval, the earliest expiry in the stored chain,
the ACME profile, the challenge type used and whether the CA reused an
authorization. A challenge rejected as already valid records `unknown`, since
the recovery poll cannot establish when the CA accepted it. SHA-256 digests
identify the directory, order and certificate
URLs without storing their text. An older module version refuses this version 2
header, serves the classical certificate and orders again.

Alternates use the same format in the same directory, with `alternate-1` or
`alternate-2` as the filename and variant field, based on the position among
accepted Link targets. Each snapshot records the alternate's own signed
certificate URL digest, certificate, validity, proof and trust provenance.
An order can update either slot even as the CA changes its certificate URLs
or the module generates a new key. The writer builds the replacement entirely
from the validated download and current order, so a malformed prior header
supplies no metadata. A delayed or failed alternate leaves any prior
snapshot in its slot, the standalone snapshot and the other slot available.

Each worker caches up to three variants per name (the standalone and the
two alternates; a policy-off worker loads none, and a name with only a
standalone holds one). Every variant is validated, kept, removed, expired
and backed off independently, and its header variant field must equal its
file name.

With `autocert_pqc auto`, a TLS 1.3 client can select an eligible MTC
alternate by requesting a matching Trust Anchor Identifier on a backend
that supports per-connection selection. A matching TAI or an issuer name
in `certificate_authorities` can select an eligible standalone credential.
A credential must be valid and cover the requested name. Clients without
an eligible PQ path keep EC/RSA.

The trust record distinguishes ACME-only delivery, an X.509 issuance anchor
(the verified chain terminator's DER SHA-256), and successful MTC proof
verification (SHA-256 of the loaded MTC CA bundle and, when loaded, the
landmark and subtree files). A backend that accepts an MTC proof without
verifying it records that fact separately from the issuance trust result.

The writer flushes the file before publication. On POSIX, it normally uses a
single rename. If the first install cannot use `RENAME_NOREPLACE`, it instead
links the staged file into the live name, removes the staging name, and flushes
the directory. A failed removal may leave a complete live snapshot and two
names for the same inode while the order reports failure. The next writer
removes the linked stage only after verifying that it is the private,
same-inode pair. A failure before installation keeps the previous snapshot;
the next writer discards any other private staging file left after an
interruption. The writer rechecks both validity bounds immediately before
installation. A post-install directory flush error reports an installed
snapshot whose crash durability is uncertain. Windows uses the store's file
flush and atomic NTFS file replacement.

**Account keys** (per CA, both layouts):

```
<path>/accounts/<account_dir>/account.key  # 0600, unencrypted PKCS#8 PEM
<path>/accounts/                            # 0700
<path>/accounts/<account_dir>/              # 0700
```

`<account_dir>` uses the leading 64 bits of `SHA-256(<canonical CA URL>)` as 16
lowercase hex digits. The Magnolia preset adds the prefix `magnolia-` to its
directory name. The account key is rejected on load unless it is a regular
file owned by the worker's effective user, with no group or other permission
bits.

A new key is first written to `account.key.next.tmp` in the same directory and
gets its final name only when it is complete, so a crash cannot leave a partial
`account.key`. The next start removes a leftover stage file that the worker's
user owns. Any other object under that name (a symlink, a directory, another
user's file) is left alone and blocks the creation of a new key until you remove
it.

With a Magnolia preset group active, a legacy flat `<path>/account.key`
stays in place and each group uses its scoped key. In configurations without
the preset, the first CA group can still migrate that flat key at startup.
Before enabling a Magnolia group on an existing store with a legacy flat key,
start the established ordinary-only configuration and let its owning ordinary
CA migrate the eligible legacy key. Verify that the intended CA has its
established scoped account key before enabling Magnolia. In a mixed startup,
if that scoped key is absent, a fresh account key is created. A CA requiring
the original account may reject registration or renewal. Preserve the ordinary
CA configuration during this staged upgrade.

### Default store directory

Without `autocert_store_path`, a master running as
root creates `autocert` beside `nginx.conf` at start or reload, with mode `0700`
and owned by the worker user. It does this only when the directory of
`nginx.conf` is owned by root and not writable by group or others, and it never
changes something that already exists. `nginx -t` creates nothing. In all other
cases (an explicit path, `master_process off`, a master that does not run as
root, Windows) worker 0 creates the directory itself if it has the rights to.

### Store permissions

**Permissions — the store must be writable by the worker user.** Worker 0 creates
and writes everything under `autocert_store_path`, so that tree must be owned by the
nginx worker user:

```sh
chown -R www-data /var/lib/autocert
chmod 0700 /var/lib/autocert
```

This is enforced: the store directory is **refused** if group or others can write
to it, or if it is not owned by the worker's effective uid. Issuance then stops
with one of these lines in the error log:

```
autocert: store directory is writable by group/other (refusing to adopt it)
autocert: store directory is not owned by the worker euid (refusing to adopt it)
```

Group read access (`0750`, say for a backup or monitoring group) is allowed on the
directory. A stored private key is refused if group or others have any access to
it, if it is not owned by the worker's effective uid, or if the worker cannot read
it. The next renewal sweep then orders a new certificate and key; to keep the
current pair, correct the owner and mode before that. The public `fullchain.pem`
is exempt; it is meant to be servable and holds no secret.

If a previous run created the store as root, fix it once with
`chown -R <worker-user> <autocert_store_path>`. Worker 0 also holds a singleton lock at
`<path>/.driver.lock` (`0600`).

On Windows the store directory, the keys and the PQ snapshots must be owned by
the account nginx runs as (or that account's default owner), by `Administrators`
or by `LocalSystem`; `fullchain.pem` is exempt here too. Any other owner is
refused with the same lines as above (the account key: `is not owned by the
helper user`), also when the ACL grants nginx
access. To correct it, run this in an elevated prompt:

```bat
icacls C:\path\to\store /setowner "*S-1-5-32-544" /t
```

`S-1-5-32-544` is the `Administrators` group. First make sure you know where the
files came from: after this command their owner no longer stops nginx from using
them. The ACL entries stay as they are. The previous owner loses the rights that
come with ownership, but keeps every access an entry grants. nginx still refuses
a key or snapshot that an entry opens to another account, so check the entries
too: `icacls C:\path\to\store /t`.

---

## How it works

1. **Start the driver.** Worker 0 bootstraps the ACME account, orders
   certificates and schedules renewal. With `master_process off`, the
   single process runs the driver. After a reload in this mode nginx can open
   no connections, so no certificate is issued or renewed until nginx is
   restarted. A `flock` on `<path>/.driver.lock`
   keeps it single across reload generations. The other workers serve
   challenges and certificates.
2. **Serve the requested name.** The TLS callback checks SNI against the
   issuable names and looks up the matching leaf in the worker's cache.
   It checks the file modification time at most once per second per
   name. With an EC and an RSA leaf, OpenSSL selects one the client's
   handshake supports. A name awaiting its first certificate receives
   the self-signed `localhost` bootstrap certificate. The callback
   fails closed for `acme-tls/1` when the challenge certificate is
   unavailable.
3. **Renew each leaf.** Worker 0 checks `fullchain.pem` and
   `fullchain.rsa.pem` independently. It orders a replacement if the
   file is absent, not readable or over 1 MiB, if any certificate in it
   is malformed, if the first one is within `autocert_renew_before` of
   expiry, or if the stored private key is missing, does not match or is
   refused (see [Store permissions](#store-permissions)). The default
   window is `7d`, or one third of the certificate's own lifetime when
   that is less. The timer schedules sweeps between 60 seconds and 12
   hours apart. On failure it backs off exponentially from 60 seconds up
   to one hour. It honours a CA's `Retry-After` on `429` and `503`, up to
   24 hours; a `429` without a usable one holds the name for 60 seconds.

   A failed account registration is retried per CA after 30 seconds,
   then twice as long each time, up to one hour. A `Retry-After` in the
   CA's error response can lengthen the delay, up to 24 hours. While the
   CA sends no HTTP answer at all (an outage), the delay is capped at 60
   seconds. An issued certificate resets it.

   If the CA answers that it does not know the account any more
   (`accountDoesNotExist`), the module registers again with the same
   account key, after the same delays. No reload is needed.
4. **Test against staging.** Let's Encrypt production is the default.
   Use `autocert_staging on;` to exercise issuance against staging.
   This uses a separate ACME account and keeps test orders outside
   production rate limits. Staging certificates require staging trust.
   For tests without a publicly reachable server, see
   [Magnolia test CA](#magnolia-test-ca).
5. **Keep ACME requests on the configured origin.** The HTTPS scheme,
   host and port in `autocert_ca` also apply to the URLs returned by the
   CA. The client refuses other origins before sending an
   account-signed JWS. The [Magnolia preset](#magnolia-test-ca) also permits a
   fixed resource origin. TLS endpoint verification applies to every request.

This module exposes **no nginx variables**. Apart from the opt-in
[metrics](#metrics) location it is purely a cert/challenge-serving module.

---

## Metrics

`autocert_metrics;` in a `location` serves Prometheus text metrics (format
0.0.4): certificate expiry and state per name and key type, ML-DSA-65 snapshot
expiry, ACME order results, and the runtime request registry. It is off unless configured, and the
output names every managed host, so keep it on a restricted listener:

```nginx
server {
    listen 127.0.0.1:9113;
    autocert off;
    location = /metrics {
        autocert_metrics;
        allow 127.0.0.1;
        deny all;
    }
}
```

The metric list, scrape config, example alerts and their limits are in
[docs/metrics.md](docs/metrics.md); a Grafana dashboard is in
[docs/grafana-autocert-dashboard.json](docs/grafana-autocert-dashboard.json).

---

## Runtime cert API (for other modules)

A separate nginx module can ask autocert to obtain and serve a certificate for a
host it discovers at runtime (e.g. from a Docker label), without either module
linking the other. The integration surface is a **named shared-memory zone** with
a versioned on-shm layout, not an exported function API: the consumer vendors
`ngx_autocert_requests.{h,c}` and both modules operate on the same slab. The
accessors are compiled with hidden visibility, so each `.so` binds its own copy —
nginx loads modules with `RTLD_GLOBAL`, and without hiding, two copies of the same
helper would interpose and one version's code would parse another version's shm.
The full contract (zone name/size, state enum, locking rule,
helper signatures) is documented in
[`src/ngx_autocert_requests.h`](src/ngx_autocert_requests.h); summary below.
A task-oriented consumer walkthrough (attach the zone, enqueue, poll, worked
code) lives in [`docs/API.md`](docs/API.md).

**Zone**: `autocert_requests`, size `128 KiB`, tag `NULL` (both modules must add
the zone with a NULL tag and the exact same size, or nginx rejects the mismatch
on the side that attaches second). Whichever module's postconfig runs first
creates it; autocert's init callback stamps a zone-header `api_version`
(currently `3`), which the helpers check against their compiled value: the
integration is off on mismatch. It is also off in a configuration without
autocert. That state belongs to one configuration, so a reload that fails leaves
the running workers as they were; `ngx_autocert_requests_active(shm_zone)`
reports it. The stored layout remains known for a later same-version reload. An
owner rejects an inherited foreign layout; stop nginx completely before loading
an ABI-incompatible module version so it receives a fresh arena. Ownership never depends on nginx's `init` callback `data`
argument.

**Request lifecycle** (`ngx_autocert_request_state_e`): `REQUESTED` (consumer
enqueued) → `PENDING` (autocert's worker-0 driver has an ACME order in flight)
→ `ISSUED` (cert on disk, servable) or `FAILED` (retry gated by exponential
backoff) or `DENIED` (rejected — over the 64-name cap, bad charset, wildcard;
terminal).

**Consumer-side flow**:
1. **Enqueue** — `ngx_autocert_requests_ensure(shm_zone, &host)` inserts a
   `REQUESTED` node (idempotent; validates + lowercases the host; returns the
   current state; over-cap or bad input never allocates).
2. **Poll** — `ngx_autocert_requests_state(shm_zone, &host)` reads the current
   state without inserting. `ISSUED` means the cert is on disk *and* served:
   autocert's cert callback falls back to this zone on any SNI that misses its
   config-driven name index, so no separate "please serve this" step is needed.
3. autocert's worker-0 driver owns everything past enqueue: it drains
   `REQUESTED` nodes (deduping against config-managed names), orders under the
   configured CA, applies the same global/per-host ACME rate caps as config
   issuance, flips state on completion, and renews `ISSUED` runtime certs on
   the normal `autocert_renew_before` schedule. If a driver exits mid-order,
   another driver can retry the abandoned claim while the host is still
   within its idle TTL, or at any age when idle eviction is off. Claims with
   an uncertain owner, including legacy claims without owner information,
   are left alone. A consumer never touches certs, paths, or PEM data — those
   stay entirely inside autocert.
   With a live runtime issuer, worker 0 checks the bounded registry every
   five seconds between renewal sweeps. New requests and elapsed retries are
   picked up on that tick when the order slot is free. The idle cost is one
   timer wake and one registry scan of at most 64 entries per tick, with no
   extra renewal or eviction scan. Without a runtime registry there is no
   extra timer.
4. **Keep-alive** — the registry is a bounded table (64 names), so idle nodes
   are evicted after `autocert_runtime_ttl` (default 7d). Each `ensure()` call
   refreshes the node's idle clock: a consumer that periodically re-asserts
   its hosts (e.g. on every label-discovery sweep) keeps them alive
   indefinitely, while a de-labelled host silently ages out — freeing its cap
   slot and closing its serve gate. A successful issuance, renewal or reuse of
   a stored certificate refreshes it too. A failed order does not, so a host
   that nobody asserts any more ages out even while its orders keep failing.

**Locking**: every access to the zone's rbtree — including a consumer walking
it directly instead of using the helpers — must hold the zone's slab-pool
mutex (`((ngx_slab_pool_t *) zone->shm.addr)->mutex`) for the whole traversal.
The `ensure`/`state`/`set_state`/`drain`/`list_issued` helpers take the mutex
internally; only a raw walk needs to do this itself.

**Policy**: a runtime name is issued only via HTTP-01 or TLS-ALPN-01, never
DNS-01 — ACME domain-control validation *is* the runtime allowlist (a `CNAME`
pointed elsewhere would let anyone request a cert for an arbitrary name under
a config-wide `autocert_ca dns-01`, so runtime orders are hard-pinned off
DNS-01 regardless of the configured challenge mode). Runtime cert state
survives a hard process restart: a marker file beside each runtime cert lets
the driver re-seed the zone from disk on `init_process`, so a crashed/restarted
worker doesn't strand a previously-issued runtime name unserved.

Consumer implementation reference:
[`nginx-label-autoconf-module`](https://github.com/myguard-labs/nginx-label-autoconf-module).

---

## Build & test

OpenSSL ≥ 3.0.0 required. **nginx must be built with HTTP SSL support**: this is
an ACME client, so it opens its own TLS connections to the CA and serves per-SNI
certificates. Either `--with-http_ssl_module` or `--with-http_v3_module` provides
it (the latter turns SSL support on implicitly). `configure` rejects a build with
neither.

Build as a standard dynamic module (Linux):

```sh
cd nginx-<version>
./configure --with-compat --with-http_ssl_module \
    --add-dynamic-module=/path/to/nginx-autocert-module
make modules
# -> objs/ngx_http_autocert_module.so
```

On Linux, the shipped artifact is `ngx_http_autocert_module.so`. Load it with
`load_module modules/ngx_http_autocert_module.so;` and enable it per the config
above.

To compile the in-tree test directives and run the test suite, configure the build
with `AUTOCERT_TEST=1` set in the environment:

```sh
AUTOCERT_TEST=1 ./configure --with-compat --with-debug --with-http_ssl_module \
    --add-dynamic-module=/path/to/nginx-autocert-module
make
```

The backoff end-to-end test reads retry deadlines from the debug log.

`AUTOCERT_TEST=1` is consumed at configure time only (it bakes
`-DNGX_AUTOCERT_TEST=1` into the generated Makefile), so it is set on `./configure`
and not repeated on `make`. Use a full `make` here — not `make modules` — because
the e2e suite under `ci/tests/e2e/*.sh` runs the actual server binary (`objs/nginx` or
`objs/angie`), which `make modules` does not build.

(The e2e harness uses [Pebble](https://github.com/letsencrypt/pebble) as a local
ACME server.)

### Windows

Windows support for nginx has no dynamic-module mechanism; the module must be
**statically linked into `nginx.exe`** via `--add-module=` at build time, not
`--add-dynamic-module=`.

Two toolchains are built in CI:

- **MinGW-w64 x64**: builds OpenSSL 3.5.4, PCRE2 10.44 and zlib 1.3.1 from
  pinned source tarballs under `gcc` with `--crossbuild=win32`. Produces
  `nginx.exe` with the module statically linked. Build succeeds on each PR.

- **MSVC x64 static link**: uses vcpkg's prebuilt `openssl:x64-windows-static`,
  staged into an `openssl/{include,lib}` tree so `configure`'s hardcoded paths
  resolve correctly. Configures and links with MSVC's `cl` and `nmake` under
  `-W4 -WX`, then runs the produced `nginx.exe`. Build succeeds on each PR.

Both lanes run `configure --crossbuild=win32` to sidestep MSYS2's `uname` output,
then assert `ngx_http_autocert_module` appears in the generated `objs/ngx_modules.c`
and that `nginx -t` accepts an `autocert_store_path` directive while rejecting a
bogus one (the negative control that keeps the positive check meaningful).

**Runtime coverage**: The MSVC lane starts the built `nginx.exe` and exercises
the HTTP-01 challenge-serve path end-to-end: it seeds a token through the
test-only `autocert_test_challenge` directive (compiled in only under
`AUTOCERT_TEST=1`, never in a production build) and asserts the exact key
authorization is served, that an unknown token and a token with a trailing
path segment both 404, that `Content-Length` matches, and that a GET carrying a
body on a keepalive connection does not desync it for a pipelined follow-up.

It also runs full ACME **issuance** against a CA: a native `pebble-windows-amd64`
binary (no Docker) issues an RFC 8738 IPv4-literal certificate over http-01
against a real `nginx.exe`, then asserts the identifier was ordered as `"ip"`
(not `"dns"`), the store holds the verbatim IPv4 literal, the leaf SAN is an
`iPAddress` with no DNS SAN, and the issued certificate's public key matches
the stored private key -- the same assertions `ci/tests/e2e/ipv4-issue.sh`
makes on Linux, ported off Docker.

A second lane covers **renewal**, which on win32 is a different commit path
rather than the same one run twice: there is no `RENAME_EXCHANGE` and NTFS
cannot rename over an existing directory, so the pair is published file by
file into a live generation that already exists (see [Store
layout](#store-layout)). The lane issues once, then issues again over that
live generation and asserts the certificate **serial changed** — an oracle
that fails if the second pass silently keeps the old cert instead of
publishing the new one.

---

## CI

A failure surfaces as a red run plus the uploaded artifact. `ci-deep.yml` also
pings Discord on failure; `notify-scheduled-failure.yml` files/updates a
tracking issue when a scheduled `build-test.yml` run fails; nothing else
notifies.

`ci.yml` runs the workflows listed as “via `ci.yml`” below. The advisory
Magnolia issuance workflow runs separately on pull requests.

| Workflow | Trigger | Gates |
|---|---|---|
| `build-test.yml` | PR (via `ci.yml`) | shellcheck/cppcheck/actionlint + stamp check, build on **nginx and angie**, `.so` dlopens, bad config rejected, `-Werror` strict compile, ABI check, unit tests, Guard suite, **Pebble e2e suite**; `Validation` alone also runs daily at 03:17 UTC |
| `security-scanners.yml` | PR (via `ci.yml`) | flawfinder ≥4 blocks, clang-tidy, semgrep ≥WARNING |
| `lint.yml` | PR (via `ci.yml`) | the same `ci/linter/` checkers the pre-commit hook runs — shell, Python, YAML, nginx conventions, spelling, docs drift, sync-stamp and the workflow-policy checks (ports, runners, cadence, secrets). Blocking set is a deliberate subset (`LINT_ONLY`); the `c` checker is excluded permanently, since `security-scanners.yml` already covers `src/`. Full table: [`ci/linter/README.md`](ci/linter/README.md) |
| `fuzzing.yml` | PR (via `ci.yml`), manual | replay every past crash, then 30s fresh fuzz per target (JSON + HTTP + base64url). Runs beside the e2e critical path, so it adds nothing to the merge budget; the 14400s/target deep fuzz stays in `ci-deep.yml` |
| `valgrind.yml` | manual | 30s memcheck soak |
| `codeql.yml` | PR (via `ci.yml`), monthly | CodeQL over the module TU |
| `asan.yml` | weekly (Sun 03:45 UTC), manual | 30s ASan+UBSan request-storm soak. Two nginx-inherent checks are off: ODR (nginx generates `ngx_module_names` into both the binary and the `.so`) and LSan (worker shutdown orphans stock event arrays, while the self-hosted LXC runner blocks LSan's `ptrace`). Valgrind owns leak detection; UAF, overflow and all UBSan checks stay armed |
| `magnolia-live.yml` | PRs + daily | Advisory EC and RSA issuance |
| `ci-deep.yml` | monthly, manual | long fuzz, memcheck + helgrind soaks, security scanners, angie Pebble e2e |
| `dependabot-automerge.yml` | schedule, manual | Verify pins, repair stamps |
| `windows-build.yml` | PR touching `src/`, `config`, the pins or the workflow itself; push to master; manual | native win32 build gate: MSVC x64 static link against the pinned nginx, then assert the module reached `objs/ngx_modules.c` and that `nginx -t` accepts `autocert_store_path` while rejecting a bogus directive. Then **starts `nginx.exe`** and verifies the HTTP-01 challenge-serve path (exact key authorization, 404s for unknown/nested tokens, `Content-Length`, and keepalive framing after a GET-with-body), the multi-worker singleton guarantee, and full RFC 8738 IPv4-literal ACME **issuance** against a native `pebble-windows-amd64` binary (no Docker), and a second-issuance **renewal** lane that reissues over an existing live generation and requires a changed certificate serial (win32 has no `RENAME_EXCHANGE`, so the renewal commit path differs from POSIX and needs its own coverage) |
| `bump.yml` | weekly (Mon 04:00 UTC), manual | regenerate the nginx/angie version + sha256 pins in [`.github/versions.env`](.github/versions.env) and open a PR. Not a gate — it produces a reviewable change instead of letting builds drift onto a new upstream on their own |
| `notify-scheduled-failure.yml` | on completion of a scheduled `build-test.yml` run | files or comments on a `ci-scheduled-failure`-labeled tracking issue when the scheduled run failed (not cancelled). Split out of `build-test.yml` (kept as its own workflow, `workflow_run`-triggered, rather than a job inside it) so its `issues: write` permission never widens the token every PR and push job in `build-test.yml` runs with |

The Dependabot verification workflow never merges pull requests. GitHub's PR
merge APIs can require an exact head commit, but cannot require the destination
branch to still be `master` when the merge happens. A maintainer merges the
verified update through the normal PR process.

The workflow is read-only until `DEPENDABOT_AUTOMERGE_ENABLED` is set to
`true`. To enable stamp repairs, install a dedicated GitHub App on this
repository only, with Contents and Workflows write access and no bypass
permissions. In a `dependabot-automerge` Actions environment restricted to
the `master` branch only, add the App client ID as the variable
`DEPENDABOT_AUTOMERGE_APP_CLIENT_ID` and its private key as the environment
secret `DEPENDABOT_AUTOMERGE_PRIVATE_KEY`. Set the repository variable
`DEPENDABOT_AUTOMERGE_APP_SLUG` to the installed App's slug. Do not put the
private key in a repository-wide secret. Before setting the enable variable,
verify in a disposable repository that an App-created stamp commit has the
matching bot author in REST and GraphQL and a verified GitHub `web-flow`
signature. The next verification run holds a repair if that provenance
does not match.

The readiness check requires an active `master` branch ruleset with the pull
request rule, merge commits allowed, and strict `Build&Test / Validation`
bound to the GitHub Actions App. Check the ruleset response for
`integration_id: 15368` on that required check. A name match without the App
binding is insufficient. The repair App must not bypass branch rules.

The workflow handles only the admitted action pins and does not change the
organization's action allowlist. It waits for fresh CI after a stamp repair,
including the Windows jobs when the Windows workflow changes. A held update
stays open for a maintainer. Human PRs always use the normal review process.
If `master` moves after the App repairs a stamp, ask Dependabot to recreate
the PR after verifying that it contains no contributor changes to preserve.
If CI was retried with only failed jobs, rerun all jobs so the latest attempt
contains the full job roster.
Missing upstream release tags hold only the affected PR. Other API failures
stop the scan because a status such as 403 or 503 does not establish that the
failure is limited to one PR.

**nginx and angie are pinned.** `.github/versions.env` is the single source of
truth for both versions and their tarball sha256s; `resolve` in
`build-test.yml`, the angie leg of `ci-deep.yml` and `ci/tools/ci-build.sh` all
read it, and every fetch is checked against the recorded digest. Builds
therefore no longer track whatever upstream happens to be serving: an upstream
release used to turn a green PR red with no diff, and two jobs in one run could
disagree about the version. `bump.yml` owns moving the pins.

Port bands: the e2e jobs derive `AC_PORT_OFFSET` from the run ID plus a
per-flavour offset, and `ci/tests/e2e/max-port.sh` verifies the ceiling **before**
`run-all.sh` binds anything, so two concurrent jobs on the same builder cannot
collide on a port.

---

## See also

- **[Automatic TLS Certs, No Certbot](https://deb.myguard.nl/articles/nginx-autocert-module/)**
  — the walkthrough on deb.myguard.nl.
- **[NGINX modules repository for Debian & Ubuntu](https://deb.myguard.nl/nginx-modules/)**
  — prebuilt packages.
- **Source:** <https://github.com/myguard-labs/nginx-autocert-module>

---

## License

2-clause BSD (the same license as nginx). See [LICENSE](LICENSE).
