# nginx-autocert-module

[![Build&Test](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/build-test.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/build-test.yml)
[![Security Scanners](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/security-scanners.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/security-scanners.yml)
[![Fuzzing](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/fuzzing.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/fuzzing.yml)
[![Valgrind](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/valgrind.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/valgrind.yml)
[![CodeQL](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/codeql.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/codeql.yml)
[![A/UBSan](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/asan.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/asan.yml)
[![CI Deep](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/ci-deep.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/ci-deep.yml)
[![Windows build](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/windows-build.yml/badge.svg)](https://github.com/myguard-labs/nginx-autocert-module/actions/workflows/windows-build.yml)

**Automatic TLS certificates inside nginx and Angie.**

`nginx-autocert-module` gets, serves and renews certificates with
[ACME](https://datatracker.ietf.org/doc/html/rfc8555). No certbot. No cron job.
Put `autocert on;` in a `server` block. The module reads the names from
`server_name` and asks Let's Encrypt for them.

It can also:

- use another ACME CA, with External Account Binding (EAB) if the CA asks for
  it (ZeroSSL, Sectigo and Google do);
- issue wildcard and IP-address certificates;
- issue ECDSA P-384 (the default), P-256, RSA, or one EC and one RSA
  certificate for the same name;
- keep its own store layout or a certbot-compatible `live/` layout;
- run next to Angie's native `acme` module.

Worker 0 does the ACME work. All workers serve the certificates.

> New here? Read the walkthrough:
> **[Automatic TLS Certs, No Certbot](https://deb.myguard.nl/articles/nginx-autocert-module/)**
> on deb.myguard.nl.

---

## Quick start — set and forget

This is the whole configuration:

```nginx
load_module modules/ngx_http_autocert_module.so;

events {}

http {
    server {
        listen 443 ssl;                # the CA validates here (TLS-ALPN-01)
        server_name example.com www.example.com;

        autocert on;                   # get a certificate for this server
        # no ssl_certificate / ssl_certificate_key: autocert supplies them
    }
}
```

Point the names at this server. Make port 443 reachable from the internet.
You do not need a port-80 listener.

> **TLS terminator in front?** A load balancer, CDN or reverse proxy that ends
> TLS before nginx breaks `tls-alpn-01`. Set `autocert_challenge http-01;` or
> `autocert_challenge dns-01;` there. TCP passthrough is fine.

## What happens by default

- Worker 0 orders certificates at start. Until a name has its certificate, nginx
  may serve a self-signed bootstrap certificate. Check from outside that nginx
  serves the issued certificate before you rely on it.
- A certificate becomes due for renewal seven days before it expires. Workers
  pick up the new one while they run.
- The CA is Let's Encrypt production.
- The key is ECDSA P-384.
- The module picks the certificate by SNI.

### Challenge: TLS-ALPN-01 by default

A challenge is how the CA checks that you control a name. If you do not set
`autocert_challenge`, the module looks at your listeners:

- It uses `tls-alpn-01`
  ([RFC 8737](https://datatracker.ietf.org/doc/html/rfc8737)) if every name of
  every server with autocert on has a `443 ssl` listener. The check happens
  inside a TLS handshake on port 443.
- A name may be split over two server blocks, such as a port-80 redirect and a
  `443 ssl` block. That counts.
- A port-80 listener does not change the choice. `443 quic` alone does not
  count. A server with autocert off does not count.
- If several servers list the same name, nginx gives it to one of them. Each
  `443 ssl` listener that lists the name must give it to a server with autocert
  on and no `ssl_reject_handshake on`. This applies to plain names, not to
  wildcard or regex names.
- An IP address counts only if the server that answers it on port 443 has
  `443 ssl`, autocert on and no `ssl_reject_handshake on`. The CA sends the
  reverse name as SNI, so that is the default server, unless a `server_name` on
  the listener (a wildcard or a regex, say) matches that name. If no listener
  matches the address (NAT), every `443 ssl` listener must qualify this way. Set
  `autocert_challenge` yourself if that does not fit.
- If any name does not count, the module uses `http-01` for the whole instance.
  It logs a notice that names it. If nothing listens on port 80 either, nginx
  also logs a warning.
- If a server with autocert on uses the [`magnolia` preset](#magnolia-test-ca),
  the module uses `http-01` for the whole instance and logs a notice.

With the `http-01` default, a name that only listens on `443 ssl` is validated
on port 80 too. Give it a port-80 listener, or set `autocert_challenge`.

The module decides at start and reload. One thing can still change it for a
single order. If the default is `tls-alpn-01` and the CA offers `http-01` but no
`tls-alpn-01` for the name, the module answers `http-01` and logs a notice that
names the CA. Other servers and CAs stay on `tls-alpn-01`. That name must then
be reachable on port 80. Without a listener there, nginx also logs a warning.

This is not a retry. A failed validation does not switch to another challenge.
An explicit `autocert_challenge` always wins and is never replaced.

### Default resolver

The module needs DNS to reach the CA. It uses, in this order:

1. `autocert_resolver`;
2. the `resolver` set in `http{}`;
3. the first three usable `nameserver` entries of `/etc/resolv.conf`.

It reads that file at start and reload only. If the file gives no usable server,
nginx logs a warning and still loads. A `resolver` set only inside `server{}` is
not used. Angie 1.12 and later reads resolv.conf itself (`resolver conf` is its
default). There, `resolver off` is respected with a warning. On Windows, set
`resolver` or `autocert_resolver`.

---

## Common changes

### Validate over plain HTTP

Use this behind a TLS terminator, or when port 80 is the only way in.

```nginx
load_module modules/ngx_http_autocert_module.so;

events {}

http {
    autocert_challenge http-01;        # http{} context, instance-wide

    server {
        listen 80;                     # the CA fetches the token here
        listen 443 ssl;
        server_name example.com www.example.com;
        autocert on;
    }
}
```

### Try it against staging

Use `autocert_ca letsencrypt-staging;` to test without touching production rate
limits. It uses a separate ACME account. Clients do not trust staging
certificates unless you add the staging root. For a test with no public server,
see [Magnolia test CA](#magnolia-test-ca).

### Full syntax — one annotated config

Here are the production directives with real values. The lab directives are
not shown (see [Post-quantum](#post-quantum-pqc)), nor are `autocert_metrics`
and the deprecated directives. Each line says where it may
go and its default. `autocert_challenge` is set once, to `dns-01`, because the
wildcard servers need it. Replace the EAB values with your own.

```nginx
http {
    resolver 127.0.0.1 [::1] valid=300s;        # core nginx; used if autocert_resolver is unset

    # ---- instance-wide defaults (folded into every server) ----
    autocert            on;                      # http,server | default: off
    autocert_contact    admin@example.com;       # http,server | ACME account email (optional)
                                                 #   BARE address: the module adds "mailto:".
                                                 #   "mailto:admin@example.com" passes config parse,
                                                 #   is sent as "mailto:mailto:..." and the CA rejects
                                                 #   the account with a 400 invalidContact.
    autocert_ca         https://acme-v02.api.letsencrypt.org/directory;
                                                 # http,server | default: LE production (a URL, or letsencrypt,
                                                 #   letsencrypt-staging, google, google-staging, magnolia)
    autocert_store_path   /var/lib/autocert;     # http only | default: autocert (relative: beside nginx.conf)
    autocert_store_layout default;               # http only | default: default (default | certbot)
    autocert_key_type     p384;                  # http only | default: p384 (p384 | p256 | rsa2048 | rsa3072(=rsa) | rsa4096; one EC + one RSA for dual)
    autocert_renew_before 7d;                    # http only | default: 7d (renew this long before notAfter)
    autocert_handshake_load_limit 64;            # http only | default: 64 (certificate loads per second per worker)
    autocert_profile    "";                      # http only | default: (unset)  "" = never ask for a profile
    autocert_pqc        auto;                    # http,server | default: auto (auto | hybrid | off)

    # ---- resolver used to REACH the CA (not for dns-01 validation) ----
    autocert_resolver         127.0.0.1 [::1];   # http only | default: core `resolver`, else resolv.conf
    autocert_resolver_timeout 30s;               # http only | default: 30s

    # ---- DNS-01: needed here for the wildcard servers ----
    autocert_challenge             dns-01;       # http only | never chosen by default
    autocert_dns_hook_add          /etc/nginx/acme/dns-add.sh;  # http only | absolute path
    autocert_dns_hook_remove       /etc/nginx/acme/dns-del.sh;  # http only | absolute path
    autocert_dns_propagation_delay 10s;          # http only | default: 10s, cap 3600s
    autocert_dns_hook_timeout      30s;          # http only | default: 30s, cap 3600s, > 0

    # 1) Ordinary vhost. With http-01, the CA fetches the token on port 80.
    server {
        listen 80;
        listen 443 ssl;
        server_name www.example.com example.com;
        autocert on;                             # http,server | default: off
    }

    # 2) Wildcards. Only dns-01 can issue them. Two ways to ask:
    #    (a) put the wildcard in server_name. The server then also ROUTES
    #        every subdomain: fine for one catch-all vhost.
    server {
        listen 443 ssl;
        server_name example.org *.example.org;
        autocert on;
    }
    #    (b) keep concrete vhosts and SHARE one wildcard cert with
    #        autocert_wildcard. No catch-all, and the covered names get no
    #        certificate of their own.
    server {
        listen 443 ssl;
        server_name a.example.net;
        autocert on;
        autocert_wildcard *.example.net;         # http,server | served from the wildcard
    }
    server {
        listen 443 ssl;
        server_name b.example.net;
        autocert on;
        autocert_wildcard *.example.net;         # same cert; once in http{} also works
    }

    # 3) A second CA with EAB (ZeroSSL). This vhost has its own CA selector, so
    #    it inherits NO trust bundle or EAB from http{}. Set all of it here.
    server {
        listen 80;
        listen 443 ssl;
        server_name shop.example.com;
        autocert on;
        autocert_contact billing@example.com;    # this CA's account email
        autocert_ca https://acme.zerossl.com/v2/DV90;
        autocert_eab_kid       AbCdEf0123456789;           # placeholder; both EAB lines or neither
        autocert_eab_hmac_key  REPLACE_WITH_YOUR_HMAC_KEY; # placeholder, base64url
        # autocert_ca_trusted_certificate /etc/ssl/internal-ca.pem;  # private CA only
        # autocert_ca_issuance_certificate /etc/ssl/issuing-ca.pem;  # verify the ISSUED chain
    }
}
```

---

## Directive reference

`http` means `http{}`, `server` means `server{}`. An `http, server` directive
sets a default in `http{}` that each `server{}` may override. Rows are short.
Longer notes follow the table.

| Directive | Context | Default | What it does | Change it when |
|---|---|---|---|---|
| `autocert on\|off` | http, server | `off` | Manages the certificate on TLS listeners. [TLS precedence](#tls-certificate-precedence). | You want certificates. |
| `autocert_contact <email>` | http, server | (none) | Account email, a **bare** address. [Notes](#contact-email). | The CA should be able to reach you. |
| `autocert_wildcard *.rest [*.rest …]` | http, server | (none) | Wildcard SANs without `*.` in `server_name`. **dns-01 only.** [Notes](#wildcards). | Many subdomains should share one certificate. |
| `autocert_ca <url\|name>` | http, server | `letsencrypt` | ACME directory URL or a [CA name](#ca-names). | You use another CA or staging. |
| `autocert_staging on\|off` | http, server | (unset) | Deprecated, logs a warning. [Notes](#deprecated-directives). | Never in a new config. |
| `autocert_ca_trusted_certificate <file>` | http, server | (none) | PEM bundle that verifies the CA's TLS endpoint. [Notes](#ca-certificates). | You run a private CA. |
| `autocert_ca_issuance_certificate <file>` | http, server | (none) | PEM anchor the issued chain must verify against. [Notes](#ca-certificates). | You want to reject a chain from a buggy or compromised CA. |
| `autocert_eab_kid <key-id>` | http, server | (none) | EAB key ID. Both EAB lines or neither. | The CA requires EAB. |
| `autocert_eab_hmac_key <b64url>` | http, server | (none) | EAB HMAC key, base64url. | The CA requires EAB. |
| `autocert_account_key <file>` | http, server | (none) | ACME account key that you manage, read only. [Notes](#your-own-account-key). | Several hosts should use one account. |
| `autocert_store_path <path>` | http | `autocert` beside `nginx.conf` | Certificate and account-key store. [Notes](#store-path). | The config directory is read-only or small. |
| `autocert_shared_store <url>` | http | (off) | Shares classical certificates, renewal claims and challenge answers through Redis. [Setup](#shared-redis-store). | Hosts that share certificates move to another Redis database. |
| `autocert_shared_store_key_file <file>` | http | `shared-store.key` in the local store | Key file for encrypting Redis records. | You copy the key to a peer's configured path, or restore a missing key. |
| `autocert_shared_store_password_file <file>` | http | (none) | A single line containing a password or `user:password`. | You rotate the Redis password; then reload nginx. |
| `autocert_shared_store_certificate <cert> <key>` | http | (none) | PEM client certificate chain and matching unencrypted private key for `rediss://`. | Redis requires a client certificate or you rotate it; then reload nginx. |
| `autocert_shared_store_trusted_certificate <file>` | http | System trust store | PEM trust bundle for the Redis TLS endpoint. | The Redis endpoint uses a private CA. |
| `autocert_shared_store_prefix <word>` | http | `autocert` | Redis key namespace, 1–32 ASCII letters, digits, underscores or hyphens. | You change the key namespace; the Redis user's ACL must match it. |
| `autocert_store_layout default\|certbot` | http | `default` | On-disk layout. | Other tools expect certbot's `live/` tree. |
| `autocert_key_type <type> [type …]` | http | `p384` | Leaf key type, or one EC plus one RSA. [Notes](#key-types). | Old clients need RSA, or you want P-256. |
| `autocert_challenge http-01\|tls-alpn-01\|dns-01` | http | see [default](#challenge-tls-alpn-01-by-default) | How the CA validates. | A TLS terminator sits in front, or you need wildcards. |
| `autocert_renew_before <time>` | http | `7d` | Renew this long before `notAfter`. [Notes](#renewal-window). | You want more time to notice a failing renewal. |
| `autocert_runtime_ttl <time>` | http | (none) | Deprecated, no effect. [Notes](#deprecated-directives). | Never. |
| `autocert_handshake_load_limit <n>` | http | `64` | Certificate loads per worker per second. `0` = no limit. [Notes](#handshake-load-limit). | More than about 80 busy names start at once. |
| `autocert_profile <name>` | http | (none) | ACME profile asked for in every order. [Notes](#profile). | The CA offers a profile you need. |
| `autocert_pqc auto\|hybrid\|off` | http, server | `auto` | Post-quantum policy; `auto` prefers hybrid key exchange. [Details](#post-quantum-pqc). | You want the TLS groups left alone (`off`), or preferred over `openssl.cnf` (`hybrid`). |
| `autocert_resolver <addr> [addr…]` | http | see [resolver](#default-resolver) | DNS servers to reach the CA. Same `address[:port] valid= ipv6=` syntax as `resolver`. | The system resolver cannot see the CA, or you are on Windows. |
| `autocert_resolver_timeout <time>` | http | `30s` | Timeout for that lookup, at most `3600s` (rejected at load). | Your DNS is slow. |
| `autocert_dns_hook_add <path> [end_of_options]` | http | (none) | Program that publishes the TXT record. Absolute path. `end_of_options` passes `--` before the record name. [Notes](#dns-01-hook-contract). | You use `dns-01`. |
| `autocert_dns_hook_remove <path> [end_of_options]` | http | (none) | Program that removes it. Absolute path. Same `end_of_options`. | You use `dns-01`. |
| `autocert_dns_propagation_delay <time>` | http | `10s` | Wait after the add-hook. `0` = none. Longer than `3600s` is cut to `3600s`. | Your DNS provider is slow to publish. |
| `autocert_dns_hook_timeout <time>` | http | `30s` | Time limit per hook. Above `0`. Longer than `3600s` is cut to `3600s`. | Your provider API is slow. |
| `autocert_metrics` | location | (off) | Prometheus metrics at this location. No arguments. [Metrics](#metrics). | You monitor expiry. Restrict it with `allow`/`deny`: it lists every name. |
| `autocert_pqc_profile <url> <profile> ML-DSA-44\|ML-DSA-65` | http | (none) | Lab only, needs `AUTOCERT_EXPERIMENTAL=1`. [Details](#post-quantum-pqc). | You test ML-DSA certificates. |
| `autocert_pqc_account_rollover on\|off` | http | `off` | Lab only, needs `AUTOCERT_EXPERIMENTAL=1`. | You test an ML-DSA-65 account key. |
| `autocert_pqc_mtc_ca <file> [landmarks=<file> subtrees=<file>]` | http | (none) | Lab only, needs `AUTOCERT_EXPERIMENTAL=1` and `autocert_pqc_profile`. | You test Merkle Tree Certificates. |

### TLS certificate precedence

`autocert on` makes Autocert the server identity provider for each enabled
vhost on an `ssl` or QUIC listener. It serves a certificate from the Autocert
store when one is usable and a self-signed bootstrap certificate during
initial issuance. ACME TLS-ALPN-01 handshakes use the challenge certificate.

Autocert ignores local and inherited `ssl_certificate`, `ssl_certificate_key`,
`ssl_certificate_cache`, and `ssl_password_file` on these vhosts. This applies
to static and variable paths, even when a file is absent or the pair fails
native validation. Autocert also ignores native `ssl_stapling` settings for the
replaced identity and filters `ssl_conf_command Certificate`, `PrivateKey`,
`ChainCAFile`, `ChainCAPath`, `ChainCAStore`, and `ServerInfoFile`. Other SSL
commands retain their order and native inheritance. Client verification, its
trust files, `ssl_reject_handshake`, and unrelated TLS settings keep their
native behavior.

Use `autocert off` to serve a native identity, including one inherited from
`http`. On a shared listener the default vhost owns the initial TLS context
and connections without matching SNI. A named vhost serves its own identity
when native SNI routing selects it. Native listener-wide TLS settings retain
their normal scope.

Configuration loading logs each overridden setting once per affected vhost
at `notice`, with the directive, its origin and the reason. Warnings cover
managed TLS contexts and defaults on listeners shared with a managed vhost.
The OpenSSL baseline flags configured protocols below TLS 1.2, cipher lists
with anonymous, export, NULL, RC4, 3DES, MD5 or sub-128-bit suites, and explicit
`@SECLEVEL` below 2. This includes inherited `ssl_protocols`, `ssl_ciphers`,
and the applicable `ssl_conf_command` settings. `status=overridden` indicates
a setting superseded or masked by the resulting TLS configuration.
`status=effective` means the setting still contributes to that configuration.
The TLS library may independently reject a cipher at negotiation time. The
diagnostics omit values and key paths and leave protocol and cipher policy
under operator control.

### Contact email

Give a bare address, no `mailto:`. The module adds it. You need one `@` with
text on both sides. The module uses the first non-empty contact of the servers
in a CA group.

The CA gets it only when the account is created. A later change does not update
an existing account (RFC 8555 s7.3.1). To update it, use another ACME client
with the same `account.key`. Or start a new account: stop nginx, move that CA's
`account.key` out of its directory and start again. A CA that requires EAB may
want new EAB credentials for that. None of this applies while `account.key.next`
exists. Then follow the pending-rollover steps under
[Post-quantum](#post-quantum-pqc).

The contact used to be the second argument of `autocert on`.

### Wildcards

In `http{}`, `autocert_wildcard` applies to every enabled server. In a
`server{}` it adds to that server. It may repeat. Only the form `*.rest` with one
leading label is allowed. A concrete `server_name` that the wildcard covers (one
leading label, such as `a.example.com` under `*.example.com`) is served from the
wildcard certificate. It gets none of its own.

### CA certificates

`autocert_ca_trusted_certificate` anchors the CA's TLS **endpoint**.
`autocert_ca_issuance_certificate` anchors the **certificates the CA signs**. They
are not the same. A CA may serve its API under one root and sign under another.
If you point the issuance directive at the transport bundle, every issuance is
rejected. Point it at the CA's issuing certificate or its root. An intermediate
is accepted as the terminating anchor. The check is off unless you set it. It
runs before a new certificate can replace the live one.

Both are tied to a CA: a server that overrides the CA does not inherit them. A
relative path is resolved against the directory of `nginx.conf`.

### Store path

A relative path is resolved against the directory of `nginx.conf`, not the
current directory. The default directory is
[created at start](#default-store-directory).

### Shared Redis store

Keep a separate writable certificate directory on each host. Hosts that share
certificates use the same ACME directory URL, challenge type, Redis database,
key prefix and encryption key file. For example, add these directives to the
`http` block on each host:

```nginx
autocert_shared_store rediss://redis.example.net:6379/0;
autocert_shared_store_password_file /etc/nginx/autocert-redis.password;
autocert_shared_store_key_file /etc/nginx/shared-store.key;
autocert_shared_store_prefix autocert;
```

For `rediss://`, configure a password file, a client certificate, or both. If
Redis requires a client certificate, set
`autocert_shared_store_certificate /etc/nginx/redis-client-chain.pem /etc/nginx/redis-client.key;`.
Put the leaf certificate first, followed by any intermediate certificates.
Keep the private key at mode `0600`, owned by the user that loads the
configuration (usually root). To rotate the client credentials, update the
files and reload nginx. The client always verifies the Redis server's identity.

With a private Redis CA, set `autocert_shared_store_trusted_certificate` to its
PEM trust bundle. A Redis hostname needs a resolver. For a local endpoint use
`redis://127.0.0.1:6379/0`, a literal IPv6 loopback address in brackets, or
`unix:/run/redis/redis.sock` where Unix sockets are supported. Put any password
in the password file so the URL contains only the address.

A load balancer can send ACME validation to any host using the shared store.
Use the same challenge type on each host. Enable `autocert on` on the server
that handles the CA's requests on port 80 for HTTP-01 or port 443 for
TLS-ALPN-01. Use TCP passthrough for TLS-ALPN-01. Keep the hosts' clocks within
10 minutes of each other. HTTP-01 and TLS-ALPN-01 orders wait an extra five
seconds after publishing the encrypted answer so peers have time to load it.
Configured DNS-01 names use the operator's DNS hooks. Runtime names on those
hosts use HTTP-01 and share their answers.

Use Redis 5 or later. Give the Redis user access to keys matching `autocert:*`
(substitute your prefix) and allow these commands:

- Claims and certificate records: `+ping +select +eval +get +set +getrange
  +exists +del +pexpire +pttl`.
- Challenge answers: `+time +zadd +zcard +zrem +zremrangebyscore +zrange`.

Redis applies this ACL to commands the module runs inside scripts, too.

To bootstrap the encryption key, omit `autocert_shared_store_key_file` on
the first host and start the server once. It creates `shared-store.key` in
its local certificate store. Copy those bytes securely to the configured path
on each peer before starting it. Both the key and password files must be owned
by the user that loads the configuration (usually root) and kept at mode
`0600`. Keep the default key with the certificate store. Restore it before
restarting an existing host if the file is missing. A reload is refused when
the loaded default key is missing at the same path. `nginx -t` creates no key
file. The owner-private `.autocert-shared-key-stage` directory is reserved for
unfinished default-key writes. Older temporary-looking siblings are kept
because they may be in use as named key files. A host with a different key
reports records it cannot open and preserves them.

The driver claims a name before ordering, imports a usable newer record when
present, and publishes successful orders to Redis. Without an order, each host
also compares its certificates with Redis at start, every ten minutes and after
an outage. It takes newer ones and replaces missing, older or damaged records
with its own valid certificates ([details](docs/issuance.md#certificates-in-the-shared-store)).
A certificate that the TLS library refuses to present is not published, and a
refused record of another host does not replace a working certificate. TLS
handshakes use the local files. While Redis is unavailable, the driver
defers a name with no certificate or with more than a quarter of its renewal
window left. A certificate nearer expiry can be renewed without a claim. With
`master_process off`, reload releases the old claim so another host can renew.
Restart nginx to resume local issuance after that reload.

A shared retry hold remains after reload. After fixing the cause, an
administrator can remove the hold key `<prefix>:v1:claim:<id>` in the
configured Redis database. The same key also represents an active renewal
claim, so check and delete it in one step. This deletes it only when its value
is `hold`, and prints 1 if it did and 0 if not:

    redis-cli EVAL "if redis.call('get',KEYS[1])=='hold' then return redis.call('del',KEYS[1]) end return 0" 1 '<prefix>:v1:claim:<id>'

### Key types

Accepted: `p384`, `p256`, `rsa2048`, `rsa3072` (alias `rsa`), `rsa4096`. Case
does not matter. The OpenSSL and long aliases (`secp384r1`,
`prime256v1`/`secp256r1`, `ecdsa-p384`/`ecdsa-p256`, `rsa-2048`, …) work too.

You may list one EC and one RSA type to serve a **dual** pair. OpenSSL picks the
certificate each client supports. Three or more arguments, or two of the same
family, are rejected. The ACME account key stays ECDSA P-384 in every case.

**Default fallback.** If you leave the directive unset and the CA refuses the
P-384 key at finalize (`badCSR` or `badPublicKey`), the module finalizes the same
order once more with a P-256 key and logs a `notice`. A value you set is never
replaced, not even `p384`. A set value that leaves `p384` out is logged once per
load at `info` when a server has `autocert on`.

**RSA and threads.** RSA key generation runs on nginx's shared `default` thread
pool, so a long prime search does not stall the worker. An RSA type creates that
pool in **every worker** at nginx's built-in 32 threads and 65536-entry queue.
To make it smaller, declare it: `thread_pool default threads=2 max_queue=64;`.
The pool is shared with `aio threads` and the file cache, so a smaller pool
gives them less too. Without threads, without that pool, or if the pool refuses
the task, the key is generated inline: one stall, never a failed renewal. EC
types start no threads.

### Renewal window

The window is `autocert_renew_before`, or one third of the certificate's own
lifetime if that is less. It must be above `0` and at most `89d`, or the load
fails. Public certificates live about 90 days at most, so a larger value is a
mistake.

The window counts back from the first `notAfter` on the stored chain: that of
the certificate itself, or of an intermediate that ends before it. A self-signed
root in the file does not count, and neither does a certificate outside the
chain.

A CA can keep sending an intermediate that ends early, and then every new
certificate would be due at once. To stay within the limits of the CA, the chain
alone does not make a certificate due until two days per key type of the name
have passed since its `notBefore`: two days with one key type, four with an EC
and an RSA certificate. The certificate's own window still applies during that
time, and a restart or reload does not reset it. The order starts at the first
renewal sweep after that, up to 12 hours later. A chain that has already ended
is served until then, and the server logs a warning that names the file.

To repair the chain sooner, put a valid issuer in the stored `fullchain.pem`
(`fullchain.rsa.pem` for an RSA certificate next to an EC one) and reload.
With a shared store, repairing one host is enough: the other hosts take the
repaired chain at their next comparison with the store.

Removing the file also makes the name due, but costs one of the CA's orders and
leaves the bootstrap certificate in use meanwhile; with a shared store the same
certificate can come back from it.

The same wait applies when the CA issued a certificate that the module then
refused: it counts against the limits of the CA like any other. The next order
for that name and key type waits two days per key type of the name, also after a
restart. The time is kept in `<store>/.autocert-refused/<name>`
(`.autocert-refused.rsa/<name>` for RSA), where `<name>` is the directory name of
the store, such as `_wildcard_.example.com`. To order sooner, repair the cause,
remove that file, remove the [shared-store retry hold](#shared-redis-store) if there
is one, and restart; a reload is not enough for a runtime name.

A refused ML-DSA certificate waits as long: two days per classical key type of
the name, also after a restart. Its time is kept in
`<store>/.autocert-refused.ML-DSA-44/<name>` or
`<store>/.autocert-refused.ML-DSA-65/<name>`. Each algorithm waits alone: the
other algorithm and the EC and RSA certificates of the name are ordered as usual.
To order sooner, repair the cause, remove that file and restart. There is no
shared-store hold for an ML-DSA order.

With an EC and an RSA certificate for a name, the server offers only those whose
whole chain is valid now. A client that can use only a certificate whose chain has
ended still gets that one, and the server logs the error. If no chain is valid, it
still serves them and logs one error for each certificate it loaded.

If the CA advertises ACME Renewal Information (ARI), its suggested window can
bring renewal forward for EC, RSA and separately issued ML-DSA certificates.
The scheduler takes the earlier date and uses the local window on its own when
the hint is unavailable.
See [Renewal information](docs/issuance.md#renewal-information-ari).

### Handshake load limit

This caps the certificate loads from disk that each worker does per second on
the TLS handshake path, across all names. A name over the limit gets its cached
or the bootstrap certificate and is tried again. Raise it when more than about
80 names (40 with an EC and an RSA certificate) all get traffic right after a
start or reload.

### Profile

When unset, an IP-address name asks for `shortlived` if the CA's directory lists
it. Other names ask for no profile. `""` never asks for one. Only
`A-Z a-z 0-9 . _ -` are allowed. This is the ACME Profiles draft.

If the directory does not advertise an explicitly configured profile,
autocert warns once per live CA account and lists safe, unambiguous advertised
names that fit the bounded log. It still sends the configured profile, so privately
arranged profiles continue to work.

### Deprecated directives

- `autocert_staging on` means `autocert_ca letsencrypt-staging;`. `off` without
  `autocert_ca` in the same block means `autocert_ca letsencrypt;`.
- `autocert_runtime_ttl` is accepted with a warning and does nothing.
  [Runtime-requested](#runtime-cert-api-for-other-modules) names are evicted
  after 7 days idle.
- The old store layout name `secure` still means `default`, with a warning.

### Config errors

nginx refuses to load (`emerg`) in these cases. The first four apply to CAs that
an autocert-enabled server uses; an unused setting is not checked.

- An `autocert_ca` URL that is not `https://`.
- An `autocert_eab_hmac_key` that is not base64url without padding.
- A trusted or issuance certificate file that is missing, or holds neither a
  certificate nor a CRL. A reload is refused too; the running workers keep their
  configuration.
- `google` or `google-staging` without both EAB directives.
- One of `autocert_eab_kid` / `autocert_eab_hmac_key` without the other.

And these:

- `autocert_staging on` with `autocert_ca` in the same block (mutually exclusive).
- A word in `autocert_ca` that is neither a URL nor a CA name.
- `dns-01` without both hooks (`requires both …`).
- `autocert_wildcard` with an argument not of the `*.` form.
- `autocert_wildcard` under a challenge other than `dns-01`.
- `autocert_key_type` with more than 4 arguments, a duplicate type, two ECDSA
  types or two RSA types.
- Two servers that name the **same CA URL** with a different trust bundle,
  issuance certificate, EAB, account key or account email. One CA URL has one of
  each.
- An `autocert_account_key` that is empty, or a file that fails the
  [checks](#your-own-account-key), for a CA that an autocert-enabled server
  uses.
- `autocert_account_key` with `autocert_pqc_account_rollover on`.
- One `server_name` claimed by two servers pinned to different CAs. One name is
  one certificate from one CA.
- A `server_name` that is neither an IP address nor a valid host name
  (`exa..mple.com`, `_foo`), except the catch-all names below.
- `autocert on` in a `server{}` whose `server_name` includes `_` but has nothing
  to issue (only placeholders, regex names, leading-dot names such as
  `.example.com`, or wildcards without `dns-01`) and no `autocert_wildcard`.
  With only `""`, or no `server_name`, it loads with the notice below.

### Catch-all servers

With `autocert on` in `http{}`, a server named `_` or `""`, or with no
`server_name`, still loads. The module asks no certificate for the placeholder.
It logs one notice per such server with its listen addresses. Other names on the
same server are issued as usual. The server stays enabled for runtime-issued
certificates.

Catch-all matching comes from `listen ... default_server`, not from `_`. So you
can add the listen IP address to `server_name` and keep the catch-all. The
module then issues an [IP-address certificate](#ip-address-certificates) for
clients that connect by IP and send no SNI.

---

## Challenges

`autocert_challenge` is `http{}`-only: one type for the whole instance.
Changing it switches every enabled server. Unset, the module
[chooses for you](#challenge-tls-alpn-01-by-default). The module answers only
the configured type and fails the order if the CA does not offer it. With the
directive unset, it answers `http-01` if the CA offers that but no
`tls-alpn-01`.

| Type | What it needs | Wildcards |
|---|---|---|
| `tls-alpn-01` (default) | A `listen 443 ssl;` server. The CA connects with ALPN `acme-tls/1` and SNI, and the module answers in the handshake. | No |
| `http-01` | A `listen 80;` server. The CA fetches the token over **plain HTTP** at `/.well-known/acme-challenge/<token>`. | No |
| `dns-01` | Both [DNS hooks](#dns-01-hook-contract). No port 80 or 443 needed for validation. | **Yes**, the only type that can issue `*.example.com`. |

The port rules come from the ACME protocol. The module does not enforce them; it
only logs when the listener it expects is missing.

Before you pick, check these:

- [Let's Encrypt](https://letsencrypt.org/docs/challenge-types/) and
  [Google Trust Services](https://docs.cloud.google.com/certificate-manager/docs/public-ca)
  offer `http-01`, `dns-01` and `tls-alpn-01`. Neither issues a wildcard without
  DNS validation. `tls-alpn-01` is optional in ACME, so check any other CA. The
  Magnolia test CA offers only `http-01` and `dns-01`.
- A load balancer, CDN or reverse proxy that ends TLS in front of nginx answers
  the `tls-alpn-01` handshake first. Use `http-01` or `dns-01` there. TCP
  passthrough is fine. The module cannot detect the proxy.
- The CA always uses public port 443 for `tls-alpn-01`
  ([RFC 8737, section 3](https://datatracker.ietf.org/doc/html/rfc8737#section-3)).
  nginx may listen elsewhere, such as 8443, if public port 443 is forwarded as
  plain TCP. The default cannot see a forward and picks `http-01`, so set
  `autocert_challenge tls-alpn-01;` there.
- Wildcards need `autocert_challenge dns-01;` set explicitly.
- With `tls-alpn-01` set, a name that listens only on port 80 is validated on
  port 443 too. That works if the default server of the 443 listener has
  autocert on. If it does not, or the name points to an IP address with no 443
  listener, validation fails. Give the name its own `listen 443 ssl`, or set
  `http-01`.

### HTTP-01 handling

The handler is registered once, in the post-read phase, for the whole `http{}`
block. It matches the `/.well-known/acme-challenge/` prefix. It serves the token
only when the resolved server has autocert on. So the `:80` server that answers
the CA must have autocert on (or inherit it). A bare `listen 80;` server with
autocert off declines the challenge.

**You need no `location` carve-out.** Post-read is the first phase of a request.
It runs before location matching, before `rewrite`/`return` and before any
content handler. A `return 301`, a `root`, a `proxy_pass` or a `fastcgi_pass` on
the `:80` server no longer hides the challenge:

```nginx
server {
    listen 80;
    server_name example.com;
    autocert on;

    # No carve-out needed: the challenge is answered before this location
    # is ever matched.
    location / { return 301 https://$host$request_uri; }
}
```

Requests outside the prefix are declined untouched and take their normal path.
The cost for them is one prefix comparison. A `location ^~
/.well-known/acme-challenge/ { }` carve-out you already have stays harmless.

**Location settings do not apply to challenge responses.** No location is chosen
when the token is written. So location and `limit_except` selection are skipped,
and so are `server_tokens`, `access_log off`, `error_page` and
`client_max_body_size`. On a reused connection, the `sendfile` setting can keep
its value from the earlier request; that is harmless for this tiny in-memory
response. The first keepalive decision follows the HTTP version and the
`Connection` header. The `keepalive_requests` and `keepalive_time` counters are
not checked. For HTTP/1.x, the server or default location's `keepalive_timeout`
still decides whether to keep the connection open and sets its idle timer. The
module discards any request body as a stream, so a large body costs bandwidth,
not memory. Only `/.well-known/acme-challenge/` URIs are affected.

### DNS-01 hook contract

With `dns-01` you must set **both** `autocert_dns_hook_add` and
`autocert_dns_hook_remove`, each an **absolute path**. On Windows use a full
drive path (`C:/...` or `C:\\...`) or a UNC path (`//server/share/...` or
`\\\\server\\share\\...`). Drive-relative (`C:...`) and current-drive-rooted
(`/...` or `\\...`) paths are rejected.

The module runs a hook with `fork` + `execve`, with no shell and no `system()`.
On Windows it uses `CreateProcessW` in a Job Object, and terminates that job on
timeout. By default both hooks get the same arguments:

```
argv[0] = <hook path>                 # the configured absolute path
argv[1] = "_acme-challenge.<domain>"  # record name; a leading "*." is stripped
argv[2] = "<txt-value>"               # 43-char base64url(SHA-256(keyauth))
argv[3] = NULL
```

There is no `--` separator by default. `argv[1]` always starts with `_`, so it is
never taken for an option. **`argv[2]` is not safe.** It is base64url over
`[A-Za-z0-9_-]` (RFC 8555 §8.4), so about **1 in 64** values start with `-`. A
`getopt`-based hook can read that as a flag. Hook authors MUST NOT feed the
default `argv[1]` or `argv[2]` to `getopt` or to any command that treats a
leading `-` as an option:

- Read them directly (`name="$1"; value="$2"`), never with `getopt` or
  `getopts`. If the hook parses options, use `end_of_options` below.
- Before you pass them to another command (`dig`, `curl`, a provider CLI), put
  `--` in front of them: `provider-cli set-txt -- "$name" "$value"`.

If the hook program parses options itself, add `end_of_options`. The hook then
gets `--` as `argv[1]`, the record name as `argv[2]` and the TXT value as
`argv[3]`, on every platform. An option parser stops at `--` and takes the rest
as plain values:

```nginx
autocert_dns_hook_add    /usr/local/bin/dns-add end_of_options;
autocert_dns_hook_remove /usr/local/bin/dns-del end_of_options;
```

The parameter applies only to the directive it is on. Do not add it to a hook
that reads `$1` and `$2` directly: that hook would take `--` for the name.

**The module adds no environment variables.** The hook gets the worker's
environment. On Unix, an nginx worker keeps only `TZ` and the variables named by
the main-context `env` directive. So list every DNS-provider credential as
`env NAME;`. The record name and value arrive as the arguments shown above, *not*
as `CERTBOT_DOMAIN` / `CERTBOT_VALIDATION`.

What happens:

1. The add-hook publishes the TXT record. It must exit `0`. A non-zero exit or a
   signal fails the order.
2. The module waits `autocert_dns_propagation_delay`, then asks the CA to
   validate.
3. The remove-hook runs when the order ends. This also happens when the order
   fails or times out, even if the add-hook failed. It must accept a record that
   does not exist. A remove failure is not fatal, but the record then stays in the
   zone. Remove it yourself.

Each hook is bounded by `autocert_dns_hook_timeout`. On timeout, Unix SIGKILLs
the whole process group and Windows terminates the job. Worker 0 starts hooks as
child processes and keeps handling events while the order waits.

For `*.example.org` the ACME identifier is `*.example.org`, but the hook gets the
base name: `_acme-challenge.example.org`.

A small add-hook using RFC 2136 `nsupdate`:

```sh
#!/bin/sh
# argv: $1 = _acme-challenge.<domain>   $2 = <txt-value>
nsupdate -k /etc/nginx/acme/tsig.key <<EOF
server 192.0.2.53
update add $1 60 IN TXT "$2"
send
EOF
```

The remove-hook is the same with `update delete $1 IN TXT "$2"`.

---

## IP-address certificates

If `server_name` is an IPv4 or IPv6 address, the module issues a certificate for
that **address** (RFC 8738): the SAN is an `iPAddress`, not a `dNSName`.

```nginx
http {
    autocert_challenge tls-alpn-01;   # the default here; or http-01, see below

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

Rules, enforced at load or at issuance:

- **Challenge:** `http-01` or `tls-alpn-01` only. `dns-01` makes no sense for an
  address (no zone, no CAA) and is **rejected at load** for an IP
  `server_name`. So an IP cannot be a wildcard either. For `tls-alpn-01` the CA
  sends the address's `in-addr.arpa` or `ip6.arpa` reverse name as SNI. The
  challenge certificate names the original address in its `iPAddress` SAN.
- **Default server for `tls-alpn-01`:** the reverse name reaches the default
  server of the 443 listener. If no managed server on that listener matches the
  reverse name, that default must be managed: `443 ssl`, autocert on and no
  `ssl_reject_handshake on`. An unmanaged default skips the module's certificate
  and ALPN selection, so validation fails. See
  [the default](#challenge-tls-alpn-01-by-default).
- **Profile:** Let's Encrypt only issues IP certificates under `shortlived`. The
  module asks for it when the CA's directory lists it, else for none. An explicit
  `autocert_profile` wins for every name; `autocert_profile "";` asks for none. A
  stored IP certificate stays in use until its normal renewal.
- **Short validity:** Let's Encrypt IP certificates live about 6 days. You need
  no setting: the renewal window is the smaller of `autocert_renew_before` and
  one third of the lifetime (about 2 days here). The renewal sweep runs at most
  half that window apart, never more than 12h and never less than 60s, so
  lifetimes under about 6 minutes are not covered.

An IPv6 address is stored under a safe name (`2001:db8::10` becomes
`_ip6_2001-0db8-0000-0000-0000-0000-0000-0010`). IPv4 is stored as is.

For a direct TLS connection without SNI, the module looks up the connection's
local IP in the default server for that address and port. Set `autocert on` and
list the IP in that server's `server_name`. The listener serves its fallback
certificate while no managed certificate is available.

---

## CA names

| Name | Directory | EAB |
|---|---|---|
| `letsencrypt` | `https://acme-v02.api.letsencrypt.org/directory` | no |
| `letsencrypt-staging` | `https://acme-staging-v02.api.letsencrypt.org/directory` | no |
| `google` | `https://dv.acme-v02.api.pki.goog/directory` | required |
| `google-staging` | `https://dv.acme-v02.test-api.pki.goog/directory` | required |
| `magnolia` (test only) | `https://acme.insecure.exp.magnolia-ca.dev/directory` | no |

```nginx
autocert_ca           google;
autocert_eab_kid      YOUR_KEY_ID;                 # keyId
autocert_eab_hmac_key REPLACE_WITH_YOUR_HMAC_KEY;  # b64MacKey
```

A server's `autocert_ca` replaces the one from `http`. Such a server does not
inherit the EAB, `autocert_account_key`, `autocert_ca_trusted_certificate` or
`autocert_ca_issuance_certificate` lines from `http` either. A name and its URL
share one CA group and account, except `magnolia` (see
[below](#magnolia-test-ca)).

When the CA directory requires EAB and neither directive is set, autocert
logs the missing credentials and looks up the account for the stored key.
If the CA has no account for that key, orders wait until you configure EAB.

Google Trust Services needs an EAB key. Enable the Public CA API in your Google
Cloud project, get the role `roles/publicca.externalAccountKeyCreator`, and run
`gcloud publicca external-account-keys create`. It prints `keyId` and
`b64MacKey` once. `google-staging` needs its own key from the Public CA preprod
endpoint.

---

## Magnolia test CA

`autocert_ca magnolia;` selects the Insecure service of Geomys' experimental
Magnolia Merkle Tree Certificate (MTC) CA
(`https://acme.insecure.exp.magnolia-ca.dev/directory`). Use it for tests only.
It skips domain validation, so a test name needs no public address or DNS.

It offers `http-01` and `dns-01`, not `tls-alpn-01`. With `autocert_challenge`
unset, a server with autocert on that uses this preset makes `http-01` the
default for the whole instance, including servers on other CAs. nginx logs a
notice, and a warning if nothing listens on port 80. An explicit
`autocert_challenge` is kept: with `tls-alpn-01`, orders on this CA fail. An
explicit `autocert_ca` URL does not change the default. With the challenge
unset, orders there use `http-01` because the CA offers no `tls-alpn-01`.

```nginx
autocert_ca           magnolia;
autocert_renew_before 2d;
```

The preset lets ACME requests go to its directory origin and to
`https://insecure.exp.magnolia-ca.dev:443`, which serves certificates and
`renewalInfo`. TLS verification applies to both. An explicit `autocert_ca` with
the same directory URL keeps the directory-only pin and uses its own ACME client
and account. A certificate name can belong to only one group.

---

## Store layout

The store root is `autocert_store_path` (default `autocert`, beside
`nginx.conf`). Each domain maps to a directory name:

- a literal name is used as is;
- a wildcard `*.rest` uses `_wildcard_.rest` while that fits a 255-byte file name,
  else `_wildcard_sha256_<digest>`;
- an IPv6 address uses `_ip6_<normalized-hex>`; IPv4 is used as is.

**Linux (3.15 or later).** A renewal is committed with `renameat2`: the whole
domain directory is swapped in one call, so a half-written pair is never served.
If the file system lacks `RENAME_EXCHANGE` / `RENAME_NOREPLACE`, the commit is
deferred. The old certificate stays and renewal tries again. A mismatched pair is
never published.

The old files are deleted only after the swap is flushed to disk. If the flush
fails, the new certificate is in use and the order succeeds. The error log says
it is published but not flushed, and the old files stay in `<domain>.tmp`. The
next renewal flushes again and then removes them; while the flush fails it is
deferred. If files of the other key type were left out too, the old files stay in
`<domain>.~1~` (up to `.~9~`) until you remove them.

After a crash during renewal, files the module did not write can stay in
`<domain>.tmp` until the next renewal. That renewal removes its own files there.
If anything else remains, it moves the directory to `<domain>.~N~` (up to
`.~9~`). For a long wildcard name these names start with the hashed `.tmp` name,
also when the live directory keeps its unhashed name. The writer shortens only
the staging name when `.tmp` would be too long; existing wildcard live
directories keep their names.

**Windows.** NTFS cannot swap or replace a directory. The module writes and
`fsync`s the staging pair, then publishes file by file, the key before the chain
(the server watches the chain's modification time). Each rename is atomic. A
reader in the short gap between the two sees a key/cert mismatch, which is
rejected and retried, not served. A crash there heals itself: a corrupt stored
certificate is reissued.

**FreeBSD** has no `renameat2()`. The module is tested on FreeBSD 14.5 and 15.2
(amd64); other BSDs are untested. The guarantee is weaker than on Linux. A renewal
renames the live directory aside, then renames the new one into place. For a
short time there is no directory under the live name. A crash in that window is
repaired at the next start. A worker that has not loaded the name yet serves the
bootstrap certificate for about a second. The module takes a lock on the store
for these steps. You and other tools do not, so do not change the store while
nginx runs.

**Your own files.** Other files, subdirectories and symlinks in `<domain>/`
survive a renewal: right after the swap they are moved back. An entry that cannot
be moved (for example a subdirectory of another user) is never deleted. It stays
in `<domain>.~1~` (up to `.~9~`) and the error log names it. For a wildcard name
longer than 242 characters a short hashed name replaces `<domain>`. Move or
remove these directories yourself: once all nine exist, the next leftover blocks
renewal of that certificate, and an error is logged on every try.

A wildcard uses one cache entry and one store directory for all its subdomains,
with at most one file check per second.

**`default` layout** — files directly under `<path>`:

| Path | Mode |
|---|---|
| `<path>/<domain>/` | `0700` |
| `<path>/<domain>/privkey.pem` | `0600` |
| `<path>/<domain>/fullchain.pem` | `0644` |

**`certbot` layout** — a certbot-compatible `live/` tree:

| Path | Mode |
|---|---|
| `<path>/live/` | `0755` |
| `<path>/live/<domain>/` | `0700` |
| `<path>/live/<domain>/privkey.pem` | `0600` |
| `<path>/live/<domain>/fullchain.pem` | `0644` |
| `<path>/live/<domain>/cert.pem` | `0644` (leaf only) |
| `<path>/live/<domain>/chain.pem` | `0644` (intermediates; may be empty) |

`cert.pem` and `chain.pem` exist for certbot tools. The server reads only
`fullchain.pem` and `privkey.pem`.

**RSA and dual certificates.** The names above hold the **ECDSA** leaf. An RSA
leaf uses a `.rsa.` infix (`privkey.rsa.pem`, `fullchain.rsa.pem`, and
`cert.rsa.pem` / `chain.rsa.pem` under `certbot`) in the same directory. An
`rsa` key type alone writes only those; a dual setup writes both sets. The
suffix follows the key type.

### PQ snapshots

Both layouts keep `<path>/.pqc/<domain>/standalone` (`0600`, inside `0700`
directories) under the store lock. The private file holds a versioned header, the
downloaded PEM chain with any embedded proof, and its PKCS#8 private key. The
header records a random snapshot id, the leaf's UTC validity, the earliest expiry
in the chain, the ACME profile, the challenge type and whether the CA reused an
authorization (a challenge rejected as already valid records `unknown`). SHA-256
digests identify the directory, order and certificate URLs without storing them.
An older module version refuses this version 2 header, serves the classical
certificate and orders again.

Alternates use the same format in the same directory, as `alternate-1` or
`alternate-2` (the filename and the variant field, by position among accepted
Link targets). Each records its own certificate URL digest, certificate, validity,
proof and trust source. An order can update either slot, even if the CA changes
its certificate URLs or the module makes a new key. The writer builds the new
snapshot only from the checked download and current order, so a malformed old
header supplies no metadata. A delayed or failed alternate leaves the earlier
snapshot, the standalone and the other slot available. Each worker caches up to
three variants per name (standalone and two alternates; a policy-off worker loads
none). Each is validated, kept, removed, expired and backed off on its own, and
its header
variant must match its file name.

The trust record tells apart ACME-only delivery, an X.509 issuance anchor (the
verified chain end's DER SHA-256) and a verified MTC proof (SHA-256 of the loaded
MTC CA bundle and of any landmark and subtree files). A library that accepts an
MTC proof without verifying it records that separately.

The writer flushes the file before publication. On POSIX it normally uses one
rename. If a first install cannot use `RENAME_NOREPLACE`, it links the staged
file into the live name, removes the staging name and flushes the directory. A
failed removal can leave a complete live snapshot with two names while the order
reports failure; the next writer removes the linked stage after checking it is the
same private file. A failure before install keeps the earlier snapshot, and the
next writer discards any private staging file that was left. The writer checks
both validity bounds again just before install. A
directory flush error after install reports a snapshot whose durability is
uncertain. Windows uses file flush and atomic NTFS replacement.

### Account keys

One per CA, in both layouts, unless you bring
[your own](#your-own-account-key):

```
<path>/accounts/<account_dir>/account.key  # 0600, unencrypted PKCS#8 PEM
<path>/accounts/                            # 0700
<path>/accounts/<account_dir>/              # 0700
```

`<account_dir>` is the first 64 bits of `SHA-256(<canonical CA URL>)` as 16
lowercase hex digits. The Magnolia preset adds the prefix `magnolia-`. An account
key is rejected unless it is a regular file owned by the worker's effective user,
with no group or other permission bits.

A new key is first written to `account.key.next.tmp` and named only when complete,
so a crash cannot leave a partial `account.key`. The next start removes a
leftover stage file owned by the worker's user. Any other object under that name
(a symlink, a directory, another user's file) is left alone and blocks a new key
until you remove it.

**Upgrading with Magnolia.** With a Magnolia group active, a legacy flat
`<path>/account.key` stays where it is and each group uses its own key. Without
the preset, the first CA group can still migrate that flat key at startup. Before
you enable Magnolia on a store with a legacy flat key, start your current
ordinary configuration and let its CA migrate the key. Check that this CA has its
scoped account key. Only then enable Magnolia. In a mixed start without that
scoped key, a new account key is created, and a CA that needs the old account may
reject registration or renewal. Keep the ordinary CA configuration during this
upgrade.

### Your own account key

`autocert_account_key <file>` names the ACME account key to use for a CA instead
of the `account.key` in the store. autocert only reads the file. Hosts with a
copy of the same key use the same account at a CA, so one CAA `accounturi` value
covers all of them. Whoever has the key can act as that account: keep every copy
secret.

As root, make a key at an unused path in a root-owned configuration directory
with no default ACL and writable only by root. The command creates a file with
mode `0600` and refuses to overwrite an existing regular file.

```sh
(
    umask 077
    set -C
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 \
        > /etc/nginx/acme-account.pem
)
```

Or keep the account that a running host already has. As root, copy its
[`account.key`](#account-keys) to an unused path in the root-owned configuration
directory described above. Set `store_dir` to the configured store and
`account_dir` to the existing account subdirectory.

```sh
store_dir=/path/to/autocert-store
account_dir=existing-account-directory
(
    umask 077
    set -C
    cat < "$store_dir/accounts/$account_dir/account.key" > /etc/nginx/acme-account.pem
)
```

Then name the file, in `http{}` or in a `server{}`:

```nginx
autocert_account_key /etc/nginx/acme-account.pem;
```

- The file holds an unencrypted P-256, P-384 or ML-DSA-65 private key in PEM. Use
  a regular file readable by and owned by the user that starts nginx, with no
  group or other permissions. Mode `0600` or `0400` works. The path must contain
  no symlinks. On Unix the worker user does not need to read the file. A relative
  path starts at the directory of `nginx.conf`.
- It is read when the configuration loads. Reload after you change it.
- An older `account.key` in the store is left as it is, and the account that was
  registered with it stays at the CA.
- A `server{}` with its own `autocert_ca` does not inherit the line from `http{}`.
  Its CA group uses the stored key when every issuing server in that group omits
  the directive. If any issuing server in the group sets a key file, set the
  same file on every issuing server in that group. nginx rejects mixed or
  different settings in the same CA group. One file may serve several CAs.
- It cannot be combined with `autocert_pqc_account_rollover`, which replaces the
  account key.

**External Account Binding.** With the EAB lines set, the module first asks the
CA for the account of the key. It uses the EAB credential only after a `4xx`
reply with `accountDoesNotExist` or `externalAccountRequired`. So a
credential that is good for one account is enough for all hosts: let the first
host register before you start the others.

**CAA.** After registration the error log has the account URL, at level `notice`:

```
autocert: ACME account registered, kid "https://acme-v02.api.letsencrypt.org/acme/acct/123456789"; use this URL for "accounturi" in a CAA record
```

```
example.com. CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789"
```

**Memory.** With a Unix master, a short-lived child checks the key as the
configuration loads. The master keeps the PEM bytes, the ACME worker parses the
key, and the other workers wipe the bytes when they start. A live Unix single
process validates the key in place when it reloads. On Windows the master and
each worker read and validate the file as they load the configuration. Each
keeps its own copy of the bytes.

### Default store directory

Without `autocert_store_path`, a master running as root creates `autocert` beside
`nginx.conf` at start or reload, mode `0700`, owned by the worker user. It does so
only if the directory of `nginx.conf` is owned by root and not writable by group
or others. It never changes something that already exists. `nginx -t` creates
nothing. In all other cases (an explicit path, `master_process off`, a non-root
master, Windows) worker 0 creates the directory if it may.

### Store permissions

**The store must be writable by the worker user.** Worker 0 creates and writes
everything under `autocert_store_path`, so the tree must belong to that user:

```sh
chown -R www-data /var/lib/autocert
chmod 0700 /var/lib/autocert
```

The store directory is **refused** if group or others can write to it, or if the
worker's effective user does not own it. Issuance then stops with one of these
lines:

```
autocert: store directory is writable by group/other (refusing to adopt it)
autocert: store directory is not owned by the worker euid (refusing to adopt it)
```

Group read access (`0750`, for a backup or monitoring group) is allowed on the
directory. A private key is refused if group or others have any access, if the
worker does not own it, or if the worker cannot read it. The next renewal sweep
then orders a new certificate and key. To keep the current pair, fix owner and
mode before that. `fullchain.pem` is exempt: it is public.

If an earlier run created the store as root, fix it once with
`chown -R <worker-user> <autocert_store_path>`. Worker 0 also holds a lock at
`<path>/.driver.lock` (`0600`).

**Windows.** The store directory, keys and PQ snapshots must be owned by the
account nginx runs as (or its default owner), by `Administrators` or by
`LocalSystem`; `fullchain.pem` is exempt. Any other owner is refused with the
lines above (the account key: `is not owned by the helper user`), even if the ACL
grants nginx access. Fix it in an elevated prompt:

```bat
icacls C:\path\to\store /setowner "*S-1-5-32-544" /t
```

`S-1-5-32-544` is the `Administrators` group. First know where the files came
from: after this command their owner no longer stops nginx from using them. The
ACL entries stay. The old owner loses the rights that come with ownership but
keeps every access an entry grants. nginx still refuses a key or snapshot that an
entry opens to another account, so check them: `icacls C:\path\to\store /t`.

---

## How it works

1. **The driver starts.** Worker 0 sets up the ACME account, orders certificates
   and schedules renewal. With `master_process off` the single process does this.
   In that mode, after a reload nginx can open no connections, so nothing is
   issued or renewed until you restart. A `flock` on `<path>/.driver.lock` keeps
   one driver across reloads. Other workers serve challenges and certificates.
2. **Serving a name.** The TLS callback checks the SNI against the issuable names
   and finds the leaf in the worker's cache. It checks the file time at most once
   per second per name. With an EC and an RSA leaf, OpenSSL picks one the client
   supports. A name still waiting for its first certificate gets the self-signed
   `localhost` bootstrap certificate. For `acme-tls/1` the callback fails closed
   when the challenge certificate is missing.
3. **Renewal.** Worker 0 checks `fullchain.pem` and `fullchain.rsa.pem`
   separately. It orders a new one if the file is missing, unreadable or over
   1 MiB; if any certificate in it is malformed; if the first one is inside the
   [renewal window](#renewal-window) (`7d` by default); or if the private key is
   missing, does not match or is refused (see
   [Store permissions](#store-permissions)). A name whose last issued
   certificate was refused waits first ([renewal window](#renewal-window)).
   Sweeps run between 60 seconds and 12
   hours apart. After a failure the module backs off from 60 seconds, doubling up
   to one hour. It honours a CA's `Retry-After` on `429` and `503`, up to 24
   hours. A `429` without a usable one holds the name for 60 seconds. On a
   successful answer for an unfinished order, `Retry-After` counts for at most
   300 seconds ([details](docs/issuance.md#retries-holds-and-retry-after)).
4. **Account registration.** A failed registration is retried per CA after 30
   seconds, then twice as long each time, up to one hour. A `Retry-After` in the
   CA's error can lengthen the delay, up to 24 hours. While the CA sends no HTTP
   answer at all (an outage), the delay is capped at 60 seconds. An issued
   certificate resets it. If the CA says it does not know the account
   (`accountDoesNotExist`), the module registers again with the same key, after
   the same delays. No reload is needed.
5. **One origin.** The HTTPS scheme, host and port of `autocert_ca` also apply to
   the URLs the CA returns. The client refuses other origins before it sends an
   account-signed request. The [Magnolia preset](#magnolia-test-ca) also permits
   one fixed resource origin. TLS verification applies to every request.

This module exposes **no nginx variables**. Apart from
[metrics](#metrics), it only serves certificates and challenges.

---

## Metrics

`autocert_metrics;` in a `location` serves Prometheus text metrics (format
0.0.4): certificate expiry and state per name and key type, ML-DSA snapshot
expiry, ACME order results and the runtime request registry. It is off unless you
set it. The output names every managed host, so put it on a restricted listener.
The `key_type` label comes from the configuration, not from the stored
certificate: a P-256 certificate from the default fallback shows as `p384`.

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
[docs/metrics.md](docs/metrics.md). A Grafana dashboard is in
[docs/grafana-autocert-dashboard.json](docs/grafana-autocert-dashboard.json).

---

## Runtime cert API (for other modules)

Another nginx module can ask for a certificate for a host it learns at run time
(for example from a Docker label). Neither module links the other. They share a
**named shared-memory zone** with a versioned layout. The consumer copies
`ngx_autocert_requests.{h,c}`. Both modules work on the same slab. The accessors
have hidden visibility, so each `.so` uses its own copy: nginx loads modules with
`RTLD_GLOBAL`, and two visible copies would interpose. The full contract is in
[`src/ngx_autocert_requests.h`](src/ngx_autocert_requests.h). A step-by-step
guide with code is in [`docs/API.md`](docs/API.md).

**Zone:** `autocert_requests`, size `128 KiB`, tag `NULL`. Both modules must add
it with a NULL tag and the same size, or nginx rejects the second one. The first
postconfig to run creates it. autocert stamps a header `api_version` (now `3`).
The helpers compare it with their own; on a mismatch the integration is off. It is
also off in a configuration without autocert. That state belongs to one
configuration, so a failed reload leaves the running workers as they were.
`ngx_autocert_requests_active(shm_zone)` reports it. The stored layout stays
known for a later reload of the same version. An owner rejects an inherited
foreign layout: stop nginx completely before you load an ABI-incompatible module
version, so it gets a fresh arena. Ownership never depends on the `data` argument
of nginx's `init` callback.

**States** (`ngx_autocert_request_state_e`): `REQUESTED` (enqueued), `PENDING`
(an order is running), `ISSUED` (on disk and served), `FAILED` (retried with
exponential backoff) and `DENIED` (rejected). A bad name or wildcard stays
denied. A host over the 64-name cap is also answered `DENIED`, but it is not
remembered, so a later `ensure()` can succeed once a slot is free.

**Consumer flow:**

1. **Enqueue.** `ngx_autocert_requests_ensure(shm_zone, &host)` adds a
   `REQUESTED` node. It validates and lowercases the host, returns the current
   state, and is safe to repeat. Over-cap or bad input never allocates.
2. **Poll.** `ngx_autocert_requests_state(shm_zone, &host)` reads the state
   without adding. `ISSUED` means the certificate is served: the certificate
   callback looks in this zone for any SNI the configured names miss.
3. **autocert does the rest.** Worker 0 takes `REQUESTED` nodes, drops names that
   the configuration already manages, and orders from the **first CA group** with
   the **first** `autocert_key_type`, even if there are several CAs or a dual
   EC+RSA setup. Runtime names are rate limited: 300 new orders per 3 hours and 5
   failures per host per hour. Configured names have no such cap; they have the
   backoff and the CA's `Retry-After`. Certificates renew on the normal window.
   If a driver exits mid-order, another can retry the claim while the host is
   within its idle TTL, also when the system has since given the old process ID
   to another process. Claims with an uncertain owner, including old ones without
   owner data, are left alone. A consumer never touches certificates, paths or
   PEM data. With a runtime issuer, worker 0 checks the registry every five
   seconds between renewal sweeps, so new requests and due retries start on that
   tick when the order slot is free. That costs one
   timer wake and a scan of at most 64 entries. Without a registry there is no
   extra timer.
4. **Keep-alive.** The registry holds 64 names. An idle node is evicted after 7
   days. Each `ensure()` resets the clock. So a consumer that repeats its hosts
   keeps them, and a removed host ages out, freeing its slot and closing its
   serve gate. A successful issuance, renewal or reuse of a stored certificate
   also resets it. A failed order does not.

**Locking.** Every access to the zone's rbtree, also a direct walk, must hold the
slab-pool mutex (`((ngx_slab_pool_t *) zone->shm.addr)->mutex`) for the whole
walk. The `ensure`, `state`, `set_state`, `drain` and `list_issued` helpers take
it themselves.

**Policy.** Runtime names are validated with `http-01` or `tls-alpn-01`, never
`dns-01`. The ACME domain check *is* the runtime allow-list: with `dns-01`, a
`CNAME` pointed elsewhere would let anyone request a certificate for any name. So
when your configured challenge is `dns-01`, runtime orders use `http-01`, and
port 80 must reach nginx.

A marker file beside each runtime certificate lets the driver reload the zone
from disk at start, so a crashed or restarted worker still serves issued runtime
names. Example consumer:
[`nginx-label-autoconf-module`](https://github.com/myguard-labs/nginx-label-autoconf-module).

---

## Post-quantum (PQC)

A server setting overrides the `http` setting. The default `autocert_pqc auto`
prefers [hybrid key exchange](#hybrid-key-exchange) where the TLS library and the
server support it. `off` disables the module's PQ features and leaves the TLS
groups alone.

When a server has `autocert on`, each configuration load logs at `notice` the
OpenSSL version and whether it offers X25519MLKEM768, ML-DSA-65 and P-384.
`nginx -t` fails if the library lacks what a setting needs. An
`autocert_key_type` with `p384` needs P-384, and the `landmarks=` of
`autocert_pqc_mtc_ca` needs the MTC proof and landmark APIs. Both are checked
whenever they are set. `autocert_pqc_profile` needs its ML-DSA algorithm,
checked only when a server with `autocert on` uses the CA of that profile. `autocert_pqc hybrid`
without X25519MLKEM768 only warns and keeps the library's groups. `auto` does the
same with a notice instead of a warning.

### Hybrid key exchange

On a managed server, `autocert_pqc auto;` (the default) and `autocert_pqc hybrid;`
prefer `X25519MLKEM768` for TLS 1.3, also for a client that prefers a classical
group. A client that supports the hybrid but sends only a classical key share
needs one more round trip. OpenSSL's built-in group list (3.5 and later) already
has this preference. The module sets it itself, so it does not depend on that
list.

This needs OpenSSL support and the ClientHello hook (stock nginx 1.29.2+ or Angie
1.12.0+). It replaces the connection's group list with the hybrid preference plus
OpenSSL's built-in `DEFAULT` list, so classical clients can still connect.

The two modes differ when `openssl.cnf` sets `Groups` or `Curves` for all TLS
contexts (`system_default`). `auto` keeps those groups and says
`key exchange unchanged, as openssl.cnf sets the groups`. `hybrid` replaces them.

The preference follows the SNI-selected server, or the listener default without
SNI. TLS 1.2 is unchanged. A non-`auto` `ssl_ecdh_curve`, or `ssl_conf_command
Groups`/`Curves`/`ECDHParameters` (except the value `automatic` or
`+automatic`), on the listener default or the selected server wins, also when
inherited from `http`. Unsupported backends, `autocert_pqc off` and unmanaged
servers keep their groups. `off` does not turn off hybrid groups you or the
backend already enabled. At `notice`, the module says per server block and CA
group which key exchange it prefers and which certificate type it orders, and
why. A server line names its listen addresses and config line. It reports the
configuration, not the algorithms of a connection. Group selection does not
change the CA directory or `autocert_profile`, and needs no PQ certificate.
In everything else, `hybrid` works like `auto`, also for account key rollover.

### Status

With [`autocert_metrics`](docs/metrics.md#post-quantum-status) you can tell
apart the configured mode, the group class and authentication that handshakes
negotiated, the stored certificate variant and the ACME order status.

### `require`

`require` fails `nginx -t` for managed servers: this draft cannot enforce strict
PQC on HTTPS and ACME, and it never allows a classical fallback for a managed
certificate. It has no effect on servers with `autocert off`, including their
static certificates. The standalone authentication test build accepts supported
`require` over TCP only; it rejects a managed `require` server on a QUIC listener,
also one configured for TCP and QUIC. In strict TLS test builds, a managed
`require` connection always does a full TLS 1.3 handshake. It issues no session
tickets, cannot resume a session and disables early data even when the listener
enables it. Other servers on the listener keep their settings.

### Lab: PQ certificates

The three `autocert_pqc_*` directives are experimental. Only a module configured
with `AUTOCERT_EXPERIMENTAL=1` has them.

`autocert_pqc_profile <directory-url> <profile> ML-DSA-44|ML-DSA-65;` in `http` opts one
exact HTTPS ACME directory into a separate leaf order. Set it only after you know
the CA accepts that algorithm for the profile, account and identifiers. The
profile must differ from any explicit `autocert_profile`. The module needs a
threaded build, a working provider for that algorithm and an advertisement from the
authenticated directory. It uses the `default` thread pool for PQ key and CSR
generation and does not fetch the profile description. CA groups shared by `auto`
and `off` servers, and runtime names, stay classical.

After finalize, the PQ order polls and downloads over the same authenticated
connection. It checks the certificate like a classical one: the key matches the
order key, the leaf covers the name and is valid, and the chain verifies against
`autocert_ca_issuance_certificate` when set.

**Alternates.** If the response names alternates with
`Link: <url>;rel="alternate"`, the order fetches at most two, after the
standalone certificate passes.

- An alternate must be `https` on the CA directory's host and port. An absolute
  path such as `</cert/1/alt>` resolves against the certificate URL.
- A link with an `anchor` parameter describes another resource and is skipped.
- A target with a fragment, a `.` or `..` segment, a bad percent escape or a
  character a URI cannot hold is ignored.
- Another spelling of the certificate URL or an earlier alternate takes no slot.
- Each alternate has a budget of six requests. A `202` waits for its
  `Retry-After`, or five seconds without one, plus up to 10% jitter.
- An invalid `Retry-After`, a `4xx` (including `429`) or a certificate that fails
  the checks quarantines that alternate. A wait over an hour, or a spent budget,
  abandons it.
- A CA hold over an hour (`Retry-After` on `429` or `503`) abandons all pending
  alternates.

The standalone certificate is published to a private snapshot before any
alternate is polled; if publication fails, alternate polling stops. If memory runs
out while reading links, the order skips alternates and keeps the standalone
certificate. Each valid alternate gets its own snapshot. The order releases the shared slot between polls, so classical
renewals keep running. Configure the CA mapping explicitly.

**Serving.** With `auto` or `hybrid`, a TLS 1.3 client can get a current ML-DSA
credential if it supports that signature algorithm and signals trust in the path.
Annotated X.509 paths need compatible algorithms for every signature the client
checks. The module checks ECDSA using the issuer keys in the stored path. An ECDSA
issuer missing from the path, also a missing trust anchor, leaves that curve
unknown and falls back to classical. So do RSASSA-PSS and unknown schemes. On a
shared backend with per-connection Trust Anchor Identifier (TAI) support, the CA
response may start with a `CERTIFICATE PROPERTIES` block for one path. A matching
TAI request prefers a verified MTC alternate, then an annotated standalone
credential. A client can also signal trust by naming an issuer with
`certificate_authorities`. A credential must be valid and cover the name. Clients
without an eligible PQ path keep EC/RSA. Selection uses the cache and reads no
extra files.

**Renewal.** The stored standalone snapshot decides when a name gets its next PQ
order; `autocert_renew_before` does not apply. notAfter is the earliest expiry
of the leaf and its stored intermediates. With lifetime L = notAfter -
notBefore, the window is W = L/3, clamped to 60 seconds .. 30 days. A name is
due at notAfter - W, earlier by a per-name jitter of up to W/10, and never later
than five minutes before notAfter. A CA renewal hint (ARI, RFC 9773) can move a
PQ renewal earlier, never later. A missing or unusable snapshot is due at once.
A snapshot whose notBefore is more than five minutes ahead is not renewed before
it is valid. A restart reads the snapshot again. A failed order, or one that
leaves the name due, takes the next backoff step. When the CA declines the PQ
order (profile not advertised or `invalidProfile`), the name is not asked again
for 12 hours.

### Lab: account key rollover

`autocert_pqc_account_rollover on;` in `http` moves a P-256 or P-384 account to
ML-DSA-65 before any order starts. It applies to the exact HTTPS directory of
`autocert_pqc_profile` (which it requires) when every managed server in that CA
group uses `auto` or `hybrid`, nginx has `--with-threads`, the library supports
ML-DSA-65 and the directory advertises `keyChange` on its own origin. A
`keyChange` URL on another origin, or one that is not a plain request target
(fragment, bad `%` escape, dot segment, non-URI byte), counts as missing. Without
a usable URL the account keeps its old key, orders go on, and the error log says
so. Enable it only for a CA
that accepts ML-DSA-65 ACME signatures. A fresh store registers with P-384 first.
Rollover keeps the account URL and any EAB.

The module records the account URL in the pending PEM and saves it durably as
`account.key.next` before it sends the change.

- A **definitive rejection** of the first request leaves the classical account in
  use. It is a 4xx other than 408 and 409, sent as `application/problem+json`
  with one ACME `type` (`urn:ietf:params:acme:error:...`) other than badNonce and
  serverInternal, or a 409 that has no type or such an ACME type and whose
  `Location` is one safe, same-origin URL of another account, with both URLs
  well-formed (URI characters, valid percent escapes, no dot segment or
  fragment).
- If the module cannot start the change locally (generate, encode or save the key,
  send the request, or check the account URL), nothing reaches the CA and the
  classical account key stays. Orders for that CA wait, and the module tries again
  after 30 seconds, then with growing delays up to an hour; the error log names
  the cause. Certificates already issued stay in use and other CAs go on. Without
  a running thread pool it does not try again until nginx is restarted.
- Everything else is **uncertain**: 408, other 409s, badNonce, serverInternal,
  ambiguous types and types that are not from ACME, of any status (a 400 badNonce
  is retried once first), 5xx, transport failures, and 4xx without that media type
  or type. An ambiguous type is empty, duplicate or not a string.
- A 409 that has no type or such an ACME type and whose `Location` is
  exactly the account URL means the CA already bound the new key, so the module
  promotes it. Another spelling of that URL stays uncertain.

After an interrupted or uncertain change, orders wait until the CA confirms the
new key for the original account. The next eligible start retries with the same
pending key if the CA still accepts the old one. A rejected retry never settles
the earlier request, so both keys stay. If the CA rejects the old key's algorithm
or public key (`badPublicKey`) during recovery, or the old key names another
account URL, the module checks the pending key instead, without a retry. A
recovery probe accepts another spelling of the account URL when both are
well-formed. If the CA also rejects the pending key's algorithm, nginx stops
registering with that CA and keeps both files until reload or restart. Keep both
files and use a build with rollover recovery while a change is pending.

A change the CA never applied can stay pending: each start logs
`pending account rollover unresolved` and orders for that CA keep waiting. `off`
stops keyChange retries but does not release orders. To move the pending key aside:

1. Stop nginx and wait until every worker that can use this account has exited,
   so no further change can be sent.
2. Get the CA's confirmation that the original key still controls the account
   **and** that no change sent with the pending key can still take effect.
3. Only then move `account.key.next` out of the key directory and start nginx.

With the directive still `on`, the new process makes another key and sends a new
change. Set `autocert_pqc_account_rollover off;` first if you do not want that.
Looking up the account with the old key alone is not enough: the CA can still
apply a delayed change, and the pending key is then the only key. Without both
confirmations, keep both files. Once the change takes effect, the module promotes
the pending key when the CA confirms it for the original account URL.

After confirmation the module durably promotes `account.key.next` to
`account.key`. A successful move survives reloads even with `off`. A build without
ML-DSA-65 refuses the migrated key file.

### Lab: Merkle Tree Certificates

`autocert_pqc_mtc_ca <file>;` names the MTC CA anchors that check an MTC. The file
holds one or more PEM `CERTIFICATE` blocks, each an MTC CA certificate with the
critical MTC CA extension, under the experimental OID `1.3.6.1.4.1.44363.47.4` or
the id-pe OID `1.3.6.1.5.5.7.1.38`. `nginx -t` rejects the directive without
`autocert_pqc_profile`, and rejects a file that is unreadable, not a regular file,
has no certificate, has a malformed block or a block that is not an MTC CA
certificate. The module knows the draft proof signature OID
`1.3.6.1.5.5.7.6.67` and the experimental OID `1.3.6.1.4.1.44363.47.0`.

What happens depends on your TLS library:

- **Proof API** (experimental OpenSSL MTC branch, `OSSL_PROOF_verify`):
  `nginx -t` loads every CA as a trusted MTC CA. A certificate is accepted only if
  its proof verifies against one of them. The worker re-reads and checks the
  anchor for each verification, so the worker user must read the file. A verified
  proof replaces the `autocert_ca_issuance_certificate` chain check, since no
  issuing certificate signs an MTC. Without `autocert_pqc_mtc_ca`, or with a proof
  that does not verify, the order fails.
- **MTC CA trust API but no proof API:** it cannot verify, so the order fails too.
- **No MTC support** (such as OpenSSL 4.1.1): the certificate is accepted after the
  other checks, with a warning to upgrade. A configured
  `autocert_ca_issuance_certificate` still rejects it, because an MTC has no
  issuing chain.
- **BoringSSL** verifies MTCs inside `X509_verify_cert` but exports no proof API.
  This module does not support it, so it cannot verify MTC proofs there.

Landmark-relative proofs need vetted landmark and subtree files for one MTC CA and
issuance log. Set both on the same directive:

```nginx
# Needs AUTOCERT_EXPERIMENTAL=1. Relative files are read from the directory of nginx.conf.
autocert_pqc_profile https://acme.example.test/directory mldsa ML-DSA-65;
autocert_pqc_mtc_ca mtc-ca.pem landmarks=mtc-landmarks.txt subtrees=mtc-subtrees.txt;
```

- `landmarks=` takes the OpenSSL PLANTS landmark description. The first line is
  the latest landmark number. The next lines hold a tree size and Unix expiry
  time, newest first, separated by a space. The older tree size bounds each
  landmark's interval. OpenSSL applies the current time when it loads the active
  window. Expiry is checked when a certificate is validated, just before it is
  stored; a stored certificate then follows its own dates and is not withdrawn
  when a landmark expires later.
- `subtrees=` takes one row per trusted subtree with five space-separated fields:
  the CA's relative dotted OID, log number, inclusive start index, exclusive end
  index and padded Base64 hash. Every row must name the same CA and log, and its
  range must be a subtree of the active landmark window. The CA must be in the PEM
  anchor file.

Use newline-terminated text files smaller than 1 MiB. `nginx -t` checks the pair
and needs the OpenSSL MTC proof and landmark trust APIs. The worker re-reads both
files for each verification, so its user needs read access. When you update them,
keep the subtree rows within the active window.

A module built against headers with the MTC and proof API (`<openssl/mtc.h>` and
`<openssl/proof.h>`) calls those functions directly. It must run with the libcrypto
it was built against, the same one as nginx. Loading it with a libcrypto that lacks
them fails with an unresolved symbol; it does not fall back. A module built against
headers without the proof API never calls it: it fails the order if the library has
the MTC CA trust API, else it takes the unverified path above.

---

## Build & test

You need OpenSSL 3.0.0 or later. **nginx must be built with HTTP SSL support**:
the module is an ACME client, so it opens TLS connections to the CA and serves
per-SNI certificates. `--with-http_ssl_module` or `--with-http_v3_module` gives
that (the second turns SSL on too). `configure` rejects a build with neither.

Build a dynamic module on Linux:

```sh
cd nginx-<version>
./configure --with-compat --with-http_ssl_module \
    --add-dynamic-module=/path/to/nginx-autocert-module
make modules
# -> objs/ngx_http_autocert_module.so
```

Copy `objs/ngx_http_autocert_module.so` into nginx's modules directory, then
load it with `load_module modules/ngx_http_autocert_module.so;`.

The experimental directives need `AUTOCERT_EXPERIMENTAL=1` in the environment of
`./configure`.

clang is supported too (`./configure --with-cc=clang`); GCC is the default.
Both can build with LTO: add `--with-cc-opt=-flto --with-ld-opt=-flto`.

[.github/CI.md](.github/CI.md) describes the CI workflows and the test build.

### Windows

Windows nginx has no dynamic modules. Link the module **statically** into
`nginx.exe` with `--add-module=`, not `--add-dynamic-module=`.

Use `configure --crossbuild=win32`: it avoids MSYS2's `uname` output. MinGW-w64
x64 (`gcc`) and MSVC x64 (`cl` and `nmake`) both work. Tested library versions are
in [.github/CI.md](.github/CI.md#windows-builds). On Windows the module publishes a
renewed certificate in another way than on Linux (see
[Store layout](#store-layout)).

---

## See also

- **[Automatic TLS Certs, No Certbot](https://deb.myguard.nl/articles/nginx-autocert-module/)**
  — the walkthrough on deb.myguard.nl.
- **[NGINX modules repository for Debian & Ubuntu](https://deb.myguard.nl/nginx-modules/)**
  — prebuilt packages.
- **[Technical README](docs/README.md)** — how the module and its CI work,
  and why.
- **Source:** <https://github.com/myguard-labs/nginx-autocert-module>

---

## License

2-clause BSD (the same license as nginx). See [LICENSE](LICENSE).
