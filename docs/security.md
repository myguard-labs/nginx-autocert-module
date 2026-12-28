# Security: trust boundaries

This file says what the module treats as untrusted, what protects each boundary,
and what it does not protect against. It is part of the
[Technical README](README.md), which has the summary, the design story and the
[glossary](README.md#glossary).

## Contents

- [Boundaries](#boundaries)
- [The CA](#the-ca)
- [The issued certificate](#the-issued-certificate)
- [Clients](#clients)
- [The store](#the-store)
- [DNS hooks](#dns-hooks)
- [Key material in memory](#key-material-in-memory)
- [What is not protected](#what-is-not-protected)

## Boundaries

| Input or boundary | Trust | Protection |
|---|---|---|
| ACME CA over the network | untrusted until TLS verifies it; its data stays bounded | TLS chain and host verification, size and time limits |
| Values inside CA answers (URLs, `Retry-After`, ARI window) | untrusted | origin checks, caps, fallback to local rules |
| Issued certificate | checked before use | key, name and validity checks; optional issuing anchor |
| TLS client (SNI, handshake) | untrusted | a handshake never starts an order |
| Store directory | writable only by the worker user | owner and mode checks |
| DNS hook | a program of the operator, run with the rights of the worker | no shell, checked arguments |
| Other modules in nginx | fully trusted | none: they share the memory of the process |

## The CA

- The TLS certificate of the CA must be verified, against
  `autocert_ca_trusted_certificate` or the system roots, and its host name or IP
  address must match. An `autocert_ca` URL that is not `https://` is refused.
- An answer is limited to 256 KiB and a request to 150 seconds.
- URLs that the CA returns are checked against the origin of the directory where
  the module depends on it: `keyChange`, the account URL during a rollover, and
  alternate chains of PQC certificates.
- A hint of the CA can never delay a renewal
  ([ARI](issuance.md#renewal-information-ari)), and a `Retry-After` is capped at
  24 hours.

## The issued certificate

A new certificate must match the key of the order, cover the name and be valid.
With `autocert_ca_issuance_certificate`, the chain must also verify against that
anchor **before** it can replace the live one. That check is off unless the
directive is set. It is separate from the anchor for the TLS endpoint of the CA,
because a CA may serve its API under one root and sign under another.

## Clients

Names come from the configuration or from a consumer module of the
[runtime API](runtime.md#runtime-names-and-the-api-for-other-modules). A client
that sends an unknown SNI must never cause an order.

What a client can cost in disk work is limited per name and per worker (see
[Serving on the handshake path](runtime.md#serving-on-the-handshake-path)).

## The store

- Keys and certificates are files owned by the worker user. A store directory
  that group or others can write to, or that another user owns, is refused.
- A private key with any group or other access is refused.
- A symbolic link in place of a store file is refused (`O_NOFOLLOW`).
- On Windows the owner must be the account that nginx runs as, `Administrators`
  or `LocalSystem`.

The exact rules are in the user manual under
[Store permissions](../README.md#store-permissions).

## DNS hooks

A hook never goes through a shell. The domain and the record value are validated
before the hook starts. On POSIX systems the inherited descriptors above standard
error are closed. The record value can start with `-`, so a hook must not read it
as an option. How a hook is run is in [DNS hooks](issuance.md#dns-hooks); its
arguments are in the
[hook contract](../README.md#dns-01-hook-contract).

## Key material in memory

- Buffers that hold the text of a private key are wiped with `OPENSSL_cleanse`
  after their last use, because nginx reuses pool memory without clearing it.
- The master keeps the bytes of an
  [`autocert_account_key`](issuance.md#a-key-of-the-operator) file, but checks the
  key in a short-lived child process. Only the process that runs the driver keeps
  a parsed key; other workers wipe the bytes when they start. On Windows there is
  no such child, and every worker keeps the bytes.
- A [kept order](issuance.md#kept-orders-a-long-wait-at-the-ca) keeps its key in
  the memory of worker 0 until it is continued or dropped.
- For `tls-alpn-01`, the challenge certificate and its private key go from
  worker 0 to the other workers through shared memory.

## What is not protected

- Keys are stored unencrypted on disk (PKCS#8 PEM). `root`, and any process that
  runs as the worker user, can read them.
- Every module loaded into nginx shares its memory, and can read keys or call
  autocert.
- A CA that the operator configured can issue certificates for the managed names.
  The module cannot prevent mis-issuance. It can only reject a downloaded
  certificate that fails its own checks.
- Runtime names are as trustworthy as the consumer module that asks for them,
  within the limits of ACME validation.
