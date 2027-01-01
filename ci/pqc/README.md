# Experimental local PQC fixture

Run `bash ci/pqc/run.sh` on Linux with a C toolchain, Perl, make, curl,
Python 3.10 or later, ripgrep, PCRE2 and zlib development headers. The build
uses an addon alias in a private directory under `/tmp` so checkout spaces and
punctuation do not enter nginx's generated Makefile. Downloads are bounded and
SHA-256 checked. The script builds a standalone nginx against the pinned
OpenSSL source and creates a short-lived local test CA and server certificate
in a private temporary directory. It verifies the certificate and nginx
configuration, checks that a nonexistent provider is rejected, and performs
TLS 1.3 handshakes over an in-memory BIO pair. The oracle checks the negotiated
hybrid and explicitly classical groups, CertificateVerify algorithm, peer
certificate and verified local CA, and rejects an unrelated CA. It removes the
temporary directory on exit. The order tests start temporary loopback
services only, and the lane contacts no public CA.
Set `PQC_JOBS` to select the build parallelism. To run offline after obtaining
the pinned archives, set `PQC_SOURCE_DIR` to a directory containing
`openssl.tar.gz`, `ietf.tar.gz`, and `nginx.tar.gz`; all three are reverified
before use and a missing or incorrect archive fails without a network fallback.

CI splits the run into parallel shards: `PQC_SHARD=K/N` runs part K of N of the
module-order scenarios, and part 1 also runs every other fixture and build.
Without it `run.sh` runs everything. `DEFAULT_SCENARIOS` in
`test-module-order.py` is the only scenario list; the parts are computed from it,
balanced by `SCENARIO_WEIGHTS`, and `test-shards.py` checks that they cover it.
Each completed case is appended to its fixture manifest only after the actual
functional run returns successfully. CI's terminal acceptance job checks the
configured shard manifests and the independent package manifest. The fixture census
is pinned by a sorted-name count and SHA-256 in `test-shards.py`; strict cases
and package cases have explicit identities. Required mode fails when a manifest
is absent or empty, and the checker includes an omitted `ari-429-hold` control.
The `TIME` lines in a CI log give the figures for rebalancing. To change the
shard count, edit the matrix in `.github/workflows/pqc.yml`.

The OpenSSL feature branch's own MTC fixtures use `plants-06` with experimental
OIDs. The pinned IETF demo configuration specifies `plants-07`; this lane
checks those identities, but does not verify their interoperability. The
current draft discussed in the project plan is `-09`. The local TLS oracle
verifies the backend's plants-06 standalone and landmark credentials, their
selection, and rejection of incorrect landmark hashes and corrupted proofs.
It checks a classic-only client separately from an MTC client restricted to a
classical group. MTC anchor identity is inferred from successful verification
with one configured MTC CA; it is not returned as a selected CA object. This
fixture does not establish cross-draft interoperability, real ACME issuance, browser
trust, or production readiness. The standalone nginx build is also used to
compile the module's capability probe. The probe checks provider-scoped
ML-KEM and ML-DSA discovery and the availability of public TLS APIs under
static and shared linking. Shared-link controls hide a landmark API and
provide a symbol of the same name from a separate object.

The separate loopback ACME-shaped scenario uses the pinned backend to sign an
ML-DSA-65 CSR with a local ML-DSA-65 CA. It verifies the returned certificate's
public key and chain at 2026-01-01 UTC, records one order, checks profile and
key selection, and exercises an optional alternate with a 202 response and a
malformed-response control. Its primary and alternate are distinct X.509
certificates bound to the same CSR, both signed by the test ML-DSA-65 CA;
the alternate is not an MTC credential. The profile is advertised in
`meta.profiles` and the alternate is discovered through the certificate
response's `Link` header. The scenario uses synthetic JSON messages, no ACME
JWS, account authentication or challenge validation. The plants-06 handshake fixtures
above remain separate evidence. Ordinary Pebble lanes and public staging are
independent of this scenario.

`test-module-order.py` drives the compiled module over verified loopback HTTPS.
The CA independently verifies ES384 JWS, account ID, URL and single-use nonces,
and the leaf algorithm, identifier and self-signature of each finalize CSR.
It observes one accepted PQ order after a real `badNonce` retry and multiple
completed sweeps, a polled and validated PQ certificate published to its
private snapshot, and unchanged classical issuance. It rejects a PQ download
with a truncated chain, an oversized body, a SAN or key mismatch, an expired
leaf or an untrusted issuer, and fails a valid PQ order without exactly
one certificate URL. An MTC-shaped leaf fails on a backend that can
verify MTC proofs (`PQC_EXPECT_MTC=verify`, the pinned lane) and is accepted
with an upgrade warning on one that cannot (`PQC_EXPECT_MTC=fail-open`).
Thirteen `pq-alt-*` scenarios cover certificate alternates from the `Link`
header. They check that the standalone candidate is reported before the first
alternate poll and that `202` polls honour `Retry-After`. Links outside the CA
origin, other relations, anchored links and a malformed field are never
fetched, and alternates past the limit of two are ignored. Targets with a
fragment, a dot segment or an invalid percent escape are refused, and other
spellings of a URL already seen take no slot. The unit tests cover targets
with other characters that a URI cannot hold. A query-only alternate URL is
fetched as `/?query` and signed as the CA wrote it; a `..` in its query is not
a dot segment, and a certificate URL with a query still resolves `/path` links
against its origin. A `rel` value with quoted-pair escapes is unescaped before
it is matched. An invalid `Retry-After`, an HTTP-date with a zone other than
`GMT`, a SAN mismatch, a `404` and a `429` are quarantined. All three HTTP-date
forms of `Retry-After` are honoured, and a quarantining `429` still holds the
other alternate's next poll. The six-poll budget and a wait
beyond an hour abandon an alternate. A classical renewal completes while an
alternate is pending. An allocation failure while collecting alternates,
forced by a test-build hook, keeps the standalone candidate. It
blocks PQ newOrder for absent, unknown or malformed advertisements and checks
CA and mode isolation, rejection of a mismatched response profile, and retry
after an ambiguous problem type. Two hold controls cover a configured CA
without PQ attempt slots and expiry while a later order occupies the serial
slot, without borrowing the runtime sweep timer.

The `pq-store-*` scenarios compare the stored certificate and private key
with the issued chain and public key, and check the recorded validity and
provenance. A second nginx instance using the same store waits on the driver
lock before publishing a replacement. Classical TLS still uses the original
certificate under both layouts. The Linux fixture's private interposer exits
the test nginx immediately before and immediately after replacing a snapshot.
The reader sees a complete generation on each side, and the next writer
clears the stale stage, including after an interrupted first publication.
Fault controls distinguish a failed post-rename flush from an unpublished
snapshot and prevent a candidate outside its validity window from replacing
the last good one. A pre-existing symlink at the reserved staging name is
refused, and failed publication prevents alternate polling. A recovered
authorization records uncertain provenance. MTC order cases also check the
stored proof and trust status.

`pebble-control.py https://localhost:PORT` is a separate optional control for
the pinned Pebble image with `PEBBLE_VA_ALWAYS_VALID=1` and
`PEBBLE_WFE_NONCEREJECT=0`. It requires Python's `cryptography` package
version 40.0.0 or later. It creates one classical order and checks the CSR key,
DNS name and issuer signature. The control bypasses challenge validation and
runs independently of the module. Its
HTTPS certificate check is disabled solely for that loopback test server.

Run it from the repository root:

```bash
. ci/tests/e2e/image-pins.sh
docker run --rm -d --name pebble-control -p 127.0.0.1:14000:14000 \
  -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_WFE_NONCEREJECT=0 "$PEBBLE_IMAGE"
curl -sk --retry 20 --retry-delay 1 --retry-all-errors -o /dev/null \
  https://localhost:14000/dir
python3 ci/pqc/pebble-control.py https://localhost:14000
docker stop pebble-control
```

## MTC proof verification

`test-module-order.py` also contains a test MTC CA: an Ed25519 CA cosigner
that proves each PQ certificate as entry 0 of the two-entry subtree `[0, 2)`
of log 1. It builds the certificate from the module's ML-DSA-65 CSR with the
experimental PLANTS encodings of the pinned OpenSSL branch, and writes the
matching MTC CA certificate for `autocert_pqc_mtc_ca`. On the pinned lane
(`PQC_EXPECT_MTC=verify`) `pq-mtc-good` is accepted only after the module logs
the verified proof, also when `autocert_ca_issuance_certificate` is set
(`pq-mtc-good-issuance`), when the anchor carries the MTC CA extension
under its id-pe OID (`pq-mtc-good-id-pe`), when the certificate's signature
algorithm is the experimental proof OID `1.3.6.1.4.1.44363.47.0`
(`pq-mtc-good-exp-oid`) and when the anchor holds two CAs and the certificate
names the second (`pq-mtc-good-second-ca`). The pinned lane rejects a
corrupted cosignature (`pq-mtc-corrupt`), a certificate that names another
CA than the anchor holds (`pq-mtc-wrong-ca`), a serial below the CA's serial
range (`pq-mtc-serial-range`) and a missing anchor (`pq-mtc-no-anchor`). Each
rejection must log the OpenSSL verify error it expects. The pinned lane also
rejects an anchor that is replaced by a FIFO without a writer after startup
(`pq-mtc-anchor-fifo`): the order fails as "not a regular file" instead of
stalling the worker in the per-order open. An anchor replaced after startup by
one that `nginx -t` would reject (`pq-mtc-anchor-junk`, a byte after the DER
of its certificate) fails the order too: each order reads the anchor once and
applies the startup shape check to the bytes it trusts. On a backend that has
neither the MTC CA trust API nor the proof API (`PQC_EXPECT_MTC=fail-open`),
the same scenarios run as the no-MTC control: every certificate is accepted
unverified with the upgrade warning, and only the issuance anchor still rejects
it. There `pq-mtc-good-exp-oid` checks that a backend without a name for the
experimental OID still classifies the certificate as MTC and warns.

The `mtc-ca-*` scenarios check that `nginx -t` rejects the directive without
`autocert_pqc_profile`, an unreadable file, a path that is not a regular file
(`mtc-ca-directory`, and `mtc-ca-fifo`, a FIFO without a writer that `nginx -t`
must reject without blocking), a read error (`mtc-ca-read-error`, a symlink to
`/proc/self/mem`, whose first read fails with EIO), a file that returns more
bytes than its size (`mtc-ca-grown`, a symlink to `/proc/self/status`), a
file too large for the PEM parsers' int length (`mtc-ca-oversized`, a sparse
2 GiB file), a malformed PEM block and a second block without a valid MTC
CA certificate, each with its exact log text. `mtc-ca-bad-id` (a valid MTC CA
followed by one with an invalid CA ID) fails only on a backend that parses MTC
CAs; elsewhere the shape check passes. `test-capabilities.sh` checks the MTC
leaf policy: a backend with the MTC CA trust API but without the proof API
(the `missing-proof` control) must reject an MTC certificate, not accept it
unverified.
Negative controls for this suite are run by hand: skipping the module's proof
verification, the backend's CA-ID match or its serial-range check must each
turn at least one scenario red.

`pq-mtc-landmark-good` issues a landmark-relative certificate from the
module's CSR. The test CA makes its subtree available before the module
downloads the certificate. `pq-mtc-landmark-other-subtree` issues the same
kind of valid proof but configures a different subtree that belongs to a
separately issued certificate in the same log. OpenSSL rejects the proof.
`pq-mtc-landmark-standalone` verifies a cosigned standalone proof with that
landmark configuration. The config tests cover option pairing, duplicate and
empty values, plus unreadable, oversized and invalid trust files. The distro
OpenSSL lane checks that `nginx -t` refuses the landmark options when the
backend lacks the APIs. `test-capabilities.sh` verifies the landmark
capability requires both the landmark and subtree loaders.

A module built against headers that provide the MTC and proof API calls those
functions directly. It must run with the libcrypto it was built against, the
same one as the nginx binary. Loading it with a libcrypto that lacks them
fails at load time; it does not fall back to the unverified path.

`unavailable` and `roll-no-provider` hide ML-DSA-65 with a preload and check that
`nginx -t` and a start refuse the PQ setting; only `run-distro.sh` runs them.

## TLS groups on real vhosts

Run the focused checks for each nginx/Angie flavor in a disposable Linux
container with no network beyond loopback. Use a candidate and an unchanged
baseline of the same flavor, built with the same server and OpenSSL versions.
The fixture requires an OpenSSL 3.5+ client and a candidate using shared
OpenSSL libraries, so the simulated unsupported-backend case can use
`LD_PRELOAD`. The server and module can be statically or dynamically linked
to one another.

```bash
SERVER_BIN=/abs/candidate PQC_POLICY_STATIC=1 PQC_POLICY_HYBRID=1 \
    bash ci/tests/e2e/pqc-policy.sh
bash ci/tests/e2e/pqc-groups.sh /abs/candidate /abs/unchanged-baseline
```

For dynamic modules, set `PQC_GROUPS_CANDIDATE_SO` and
`PQC_GROUPS_BASELINE_SO` to their exact paths. For the config check, omit
`PQC_POLICY_STATIC` and set `NGX_BUILD_DIR` to the tree holding the candidate
module in `objs/`. If the candidate is built with `AUTOCERT_TEST=1`, set
`PQC_GROUPS_TEST_ALPN=1` to check a seeded `acme-tls/1` challenge certificate.
Otherwise the suite checks that an unseeded challenge cannot receive the
ordinary leaf. Both modes also verify ordinary ALPN negotiation.

The fixture logs artifact hashes and backend identities, uses distinct
local leaves and blocks ACME client setup with an absent trust file before
an account request can start. Its server-only OpenSSL config starts from
P-256 without an nginx TLS group directive on either auto vhost. The exact
hybrid assertion must fail against baseline with a verified leaf and an
observed P-256 group, then pass against the candidate with `X25519MLKEM768`
and `autocert_pqc hybrid`. A prior regression control is optional locally: set `PQC_GROUPS_PRIOR_BIN`
to the exact immediately preceding module candidate and, for dynamic modules,
`PQC_GROUPS_PRIOR_SO` to its matching module. This is distinct from the
unchanged baseline above: the prior candidate must fail the hybrid assertion
for implicit and explicit `auto` when nginx configures
`ssl_ecdh_curve secp384r1` or `ssl_conf_command Groups`, `Curves` or
`ECDHParameters` to P-384 at either `http` or `server` scope. The repaired
candidate must negotiate hybrid for both default forms under each directive,
while `off` and explicit `hybrid` retain operator group control. Each case
configures unrelated `ssl_conf_command MinProtocol TLSv1.3` and verifies it
remains effective. System `openssl.cnf` cases remain the separate check.
Without that system group setting, implicit and explicit `auto` must negotiate
the hybrid. The baseline then differs in its start-up status only: the
built-in list of OpenSSL 3.5 and later already prefers the hybrid. A separate
hybrid-only baseline check must fail at TLS key-share selection. The
unsupported-backend simulation rejects hybrid group configuration on the
candidate without changing its code or disabling classical TLS. Optionally
pass a third exact candidate binary built against an independently identified
older OpenSSL and, if dynamic, set `PQC_GROUPS_LEGACY_SO` for a real backend
check as well.

The candidate must keep rejecting `autocert_pqc require`. To check the strict
key exchange path, also build the module with `AUTOCERT_TEST=1` and
`AUTOCERT_TEST_PQC_REQUIRE=1`. Pass that server as `PQC_GROUPS_REQUIRE_BIN`
and, if dynamic, its module as `PQC_GROUPS_REQUIRE_SO`. Use the key-exchange-only
test build for this matrix. Each connection routed
to a strict server is limited to TLS 1.3 and the hybrid groups in
`NGX_AUTOCERT_REQUIRE_GROUPS`. The suite verifies hybrid negotiation, with
and without SNI and through a HelloRetryRequest. It checks a handshake
failure for a classical-only client and a `protocol_version` alert for
TLS 1.2. Unmanaged, `off` and `auto` servers on the same listeners stay
classical. A strict server behind a listener default with operator groups is
still enforced. The strict connections issue no resumable tickets, including
with `ssl_session_tickets on` and `ssl_early_data on`. A neighboring `off`
server still resumes on its own route with early data. The verified
`pq-strict-routing` fixture also checks the absence of tickets on strict
ML-DSA-65 connections and same-vhost TLS 1.3 resumption on `auto`, before and
after a reload that switches from a shared cache and early data to ordinary
ticket settings. Operator groups, a TLS 1.2-only server and an unsupported
backend are rejected at configuration time. PQ credential and trust-path
selection (PQC-13/14) and ACME policy (PQC-16–18) are not covered here.

CI Deep runs every part in the `Distro OpenSSL policy` job of `pqc.yml`:
`ci/pqc/run-groups.sh` takes the candidate that `run-distro.sh` built and
builds the baseline, the `require` test server and a legacy server against
OpenSSL 3.4. `PQC_GROUPS_REQUIRE_ALL=1` makes a left-out part a failure.

## Standalone authentication under `autocert_pqc require`

For `pq-select-strict`, `pq-strict-routing`, `pq-strict-credentials`,
`pq-strict-lifecycle`, and `pq-strict-separate-listeners`,
configure the pinned nginx build
with `AUTOCERT_TEST=1`, `AUTOCERT_EXPERIMENTAL=1`,
`AUTOCERT_TEST_PQC_REQUIRE=1` and `AUTOCERT_TEST_PQC_REQUIRE_STANDALONE=1`.
The `Fixture` job of CI Deep runs these scenarios against its separate standalone
test build. For a focused local run, use the matching OpenSSL CLI in an offline
container.

```bash
PQC_OPENSSL=/abs/pinned/openssl python3 ci/pqc/test-module-order.py \
    /abs/standalone-test/nginx pq-select-strict pq-strict-routing \
    pq-strict-credentials pq-strict-lifecycle pq-strict-separate-listeners
```

This test build requires the eligible standalone snapshot on full managed
HTTP TLS handshakes over TCP. The fixtures verify the configured local trust
root and DNS or IP identity, the exact leaf, the ML-DSA-65 handshake signature,
and the negotiated `X25519MLKEM768` group before checking the HTTP response.
Separate controls cover an advertised root absent from the trusted store, an
ineligible or missing standalone, and a classical sibling on the same socket.

The separate-listener scenario verifies strict and auto servers on distinct loopback
ports, including a missing issuer-signal refusal and TLS 1.2-only configuration
controls. The experimental shared package lane covers landmark authentication
in a separate build.

The lifecycle scenario verifies the same stored leaf and a classical sibling
before and after a server restart and a graceful configuration reload.
The routing fixture checks a strict listener default without SNI, including an
explicitly configured local IP, and a strict SNI route behind an auto default.
It also checks an undeclared listener IP, IP-literal SNI, DNS/IP SAN mismatches,
and classical auto handshakes both as the listener default and by SNI.
The credentials fixture covers a server-level static certificate, an inherited
HTTP certificate, and a module-generated bootstrap leaf. For each, the strict
listener serves a verified standalone leaf when one is eligible and fails
before sending a certificate when the snapshot is absent. The auto listener
serves the corresponding fallback. The fixture also checks the configured
`ssl_reject_handshake` alert, nginx client authentication with trusted, missing
or untrusted client certificates, and the seeded `acme-tls/1` handshake
including the challenge SAN and critical `acmeIdentifier` extension.
The routing and credentials fixtures plant local snapshots without an ACME server.
Issuance provenance and production config acceptance remain with PQC-18.
The key-exchange and ACME transport fixtures use the same build with
`AUTOCERT_TEST_PQC_REQUIRE_STANDALONE=0`.

## ACME transport under `autocert_pqc require`

`test-acme-transport.py` checks the outbound connection to the ACME CA
(PQC-16). A CA group with a `require` vhost must prove PQ transport on every
connection after chain and host verification and before the client writes a
request byte: a hybrid ML-KEM group from `NGX_AUTOCERT_REQUIRE_GROUPS`, an
ML-DSA CertificateVerify and an ML-DSA issuer key at every depth of the
verified path through the configured trust anchor. Each scenario runs the
module against loopback mock CAs that log every handshake and request:

- `pq-valid`: the account POST is sent, and every connection is a full
  handshake even though the CA issues session tickets.
- `group-missing`, `classical-leaf`, `classical-chain`, `classical-root`:
  a classical group, CertificateVerify or issuer at depth 1 or 2 is refused
  before any request.
- `wrong-san`, `partial-chain`: the existing host check and chain verification
  still refuse.
- `downgrade-later`: the first connection is PQ and reads the directory; a
  later connection with a classical leaf is refused and no account POST is
  sent.
- `redirect`, `cross-origin`: a second origin is never contacted and no JWS
  is sent.
- `multi-ca`: the `require` CA uses PQ transport while `auto` and `off` CAs
  stay classical, and a group with `require` and `auto` vhosts on a classical
  CA is refused.

`autocert_pqc require` is rejected in configuration until PQC-18, so the test
needs the key-exchange-only test build and an OpenSSL 3.5+ CLI and Python
`ssl` module:

```bash
AUTOCERT_TEST=1 AUTOCERT_TEST_PQC_REQUIRE=1 ./configure \
    --with-http_ssl_module --with-threads --add-module=/abs/module
make
PQC_OPENSSL=/abs/openssl PQC_TMPDIR=/abs/scratch \
    python3 ci/pqc/test-acme-transport.py objs/nginx [scenario ...]
```

`run.sh` builds that second tree against the pinned OpenSSL and runs every
scenario. On a backend without the OpenSSL 3.5 peer signature getter, the
driver skips a CA group that requires PQ transport and never contacts it.

## Experimental package fixture

`bash ci/pqc/run-package.sh` tests the published Resolute amd64 MyGuard runtime
and development packages identified by their SHA-256 pins. It extracts them
into a private directory and checks that nginx and each client oracle resolve
both shared libraries there. A separately pinned source build supplies the CLI
and MTC test data. The lane uses local test credentials and loopback services;
it makes no public CA orders and does not qualify the package for production.
`PQC_PACKAGE_SOURCE_DIR` supplies all four pinned files offline; missing or
changed inputs fail without network fallback. The original source and distro
fixtures remain independent.

The package lane's `pq-select` test also runs TLS 1.3 handshakes against nginx
with local annotated ML-DSA-44 and ML-DSA-65 snapshots. It compares the peer
leaf's SHA-256 fingerprint with the exact expected verified leaf and checks
CertificateVerify algorithm and successful client verification. It exercises
ML-DSA-44 selection when that exact leaf is eligible, and ordinary classical
fallback when no eligible PQ leaf is available. It checks landmark preference, standalone selection via both
trust signals, and EC fallback for unmatched or absent TAI and classical-only
signature offers. It also checks a neighboring name on the same SSL context,
a connection without SNI, policy off, a proof that fails verification against
the client's local landmark, and an alternate that expires after being served.
Every `pq-select` run also covers the legacy selection path: a chain whose
intermediate is signed with `rsa_pkcs1_sha512` is served to a client that
offers that scheme and names the root, and rejected for EC/RSA when the offer
lacks it.
For a client without `signature_algorithms_cert`, it verifies that an
X.509 leaf's issuer signature must be in `signature_algorithms` even when
the client can verify the leaf's ML-DSA-65 CertificateVerify.
It also verifies the exact ECDSA issuer curve and digest combination and
classical fallback for a missing ECDSA issuer or an ambiguous RSA-PSS scheme.
The same checks cover intermediate certificates, with controls for an exact
ECDSA signature, a curve mismatch, an omitted issuer and Ed25519 offers.

The package runner separately builds with `AUTOCERT_TEST=1`,
`AUTOCERT_EXPERIMENTAL=1`,
`AUTOCERT_TEST_PQC_REQUIRE=1` and `AUTOCERT_TEST_PQC_REQUIRE_LANDMARK=1`.
Its strict profile requires the shared per-connection credential API.
The `pq-strict-landmark` scenario exercises full managed HTTP TLS 1.3 over TCP
with local landmark trust and the `X25519MLKEM768` group. It verifies the
expected leaf and ML-DSA-65 CertificateVerify through the HTTP response.
Absent and mismatched Trust Anchor IDs permit an independently eligible
standalone certificate. When neither credential is eligible, TLS fails.
A neighboring auto vhost still serves its classical identity on the same
listener. The standalone-only and key-exchange-only profiles remain separate.
