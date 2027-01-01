# autocert metrics

`autocert_metrics` turns a location into a Prometheus scrape target. It serves
the text exposition format, version 0.0.4
(`Content-Type: text/plain; version=0.0.4; charset=utf-8`), and answers `GET`
and `HEAD` only (`405` for anything else).

It is off by default. Nothing is exposed until you add the directive to a
location.

## Configuration

The output lists every certificate name the server manages, including names
learned at runtime. **Restrict the location.** Put it on a dedicated listener
and allow only the Prometheus host. When Prometheus runs on the same machine,
a loopback listener is enough:

```nginx
http {
    autocert on;
    # ...

    server {
        listen 127.0.0.1:9113;
        autocert off;                 # this listener needs no certificate

        location = /metrics {
            autocert_metrics;
            allow 127.0.0.1;
            deny all;
        }
    }
}
```

A remote Prometheus server cannot reach a loopback listener, whatever the
`allow` rules say. Bind the listener to a management address instead, and keep
the access rules:

```nginx
    server {
        listen 10.0.0.10:9113;        # management interface of this host
        autocert off;

        location = /metrics {
            autocert_metrics;
            allow 10.0.0.5;           # the Prometheus server
            deny all;
        }
    }
```

`allow`/`deny` (and `auth_basic`, `auth_request`, `satisfy`) run before the
metrics handler, so a refused client gets `403` and no metrics text.

`autocert_metrics` takes no arguments, is valid only in `location`, and may
appear once per location. Any worker can answer a scrape: every value comes
from the certificate store on disk, the shared runtime request registry or the
shared order table the ACME driver fills, never from a single worker's memory.
The one exception is a damaged ML-DSA snapshot, see
`autocert_pq_certificate_status`.

## Prometheus scrape config

```yaml
scrape_configs:
  - job_name: nginx-autocert
    metrics_path: /metrics
    scrape_interval: 1m
    static_configs:
      - targets: ["web1.example.net:9113", "web2.example.net:9113"]
```

The targets are the management addresses from the second example. With a
loopback listener and a local Prometheus, the target is `127.0.0.1:9113`.

The values change at most a few times a day per name, so one minute is plenty.
Keep the interval well below Prometheus' 5-minute lookback window: with a
5-minute interval one late scrape leaves no sample, the series looks absent
and `for:` timers on the alerts below restart.

## Metrics

The `*_total` series are counters; all others are gauges. Timestamps are Unix seconds. `name` is the certificate
name as configured (`server_name`, `autocert_wildcard`) or as requested at
runtime; `key_type` is one of `p256`, `p384`, `rsa2048`, `rsa3072`, `rsa4096`.

| Metric | Labels | Meaning |
|---|---|---|
| `autocert_metrics_names_omitted` | | Entries left out of this response by the per-response cap (below). Always present. |
| `autocert_renew_before_seconds` | | Configured `autocert_renew_before`. Always present. |
| `autocert_certificate_status` | `name`, `key_type`, `source`, `status` | One series per stored certificate slot, value `1`. `source` is `config` or `runtime`. `status` is `valid` (present, parseable, covers the name, key family matches the slot), `missing` (no certificate stored yet), `invalid` (stored but unusable: wrong name, wrong key family, unparsable, not readable, refused as a symlink) or `error` (could not be read this time). |
| `autocert_certificate_expiry_timestamp_seconds` | `name`, `key_type` | `notAfter` of the stored leaf. Only for `status="valid"`. |
| `autocert_certificate_renewal_timestamp_seconds` | `name`, `key_type` | The time from which renewal of the stored certificate is due: the earliest `notAfter` of the leaf and the issuers above it in the stored chain (without a self-signed root), minus the smaller of `autocert_renew_before` and a third of the time from the start of the leaf to that moment. If an issuer ends before the leaf, the time is not earlier than two days per key type of the name after the start of the leaf, unless the leaf itself is due before that. The module starts the order at the next renewal sweep, up to 12 hours later, or later after a retry backoff. A CA renewal hint (ARI) can start the order earlier; this metric does not show that. Only for `status="valid"`. |
| `autocert_pq_certificate_status` | `name`, `status` | ML-DSA standalone snapshot slot for names in a CA group with `autocert_pqc_profile` (lab builds only). `status` is `valid`, `unusable` (absent or rejected) or `error` (transient read failure). Only the renewal worker checks the stored chain and key. If the bounded validation cache has no free entry, even that worker may accept the header alone and defer payload validation. A scrape from another worker can therefore show `valid` while a damaged snapshot awaits replacement. |
| `autocert_pq_certificate_expiry_timestamp_seconds` | `name` | The earliest `notAfter` of the stored ML-DSA leaf and its stored intermediates; for a snapshot written by an older module version, the leaf's. Only for `status="valid"`. |
| `autocert_orders_total` | `name`, `key_type`, `result` | Finished ACME orders per configured name, first issuance and renewals alike. `result` is `success` or `failure`; both start at 0. |
| `autocert_last_order_timestamp_seconds` | `name`, `key_type` | When the last order finished, whatever its result. Absent before the first one. |
| `autocert_pq_orders_total` | `name`, `result` | Finished ML-DSA orders for names in a CA group with `autocert_pqc_profile` (lab builds only). `result` is `success`, `failure` or `declined`: the CA does not offer the profile, which is neither a success nor a failure. |
| `autocert_pq_last_order_timestamp_seconds` | `name` | When the last ML-DSA order finished, whatever its result. Absent before the first one. |
| `autocert_pq_renewal_window_start_timestamp_seconds` | `name` | Start of the renewal window the CA suggests for the stored ML-DSA certificate (ACME Renewal Information, RFC 9773). Absent when the CA gave no usable window, and when the stored snapshot is unusable, unreadable or not the certificate the window was given for. |
| `autocert_pq_renewal_window_end_timestamp_seconds` | `name` | End of that window. |
| `autocert_pqc_servers` | `mode`, `key_exchange` | Managed HTTPS server blocks with this `autocert_pqc` mode and configured key exchange status. This is the configuration, not a handshake. |
| `autocert_pqc_ca_groups` | `certificates` | CA groups by post-quantum certificate order status. |
| `autocert_tls_handshakes_total` | `group`, `authentication` | Completed handshakes on managed servers. `group` is `hybrid`, `pq`, `classical` or `other`; `authentication` is `mldsa`, `ecdsa`, `rsa`, `resumed` or `other`. A resumption with accepted early data counts when that data is accepted. |
| `autocert_tls_certificate_variants_total` | `variant` | Completed handshakes by observed certificate variant on managed servers. Values are `classical`, `standalone`, `alternate-1`, `alternate-2`, `none` (resumption), and `unknown`. |
| `autocert_runtime_requests` | `state` | Runtime registry size by state: `requested`, `pending`, `issued`, `failed`, `denied`. Present while the registry is active. |
| `autocert_runtime_request_state` | `name`, `state` | One series per runtime name, value `1`. |
| `autocert_runtime_request_failures` | `name` | Consecutive failed orders since the name's last issuance. |
| `autocert_runtime_request_last_attempt_timestamp_seconds` | `name` | Last driver activity for the name. Absent while the driver holds a claim on it. |
| `autocert_runtime_request_next_eligible_timestamp_seconds` | `name` | Earliest retry after a failed order. Absent when no backoff applies. |

### Post-quantum status

Use these series to compare configuration, handshakes, storage, and ACME activity.

| Question | Series |
|---|---|
| What is a server configured to do? | `autocert_pqc_servers` |
| What did handshakes really negotiate? | `autocert_tls_handshakes_total` |
| Which certificate variant did the handshake serve? | `autocert_tls_certificate_variants_total` |
| Which certificate variants are stored? | `autocert_certificate_status` (classical, by `key_type`), `autocert_pq_certificate_status` (ML-DSA standalone) |
| How do ACME post-quantum orders go? | `autocert_pqc_ca_groups`, `autocert_pq_orders_total` |

Every label of the `autocert_pqc_*` and `autocert_tls_*` series comes
from a fixed list; none holds a server name, an SNI value or a group a client
made up.

- `key_exchange` is one of `disabled`, `no-tls-context`, `operator-groups`,
  `tls13-disabled`, `backend-algorithms-unavailable`,
  `early-sni-hook-unavailable`, `hybrid-groups-configured`,
  `openssl-conf-groups` or `require-groups-enforced` (test builds).
- `certificates` is one of `pq-order-configured`, `disabled` (`autocert_pqc
  off`), `mixed-server-modes`, `strict-policy-refused`, `classic-profile`,
  `custom-ca-unqualified`,
  `not-implemented`, `backend-algorithms-unavailable` or `no-threads`.
  Mixed server modes yield `mixed-server-modes` only when the CA status
  would otherwise be `pq-order-configured`. Other reasons, including
  `classic-profile`, take precedence. A group consisting entirely of `require`
  servers reports `strict-policy-refused` when the CA supports PQ orders but
  the group has no PQ order profile, for example when its challenge or shared
  store configuration refuses those orders.
- `mode` is `auto`, `hybrid`, `off` or `require`.

Telling order and certificate states apart:

| State | Series | Error log |
|---|---|---|
| Order still running (the CA says `processing`) | `autocert_pq_orders_total` and `autocert_pq_last_order_timestamp_seconds` do not change until it ends | `starting ACME order` (`notice`) with no `order validated`, `order failed` or `order not eligible` line yet |
| The CA's answer cannot be trusted | `autocert_pq_orders_total{result="failure"}` goes up | `finalize failed` or `order did not become valid` (`error`) |
| The CA does not offer the profile | `autocert_pq_orders_total{result="declined"}` goes up | `order not eligible` |
| The stored certificate is stale | `status="valid"` with an `autocert_pq_certificate_expiry_timestamp_seconds` (classical: `autocert_certificate_expiry_timestamp_seconds`) below `time()` | |

An order parked for a long CA wait also logs `waiting for the CA until`.
An alternate download can return HTTP 202 after the standalone was published.
The order counter advances once the alternates settle. A quarantined alternate
can coexist with a successful order and a valid standalone.

The handshake counters exist with OpenSSL 3.0 or later. They count each
completed handshake once, including resumed ones (`authentication="resumed"`),
and leave out tls-alpn-01 validation handshakes. Resumptions without a new
key exchange, including TLS 1.3 PSK-only resumptions, count as `group="other"`.
Resumptions with a fresh exchange report that exchange's group class.
The counters attribute handshakes to the server selected by SNI and count
managed servers only. They survive a reload and start at 0 when the server
restarts.

The variant counter uses the TLS library's selected private key to identify
the loaded snapshot without exporting any key or certificate data. A bootstrap
certificate, a certificate supplied by another module, or an unavailable
selection has `variant="unknown"`. The packaged credential backend can report
negotiated alternates. Backends without per-connection credentials can report
only the classical and standalone snapshots selected through the ordinary
certificate slots.

A runtime name that a configured wildcard covers is served from the wildcard's
certificate, so it gets no `autocert_certificate_*` series of its own; its
registry series still appear. Runtime names are ordered with the first
`autocert_key_type` only.

The order series cover configured names only; for runtime names use the
registry series. An order that could not be started counts as a failure, but
one postponed because the name still has a live tls-alpn-01 challenge does
not. An order cut off by a reload or shutdown is not counted. The counters
survive a reload. They start again at 0 when the server restarts (a binary
upgrade included), when a name or key type is removed and added back, and when
a reload takes away the last `autocert_metrics` location. `increase()` and
`rate()` handle such resets. The module reads renewal windows for classical
(EC and RSA) and ML-DSA certificates, but the exported
`autocert_pq_renewal_window_*` gauges cover the ML-DSA certificate only;
after a reload such a gauge is absent until the driver has asked the CA again.

Label values are escaped as the exposition format requires (`\\`, `\"`, `\n`);
any other control byte or non-ASCII byte is replaced with `?`, so the response
is always plain ASCII.

## Example alerts

```yaml
groups:
  - name: autocert
    rules:
      - alert: AutocertCertificateNotValid
        expr: autocert_certificate_status{status!="valid"} == 1
        for: 1h
        annotations:
          summary: "{{ $labels.name }} ({{ $labels.key_type }}) is {{ $labels.status }}"
      - alert: AutocertRenewalOverdue
        # Half the renewal window has passed without a new certificate.
        # `for` must be well below half that window. The window is a third of
        # the certificate lifetime, or autocert_renew_before if that is less,
        # so 1h is too long for a window under about 2 hours: certificates
        # that live under about 6 hours, or a short autocert_renew_before.
        expr: >
          (autocert_certificate_expiry_timestamp_seconds - time())
            < (autocert_certificate_expiry_timestamp_seconds
               - autocert_certificate_renewal_timestamp_seconds) / 2
        for: 1h
        annotations:
          summary: "{{ $labels.name }} expires in {{ $value | humanizeDuration }} and has not renewed"
      - alert: AutocertRuntimeOrdersFailing
        expr: autocert_runtime_request_failures >= 3
        annotations:
          summary: "runtime name {{ $labels.name }} failed {{ $value }} orders in a row"
      - alert: AutocertMetricsTruncated
        expr: autocert_metrics_names_omitted > 0
        annotations:
          summary: "{{ $value }} names are not in the autocert scrape"
```

## Grafana

[`grafana-autocert-dashboard.json`](grafana-autocert-dashboard.json) is a
ready dashboard: import it (Dashboards, New, Import) and pick the Prometheus
data source. It shows days until expiry per name, slots that are not valid,
certificates past their renewal point, the runtime registry by state, runtime
failures with their next retry, and ML-DSA snapshot expiry.

## Cost and bounds

A scrape reads the stored classical leaf certificate per configured name and
key type. The classical status check skips the private key, so the leaf can
still read `valid` if its key file no longer matches. The scheduler detects
the mismatch and reissues the certificate.

For PQ names, workers other than the renewal worker read only the snapshot
header. The renewal worker can also read and validate the stored chain and
key. If the bounded validation cache has no free entry, it may use only the
header and defer payload validation.

The runtime registry is copied out under its shared-memory mutex, which is
held only for the copy of at most 64 entries. Nothing on the TLS handshake
path changes.

Order results live in a 512 KB shared memory zone, `autocert_metrics`, which
exists only while autocert is enabled and a location uses the directive. The
ACME driver writes one entry when an order finishes or a renewal window
changes; a scrape looks up one entry per name and key type. The zone holds a
few thousand entries. If it fills up, the names left over have no order series
and the driver logs one warning each time it starts.

One response covers at most 2048 certificate and PQ entries. Names longer than
255 bytes are skipped (no valid DNS name is that long). Skipped entries are
counted in `autocert_metrics_names_omitted`. The response is built in one
buffer sized exactly to the output.

Damaged store entries are reported as a status, not logged: a scrape logs only
at `error` level and above, so frequent scrapes do not repeat the renewal
scheduler's notices.
