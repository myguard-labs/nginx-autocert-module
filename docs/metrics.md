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
from the certificate store on disk and from the shared runtime request
registry, never from a single worker's memory.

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

All series are gauges. Timestamps are Unix seconds. `name` is the certificate
name as configured (`server_name`, `autocert_wildcard`) or as requested at
runtime; `key_type` is one of `p256`, `p384`, `rsa2048`, `rsa3072`, `rsa4096`.

| Metric | Labels | Meaning |
|---|---|---|
| `autocert_metrics_names_omitted` | | Entries left out of this response by the per-response cap (below). Always present. |
| `autocert_renew_before_seconds` | | Configured `autocert_renew_before`. Always present. |
| `autocert_certificate_status` | `name`, `key_type`, `source`, `status` | One series per stored certificate slot, value `1`. `source` is `config` or `runtime`. `status` is `valid` (present, parseable, covers the name, key family matches the slot), `missing` (no certificate stored yet), `invalid` (stored but unusable: wrong name, wrong key family, unparsable, refused as a symlink) or `error` (could not be read this time). |
| `autocert_certificate_expiry_timestamp_seconds` | `name`, `key_type` | `notAfter` of the stored leaf. Only for `status="valid"`. |
| `autocert_pq_certificate_status` | `name`, `status` | ML-DSA-65 standalone snapshot slot for names in a CA group with `autocert_pqc_profile`. `status` is `valid`, `unusable` (absent or rejected) or `error` (transient read failure). |
| `autocert_pq_certificate_expiry_timestamp_seconds` | `name` | `notAfter` of the stored ML-DSA-65 snapshot. Only for `status="valid"`. |
| `autocert_runtime_requests` | `state` | Runtime registry size by state: `requested`, `pending`, `issued`, `failed`, `denied`. Present while the registry is active. |
| `autocert_runtime_request_state` | `name`, `state` | One series per runtime name, value `1`. |
| `autocert_runtime_request_failures` | `name` | Consecutive failed orders since the name's last issuance. |
| `autocert_runtime_request_last_attempt_timestamp_seconds` | `name` | Last driver activity for the name. Absent while the driver holds a claim on it. |
| `autocert_runtime_request_next_eligible_timestamp_seconds` | `name` | Earliest retry after a failed order. Absent when no backoff applies. |

A runtime name that a configured wildcard covers is served from the wildcard's
certificate, so it gets no `autocert_certificate_*` series of its own; its
registry series still appear. Runtime names are ordered with the first
`autocert_key_type` only.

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
        # Half the renewal window has passed without a new certificate. The
        # window is min(renew_before, lifetime / 3). The lifetime is taken as
        # the most time ever left in the last 90 days, so Prometheus must have
        # seen the certificate early in its life (or keep enough history). After
        # a slot moves to a much shorter lifetime, this can fire early until the
        # old certificate's samples leave the 90 days.
        expr: >
          (
            (autocert_certificate_expiry_timestamp_seconds - time())
              < on(instance, job) group_left
            autocert_renew_before_seconds / 2
          )
          and
          (
            (autocert_certificate_expiry_timestamp_seconds - time())
              < max_over_time((autocert_certificate_expiry_timestamp_seconds - time())[90d:1h]) / 6
          )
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
failures with their next retry, and ML-DSA-65 snapshot expiry.

## Cost and bounds

A scrape reads, per configured name and key type, the stored leaf certificate
(not the private key), and for PQ names the snapshot header. Because the
private key is never read, a leaf whose key file no longer pairs with it still
reads `valid` here; the scheduler detects that pair mismatch and reissues. The runtime
registry is copied out under its shared-memory mutex, which is held only for
the copy of at most 64 entries. Nothing on the TLS handshake or ACME path
changes.

One response covers at most 2048 certificate and PQ entries. Names longer than
255 bytes are skipped (no valid DNS name is that long). Skipped entries are
counted in `autocert_metrics_names_omitted`. The response is built in one
buffer sized exactly to the output.

Damaged store entries are reported as a status, not logged: a scrape logs only
at `error` level and above, so frequent scrapes do not repeat the renewal
scheduler's notices.

## Not exported yet

Renewal success and failure counters, the time of the last order, and the ARI
suggested renewal window are kept in the ACME driver's process-private state on
worker 0. Exporting them correctly across workers needs a small shared counter
zone that the driver updates; it is not part of this endpoint yet. The
runtime registry's `failures`, `last_attempt` and `next_eligible` series cover
runtime names in the meantime.
