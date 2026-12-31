# certstream-server-go

A high-performance, self-hostable [Certificate Transparency](https://www.certificate-transparency.org/what-is-ct) log aggregator and streaming server written in Go.

It monitors every active CT log (both classic RFC 6962 logs and newer tiled/Static CT API logs), parses each certificate as it is issued, enriches the data with CA ownership, registered domain extraction, validation type, key type, and certificate type classification, then streams it to connected clients over WebSocket in real time.

This project is a drop-in replacement for [Calidog's certstream-server](https://github.com/CaliDog/certstream-server/), compatible with the same JSON wire format and WebSocket endpoints.

---

## Contents

- [Getting started](#getting-started)
- [Configuration](#configuration)
- [WebSocket endpoints](#websocket-endpoints)
- [Message format](#message-format)
- [Log status dashboard](#log-status-dashboard)
- [CCADB CA owners dashboard](#ccadb-ca-owners-dashboard)
- [Error log dashboard](#error-log-dashboard)
- [Historical dashboard](#historical-dashboard)
- [Combined overview page](#combined-overview-page)
- [System stats and bottlenecks](#system-stats-and-bottlenecks)
- [Prometheus metrics](#prometheus-metrics)
- [Recovery and resumption](#recovery-and-resumption)
- [Tiled log support](#tiled-log-support)
- [Certificate enrichment](#certificate-enrichment)
- [Buffer tuning](#buffer-tuning)
- [Scanner tuning](#scanner-tuning)
- [Custom user agent](#custom-user-agent)
- [CLI reference](#cli-reference)
- [Network requirements](#network-requirements)
- [Health checks and reverse proxies](#health-checks-and-reverse-proxies)
- [Egress proxies](#egress-proxies)
- [Client tips](#client-tips)

---

## Getting started

### Binary

Download a precompiled binary from the [Releases](https://github.com/pki-tools/certstream-server-go/releases) page, copy the sample config, and start the server:

```bash
cp config.sample.yaml config.yaml
# edit config.yaml as needed
./certstream-server-go --config config.yaml
```

### Docker

```bash
docker run -d \
  -v /path/to/config.yaml:/app/config.yaml \
  -p 8080:8080 \
  0rickyy0/certstream-server-go
```

> **Note** — if you do not mount a config file, the bundled `config.sample.yaml` is used, which listens on `0.0.0.0:8080` and exposes Prometheus metrics on the same port restricted to `127.0.0.1/8`.

### Build from source

```bash
git clone https://github.com/pki-tools/certstream-server-go.git
cd certstream-server-go
go build ./cmd/certstream-server-go/
```

---

## Configuration

All configuration lives in a single YAML file (`config.yml` by default; override with `--config`).

```yaml
webserver:
  listen_addr: "0.0.0.0"   # IPv6: "::"
  listen_port: 8080
  real_ip: false            # trust X-Forwarded-For from a reverse proxy
  full_url: "/full-stream"
  lite_url: "/"
  domains_only_url: "/domains-only"
  cert_path: ""             # leave empty for plain HTTP
  cert_key_path: ""
  compression_enabled: false
  ui:
    enabled: false          # serve the dashboards on their own port
    listen_addr: ""         # defaults to the websocket listener's interface
    listen_port: 8081
    whitelist: []           # restrict the UI by IP/CIDR

prometheus:
  enabled: true
  listen_addr: "0.0.0.0"
  listen_port: 8080         # can be the same port as the webserver
  metrics_url: "/metrics"
  expose_system_metrics: false
  real_ip: false
  whitelist:
    - "127.0.0.1/8"         # restrict metrics endpoint by IP/CIDR

general:
  disable_default_logs: false   # set true to monitor only your own additional_logs

  # Append logs not in the Google log list (e.g. your own CT log)
  additional_logs:
    - url: "https://ct.example.com/2024/"
      operator: "Example Org"
      description: "Example CT Log 2024"

  # Remove logs that have been retired from the Google log list
  drop_old_logs: true

  buffer_sizes:
    websocket: 150          # per-client send queue (entries)
    ctlog: 50               # internal scanner queue per regular log (entries)
    broadcastmanager: 3000  # central broadcast channel depth (entries)
    certchan: 1000          # internal worker→broadcaster pipeline depth (entries)

  scanner:
    batch_size: 1000        # entries requested per HTTP request for regular logs (max 1000)
    parallel_fetch: 1       # concurrent fetches per regular log (>3 risks rate-limiting)
    num_workers: 2          # parsing goroutines per log, regular and tiled (default: cores, max 4)

  recovery:
    enabled: true
    start_at_head: true     # skip history on first run; resume from saved position thereafter
    ct_index_file: "./ct_index.json"
```

### TLS

Set `cert_path` and `cert_key_path` to enable TLS on the WebSocket server directly. In most deployments a reverse proxy (nginx, Caddy) handles TLS termination instead.

---

## WebSocket endpoints

Connect a WebSocket client to any of the three streaming endpoints. All three streams update in real time as certificates are issued.

| Endpoint (configurable) | Default path | Content |
|---|---|---|
| `full_url` | `/full-stream` | Every certificate with full chain and raw DER |
| `lite_url` | `/` | Every certificate — no `as_der`, no `chain` (smaller payload) |
| `domains_only_url` | `/domains-only` | Domain names only (`dns_entries` message type) |

The server requires a **WebSocket ping at least every 60 seconds** (30 s recommended). If no ping is received within 65 seconds the connection is closed. The server does not send pings to clients.

### Example connection (Go)

```go
conn, _, err := websocket.DefaultDialer.Dial("ws://localhost:8080/", nil)
```

### Live example

Append `/example.json` to any endpoint path to fetch a single cached example via plain HTTP:

```
GET http://localhost:8080/full-stream/example.json
GET http://localhost:8080/example.json
GET http://localhost:8080/domains-only/example.json
```

---

## Message format

### `certificate_update` (full and lite streams)

```json
{
  "message_type": "certificate_update",
  "data": {
    "update_type": "PrecertLogEntry",
    "cert_index": 712420366,
    "cert_link": "https://yeti2024.ct.digicert.com/log/ct/v1/get-entries?start=712420366&end=712420366",
    "seen": 1720000000.123,
    "source": {
      "name": "DigiCert Yeti2024 Log",
      "url": "https://yeti2024.ct.digicert.com/log"
    },
    "leaf_cert": {
      "all_domains": ["example.com", "www.example.com"],
      "all_reg_domains": ["example.com"],
      "as_der": "<base64 DER — full stream only>",
      "ca_owner": "DigiCert",
      "cert_type": "Single",
      "cert_type_ext": {
        "san_count": 2,
        "single_san_count": 2,
        "wildcard_san_count": 0
      },
      "extensions": {
        "authorityInfoAccess": "URI:http://r3.i.lencr.org/, URI:http://r3.o.lencr.org",
        "authorityKeyIdentifier": "keyid:14:2e:...",
        "basicConstraints": "CA:FALSE",
        "certificatePolicies": "Policy: 2.23.140.1.2.1\n",
        "extendedKeyUsage": "...",
        "keyUsage": "Digital Signature, Key Encipherment",
        "subjectAltName": "DNS:example.com, DNS:www.example.com",
        "subjectKeyIdentifier": "keyid:4e:cb:...",
        "ctlPoisonByte": true
      },
      "fingerprint": "27:58:3D:...",
      "sha1": "27:58:3D:...",
      "sha256": "57:61:38:C0:...",
      "is_ca": false,
      "key_type": "RSA2048",
      "not_after": 1735689600,
      "not_before": 1720000000,
      "serial_number": "0498bdf812faf923febd5ef7b374899fc61a",
      "signature_algorithm": "SHA256WithRSA",
      "validation_type": "DV",
      "subject": {
        "CN": "example.com",
        "C": null, "L": null, "O": null, "OU": null, "ST": null,
        "aggregated": "{\"common_name\":\"example.com\"}",
        "email_address": null
      },
      "issuer": {
        "CN": "R3",
        "C": "US", "L": null, "O": "Let's Encrypt", "OU": null, "ST": null,
        "aggregated": "{\"common_name\":\"R3\",\"country\":\"US\",\"organization\":\"Let's Encrypt\"}",
        "email_address": null
      }
    },
    "chain": [
      { "...": "intermediate cert fields (full stream only)" }
    ]
  }
}
```

#### Field reference

| Field | Description |
|---|---|
| `update_type` | `X509LogEntry` (end-entity cert) or `PrecertLogEntry` (pre-certificate) |
| `cert_index` | Position of this entry in the CT log |
| `cert_link` | Direct URL to retrieve this entry from the log |
| `seen` | Unix timestamp (millisecond precision) when the server observed this entry |
| `leaf_cert.all_domains` | All SANs plus CN if not already listed |
| `leaf_cert.all_reg_domains` | De-duplicated eTLD+1 registered domains via Public Suffix List |
| `leaf_cert.ca_owner` | Issuing CA organisation name from CCADB (or `"unknown"`) |
| `leaf_cert.cert_type` | `"Single"`, `"Multi"`, or `"Wildcard"` |
| `leaf_cert.cert_type_ext` | SAN counts broken down into total, single, and wildcard |
| `leaf_cert.validation_type` | `"DV"`, `"OV"`, `"EV"`, or `"IV"`. Taken from the certificate's CA/Browser Forum policy OID when it has one; otherwise inferred — the EV jurisdiction attribute means `EV`, an Organization means `OV`, neither means `DV`. Chain (CA) certificates always use the inference. |
| `leaf_cert.key_type` | Algorithm and size, e.g. `"RSA2048"`, `"ECDSA256"`. Other key types (including Ed25519) are reported as `"Unknown"` |
| `leaf_cert.subject`, `leaf_cert.issuer` | Distinguished name fields: `CN`, `C`, `L`, `O`, `OU`, `ST` (state or province, OID 2.5.4.8). `email_address` is always `null`. Multiple values of one attribute are joined with `,` in the order they are encoded; a missing attribute is `null`. `aggregated` is a JSON object encoded as a string, holding the same fields plus `serial_number`, `street_address` and `postal_code` when present |
| `leaf_cert.as_der` | Base64-encoded raw DER certificate (**full stream only**) |
| `chain` | Array of intermediate certificates (**full stream only**, empty for tiled logs) |
| `extensions.ctlPoisonByte` | `true` for pre-certificates (RFC 6962 §3.1) |

### `dns_entries` (domains-only stream)

```json
{
  "message_type": "dns_entries",
  "data": ["example.com", "www.example.com"]
}
```

---

## Log status dashboard

The server exposes a self-refreshing HTML dashboard at **`/log-status`** (plain HTTP, same port as the WebSocket server).

Every column header is sortable. Numeric columns open descending, so one click on **Behind** or **Tree Size** puts the most interesting rows on top; name columns open ascending. Sorting uses the underlying values rather than the formatted text, so `Pending` tree sizes sort as zero and `Est. Catch-up` orders as longest → shortest → `Live` → unknown. The choice is remembered in the browser, so the two-minute auto-refresh does not reset it.

It shows one row per monitored CT log and updates automatically every 2 minutes:

| Column | Description |
|---|---|
| Operator | Organisation operating the log |
| Log Name | Human-readable log description |
| Type | **Regular** (RFC 6962) or **Tiled** (Static CT API) |
| Current Index | Last certificate position processed by this server |
| Tree Size | Current published tree size from the log (fetched every 3 minutes) |
| Behind | Number of unprocessed entries (`tree_size − current_index`) |
| Rate (e/s) | Recent processing rate in entries per second |
| Est. Catch-up | Estimated time to reach the live head at the current rate |
| Tree Size Age | How long ago the tree size was last fetched |

Colour coding: green = live, amber = minutes behind, red = hours behind.

All data is in-memory only and resets on server restart.

### Controlling ingestion

Each row ends with small controls:

| Icon | Action | Effect |
|---|---|---|
| ⚡ | **Catch up** | Fetches faster (larger batches, more parallel requests and parsing workers) for 10 minutes. |
| ⏸ | **Pause** | Stops fetching now. Resuming continues from where it stopped. **Not** remembered across a restart: a restart resumes every paused log. |
| ⏹ | **Stop** | Like pause, but **remembered across restarts** until resumed — for a log you do not want ingested at all for now. Saved in `general.log_controls.state_file`. Asks for confirmation. |
| ▶ | **Resume** | Restarts a paused or stopped log from where it left off. |

Pausing or stopping loses nothing: entries already fetched are finished before the worker parks, and resuming continues from the next one. A held log makes no requests at all. Note that a log stopped for a long time resumes with a backlog of everything published meanwhile.

**The controls are off until you allow addresses for them:**

```yaml
general:
  log_controls:
    allowed_ips: ["203.0.113.9", "10.0.0.0/8"]   # IPs or CIDRs
    state_file: "./log_controls.json"            # default
```

- With `allowed_ips` empty — the default — every control is refused, from any address including localhost. The controls change what the server ingests, so they are never open by default. This includes **Catch up**, which used to be open to anyone who could reach the page.
- The page shows its controls greyed out to anyone not allowed, with a note giving **the address the server sees for them** — which is the one to put in `allowed_ips`.
- **Behind a reverse proxy**, set `real_ip: true` on the listener serving the UI (`webserver.real_ip`, or `webserver.ui.real_ip` with a separate UI listener). Otherwise every request appears to come from the proxy, and allowing the proxy's address would allow everyone. The note on the page makes this visible: if it shows your proxy's address, `real_ip` is off.
- Requests must also carry an `X-Certstream-Control` header. An address check alone is not enough: any website you visit could make your browser — at an allowed address — submit a form to these endpoints. A cross-site page cannot add a custom header, so the controls work only from this server's own pages, or deliberately:

```bash
curl -X POST -H 'X-Certstream-Control: 1' \
  --data-urlencode 'url=https://ct.example.com/log' --data-urlencode 'action=pause' \
  http://localhost:8080/log-status/control
```

`action` is one of `catchup`, `pause`, `stop` or `resume`. Success is `204`; a refusal is `403` with the reason, and an action that does not apply to the log's current state (pausing a stopped log, catching up a paused one) is `409`.

---

## CCADB CA owners dashboard

The server exposes a self-refreshing HTML dashboard at **`/ccadb`** (plain HTTP, same port as the WebSocket server) that lists every CA owner loaded from the CCADB public record.

It shows one row per CA owner and updates automatically every 5 minutes:

| Column | Description |
|---|---|
| CA Owner | Organisation name from the CCADB CA record |
| # CAs | Number of distinct CA certificates belonging to this owner (by Subject Key Identifier) |
| First Seen | UTC timestamp when entries for this owner were first loaded into memory |
| First Seen (relative) | Human-readable age ("2 hours ago", "3 days ago") |

A live-filter search box at the top narrows the table by owner name without a page reload.

The page header shows:
- **Last CCADB refresh** — timestamp and age of the most recent successful CCADB download (refreshed at startup then every 6 hours)
- **Total CAs** — total number of CA key identifiers loaded
- **CA Owners** — number of distinct owning organisations

All data is in-memory only and resets on server restart.

---

## Error log dashboard

The server exposes a self-refreshing HTML dashboard at **`/errors`** (plain HTTP, same port as the WebSocket server) that shows a sliding window of the 500 most-recent errors across all monitored CT logs.

It auto-refreshes every 30 seconds and includes a live-filter search box. When no errors have been recorded since startup, the page shows a "all logs appear healthy" message.

| Column | Description |
|---|---|
| Time (UTC) | Exact timestamp of the error |
| Age | How long ago the error occurred |
| Log | Human-readable log name (hover for full URL) |
| Category | Colour-coded error type badge (see below) |
| Message | The underlying error string |

**Error categories:**

| Category | Colour | Meaning |
|---|---|---|
| `connection` | Red | Network errors, DNS failures, client creation failures |
| `sth` | Amber | Failed to fetch Signed Tree Head from a regular log |
| `checkpoint` | Amber | Failed to fetch checkpoint from a tiled log |
| `parse` | Purple | Certificate or precertificate could not be parsed |
| `scan` | Orange | Scanner-level error during continuous log scanning |
| `tree-size` | Blue | Background tree-size poll failed (used by `/log-status`) |
| `ccadb` | Green | CCADB data download or parse failure |
| `rate-limit` | Outlined red | Log operator returned HTTP 429 or 503 (see below) |
| `backfill` | Indigo | Log had no saved index and is downloading its entire history from index 0 |
| `tile` | Amber | Tiled log served 404 for a tile its checkpoint already covers (see below) |
| `other` | Grey | Unexpected errors not matching the above categories |

The ring buffer holds the last 500 errors in memory and is reset on server restart.

### Throughput diagnosis

The page opens with a diagnosis panel answering the usual question: *why is this log falling behind?*

Rate limiting is otherwise invisible. `certificate-transparency-go` retries HTTP 429 inside `jsonclient` (honouring `Retry-After`) and again inside `scanner.fetcher`'s own backoff loop, which retries indefinitely and logs only at klog verbosity 2. A throttled log therefore never produces a scan error — it just quietly stalls. To catch this, the server instruments its HTTP transport *below* both retry layers, so every 429/503 is counted regardless of how the library handles it.

Because a heavily throttled log could otherwise evict every other error from the 500-entry window, ring-buffer notes are throttled to one per log per 30 seconds. Exact counts are kept separately and shown in the panel's table.

Reading the verdict:

| Verdict | Meaning | Action |
|---|---|---|
| **Backfilling from index 0** | Logs with no saved index are downloading their entire history. Indistinguishable from falling behind on `/log-status`, but it is a cold start working through a fixed backlog | Expected after deleting `ct_index.json` or when a new log shard appears. Set `recovery.start_at_head: true` to start these live instead |
| **Rate limiting detected** | The operator is throttling you | **Lower** `parallel_fetch` for those logs. Raising it — or hitting Catch Up — earns more throttling and makes the backlog worse |
| **Pipeline is backed up** | Fetching outpaces processing; the entry channel is over half full | Bottleneck is downstream (CPU, JSON encoding, slow WebSocket clients). More connections will not help. Raise `buffer_sizes.certchan`, check CPU headroom |
| **Keeping up, no throttling** | Neither limit is being hit | Fetch rate is simply too low. Check **Fetch efficiency** on `/system`: if fill is near 100% the only fetch-side lever is `parallel_fetch` (try 2–3, then re-check for throttling); if fill is low the operator is capping responses and `batch_size` cannot help |

### Tiled logs: 404 on a tile

Static CT logs sign and publish a checkpoint before every data tile behind it is necessarily being served by their CDN, so a tile the advertised tree size already covers can briefly return 404 — reported as `tile/data/x456/118: unexpected status code 404`.

The client library retries 429 and 5xx internally but treats any other non-200 as fatal, so without special handling one transient 404 tore down the whole log worker: dropping its tile cache, sleeping, and re-fetching the checkpoint over a condition that clears on its own within seconds.

These are now recognised, logged under the `tile` category (throttled to one note per log per five minutes so they cannot flood the window), and retried on the next poll with progress kept. Occasional entries are normal and harmless. A log producing them continuously while its **Behind** count does not fall is a genuine problem worth raising with the operator.

**Two different conditions produce an identical-looking 404, and the path tells them apart:**

| Path | Meaning |
| --- | --- |
| `tile/data/x456/118` | A **full** tile is missing — the log's checkpoint has outrun its own CDN. Transient, clears within seconds. |
| `tile/0/x287/768`**`.p/124`** | A **partial** tile (`.p/<width>`) is missing — the log serves only full tiles. Permitted by the spec, and permanent. |

The partial-tile case is not a fault and is no longer treated as one. In steady state a tiled log is drained up to its last full tile, leaving fewer than 256 entries in the trailing partial tile. `torchwood` skips that tile while a full one is available, but once the consumed index and the tree head fall inside the same tile it does request it — so a log that serves only full tiles answered 404 on every poll, forever, producing a continuous stream of notes about a log that was working perfectly.

The worker now stops short of the trailing partial tile and waits for the tree to grow, at which point those entries arrive inside a full tile. This removes the 404s and one wasted request per log per poll. A log whose tree has been static for 15 minutes does request the partial tile anyway, so a slow or retired log's final entries are not stranded.

Note that while waiting in this state the checkpoint must still be refreshed: the condition for refreshing is "no full tile left to read", not "nothing left to read". Gating it on the latter would leave a log whose last tile is partial never fetching another checkpoint — the tree would appear frozen and the log would stall at that index.

### Only one core is busy

A process pegged at 100% of a single core while the rest of the machine idles is almost always `num_workers`, not the Go runtime.

The runtime needs no help: `GOMAXPROCS` is never set in this codebase, so it defaults to the number of visible CPUs and the scheduler will happily use all of them. What limits parsing is that **`num_workers` is per log**. The scanner starts that many matcher goroutines for each log, all consuming one shared channel, and the parsing callbacks run there. So:

- Total parsing parallelism is `num_workers` × *the number of logs currently behind*, not × the number of configured logs — a caught-up log's workers are blocked on an empty channel and consume nothing.
- With `num_workers: 1` and one backlogged log, the entire parsing workload is a single goroutine, which is one core. The second core has nothing to run.
- This applies to **tiled logs too**. They used to parse every entry inline on the single goroutine iterating the log, so `num_workers` did not reach them: one backlogged tiled log could never use more than one core. They now parse on a pool of `num_workers` goroutines, which roughly doubles a tiled log's drain rate on a 2-core machine.

This is why the default is now one worker per schedulable core (capped at 4) rather than 1. Unlike `parallel_fetch`, raising it issues no extra HTTP requests and so cannot attract rate limiting — it is purely local parallelism and safe to tune.

Two things to check on `/system` before reaching for it:

- **CPU used tile** — reads `99%` with `1.99 of 2.0 cores busy` underneath. The percentage is of the *whole* machine, so on a 2-core box a single saturated core is `50%`, not `100%`. If the core count is close to the available cores, parallelism is working and you are simply out of CPU.
- **Parallelism tile** — shows `GOMAXPROCS / host CPUs`. If a cgroup quota is below `GOMAXPROCS` the page says so explicitly; Go only became cgroup-aware for `GOMAXPROCS` in 1.25 and this project targets 1.24, so in a container with a fractional CPU limit you should set `GOMAXPROCS` yourself to match.
- **Bottleneck split** — if it reports *Broadcasting* or *Entry handling* rather than *Fetching*, more parsing workers will not help: the single `certHandler` goroutine downstream is the ceiling.

One consequence worth knowing: with more than one worker per log, entries complete out of index order, so the recorded log position is a high-water mark rather than a contiguous one. A crash can lose entries below the mark that were still in flight. This is inherent to concurrent fetching and already applied with `parallel_fetch` above 1 — recovery is a resume hint, not a durable queue.

### What `batch_size` actually controls

`batch_size` maps one-to-one onto the wire. The fetcher splits the outstanding range into chunks of `batch_size`, and each chunk becomes exactly one `GET /ct/v1/get-entries?start=X&end=Y` with `end = X + batch_size - 1` (the range is inclusive).

It cannot exceed 1000 for regular logs — RFC 6962 §4.6 caps `get-entries` server-side, so requesting more returns at most 1000 anyway.

The part that matters for throughput is that a log **may return fewer entries than requested**, and many do. Nothing is lost: the fetch worker re-requests the remainder in place, advancing by however many entries actually arrived. The shortfall is paid in round trips instead. A log that caps responses at 32 entries turns one nominal 1000-entry batch into roughly 32 sequential requests on that one worker.

This has a concrete consequence for tuning:

- The number of requests **in flight** equals `parallel_fetch`, whatever `batch_size` is. Raising `batch_size` above what the operator honours changes nothing on the wire.
- Setting it **below** what the operator honours is actively harmful — it spends several requests where one would have done, and the limit operators enforce is on requests, not entries. This is why the default is now 1000 rather than 256.
- For a log whose fill is already near 100%, `parallel_fetch` is the only remaining fetch-side lever.

The **Fetch efficiency** table on `/system` shows the observed entries-per-response, fill percentage and best single response per log, measured at the HTTP transport, so the operator's real cap is a reading rather than a guess.

The instrumented transport also raises the idle connection pool to 20 per host. Go's default is 2, so with `parallel_fetch` above 2 the surplus connections were previously torn down and re-handshaked on every batch.

---

## Historical dashboard

`/log-status`, `/ccadb` and `/errors` all show the *current* moment. The historical dashboard at **`/dashboard`** adds the time dimension: it periodically snapshots log state into a local SQLite database and charts it over selectable windows, covering the cases that would otherwise require a full Prometheus + Grafana deployment.

It is **disabled by default**. Enable it in config:

```yaml
general:
  dashboard:
    enabled: true
    db_path: "./dashboard.db"
    sample_interval: 60
    retention_days: 7
```

| Option | Default | Description |
|---|---|---|
| `enabled` | `false` | Turns the endpoint and background sampler on |
| `db_path` | `./dashboard.db` | SQLite file used to persist samples |
| `sample_interval` | `60` | Seconds between snapshots |
| `retention_days` | `7` | How long samples are kept before hourly pruning |

**Time ranges:** 1 hour, 12 hours, 24 hours, 3 days, 7 days. Switching range re-queries the server without reloading the page. Each range is downsampled to roughly 120 points, so a 7-day chart is as responsive as a 1-hour one.

**Charts and figures:**

| Panel | Description |
|---|---|
| Ingestion rate | Certificates + precertificates per second, derived from the cumulative counters |
| Total backlog | Entries behind, summed across all logs |
| Backlog by log | Backlog history for the five logs currently furthest behind |
| Log health | Logs caught up vs. logs behind, over time |
| Connected clients | WebSocket subscribers stacked by stream type (full / lite / domains-only) |
| Fastest logs | Current entries per second, ranked |
| Certificates processed | Cumulative growth curve over the window |
| Certificates vs precertificates | Entries per second split by type |
| Published vs ingested | What CT publishes across all logs, against what this server consumes |
| Share of ingestion by operator | Percentage of the current entry stream, per operator |
| Share of ingestion by log | Percentage of the current entry stream, per log |
| Logs furthest behind | Table of current state with behind count, rate and estimated catch-up |

Both share charts keep the top eight slices and fold the remainder into **Other**, so the percentages always total 100% rather than silently dropping the tail.

**Published vs ingested** is the clearest read on whether this server is keeping up globally. The published figure comes from summing every log's tree size and differencing it over time. A bucket is only compared against its predecessor when the same number of logs reported a tree size in both, because the total also jumps whenever a log is polled for the first time — without that guard, startup would register as millions of entries per second.

Headline tiles show current/peak/average rate, certificates seen in the window, total backlog, live-vs-total log counts, connected clients, lifetime processed count, CT-wide publish rate, precertificate share, the busiest operator, combined size of all known logs with the percentage consumed, and the regular-vs-tiled log split.

**Notes:**

- The database is opened once at startup. If it cannot be opened the dashboard is disabled and the server continues streaming normally — certificate delivery never depends on it.
- Data persists across restarts. Rate is derived from counter deltas and correctly ignores the reset that a restart causes, so restarts leave a gap rather than a false spike.
- WAL mode is used, so `dashboard.db-wal` and `dashboard.db-shm` appear alongside the database file. Ensure the process has write permission on the directory, not just the file.
- Sizing: roughly 100 logs at a 60-second interval over 7 days is about 50–80 MB. Raise `sample_interval` or lower `retention_days` to shrink it.
- SQLite is accessed through a pure-Go driver, so `CGO_ENABLED=0` static builds and the Alpine Docker image continue to work unchanged.

---

## Combined overview page

**`/overview`** is every dashboard on one scrolling page: system stats, historical charts, the log table and the error log, behind a sticky section nav. It is built for a phone as much as a desktop — sections stack to one column, the stat grid reflows, and the only thing that scrolls sideways is the log table itself, inside its own card.

Each section is rendered by the same template as its standalone page, so the two can never disagree. The individual pages remain available and are linked from each section heading.

It refreshes every 30 seconds, preserving your scroll position and column sort — a plain meta refresh would throw both away on a page this long.

---

## System stats and bottlenecks

**`/system`** answers a question the other pages cannot: when the server is not keeping up, is it limited by *downloading* certificates or by *processing* them?

### How the bottleneck is identified

Entries flow through a fixed pipeline:

```
per-log fetchers → entry channel → certHandler → broadcast channel → broadcaster → clients
```

`certHandler` sits between the two buffers, so timing how long it waits at each end pins down the constraint without attaching a profiler:

| Where the time goes | Meaning | What to change |
|---|---|---|
| **Waiting for certificates** | The handler is starved — downloading is the limit | `scanner.batch_size`, `parallel_fetch`; check `/errors` for throttling |
| **Blocked sending downstream** | JSON encoding and client fan-out cannot keep up — **processing** is the limit | Fewer/faster clients, prefer the lite stream, more CPU |
| **Own work** | The handler is CPU-bound itself | A hard ceiling: this is one goroutine fanning out every certificate |

The page shows this split as a bar, with a plain-language verdict. It reads the delta over the sampled window rather than cumulative totals, so it reflects current conditions rather than being dominated by startup. Sampling costs about 100 ns per certificate — negligible beside the parsing and encoding on either side.

### Queues

Both pipeline buffers are shown with their fill level. A queue sitting near capacity is where work is backing up:

- **Entry channel** (`buffer_sizes.certchan`) full → the handler cannot keep up with downloads
- **Broadcast channel** (`buffer_sizes.broadcastmanager`) full → encoding and fan-out cannot keep up

Raising a buffer that is persistently full defers the problem rather than fixing it; it only helps absorb bursts.

### Other figures

Throughput (with sparkline), process CPU as a percentage of one core plus the share spent in GC, goroutine count and window peak, heap in use and GC cycles, certificates and precertificates processed, connected clients by stream type, certificates skipped for slow clients, and total 429/503 responses from log operators. A breakdown of the error ring by category links through to `/errors`.

CPU figures come from `runtime/metrics` and are omitted rather than guessed at on platforms that do not report them.

### Reading the CPU figures

**CPU used** is shown as a percentage of the cores this process may actually use, alongside the raw percentage of a single core. The distinction matters: a container limited to one core still reports every host core through `runtime.NumCPU`, so "100%" can mean either "one core busy on an idle 8-core box" or "completely saturated".

The **Parallelism** tile shows `GOMAXPROCS / host CPUs`, plus any cgroup quota detected from `cpu.max` (v2) or `cpu.cfs_quota_us` (v1). If a quota is set below `GOMAXPROCS`, the page says so prominently: Go only became cgroup-aware for `GOMAXPROCS` in 1.25, so on older runtimes it schedules for cores it cannot actually use, adding contention on top of the cap. Setting `GOMAXPROCS` to match the quota is the fix.

**CPU split** separates application work from garbage collection, and **Allocation** shows the heap allocation rate with GC pause quantiles. High GC share with a high allocation rate means the win is in allocating less, not in more cores.

### Profiling

Set `general.pprof: true` to expose Go's standard profiling endpoints on the web UI listener (so they inherit its IP whitelist):

```bash
go tool pprof http://host:port/debug/pprof/profile?seconds=30
go tool pprof http://host:port/debug/pprof/heap
```

That gives the per-function breakdown the dashboards cannot — the right next step once `/system` says the process is CPU-bound. It is off by default: the profiles reveal internals, and capturing one briefly costs CPU.

---

## Prometheus metrics

Enable the metrics endpoint in config (`prometheus.enabled: true`). By default it is exposed at `/metrics` and restricted by IP whitelist.

| Metric | Type | Description |
|---|---|---|
| `certstreamservergo_clients_total{type="full\|lite\|domain"}` | Gauge | Currently connected WebSocket clients by stream type |
| `certstreamservergo_certificates_total{type="regular\|precert"}` | Gauge | Cumulative certificates processed since startup |
| `certstreamservergo_certs_by_log_total{url, operator}` | Gauge | Certificates processed per CT log |
| `certstreamservergo_skipped_certs{client}` | Counter | Certificates dropped for a slow client (buffer full) |

The metrics endpoint can share the same port as the WebSocket server, or run on a separate port and interface for isolation.

---

## Recovery and resumption

When `recovery.enabled` is true the server persists the last-processed certificate index for every log to `ct_index_file` (default `./ct_index.json`) every 30 seconds and on graceful shutdown. On restart, each log worker resumes from its saved index rather than replaying from the beginning.

```yaml
recovery:
  enabled: true
  start_at_head: true      # recommended for new deployments
  ct_index_file: "./ct_index.json"
```

**`start_at_head`** — on first run (or for any log with no saved index), start from the current live tree size rather than index 0. This avoids downloading years of historical certificates. On subsequent restarts, the saved index is used normally for catch-up. Requires `enabled: true` (auto-enabled if not set).

### Creating an index file manually

To pre-seed the index file at current live positions without starting the streaming server:

```bash
./certstream-server-go --create-index-file --config config.yaml
```

This fetches the current STH from every log, writes `ct_index.json`, and exits. Useful before enabling a new deployment that should only stream future certificates.

### Watching only chosen logs from chosen positions

To watch a few logs instead of Google's whole list, set `disable_default_logs: true` and list the logs under `additional_logs`. To start each at a chosen entry, give its index in `ct_index_file`, keyed by the log URL without `https://` or the trailing slash:

```json
{
 "ct.googleapis.com/logs/us1/argon2027h1": 1003900000,
 "ct.googleapis.com/logs/eu1/xenon2027h1": 844900000
}
```

A listed log with no entry starts at its current size if `start_at_head` is true, and at index 0 (its whole history) if not. [`config.custom-logs.example.yaml`](config.custom-logs.example.yaml) is a complete example. `--create-index-file` writes the file with each configured log's current size, which you can then edit to start further back. The server overwrites the file with its progress every 30 seconds, so stop it before editing.

`additional_logs` takes both kinds of log, with values copied from the log's entry in Google's log list:

```yaml
additional_logs:
  - operator: "Google"                                   # RFC 6962 log: its "url"
    description: "Google 'Argon2027h1' log"
    url: https://ct.googleapis.com/logs/us1/argon2027h1/
  - operator: "Example Operator"                         # static CT (tiled) log:
    description: "Example 'Log2027h1' static CT log"     # its "monitoring_url" and "key"
    monitoring_url: https://mon.log2027h1.example.com/
    key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
```

A tiled log is read from its monitoring URL; its submission URL may be given as `url` but is not used. The key, base64 exactly as in the log list, verifies the log's signed checkpoints; an entry with a missing or malformed key is skipped with a message. In `ct_index_file`, a tiled log is keyed by its monitoring URL without `https://` or the trailing slash, and `--create-index-file` records it from its current checkpoint.

---

## Tiled log support

The server monitors both log types transparently:

| Type | Spec | Transport |
|---|---|---|
| **Regular** | RFC 6962 | `GET /ct/v1/get-entries` batch scanner |
| **Tiled** | Static CT API (sunlight) | Tile-based iterator with signature verification |

Tiled logs are discovered automatically from the Google log list alongside regular logs, and can also be listed in `additional_logs` by monitoring URL and key (see [Watching only chosen logs from chosen positions](#watching-only-chosen-logs-from-chosen-positions)). Reading them needs a User-Agent with an email address or a `+https://` URL; the default has one, and the server warns at startup if a `certstream-ua` file does not. Their workers use verified checkpoint fetches (public key from the log list) and process entries in batches of up to 500 per 30-second polling cycle to avoid unbounded catch-up spikes. Chain data is not available for tiled log entries; `chain` is returned as an empty array for those certificates.

---

## Certificate enrichment

Beyond raw CT log data, the server enriches every certificate with:

### CA Owner (CCADB)

At startup and every 6 hours, the server downloads the [CCADB public CA list](https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4) and builds an Authority Key Identifier → CA Owner mapping. The `leaf_cert.ca_owner` field reflects the publishing CA organisation for every certificate.

### Registered domains (`all_reg_domains`)

Each SAN is resolved to its eTLD+1 registered domain using the [Public Suffix List](https://publicsuffix.org/). Duplicates are removed. IP addresses are passed through as-is. This field makes it straightforward to bucket certificates by the root domain being protected without parsing each SAN yourself.

### Validation type

Determined from certificate policy OIDs and subject fields:

| Value | Meaning |
|---|---|
| `DV` | Domain Validated (no Organisation in subject, or OID `2.23.140.1.2.1`) |
| `OV` | Organisation Validated (OID `2.23.140.1.2.2`, default) |
| `EV` | Extended Validation (OID `2.23.140.1.1` or jurisdiction field present) |
| `IV` | Individual Validated (OID `2.23.140.1.2.3`) |

### Certificate type

| Value | Condition |
|---|---|
| `Single` | 1–2 SANs, no wildcards |
| `Multi` | 3+ SANs, no wildcards |
| `Wildcard` | At least one wildcard SAN |

`cert_type_ext` provides exact counts: `san_count`, `single_san_count`, `wildcard_san_count`.

### Key type

Returns the algorithm and key size as a compact string: `RSA2048`, `RSA4096`, `ECDSA256`, `ECDSA384`, `Ed25519`, etc.

---

## Buffer tuning

The server pipelines certificate data through several in-memory channels. Each buffer trades memory for throughput headroom. Values that are too large waste RAM (and contribute to OOM kills during catch-up bursts); values that are too small cause entries to be dropped when processing temporarily lags.

| Config key | Default | What it controls |
|---|---|---|
| `buffer_sizes.ctlog` | `50` | Internal scanner queue per regular-log worker. Multiplied by the number of regular logs — keep this small. |
| `buffer_sizes.certchan` | `1000` | Pipeline from all workers to the broadcaster. Shared across all logs. |
| `buffer_sizes.broadcastmanager` | `3000` | Channel from the broadcaster pipeline to the JSON encoder/dispatcher. |
| `buffer_sizes.websocket` | `150` | Per-client send queue. Entries are dropped (and counted in `skipped_certs`) when a client can't drain this fast enough. |

**Recommended values for a typical deployment** (50+ logs, moderate client count):

```yaml
buffer_sizes:
  ctlog: 50
  certchan: 1000
  broadcastmanager: 3000
  websocket: 150
```

Reduce `websocket` further if you have many slow clients. Increase `certchan` / `broadcastmanager` if you see high `skipped_certs` metrics on the server itself (as opposed to on individual clients).

---

## Scanner tuning

These settings control how aggressively the server fetches entries from CT logs. They are the primary levers for reducing catch-up time after the server has been offline or when a new log is added.

| Config key | Default | What it controls |
|---|---|---|
| `scanner.batch_size` | `1000` | Entries requested per HTTP `get-entries` request for regular (RFC 6962) logs; this is the spec maximum. Logs may return fewer, in which case the remainder is re-requested — see [What `batch_size` actually controls](#what-batch_size-actually-controls). |
| `scanner.parallel_fetch` | `1` | Concurrent `get-entries` requests per regular log. Increasing to `2` roughly doubles catch-up throughput; values above `3` risk 429 rate-limiting from log operators. |
| `scanner.num_workers` | cores, capped at 4 | Certificate parsing goroutines **per log**. This is the only parallelism that applies to parsing, and it costs the operator nothing — it issues no extra requests, so unlike `parallel_fetch` it cannot attract rate limiting. See [Only one core is busy](#only-one-core-is-busy). |
| `log_controls.allowed_ips` | `[]` | Addresses (IPs or CIDRs) allowed to use the log-status controls — catch up, pause, stop, resume. **Empty disables them.** Behind a proxy, set `real_ip` on the UI listener. See [Controlling ingestion](#controlling-ingestion). |
| `log_controls.state_file` | `./log_controls.json` | Where stopped logs are recorded so they stay stopped across restarts. |
| `scanner.fast_parser` | `true` | Parse certificates with Go's standard library first, falling back to certificate-transparency-go for any certificate it refuses. Roughly 1.3–1.7× faster parsing with identical output. `/system` shows the share parsed fast, the fallbacks, and a live check that re-parses one certificate in 1,000 with ct-go and counts any difference — which should stay at 0. Set `false` to parse everything with ct-go. |
| `scanner.http_compression` | `true` | Ask CT logs for gzip-compressed responses. Setting `false` saves the CPU spent decompressing — about 17% in one production profile, nearly all of it regular-log `get-entries` responses — at the cost of **several times the bandwidth** on those logs: every entry repeats its certificate chain, so responses compress very well (9.6× on a synthetic 1,000-entry response; real logs will vary). Worth it only when CPU is the constraint and bandwidth is not. With it off the client sends `Accept-Encoding: identity`, and still decodes gzip from any server that sends it regardless. |
| `scanner.tiled_batch_size` | — | **Obsolete, ignored.** Cutting a tiled log's tile iterator short after this many entries made it re-download each 50-tile window about 20 times — on a backlogged tiled log, far more CPU than parsing. Still accepted so existing configs load. |

**For faster catch-up** (if the server has been offline or is significantly behind):

```yaml
scanner:
  batch_size: 1000
  parallel_fetch: 2
  num_workers: 2
```

**Conservative defaults** (prioritise stability and memory over catch-up speed):

```yaml
scanner:
  batch_size: 256
  parallel_fetch: 1
  num_workers: 2
```

Note: when running with many logs simultaneously, `parallel_fetch: 2` means up to ~100 concurrent outbound HTTP connections (50 logs × 2). Ensure the host OS and any upstream firewall allow this.

---

## Custom user agent

To use a custom HTTP User-Agent when connecting to CT logs, create a file named `certstream-ua` in the same directory as the binary containing the desired UA string (one line, no trailing newline required). The server reads this at startup. If the file is absent or empty, the default UA is used:

```
Certstream Server v1.x.x (github.com/pki-tools/certstream-server-go)
```

---

## CLI reference

```
certstream-server-go [flags]

Flags:
  --config string            Path to the config file (default "config.yml")
  --version                  Print version and exit
  --create-index-file        Write ct_index.json from current log STHs and exit
```

The release also ships `certstream-proxy`, the optional egress proxy:

```
certstream-proxy [flags]

Flags:
  --config string            Path to the proxy config file (default "config.yaml")
  --version                  Print version and exit
```

And `certstream-clickhouse`, a loader that reads the stream and inserts each certificate into the `ctlogs.certs` table defined in [`ct_db_schema.sql`](ct_db_schema.sql), and `certstream-backfill`, which imports older data into the same table (see [certstream-backfill](#certstream-backfill)):

```
certstream-clickhouse [flags]

Flags:
  -ws string        certstream websocket URL; the lite stream is enough (default "ws://127.0.0.1:8080/")
  -ch string        ClickHouse HTTP(S) URL (default "http://127.0.0.1:8123")
  -user string      ClickHouse user (default "default")
  -password string  ClickHouse password (visible to local users in the process list; see -password-file)
  -password-file string
                    read the ClickHouse password from this file instead of -password
  -table string     table to insert into (default "ctlogs.certs")
  -batch int        rows per insert (default 5000)
  -flush duration   insert a partial batch after this long (default 5s)
  -retry-for duration
                    keep retrying a failed insert for this long before dropping the batch (default 2m0s)
  -ignore field=value
                    ignore certificates where field=value; repeat for more rules, none for no rules
                    (fields: issuer_cn, ca_owner, subject_cn, subject_o, ct_log_url, reg_domain)
                    (default issuer_cn=Merge Delay Intermediate 1)
  -dedup int        remember this many recent serial numbers and drop repeated certificates; 0 to disable (default 2000000)
  -listen string    address for the status page and /metrics; empty to disable (default "127.0.0.1:9180")
  -version          print the version and exit
```

It sends batches over ClickHouse's HTTP interface in the RowBinaryWithNamesAndTypes format, so it needs no ClickHouse client library. Each insert declares the column types it sends, and ClickHouse refuses it unless they match the table exactly, so a table from an older version of the schema is reported at startup with the column that differs (`CREATE TABLE IF NOT EXISTS` does not change a table that already exists).

Certificates matching an `-ignore` rule are dropped before anything else and never reach the database. By default the only rule is `issuer_cn=Merge Delay Intermediate 1`, the issuer of the test certificates Google uses to measure CT logs' merge delay. The first `-ignore` flag replaces the default, so include it again if you want to keep it as well as your own rules; `-ignore none` turns ignoring off:

```
certstream-clickhouse -ignore "issuer_cn=Merge Delay Intermediate 1" -ignore "ca_owner=Example CA" -ignore reg_domain=example.com ...
```

A rule matches when the field equals the value exactly; `reg_domain` matches if any of the certificate's registrable domains does, ignoring case. The rules are logged at startup, and the number of certificates each one has ignored is on the status page (hover over the Ignored total), in `/stats.json` and in the `certstream_clickhouse_ignored_total{rule="..."}` metric.

Each certificate usually reaches the stream several times: as a precertificate and often as a final certificate, each logged in two or more CT logs, mostly within minutes. The table keeps one row per serial number anyway, but every copy sent is stored until ClickHouse merges it away. The loader remembers the last `-dedup` serial numbers (about 38 bytes each, so about 75 MB at the default) and drops repeats before inserting; copies arriving later still collapse in ClickHouse. A failed insert's serial numbers are forgotten, so a later copy is inserted instead.

The schema's materialized views fill the lookup and stats tables with the privileges of the user who created them (`SQL SECURITY DEFINER`), so the loader's user needs only:

```sql
GRANT INSERT ON ctlogs.certs TO loader;
```

It checks the connection, credentials and table at startup by inserting no rows, and exits if that fails. Once running it recovers from errors itself:

- **Websocket:** it reconnects if the connection drops, waiting 1 second and doubling up to 30 seconds between attempts. It also reconnects if the connection goes silent for 2 minutes, with neither a message nor one of the pings certstream servers send every 30 seconds, which catches a hung server or a dead network path.
- **ClickHouse:** a failed insert is retried with a delay growing from 1 to 15 seconds, for up to `-retry-for` (2 minutes by default), so a ClickHouse restart loses nothing. Rows queue up meanwhile; if the queue fills, the loader stops reading and the server drops messages for it. A batch still failing after `-retry-for` is dropped and counted as failed.
- **Stopping:** on Ctrl-C or SIGTERM it inserts what it has buffered, making one attempt rather than retrying, so it exits within seconds even if ClickHouse is down.

Every minute it logs a status line:

```
received 14811 (247/s), inserted 14021 (239/s), ignored 10, duplicates 332, pending 448, skipped 0, failed 0, queue 0/20000, lag 0.3s
```

- **received**: certificates read from the websocket. **inserted**: rows ClickHouse has accepted. The totals are since start; the rates are over the last minute.
- **ignored**: certificates matching an `-ignore` rule, dropped on purpose.
- **duplicates**: repeats of a recently seen serial number, dropped by the `-dedup` filter.
- **pending**: received but not yet inserted, because they are waiting in the queue, in the batch being built (sent at `-batch` rows or every `-flush`), or in an insert still running. A gap between received and inserted, beyond ignored, duplicates, skipped and failed, is these rows.
- **skipped**: entries the table would reject (see below), dropped on purpose. **failed**: rows lost because an insert still failed after three retries.
- **queue**: rows waiting for the inserter, out of 4 × `-batch`. A queue that stays full means ClickHouse is not keeping up. The loader then stops reading, and the server drops messages for it once its own client buffer is full; those drops are not visible to the loader.
- **lag**: time from the server seeing the newest certificate in the last batch to that batch being inserted.

The same figures are on a status page at `http://127.0.0.1:9180/`, which refreshes every two seconds and charts the received and inserted rates for the last 30 minutes. It also shows the websocket connection state, how long the last insert took, and the last error. `/stats.json` returns the page's data, and `/metrics` serves Prometheus metrics (`certstream_clickhouse_certificates_total{state=...}`, `_certificates_pending`, `_queue_length`, `_insert_duration_seconds`, `_insert_errors_total`, `_lag_seconds`, `_websocket_connected` and others, plus process metrics). The page has no authentication, so it listens on localhost by default; use `-listen 0.0.0.0:9180` to reach it from elsewhere, or `-listen ""` to turn it off.

#### Running as a service (systemd)

[`cmd/certstream-clickhouse/certstream-clickhouse.service`](cmd/certstream-clickhouse/certstream-clickhouse.service) runs the loader in the background under systemd, as on Debian 13. It restarts the loader 10 seconds after any exit other than `systemctl stop`, with no limit on how often, so it also keeps trying while ClickHouse is unreachable at boot. The password is passed as a systemd credential, so it appears neither in the unit, the process list nor the environment. The loader runs as an unprivileged throwaway user with a read-only view of the system.

```
install -m 0755 certstream-clickhouse /usr/local/bin/
install -d -m 0700 /etc/certstream-clickhouse
printf '%s\n' 'the-clickhouse-password' > /etc/certstream-clickhouse/clickhouse-password
chmod 0600 /etc/certstream-clickhouse/clickhouse-password
cp certstream-clickhouse.service /etc/systemd/system/
# edit ExecStart in /etc/systemd/system/certstream-clickhouse.service for your setup
systemctl daemon-reload
systemctl enable --now certstream-clickhouse
```

Its output goes to the journal (`journalctl -u certstream-clickhouse -f`); the loader leaves out its own timestamps there, since the journal records them. Errors are logged as they happen: each failed insert attempt, each dropped batch, and each websocket disconnect and reconnect. The minute status line shows whether it is keeping up. `systemctl status certstream-clickhouse` shows whether it is running and its last log lines.

Notes on the mapping:

- `san_identities` is `all_domains`: the DNS names in the SAN extension plus the subject CN if it is not among them. IP-address and email SANs are not included.
- `subject_extra` holds `L`, `OU`, `street`, `postalCode` and `serialNumber` when present. Email addresses and unrecognised attributes are not in the stream.
- `key_type`/`key_size` split certstream's key type, so `RSA2048` becomes `RSA` and 2048. Keys certstream reports as `Unknown`, including Ed25519, get size 0.
- `serial_number` is stored as raw bytes; show it with `lower(hex(serial_number))` and search with `serial_number = unhex('...')`. `issuer_ki` is raw bytes too.
- Entries with dates a ClickHouse `DateTime` cannot hold (before 1970 or after February 2106) are skipped, as are negative serial numbers, which are invalid and which certstream cannot represent in hex.
- The password given with `-password` is visible to other local users in the process list.

### certstream-backfill

`certstream-backfill` imports certificate data exported from BigQuery as Parquet, from Google Cloud Storage or local disk, into the same `ctlogs.certs` table. It is meant for a backfill that is incomplete (no fingerprints, key IDs or key types) and will later be deleted and replaced. The materialized views fill the lookup and stats tables from it as they do for the loader.

Export the BigQuery table to Parquet first, for example:

```sql
EXPORT DATA OPTIONS (
  uri = 'gs://my-bucket/certs-export/part-*.parquet',
  format = 'PARQUET',
  compression = 'SNAPPY',
  overwrite = true
) AS
SELECT * FROM `my-project.my_dataset.certs`;
```

Check how a file will be read before importing:

```
certstream-backfill -dry-run 5 gs://my-bucket/certs-export/part-000000000000.parquet
```

This lists every column with its Parquet type and how it is used, then prints the first five rows as they would be inserted. Nothing is sent to ClickHouse. Then import everything:

```
certstream-backfill -ch http://127.0.0.1:8123 -user backfill -password-file /etc/certstream-clickhouse/backfill-password \
    -parallel 4 -done-file backfill.done gs://my-bucket/certs-export/
```

```
certstream-backfill [flags] SOURCE...

SOURCE is a gs://bucket/prefix/ (every .parquet object under it), a gs:// pattern
such as gs://bucket/dir/part-*.parquet, a single object, or a local file,
directory or pattern.

Flags:
  -backfill-url string   the ct_log_url value that marks backfill rows, for -skip-existing (default "crt.sh")
  -batch int             rows per insert (default 100000)
  -ch string             ClickHouse HTTP(S) URL (default "http://127.0.0.1:8123")
  -done-file string      record finished files here, and skip files already recorded in it
  -dry-run int           print this many converted rows from the first file, with its column mapping, and exit
  -parallel int          files to import at the same time (default 2)
  -password string       ClickHouse password (visible to local users in the process list; see -password-file)
  -password-file string  read the ClickHouse password from this file instead of -password
  -retry-for duration    keep retrying a failed insert for this long before giving up on the file (default 5m0s)
  -skip-existing         skip certificates the table already holds from a source other than -backfill-url (default true)
  -table string          table to insert into (default "ctlogs.certs")
  -tmp-dir string        directory for files downloaded from Google Cloud Storage (default "/tmp")
  -user string           ClickHouse user (default "default")
  -version               print the version and exit
```

**Google credentials.** Objects are read with Google's Application Default Credentials: a service account key file named by `GOOGLE_APPLICATION_CREDENTIALS`, the account from `gcloud auth application-default login`, or the VM's own service account on Google Cloud. Only read access to the bucket is needed (for example the Storage Object Viewer role). Each file is downloaded to `-tmp-dir`, imported and deleted, so allow room for `-parallel` files there.

**ClickHouse user.** The backfill needs `SELECT` as well as `INSERT`, for the check below:

```sql
GRANT SELECT, INSERT ON ctlogs.certs TO backfill;
```

**Certificates already loaded are skipped.** ClickHouse keeps whichever copy of a certificate was inserted last. If a backfill row were inserted after the loader had stored the same certificate, the incomplete row would replace the complete one, and deleting the backfill later would lose the certificate. So before each insert the tool looks up the rows' keys and drops those the table already holds with a `ct_log_url` other than `-backfill-url` (`crt.sh`). Only rows issued on or after the earliest such certificate are looked up, so this costs little when the backfill is mostly older data. Certificates the loader stores after the backfill replace the backfill rows by themselves.

**Interrupting and resuming.** With `-done-file`, each file is recorded once all its rows are inserted, and later runs skip recorded files. A file that fails (after `-retry-for` of retries) or is interrupted with Ctrl-C is not recorded, and the next run imports it again; rows inserted twice collapse to one. The tool exits with status 1 if any file failed or it was interrupted. It logs each file as it finishes, and progress every 30 seconds.

**Speed.** The import is CPU-bound. On a 4-core test machine with ClickHouse on the same host, `-parallel 4` imported 10 million rows in 90 seconds (about 115,000 a second sustained) into `ctlogs.certs` with its views, with all four cores busy. Each million rows took about 36 CPU-seconds: 14 in certstream-backfill and 22 in ClickHouse. The Parquet files were about 100 bytes per row, so keeping up needs roughly 12 MB/s from Cloud Storage.

Notes on the conversion:

- **Columns** are matched by name, ignoring case, including `issuser_ki` as spelled in the BigQuery table. `not_before`, `not_after` and `serial_number` are required; any other column may be missing, and unknown columns (and `single_sans`, which ClickHouse computes) are ignored. Array columns are read whether they are written as Parquet lists or as plain repeated fields.
- **Dates:** `DATETIME` is taken as UTC, whether the file holds it as a timestamp (milli-, micro- or nanoseconds, or the old INT96 form) or as text such as `2026-03-03T00:00:00`.
- **Serial numbers** are hex, with any colons, spaces or `0x` ignored. They are stored like the loader stores them: as bytes, without the leading `00` crt.sh shows when the top bit is set. A backfill row and a loader row for the same certificate therefore share a key.
- **Zeros mean unknown.** `fingerprint_sha256` 0 is stored as 32 zero bytes, `issuer_ki` 0 as empty, `key_type` and `sig_alg` 0 as empty strings, `key_size` 0 as 0. A non-zero `key_type` or `sig_alg` code is stored as its number.
- **`ct_log_url` and `ct_log_index`** are kept as they are (`crt.sh` and the crt.sh ID), so a certificate can be looked up on crt.sh.
- **`subject_extra`** is parsed as a JSON object holding the whole subject. Keys may be OIDs written with dashes as in the export (`2-5-4-3`), with dots, or names (`CN`, `commonName`). CN, C, ST and O (2.5.4.3, .6, .8 and .10) are left out, since they have their own columns; they fill a column the export left empty. The other attributes recognised are stored under the names the loader uses where it has one (`L`, `OU`, `street`, `postalCode`, `serialNumber`), else their usual short name: the rest of X.520 (`SN`, `GN`, `initials`, `generationQualifier`, `title`, `description`, `businessCategory`, `postalAddress`, `postOfficeBox`, `telephoneNumber`, `name`, `x500UniqueIdentifier`, `dnQualifier`, `houseIdentifier`, `pseudonym`, `organizationIdentifier`), `emailAddress`, `unstructuredName`, `unstructuredAddress`, `DC`, `UID`, and the EV attributes `jurisdictionLocalityName`, `jurisdictionStateOrProvinceName` and `jurisdictionCountryName` (1.3.6.1.4.1.311.60.2.1.1–3). A key not recognised is stored as it is. Several values are joined with `,`, and the same value under two keys (`2-5-4-7` and `L`) is stored once. A value that is not a JSON object is kept whole under `raw`, and their number is reported at the end. The table is `subjectAttrs` in `cmd/certstream-backfill/subject.go`.
- **`validation_type`** `dv`, `ov`, `ev` or `iv`, in any case, is stored as such; anything else as `unknown`. `is_ca` is true for any non-zero value.
- **Rows that cannot be stored are skipped and counted:** a missing or unreadable date or serial number, or a date outside 1970–2106. The first five in each file are logged with the reason.

To remove the backfill later, see section 7e of `ct_db_schema.sql`. Importing more complete data for the same certificates afterwards replaces the backfill rows by itself, because it is inserted later.

---

### certstream-tiled-backfill

`certstream-tiled-backfill` loads certificates from static CT (tiled) logs straight into the same ClickHouse table, for a chosen period or range of entries. Use it instead of running a second certstream server with `ct_index.json` positions and `certstream-clickhouse` reading its websocket. That arrangement drops certificates whenever the loader falls behind: the server discards whatever a slow websocket client cannot take (see [Buffer tuning](#buffer-tuning)), and a backfill is always behind.

How it works:

- It reads each log's data tiles itself, with the same static-CT client the server uses, and checks them against the log's signed checkpoint.
- It parses entries with the server's own parser, so the rows match the stream's exactly. `ct_log_url` is the log's monitoring URL.
- It inserts in large batches (100,000 rows by default) through the same row format and duplicate filter as `certstream-clickhouse`.
- When ClickHouse is slower than reading, reading waits, so nothing is dropped.
- Progress is saved to a state file after every successful insert. Running the same command again resumes where it stopped, after Ctrl-C, a crash or a failed insert.

```
certstream-tiled-backfill -list                       # tiled logs in Google's log list
certstream-tiled-backfill -log sycamore2026h1 -from 2026-03-01 -to 2026-03-08 -dry-run
certstream-tiled-backfill -log sycamore2026h1 -from 2026-03-01 -to 2026-03-08 -ch http://127.0.0.1:8123 -user loader -password-file /etc/certstream-clickhouse/clickhouse-password
certstream-tiled-backfill -all-logs -from 2026-03-01 -to 2026-03-02            # every active tiled log
certstream-tiled-backfill -log https://mon.example/log/ -key MFkw… -start 0 -end 5000000   # an unlisted log, by index
```

**Choosing what to load:**

- **Logs:** `-log` takes a log's monitoring URL, or a unique part of its name or URL as `-list` shows it; repeat it for several logs. `-all-logs` takes every tiled log in Google's log list that is not retired or rejected. Keys come from the log list; a log that is not listed needs `-key`, its public key in base64 DER.
- **Period:** `-from` and `-to` select entries by the time the log recorded them (their SCT timestamp, close to issuance; UTC unless a zone is given).
  - The tool binary-searches the log's tiles for the matching index range, reading about 20 tiles per boundary.
  - It reads `-slack` (1 hour) beyond each end, and then keeps only entries whose own timestamp is in the period. This allows for entries logged slightly out of order.
  - Certificates expiring in different periods are in different log shards, so a period of issuance usually needs several shards, or `-all-logs`.
- **Index range:** `-start` and `-end` select an exact range of entries instead of a period.
- **Dry run:** `-dry-run` reports each log's range and entry count without loading anything.

**Speed and politeness:**

- **Concurrency:** each log is read with `-fetch-concurrency` (8) tile requests at once, and `-parallel-logs` (4) logs at once. Entries are parsed on every CPU (`-parsers`).
- **Retries:** the client retries 429s and 5xx responses, honouring `Retry-After`, and logs each retry.
- **Contact details:** set `-ua` to include your email address or URL, as log operators ask of bulk readers.
- **Measured speed:** in tests with tiles on local disk and ClickHouse on the same host, it loaded about 80,000 entries (60,000 rows after duplicates) a second. From a log over the internet, the network and the log's rate limits usually set the pace.

**Re-reading and archives:**

- **Tile cache:** `-cache DIR` keeps every verified tile, so a second run over the same entries reads nothing from the log. The directory only grows.
- **Local copies:** `-source` reads tiles from somewhere other than the log's URL, with a single `-log`:
  - a local mirror (`file:///path`, or `gzip+file:///path` for gzip-compressed data tiles);
  - or [ct-archive](https://github.com/geomys/ct-archive) zip files (`archive+file:///path`).
  
  For a large historical load, downloading an archive once and loading from it avoids the logs' rate limits entirely.

**Other settings:**

- `-dedup` (4 million serial numbers) drops the second copy of a certificate, such as the final certificate after its precertificate, or the same certificate in another log. ClickHouse would merge these anyway.
- `-ignore` takes the same rules as `certstream-clickhouse`; Google's merge-delay test certificates are ignored by default.
- `-no-ccadb` skips the CCADB download (`ca_owner` is then `unknown`).
- `-state` names the progress file (`tiled-backfill-state.json`). Progress is kept per log and per range, so a different period starts fresh.

### certstream-web

`certstream-web` is a small web UI for the certificates in ClickHouse: a standalone binary with its own YAML config ([`cmd/certstream-web/certstream-web.example.yaml`](cmd/certstream-web/certstream-web.example.yaml)) holding the ClickHouse address and credentials, the outgoing mail server and some limits. The pages are plain HTML and CSS with a little vanilla JavaScript, all built into the binary; nothing is loaded from other sites.

- **Search** by domain (the default; a registrable domain), FQDN, organisation or CA, with *Include all subdomains* (domains) and *Include expired*. A search runs only when the Search button is pressed, not on Enter or when an option changes. FQDN searches include wildcard certificates that cover the name. Organisation searches match any name containing the text; put it in quotes to match one name exactly. Searches use the lookup tables, so a name or domain is found in milliseconds however large `certs` is.
- **Results** load 200 rows at a time as you scroll. Each row shows the certificate's main name (its common name, or first name) with a count of the others, which are listed in a tooltip and in its details; issue and expiry dates (times in a tooltip), with days until expiry, negative and red once expired. The serial and other fields can be added from *Columns*. On a phone the results show as cards. Sorting, the filter box, the summary chart and the pivot table all run in ClickHouse over the whole result, not just the loaded rows. The filter takes words (all must appear in the names, organisation, issuer, serial or fingerprint) and `field:value` terms such as `ca_owner:DigiCert` or `-validation_type:dv`; clicking a bar or a pivot cell adds one. Click a row for every field, with links to search its names, domains, organisation and issuer, and to crt.sh.
- **Certificate details.** Click a certificate in any results table (search, SQL or Ask; for SQL and Ask the result needs the columns `not_before` and `serial`, the hex serial) to open it in a side panel, or on its own page at `/cert?nb=…&serial=…` to share.
  - The database's row shows at once, with links to search its names, domains, organisation and CA.
  - Meanwhile the server downloads the full certificate. Rows backfilled from crt.sh come from crt.sh by their ID (`ct_log_index`); others come from the CT log at `ct_log_url`, through RFC 6962 `get-entries` or, for static-CT logs, their data tiles.
  - The certificate is then parsed and shown in full: issuer and subject, validity, public key, fingerprints, signature, and every extension decoded, including SANs, policies, AIA, CRL points and embedded SCTs. Unknown extensions are shown as hex.
  - The download is checked against the SHA-256 fingerprint in the database, and the PEM can be downloaded.
  - The last `certs.cache_size` certificates (500 by default) are kept in `certstream-web.db`, the oldest removed first, so reopening one is instant and crt.sh is not asked twice.
  - Downloads only go to public addresses unless `certs.allow_private` is set.
- **Export** the whole result (up to `limits.export_rows`, 1,000,000 by default) as CSV or XLSX, with the filter and sort applied. The XLSX has real dates and numbers, a frozen header and filters.
- **SQL** runs any read-only query, with highlighting and completion of tables, columns (including table aliases), functions and keywords (Tab or Enter accepts, Ctrl+Space asks, Ctrl+Enter runs, and with text selected only the selection runs). Results use the same table, summary, pivot and export; sorting, filtering, the chart and the pivot work on the rows returned (up to `limits.sql_rows`), and exporting runs the query again for up to `limits.export_rows`. Queries are kept in a history in the browser and in the page address, so a link reruns one.

Every query is sent with `readonly=1`, the configured `max_execution_time` and `max_memory_usage`, and is cancelled if the browser goes away. `readonly=1` stops a query changing data or settings, so a query cannot raise those limits; it also means a `SETTINGS` clause is refused. A ClickHouse user that can only read the database is still the safest:

```sql
CREATE USER web IDENTIFIED BY '...' SETTINGS readonly = 1;
GRANT SELECT ON ctlogs.* TO web;
```

For an `https` ClickHouse URL with a self-signed or private-CA certificate, set `clickhouse.ca_file` to the CA certificate (PEM). `clickhouse.insecure_skip_verify: true` turns certificate checking off altogether. The connection stays encrypted, but anyone who can intercept it could read the password and data, so the server logs a warning at startup.

Each query carries `log_comment = 'certstream-web <email>'`, so `system.query_log` shows who ran it, and the SQL page logs each query with the user's address.

#### Users and sign-in

There is no registration. An administrator invites people from the command line, which emails them a sign-in link valid for three days:

```
certstream-web -config certstream-web.yaml invite alice@example.com   # add, or re-enable, and email a link
certstream-web -config certstream-web.yaml invite -no-email bob@example.com  # print the link instead
certstream-web -config certstream-web.yaml revoke alice@example.com   # remove access and end sessions
certstream-web -config certstream-web.yaml users                      # list users
```

After that, people sign in by entering their address at `/login` and following the emailed link (valid 15 minutes, usable once). The link opens a page with a *Sign in* button rather than signing in straight away, because mail security scanners open links and would otherwise use them up. A sign-in lasts `session_days` (90 by default). The login form answers the same whether or not the address is invited, sends at most five links an hour to an address, and limits each client address to ten attempts in 15 minutes.

Without `smtp.host`, links are written to the log instead of emailed, which is enough to get started. Users, links and sessions are kept in `certstream-web.db` in `data_dir` (SQLite); links and session cookies are stored only as hashes. Run `invite` as the same system user as the server, so both can use that file.

Put the server behind a reverse proxy that terminates TLS, set `public_url` to the https address (the session cookie is then `Secure`) and `behind_proxy: true` so rate limits see client addresses. [`cmd/certstream-web/certstream-web.service`](cmd/certstream-web/certstream-web.service) runs it under systemd.

#### Ask page (questions in plain language)

The Ask page turns a question such as "Which CAs issued the most EV certificates yesterday?" into a small dashboard: a short answer and up to six panels (a number, bar, column or line chart, pivot table or table), each backed by a ClickHouse query you can show, open in the SQL page or export. A box below the dashboard refines it with a follow-up question. The model works in steps:

1. It looks up exact values, such as the `ca_owner` behind "Google".
2. It tries queries and sees their first rows or errors.
3. It submits the dashboard.

Panels whose queries fail go back to the model to fix, up to twice.

It is off until the `ai:` section of the config is enabled (see [`certstream-web.example.yaml`](cmd/certstream-web/certstream-web.example.yaml)), and only users given access see it:

```
certstream-web -config certstream-web.yaml ai-grant alice@example.com
certstream-web -config certstream-web.yaml ai-revoke alice@example.com
```

**Models.** Any OpenAI-compatible chat API with tool calling works, and the drop-down can mix providers:

- [Cloudflare Workers AI](https://developers.cloudflare.com/workers-ai/), called directly or through an AI Gateway, which adds logs, analytics and a rate limit. [`scripts/cloudflare-ai-setup.sh`](scripts/cloudflare-ai-setup.sh) checks the API tokens, creates the gateway, tests which current models call tools, and prints the config.
- Others such as DeepSeek's API. Questions and query results sent to DeepSeek's API are processed in China.

Models without tool calling can still be used with `mode: json`, which asks for the whole dashboard in one reply.

**Checking and comparing:**

- `certstream-web ai-check` tests the ClickHouse grants, the value hints and a request to each model, from the server.
- `certstream-web eval` asks about 20 built-in test questions (or your own with `-file`) and scores each model's panels against reference queries, with time and cost per question. Run it to choose the models for the drop-down.
- `certstream-web ai-usage` reports questions, tokens and estimated cost per model and per user.

**Limits and safety:**

- The model's queries run like SQL-page queries: read-only, with time and memory limits, through the same ClickHouse user.
- ClickHouse checks that each is a single `SELECT`, and refuses queries it estimates would read more than `max_rows_estimate` rows.
- The page will not start unless that ClickHouse user can do no more than `SELECT` on the database.
- Results the model sees are marked as untrusted data, since certificate fields are chosen by whoever requested the certificate. Its answer is shown as plain text only.
- Each user has a daily question limit, and the site has a daily budget estimated from the configured token prices.
- Every question, its steps, tokens and cost are kept in `certstream-web.db`.

## Network requirements

### Outbound

The server makes outbound HTTPS connections to:

- `www.gstatic.com` — Google CT log list (`log_list.json`)
- All CT log operators — typically DigiCert, Google, Cloudflare, Sectigo, Let's Encrypt, and others
- `ccadb.my.salesforce-sites.com` — CCADB CA owner data

### Inbound

- `webserver.listen_port` — WebSocket clients, `/health`, and (unless split off) the `/overview`, `/log-status`, `/ccadb`, `/errors`, `/system` and `/dashboard` pages
- `webserver.ui.listen_port` — the dashboards, `/system` and `/health`, when `webserver.ui.enabled` is set
- `prometheus.listen_port` — Prometheus scraping (can be the same port as above)

---

## Health checks and reverse proxies

The WebSocket endpoints answer plain HTTP requests with **426 Upgrade Required**. That is correct — they genuinely require an upgrade — but most load balancer health checks, including HAProxy's `option httpchk`, treat anything outside 2xx/3xx as a failure and take the backend out of rotation.

**`/health` is registered on every listener** and always returns 200 with a small JSON body:

```json
{"status":"ok","version":"1.9.7","uptimeSeconds":3600,"logsMonitored":92,"certificates":4820113006,"precertificates":5901224418}
```

It reports `ok` whenever the process is serving. This is deliberate: tying the status to whether logs are keeping up would pull the server out of rotation during a backlog, when it is still perfectly capable of serving clients. Use `/log-status` or `/dashboard` to judge ingestion health.

```haproxy
backend certstream_ws
    option httpchk GET /health
    http-check expect status 200
    timeout tunnel 1h
    server cs1 10.0.0.5:8080 check
```

### Splitting the web UI onto its own port

WebSocket and HTTP backends want different proxy settings — the former needs long tunnel timeouts, the latter short ones. Setting `webserver.ui.enabled` moves the dashboards to a separate listener so each can be configured independently:

```yaml
webserver:
  listen_addr: "0.0.0.0"
  listen_port: 8080        # websockets + /health
  ui:
    enabled: true
    listen_port: 8081      # dashboards + /health
    whitelist:
      - "10.0.0.0/8"       # keep the UI off the public internet
```

With this set, `/log-status` and friends return 404 on the websocket port, and the websocket endpoints return 404 on the UI port. `listen_addr` defaults to the websocket listener's interface. If the UI is pointed at the address and port already serving websockets, the setting is ignored and everything stays on one listener rather than failing to bind.

---

## Egress proxies

When a log throttles by source address, or the host's egress bandwidth is the ceiling, fetching can be spread across additional IP addresses. `certstream-proxy` is a second binary in this repository, published alongside the server on every release.

**It will not help if the constraint is CPU or parsing.** Check `/system` first: if the CPU tile is near 100% × cores, or raising `scanner.num_workers` changes throughput, the bottleneck is local and more egress addresses will do nothing. See [Only one core is busy](#only-one-core-is-busy).

### Running a proxy

Copy `proxy.sample.yaml`, set a token, and run it on each additional address:

```bash
openssl rand -hex 32          # generate a token
./certstream-proxy --config proxy.yaml
```

### Pointing the server at it

```yaml
general:
  proxies:
    - name: "eu-1"
      url: "https://198.51.100.7:8443"
      token: "the-same-token-as-that-proxys-auth_token"
    - name: "us-1"
      url: "https://198.51.100.8:8443"
      token: "..."
```

Logs are distributed across proxies by a stable hash of the log URL, so a given log always fetches through the same egress. This is deliberate: a rate-limit bucket is per source address, so spreading one log's requests across several would be counterproductive, and pinning keeps connections reusable. `/log-status` shows each log's assigned proxy as a badge.

Proxies are optional and additive — with none configured, everything fetches directly as before. An unreachable or malformed entry is skipped with a warning rather than stopping the server.

### Security

The proxy is deliberately narrow, because it will be found by port scanners:

| Control | Behaviour |
|---|---|
| `auth_token` | Required, minimum 16 characters, compared in constant time. Presented as `Proxy-Authorization: Bearer …` |
| `allowed_hosts` | **Fails closed** — an empty list is rejected at startup. This is what stops a leaked token turning the proxy into an open relay |
| `allowed_ips` | Optional source allowlist. Setting it to the main server's address is the single most effective control |
| `allowed_ports` | Defaults to 443 only, so the proxy cannot be used to reach SSH, SMTP or similar |
| CONNECT only | Plain HTTP relaying is refused outright with 405 |
| Private-range guard | Destinations are checked *after* DNS resolution, so an allowed hostname cannot be pointed at loopback, RFC 1918, link-local or CGNAT space |
| `max_connections` | Caps simultaneous tunnels |

Set `tls.cert_path` and `tls.key_path` unless the hop is already private: without TLS the token is sent in plaintext on every CONNECT. The tunnelled CT traffic is end-to-end TLS either way, so this protects the token rather than the certificate data. The proxy logs a warning at startup when TLS is off.

`/healthz` is unauthenticated for load balancers and returns nothing but `ok`. `/stats` requires the token and reports uptime, active and total tunnels, rejections, and bytes transferred in each direction.

---

## Client tips

### Choose the right endpoint

| Use case | Endpoint |
|---|---|
| Full certificate analysis (chain, DER) | `/full-stream` |
| Domain monitoring, phishing detection | `/` (lite) |
| DNS-only pipelines | `/domains-only` |

The lite stream is typically 3–5× smaller per message than the full stream. If your client does not use `as_der` or `chain`, always prefer the lite endpoint.

### Keep up with the stream

The server drops entries for a client whose send buffer (`buffer_sizes.websocket`) fills up. The `certstreamservergo_skipped_certs` Prometheus metric and the server log show when this is happening.

To avoid drops:

- **Separate reading from processing.** Read from the WebSocket in a tight loop into a local buffered channel; process from a separate goroutine pool. Never do database writes or HTTP calls inline on the read loop.
- **Acknowledge pings promptly.** A missed ping closes the connection after 65 seconds.
- **Use the domains-only endpoint** if your downstream pipeline only needs SANs.

### Ping interval

Send a WebSocket ping every **30 seconds**. The server closes connections that do not send a ping within 65 seconds.
