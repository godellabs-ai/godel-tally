# Continuous security telemetry

Tally's existing Rust collector accepts Zscaler ZIA NSS web logs and Palo Alto
Strata Logging Service traffic/URL logs. It sends each normalized batch through
the same preview, admission, storage and correlation path as GUI imports. Run
the receiver on Tally infrastructure; nothing is installed on employee devices.

## Start a feed

Use the installed `tallyd` binary and the installation's existing database and
secret configuration. Set `TALLY_API_URL` to the reachable, trusted Tally API
base, including `/api/v1/tally/`. The receiver's installation identity and secret
must belong to that API installation. Keep the environment file private.

```sh
tallyd collector receive --adapter zscaler \
  --authorization-env TALLY_ZSCALER_AUTH \
  --source-lineage-id zia_web_site_a \
  --bind 127.0.0.1:8790 --max-in-flight 2 --request-timeout-seconds 90

tallyd collector receive --adapter palo-alto \
  --authorization-env TALLY_PALO_AUTH \
  --source-lineage-id palo_firewall_a_url \
  --bind 127.0.0.1:8791 --max-in-flight 2 --request-timeout-seconds 90
```

Each authorization variable contains the **complete** expected header value,
for example `Bearer <feed-secret>`, `Basic <base64-user-colon-password>`, or
`Splunk <HEC-token>`. The CLI takes the variable's name, never its secret. Headers
are compared exactly. Protect `/ingest` with a TLS reverse proxy that preserves
Authorization and does not log request bodies or credentials. Map a Splunk-style
`/event` destination to `/ingest` when needed. Configure proxy body and upstream
timeouts to match the receiver limits and the sender's retry budget. A
non-loopback HTTP listener requires explicit `--allow-non-loopback`.

Use a separate listener, secret and lineage for each independent feed. By
default the connector UUID is derived from the installation, adapter and lineage;
preserve these on restart. For an existing GUI-created connector, pass its UUID
with `--connector-instance-id` and keep the same lineage. A new UUID creates a
new source and does not deduplicate against the old source.

**Palo Alto scope requirement:** use one connector per firewall and log-type
sequence namespace. The current adapter scopes native sequence numbers by
connector; a combined multi-firewall or multi-log-type feed can reuse sequence
numbers and is not supported. Separate forwarding profiles/receiver instances
avoid that collision. Automatic producer/log-type sub-scoping remains pending.
Do not switch an existing connector to a different sequence namespace.

For a service manager, use the command above as `ExecStart`, load the private
installation/feed environment with `EnvironmentFile`, set `Restart=on-failure`,
and give `TimeoutStopSec` more than the request timeout. SIGTERM and Ctrl-C stop
accepting connections and drain in-flight requests. Abrupt termination relies
on the sender replaying unacknowledged batches; there is no local raw-log spool.

## Source configuration

For Zscaler, choose **NSS web logs**, a JSON array or NDJSON output, and a custom
Authorization header matching the receiver variable. Use a trusted HTTPS
destination. Fields include `time`, a stable `record_id`, `host` or `url`/`eurl`,
source `login`, device hostname, addresses, action and byte counts when supplied.
Do not enable body capture for discovery. Other NSS log families and arbitrary
custom field names require their own projection.

Cloud NSS treats 200/204 as success, drops 400 batches and retries other statuses
for up to one hour. Monitor the vendor's delivery status and loss alerts; a
receiver cannot recover logs after the vendor drops them.
Sources: [feed setup](https://help.zscaler.com/zia/adding-cloud-nss-feeds-web-logs)
and [response behavior](https://help.zscaler.com/zia/about-cloud-nss-feeds).

For Palo Alto, select the appropriate traffic **or** URL feed and JSON HTTPS
delivery. The parser accepts JSON arrays, NDJSON and concatenated/pretty-printed
HEC objects with an `event` object. It understands `TimeGenerated`,
`SequenceNumber`, `Type`/`LogType`, source/destination addresses, source user,
hostname, URL/domain, action and counters. Gzip is supported. Chronicle-specific
envelopes, syslog/CEF and arbitrary log families are not this adapter's contract.
Configure the vendor's Basic or Splunk authorization to match the listener.

Strata's documented default HTTPS batch is 500 records (about 2.25 MB). It has
its own retry/time-out behavior and finite retention, so test the configured
destination and monitor forwarding status. This receiver is not a Splunk HEC
acknowledgment API; verify the vendor profile's success response compatibility.
Sources: [HTTPS forwarding](https://docs.paloaltonetworks.com/strata-logging-service/administration/forward-logs/forward-logs-to-an-https-server)
and [sequence namespaces](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/traffic-log-fields).

## Delivery and limits

- Authentication precedes body buffering. At most two batches run concurrently
  by default (`--max-in-flight`, 1–32); excess requests receive 503 immediately.
- Compressed and decompressed input are each capped at 64 MiB. Existing per-record
  and observation-count limits still apply. Use smaller vendor batches for
  predictable memory and delivery latency.
- The asynchronous read/processing deadline defaults to 90 seconds
  (`--request-timeout-seconds`, 5–300). Bounded synchronous JSON normalization
  cannot be preempted mid-parse. A deadline or backend error returns 503 with
  `Retry-After: 1`; the sender must retain and retry the batch.
- 204 means the batch has a validated durable receipt, or it was a recognized
  empty connectivity probe. A probe creates no discovery evidence. Missing or
  incorrect authorization returns 401; malformed data returns 400; oversized
  transport data returns 413; unsupported compression returns 415. Malformed
  batches are rejected as a whole, including malformed trailing stacked JSON.
- A response may be lost after a successful commit. Retrying unchanged records
  with the same source identity uses existing durable deduplication. No raw
  payload, prompt, response, cookie or header is spooled by the receiver.

`GET /healthz` reports listener readiness only. Connector history and evidence
show successful admission and source timestamps; neither proves an upstream
feed is connected, complete or lossless. No heartbeat, vendor credential check
or historical backfill is implied by starting a receiver. Monitor vendor
forwarding diagnostics alongside Tally's last committed batch.

## Evidence and verification

Source hostnames, addresses and explicitly reported user identities follow the
existing scoped temporal resolver. A proxy user-agent is a forgeable client
hint, never a process identity. Domain-only contact does not establish a model
request, an installed application, or MCP negotiation/invocation. URL signatures
can identify a request kind; only explicit allowlisted model metadata can name
a model. Raw URLs, request/response bodies and unrelated fields are discarded.

The GUI retains the existing upload/preview flow and explains continuous
delivery in each connector's setup. Receiver delivery appears in the same
connector history, estate map and evidence drawer. Creating an upload connection
does not start an infrastructure listener.

Unit/HTTP fixtures cover admission limits, authentication before body reads,
timeouts, gzip, stacked JSON, privacy projection and malformed tails. The ignored
`receiver_native_intake_restart_replay_and_privacy` test runs real listeners
through native authenticated Tally API/storage, restarts listeners and replays
both feeds; `security-receiver-live.spec.ts` checks the resulting GUI evidence.
Run the latter checks against a disposable installation with explicitly synthetic
sources. Local fixtures do not certify a live Zscaler or Palo Alto tenant.
