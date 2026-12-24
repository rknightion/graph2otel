---
kind: guide
reader: operator
---

# Azure Event Hub ingest

Choose Event Hub when a large tenant's diagnostic logs outpace Graph polling,
or when the tenant already streams them to a hub for its SIEM. Reusing the
feed avoids a second diagnostic setting and storage account. Choose
[blob ingest](blob-ingest.md) for a small tenant without an existing hub, or
if you need archive retention beyond the hub's retention period. Event Hub
cannot speed up publication by the Microsoft workload itself.

## Configure the reader

Route the required diagnostic categories to a hub dedicated to one tenant.
Do not use a hub that combines feeds from several tenants, even if you give
readers different consumer groups. A consumer group sees the same messages;
it does not filter by tenant. The hub is the trust boundary for the tenant
label stamped on outgoing records. Create a consumer group for graph2otel and
run just one graph2otel instance for that group. A SIEM can use another group.

Grant the identity used by `DefaultAzureCredential` **Azure Event Hubs Data
Receiver** on the hub. Azure management access and a successful Graph token
check do not prove data-plane access. Alternatively, put a connection string
for a hub-scoped **Listen** SAS policy in a read-only mounted file and configure
`connection_string_file`. Do not use a Manage policy or put the connection
string itself in YAML or environment variables. This grants no Send permission
to the reader. Configuring the diagnostic publisher is a separate operation.
Do not enable `AZURE_SDK_GO_LOGGING=all`; the reader refuses to start with raw
SDK logging enabled; the Event Hub collectors are skipped until it is disabled.

```yaml
tenants:
  - tenant_id: "11111111-1111-1111-1111-111111111111"
    eventhub_ingest:
      namespace: "example.servicebus.windows.net"
      hub: "diagnostics"
      consumer_group: "graph2otel"
      # connection_string_file: "/run/secrets/eventhub_connection_string"
    collectors:
      "entra.directory_audits":
        source: eventhub
      "entra.signins.non_interactive.blob":
        source: eventhub
```

The hub block alone does not select any category. Use the names in the
**Event Hub category** column of the [collector reference](collectors.md) to
find eligible collector rows. The `.blob` suffix on some config names is
unchanged to keep existing overrides valid; it does not name the selected
transport. If you opted in to a separate Graph twin, disable it when selecting
Event Hub. A conflicting pair fails startup rather than shipping duplicates.
When a diagnostic route replaces only a polled log twin (such as device
inventory), the bounded Graph gauges continue. Unselected categories on the
same hub do not ship through this reader.

The reader consumes each partition once and dispatches to the existing
captured-envelope mappers. Event names, attributes and event clocks match the
blob path; the log stamp is `ingest_transport=eventhub`. An unparseable event
clock is a drop, counted in `graph2otel.eventhub.records_dropped`, not a reason
to use the enqueue time. `graph2otel.eventhub.self_excluded` counts records
filtered by the tenant's `exclude_self` setting. `graph2otel.eventhub.unrouted`
distinguishes malformed messages or records, missing categories and unselected
categories without exporting the raw body or category as a metric label. See
**Event Hub ingest health** on the Self-obs dashboard tab. The fastest effective
`interval` among selected routes sets the shared poll cadence.
`blob_ingest.interval` does not set it.
Metric derivations use the tenant's `blob_ingest.metric_recency_window`, including
when no blob account is configured. Older events still produce logs, but do not
increment the derived metrics. See [Configuration](configuration.md#tenants).

## Restart and retention

Mount persistent storage for the checkpoint directory. On the first run the
reader starts at the earliest retained event in each partition. On restart it
opens the partition **after** the last committed offset. The namespace, hub,
consumer group and tenant scope that checkpoint. Changing the group starts a
new cursor; selecting an additional category on an existing cursor does not
backfill messages already passed. Plan a Graph-to-hub or blob-to-hub cutover
with this in mind. The sources do not share a cursor, so overlapping retained
history can replay across a cutover.

A partition only commits after all records in the receive batch have been
handled. An interruption before saving may replay one batch per in-flight
partition. Distinct copies sent by the publisher are not deduplicated. Restart
coverage applies only to retained messages. A detected sequence gap or a
checkpoint outside the retained range fails the partition instead of silently
jumping forward. Keep hub retention longer than the longest expected outage or
catch-up. Investigate a gap before resetting a checkpoint.

Like blob ingest, the commit boundary is hand-off to telemetry, not durable
OTLP delivery. `LogEvent` does not return a backend acknowledgement. An
interruption after the cursor write but before a queued record is exported, a
record outside the fixed [emit horizon](configuration.md#backfill), or an exhausted
export retry can still lose a log downstream. Monitor exporter failures and record drops separately
from hub progress.
