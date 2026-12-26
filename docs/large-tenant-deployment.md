---
kind: guide
reader: operator
---

# Large-tenant deployment

Choose the source for each signal before sizing the process. A larger pod can
help with memory or CPU pressure, but it cannot buy Graph quota. Judge a log
feed by whether its cursor keeps advancing and whether records reach your
backend, not just by whether a poll succeeds.

## Choose a transport for sign-ins and directory audits

Microsoft's [identity and access reports limits](https://learn.microsoft.com/en-us/graph/throttling-limits#identity-and-access-reports-service-limits)
allow **5 requests per 10 seconds per app per tenant**, shared across the
reporting streams, and **122 requests per 10 seconds per app across all tenants**.
With the [sign-in page maximum](https://learn.microsoft.com/en-us/graph/api/signin-list)
of 1,000 records, the per-tenant arithmetic is `5 / 10 × 1,000 = 500` records
per second. That is an upper bound for full pages, not a sustainable rate of
new events. Audit queries and other reporting calls share the budget; partial
pages, retries and overlap all reduce the usable rate.

Estimate demand in **requests**, not just events per day. For each stream,
measure how many pages it takes to drain a poll, including the overlap with the
previous poll. Divide by its interval and sum across the reporting collectors.
Include retries and leave room for busy periods and catch-up after an outage.
The full synthetic workload averaged only about 116 new sign-ins per second
(10 million per day), but three streams missed cadence in the
[pre-fix repeat](scale-validation.md#measured-baseline).
A short first poll didn't pay the full cost of repeatedly reading the
harness's two-hour overlap.

- **Graph** suits feeds that drain within cadence with headroom, and snapshots
  that still need Graph. Watch for persistent throttling and a growing gap from
  the target watermark before assuming the feed fits.
- **Event Hub** is the first choice for eligible high-volume diagnostic logs
  that outpace Graph, or for tenants already streaming diagnostics to a hub.
  It reads partition offsets rather than spending Graph reporting requests.
  See [Event Hub ingest](eventhub-ingest.md) for retention and cursor behaviour.
- **Azure Storage blobs** are another way to take eligible diagnostic logs out
  of the Graph budget, particularly if you already archive to Storage or need
  longer retention. See [Blob ingest](blob-ingest.md) for listing cadence and
  byte-offset checkpoints. Neither diagnostic transport speeds up publication
  by Microsoft.

Check the [collector reference](collectors.md) for eligible categories. Select
one source per signal: use `source` on the supported collector and disable any
separately named Graph twin where the transport guide requires it. For some
signals the diagnostic source replaces only the log twin; the bounded Graph
snapshot metrics still need polling. Plan the cutover around each source's
retention and cursor. Graph, blobs and Event Hub do not share a checkpoint, so
retained history can replay and a new source cannot fill a gap it never retained.

## Size from measurements, not user count

These are **synthetic process measurements**, not pod requests or limits. Both
hosted jobs used four CPUs, Linux amd64 and Go 1.27.4. The fake Graph and OTLP
receiver ran outside the measured process. See [Scale & soak validation](scale-validation.md)
for the workload and measurement method.

| Synthetic tenant and run | Enabled workloads and observed coverage | Peak RSS | Sampled peak Go heap | Final checkpoint bytes |
| --- | --- | ---: | ---: | ---: |
| [Smoke, pre-fix](https://github.com/rknightion/graph2otel/actions/runs/47626513971/job/146009129462): 250 users, 250 Entra devices, 113 managed devices | Entra user and device counts, Graph sign-ins and directory audits, Intune managed devices and hardware inventory. The receiver accepted all 113 hardware logs after the simulated detail retries. | 71,806,976 B | 18,092,504 B | 21,428 B |
| [Full first window, fixed](https://github.com/rknightion/graph2otel/actions/runs/47628594503/job/146015693863): 500,000 users, 100,000 Entra devices, 100,000 managed devices, 10 million sign-ins and 100,000 directory audits per day | Same collector set, with a five-minute initial lookback. The hardware collector listed the fleet but skipped the detail sweep at its cap. The receiver accepted **135,069 distinct logs / 135,069 handed off**. | 113,127,424 B | 50,976,688 B | 1,139,261 B |

The smoke build predates Intune inventory streaming and the OTLP queue fix.
The fixed full run (`3771e212979ace806c09e5c5dd799cfbbacb6ea7`) includes both
and completed one poll per window stream. It does not measure sustained cadence.
The [pre-fix repeat](https://github.com/rknightion/graph2otel/actions/runs/47626521294/job/146009155818)
missed the five-minute cadence for interactive, non-interactive and service
principal sign-ins. Service principal sign-ins reached the last target but took
longer than the interval to do so. There is no fixed sustained result here and
no measured blob or Event Hub sizing in this harness.

Measure the enabled collector mix with your own CPU limit and OTLP receiver.
Compare peak process RSS (not just Go heap), container memory and checkpoint
usage during cold start, repeated busy polls, and catch-up after an outage.
The first-window checkpoint size is not a steady-state disk bound. Verify
poll duration and cursor progress together, and compare emit hand-offs with
backend receipts. Set resource requests and limits from those observations,
leaving headroom for overlapping collectors and slow export. The chart and
Compose defaults are not capacity claims.

## Tune the knobs that exist

- **Cadence and scope:** use `tenants[].collectors.<name>.interval` and `enabled`
  to tune one tenant without changing the others. Slow snapshots and report
  jobs where freshness allows. For Graph log windows, shorter intervals repeat
  overlap more often; longer intervals reduce those repeat reads but collect
  more new events per poll and delay delivery. If progress still falls behind,
  switch eligible logs to a diagnostic source rather than just increasing the
  poll rate. See [per-collector overrides](configuration.md#per-collector-overrides-tenant-beats-global).
- **Cold start, maximum window and overlap:** `backfill.initial_lookback`
  chooses how far back to start **only when there is no checkpoint**. Keep it
  within source retention and the backend's accepted event age. After a
  checkpoint exists, a window poller resumes from its watermark minus `Overlap`
  and uses its saved seen IDs to avoid re-emitting known records. Overlap
  catches late events at the cost of repeat page reads and checkpoint space.
  `MaxWindow` caps the time range the scheduler advances in one tick; a long
  gap takes several ticks. Client-sorted collectors buffer a whole query
  window, while ordered collectors can stream pages but still retain dedupe
  state. The default overlap stays `2h` for every window collector. For the
  four `entra.signins.*` Graph collectors (`entra.signins.interactive`,
  `entra.signins.non_interactive`, `entra.signins.service_principal`,
  `entra.signins.managed_identity`) and `entra.directory_audits`, you can opt
  into a custom `overlap` between `1m` and `24h` under
  `collectors.<name>.overlap`, `tenants[].collectors.<name>.overlap`, or
  `G2O_COLLECTORS__<NAME>__OVERLAP`. With `overlap: 5m` on the default
  five-minute cadence, each steady-state tick reads about 25 minutes and
  catches records up to about 35 minutes late; later records are missed without
  an error. Raising `overlap` again later can re-emit some records once,
  because older seen IDs were already evicted under the shorter window. Other
  collectors do not accept `overlap`, and `MaxWindow` remains a collector
  setting in code. Preserve `checkpoint_dir` on a persistent volume
  (`persistence.enabled=true` on Helm) so restarts do not launch fresh
  backfills.
- **Metric series:** `cardinality.per_metric_limit` and
  `cardinality.global_limit` are process-wide guardrails. Watch for
  [cardinality clipping](signals.md#cardinality-limiting-what-gets-clipped-and-how-you-know)
  before raising them; lowering them can fold additive tails into `other` or
  drop non-additive series. They do not limit source reads or log volume.
- **Tenant sharding:** assign disjoint tenant lists to separate processes or
  Helm releases, with independent persistent checkpoint storage. Follow the
  [single-instance rule](architecture.md#single-instance): don't add replicas
  over the same tenant set. Sharding isolates process resources and failure
  domains; it does not raise a tenant's Graph quota or the app's cross-tenant
  budget. Preserve each tenant's checkpoint when moving it, with no overlapping
  old and new reader.

## Budget other shared workloads

- **Identity Protection:** Microsoft documents
  [1 request per second per tenant across all apps](https://learn.microsoft.com/en-us/graph/throttling-limits#identity-protection-and-conditional-access-service-limits).
  Account for other apps in the tenant, not just the poller's own reads. Use a
  diagnostic source for eligible risk logs when they compete with needed Graph
  snapshots. Another app registration does not add budget.
- **Intune report exports:** Microsoft's [exportJobs limits](https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/reports-export-graph-apis#api-throttling-conditions)
  are 48 requests per minute per app and 100 per minute per tenant across apps
  and users. Budget requests to create and poll jobs, not just the number of
  reports. The [recorded throttling](graph-api-gotchas.md#throttling-no-retry-after)
  is why graph2otel starts below the published app limit, caps concurrent jobs
  per tenant and backs its request rate off after a 429. Enable only needed
  reports, use longer intervals where freshness allows, and check the
  [effective rate and exhausted retries](runbooks.md#g2o-export-throttle-exhausted).
- **Defender Advanced Hunting:** Microsoft documents a
  [tenant-size-dependent CPU budget measured every 15 minutes](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview#quotas-and-usage-parameters).
  Queries can be blocked until the next cycle once that budget is spent. Leave
  capacity for analysts in the Defender portal: stream supported event tables
  through diagnostics instead of tailing them with hunting queries, and keep
  [threat and vulnerability snapshots](signals.md) on a long interval.
  Request count alone cannot tell you whether the compute budget fits.
