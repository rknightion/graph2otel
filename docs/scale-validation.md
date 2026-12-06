# Scale & soak validation

Validates the polling model against the two failure modes a paper analysis can't
catch — silent data loss around watermarks, and memory growth on large paginated
walks — plus confirms the client-side throttle limiters actually pace requests
rather than only modelling the budget. Tracks issue #32.

## Synthetic large-tenant run

`just scale-graph` runs the real tenant collector registry, Graph client,
scheduler, checkpoint store and OTLP exporter in a separate test process. The
only network peers are a fake Graph server and a protobuf OTLP/HTTP receiver on
loopback. The app sees ordinary Graph URLs, including opaque next links. A
test-only transport routes them to loopback; production URLs and credentials
are unchanged. The child inherits no Azure, OTLP or proxy environment.

The default workload serves 500,000 directory users, 100,000 Entra devices and
100,000 managed devices, with 10 million sign-ins per day across the four
streams (eight non-interactive to one interactive), plus a separate directory
audit rate. The generated records use field shapes from the repository's live
sample tests, not their values. The real Entra user and device collectors use
filtered counts rather than paging the directory; the fake also serves their
paged collections, exercised by its wire tests. It simulates the 5 requests
per 10 seconds reporting budget and returns 429 without `Retry-After`. A
managed-device batch can return an inner 429 on a device's first attempt
alongside successful siblings. A later retry of that device succeeds. These
are controlled inputs, not new measurements of Microsoft's limits or a claim
that the exact load fits within them.

From a Linux checkout, run these in separate hosted jobs. The outer bounds
leave time for setup and for the final report in a 30-minute job. Save the
JSON even if the command exits non-zero.

```sh
timeout 19m just scale-graph > scale-initial.json </dev/null
timeout 26m just scale-graph -window-runs 2 -duration 20m > scale-progress.json </dev/null
```

The first command waits for one window per stream; the second asks for at
least two at production cadence. The two-hour overlap can dominate the page
budget even though the cold-start lookback is short. The second command is
bounded evidence, not a promise that every stream can finish twice in 20
minutes. `collection_deadline_reached` distinguishes a timed-out collection
from normal completion. Retain the exit code, completed and failed run counts,
watermarks and terminal page counts. Do not count an unfinished run as a pass.

For the hardware retry path, run a small fleet that can exercise the detail
sweep independently of the full-scale cap:

```sh
timeout 8m just scale-graph -users 250 -entra-devices 250 -managed-devices 113 \
  -sign-ins-per-day 144000 -audits-per-day 14400 -lookback 5m -duration 90s \
  -batch-429-every 37 -page-latency 1ms > scale-smoke.json </dev/null
```

In that report require three inner 429s, 113 successful detail rows and no
`hardware_fleet_cap_skip`. On a capped large run, `hardware_fleet_cap_skip`
comes from the app's warning, with its reported fleet size and threshold.
The harness requires the complete ID list and no hardware detail requests or
signals. Zero activity without that warning does not prove a skip.

The report identifies the app source revision, environment, workload and wall
clock duration. `app` holds Linux peak RSS, sampled peak Go heap (20 ms), final
checkpoint bytes per file, fetched rows from completed polls and emit hand-offs
per collector. `graph` independently records pages, rows, count replies and
throttles, including work on any tick interrupted at shutdown. `otlp` counts
accepted wire log records, distinct log IDs and exported metric points per
collector. Neither Graph responses nor emit hand-offs prove receipt. Metric
points in the single final OTLP snapshot are not necessarily equal to metric
hand-offs; the pipeline can aggregate or replace a series.

Window rows include the last run duration, cadence, persisted watermark and its
gap from the latest normally reachable watermark. The latter accounts for both
the scheduler lag and the selected log collectors' additional safety lag.
`kept_up` is unknown with fewer than two completed runs or no readable
watermark. Otherwise it means the latest tick finished within its cadence,
the durable watermark reached within one cadence of that tick's target, and
there were no failed ticks. This is a finite-run indicator, not a soak test.
A measured cadence miss is reported as `false` and gives a non-zero exit.
The observation run compares emits and receipts but does not assert equality;
the explicit lossless probe below does.

### OTLP queue-loss comparison

To reproduce #829 (silent OTLP log loss), run the same test-only harness with the
app source at `beeb356a0cc9c57a29d9c271c10b4f32675aa068`. Apply only the harness
files on that checkout, not changes to the exporter. On a revision with the
queue fix, run the same command with `-expect lossless`.

```sh
timeout 6m just scale-graph -loss-probe -expect loss -sign-ins-per-day 2000000 \
  -lookback 10m -duration 2m -page-latency 0s -sink-latency 500ms \
  > scale-loss.json </dev/null
```

The probe uses one interactive sign-in window so a competing collector cannot
hide where records went. The check requires multiple pages including the terminal page, at least 5,000 fetched
records, equality between Graph rows and app emit hand-offs, a durable
watermark, distinct OTLP receipts and a clean exporter drain. The loss arm then
requires fewer receipts than hand-offs; the lossless arm requires equality.

### Measured baseline

Pending hosted measurement. No synthetic RSS, heap, checkpoint-size, delivery
or window-progress results are recorded here until the reports are captured.
The component tests below do not fill in those values.

## Component tests vs the theoretical envelope

The log-export feasibility study sized graph2otel against ~50k users generating
~10M sign-in events/day on a single app registration and concluded it fits the
throttle budget in theory. Rather than stand up a real tenant at that scale
(neither casual nor authorized), this validation drives the **actual** framework
components the envelope depends on — the per-workload rate limiter, the
logpipeline `Poll` drain/dedupe/watermark path, and the file-backed
`CheckpointStore` restart path — deterministically, via the `TestScale*` tests in
`internal/graphclient` and `internal/logpipeline` (run under `go test -race`).

The theoretical ceiling stands; what's **practically confirmed** below is the
correctness of the mechanisms that keep the exporter inside it.

## Throttle ceilings hold under load

`internal/graphclient/scale_test.go`:

- **Reporting workload (5 req/10s, no `Retry-After`).** A burst of 7 requests is
  paced to ~4s (burst 5, then 2 tokens at 2s each), proving the limiter is on the
  request path and enforces the ceiling — not merely configured. Graph sends no
  `Retry-After` on this workload, so this client-side limiter is the only thing
  keeping the exporter under budget.
- **Per-tenant isolation.** One tenant saturating its reporting burst does not
  delay another tenant's first request — the limiter keys buckets per tenant, so
  a busy tenant can't starve a quiet one.
- **Budget drift guard.** The configured rates are pinned to the documented Graph
  ceilings (reporting 5/10s, Identity Protection 1/s; Intune export deliberately
  24/min burst 4, half its documented 48/min, which 429s in practice); a
  change to a budget fails the test until the docs are updated too.

## Watermark correctness across restart

`internal/logpipeline/scale_test.go` — `TestScaleWatermarkDurableAcrossRestart`:

Drives the real `LogCollector` Load → Poll → Save chain, then simulates a crash by
constructing a **brand-new `Store` over the same on-disk directory** (nothing
carried in memory) and polling an overlapping window. That second poll re-serves
already-seen events **plus a late arrival whose timestamp predates the first
poll's watermark** (i.e. it was still landing out of order when the process died).

Confirmed:

- **No data loss** — the late arrival is captured, because the restart resumes
  from `watermark − overlap`, not from `watermark`.
- **Bounded duplication** — already-seen events are not re-emitted; dedupe is by
  immutable event `id` against the persisted `SeenIDs` set, which survives the
  restart on disk.
- **New events still flow.**

This is the failure mode the feasibility study flagged as the real risk (not raw
throughput): a naive high-water mark with no safety lag silently drops
out-of-order events. The safety-lag + overlap + id-dedupe model is what prevents
it, and this test is its regression guard.

## Memory behavior on large paginated walks

`internal/logpipeline/scale_test.go` —
`TestScaleOrderedPollDoesNotRetainPriorPagePayloads`,
`BenchmarkPollOrderedPageMemory`, `BenchmarkPollWindowMemory`, and
`TestScalePollMemoryBoundedByWindowNotBacklog`:

Client-side ordering (`OrderByReliable=false`) requires `Poll` to drain the
whole window into an in-memory slice before sorting and emitting. Consequences:

- **Per-poll memory scales with the window's record count, not the total
  backlog.** Each collector caps a single poll at its `MaxWindow` (e.g. 24h), so a
  cold-start backfill of a 30-day (or 2-year Intune audit) retention window walks
  in `MaxWindow`-sized chunks — memory stays flat across the backfill rather than
  growing with the backlog. The disjoint-windows test confirms window N's records
  are released before window N+1 (no cross-poll accumulation / leak).
- **The bound is `MaxWindow × event-rate`.** For a very large tenant this can
  still be large: a 24h window on a 10M-sign-ins/day stream holds ~10M records in
  memory during that poll. The tuning knob is `MaxWindow` — large tenants should
  set a smaller window (e.g. 1–4h) so each poll drains a proportionally smaller
  slice.

### Ordered vs client-sorted delivery contract

`OrderByReliable=true` streams successful pages immediately. Decoded raw-record
memory is bounded by a page, while durable overlap `SeenIDs` remains bounded by
the overlap window. The checkpoint commits only after the terminal page, so a
later fetch failure replays the already-emitted prefix on retry (bounded
at-least-once) and never skips the un-emitted suffix. The ordered scale test
guards page-bounded retention; the collector restart test guards prefix replay
and terminal checkpoint persistence.

`OrderByReliable=false` still buffers and client-sorts a complete window. It
emits nothing and advances no checkpoint when pagination fails. The repeated
next-link, page-cap, and unreliable partial-page outcome tests guard this
all-or-nothing boundary.

## Practically-confirmed envelope

| Property | Theoretical (feasibility study) | Practically confirmed here |
|---|---|---|
| Reporting throttle (5/10s, no Retry-After) | fits at 50k users | limiter enforces the ceiling under burst + isolates per tenant |
| Identity Protection (1/s) | fits | budget pinned + enforced |
| Watermark under out-of-order arrival + restart | flagged as the real risk | no data loss / bounded dupes across an induced mid-cycle restart |
| Memory on backfill | not analyzed | ordered raw records are page-bounded; client-sorted polls remain `MaxWindow × event-rate`; both stay flat across a backfill |

Not tested: a live run against a real ~50k-user / ~10M-events-day tenant (not
available/authorized). The component-level guarantees above are what such a run
would exercise; a confirmatory live pass at whatever scale is authorized can be
layered on later without changing these conclusions.
