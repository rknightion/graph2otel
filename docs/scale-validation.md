---
kind: explanation
reader: contributor
---

# Scale & soak validation

Validates the polling model against the two failure modes a paper analysis can't
catch — silent data loss around watermarks, and memory growth on large paginated
walks — plus confirms the client-side throttle limiters actually pace requests
rather than only modelling the budget. Tracks issue #32.
For transport choice and deployment tuning, see the
[large-tenant deployment guide](large-tenant-deployment.md).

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
the scheduler lag and the selected log collectors' additional safety lag. Each
window row also carries per-tick `ticks` (and `interrupted_tick` if cancelled at
the collection deadline) with the queried window, pages walked, fetched/new/deduped
rows, limiter wait, network round trip, throttle backoff and retry wait.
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

[Hosted smoke and full initial run](https://github.com/rknightion/graph2otel/actions/runs/47626513971/job/146009129462), app build `2eb54ffb276a64d3261f5241f37e8bd314a23824`, Go 1.27.4, Linux amd64, four CPUs. The app includes the hardware fleet cap but predates inventory streaming and the OTLP queue fix. The generator and receiver are outside the measured process.

| Run | Peak RSS | Sampled peak Go heap | Final checkpoint files |
| --- | ---: | ---: | ---: |
| Smoke: 250 users, 250 Entra devices, 113 managed devices | 71,806,976 B | 18,092,504 B | 21,428 B across 6 files |
| Full initial window: 500,000 users, 100,000 Entra devices, 100,000 managed devices, 10 million sign-ins/day | 141,856,768 B | 84,210,224 B | 1,139,263 B across 6 files |

The smoke run saw three throttled hardware sub-requests. All 113 detail reads completed, and the receiver accepted all 113 hardware logs. The full run listed all 100,000 hardware IDs, reported the 500-device sweep cap and sent no hardware detail requests.

| Full initial run collector | App fetched | Handed-off logs | Accepted distinct logs | Accepted metric points |
| --- | ---: | ---: | ---: | ---: |
| Entra users | 12 count results | 0 | 0 | 12 |
| Entra devices | 15 count results | 0 | 0 | 16 |
| Directory audits | 347 | 347 | 340 | 0 |
| Interactive sign-ins | 3,472 | 3,472 | 3,455 | 0 |
| Non-interactive sign-ins | 27,778 | 27,778 | 25,523 | 0 |
| Service principal sign-ins | 2,604 | 2,604 | 2,587 | 0 |
| Managed identity sign-ins | 868 | 868 | 863 | 0 |
| Intune managed devices | 100,001, including an overview row | 100,000 | 11,264 | 32 |
| Intune hardware inventory | 100,000 listed IDs | 0 | 0 | 0 |

All five window collectors completed once and persisted a watermark. The first-run result cannot establish whether they sustain their cadence. Source rows and emit hand-offs do not establish OTLP delivery, and this pre-fix memory reading is not production sizing evidence for a lossless exporter.

The [full-rate repeat](https://github.com/rknightion/graph2otel/actions/runs/47626521294/job/146009155818) used app build `8818cca358d241f86190180c14eaf1843c85f37e`, the same runner class and a five-minute window cadence. It exited 1 because three sign-in streams did not keep up. Peak RSS was 169,304,064 B, sampled peak Go heap 103,868,408 B and final checkpoints 4,712,472 B. A finished tick below can include a failed attempt.

| Window | Finished / failed ticks | Last tick duration | Gap from target watermark | Kept up |
| --- | ---: | ---: | ---: | --- |
| Directory audits | 4 / 0 | 115.7 s | 0.136 s | Yes |
| Interactive sign-ins | 3 / 2 | Last tick failed | 1,195.0 s | No |
| Non-interactive sign-ins | 3 / 2 | Last tick failed | 1,192.0 s | No |
| Service principal sign-ins | 2 / 0 | 645.7 s | 0.040 s | No |
| Managed identity sign-ins | 4 / 0 | 252.0 s | 0.309 s | Yes |

Service principal sign-ins reached their last target but took more than two cadences. Seeing a near-current watermark alone would have missed that backlog risk.

### Full-rate repeat on current main

The pre-fix repeat above predates the bounded log queue. The same command on current main, [hosted run 47638575051](https://github.com/rknightion/graph2otel/actions/runs/47638575051/job/146048181374), used app build `3e800a6a2bf26edc9e05ff4d88f200710c8602cd`, which is main at `538ad915` plus a one-line scratch change that runs the harness inside the test job (Go 1.27.4, Linux amd64, four CPUs, five-minute cadence, `-window-runs 2 -duration 20m`). It exited 1 because three sign-in streams still did not keep up. Delivery was lossless: for every stream the receiver accepted as many distinct logs as the app handed off, with no invalid requests and no export failures. Peak RSS was 126,660,608 B, sampled peak Go heap 53,674,296 B and final checkpoints 7,601,648 B.

| Window | Finished / failed ticks | Last tick duration | Gap from target watermark | Kept up |
| --- | ---: | ---: | ---: | --- |
| Directory audits | 4 / 0 | 84.9 s | 0.176 s | Yes |
| Interactive sign-ins | 2 / 0 | 822.9 s | 0.077 s | No |
| Non-interactive sign-ins | 3 / 2 | Last tick failed | 1,194.0 s | No |
| Service principal sign-ins | 2 / 0 | 726.1 s | 0.040 s | No |
| Managed identity sign-ins | 4 / 0 | 250.8 s | 0.301 s | Yes |

The queue fix did not change the cadence result. Two ticks per stream is a small sample, and the cause is not established here. What the report shows is that a tick on each missing stream took more than two cadences, that the two failed non-interactive ticks ended with the client-side reporting limiter's wait exceeding the tick's deadline, and that the synthetic Graph server returned 15 to 23 simulated throttles to each sign-in stream. Treat the reporting limiter shared by the four sign-in streams as the first suspect, not as a finding.

### Per-tick cadence breakdown (#901)

Per-tick timing and row-count instrumentation on `just scale-graph -window-runs 2 -duration 20m` (local Linux arm64, 8 CPUs, Go 1.27.4, app revision `c216e838` plus the harness measurement fields and context-cancellation fix below) isolates the dominant cause.

First, the harness fix: `TestSyntheticScaleApp` previously passed a `context.WithTimeout` directly to the app. During the final seconds before the 20-minute limit, `x/time/rate.Limiter.Wait` failed fast with `rate: Wait(n=1) would exceed context deadline` while `ctx.Err()` was still `nil`, turning a shutdown-interrupted tick into spurious collector failures and setting `collection_deadline_reached` to `false`. Separating app cancellation (`context.WithCancel`, matching production `signal.NotifyContext`) from the harness deadline (`context.WithTimeout` on `awaitScaleRuns`) removes those spurious failures (`failed_runs: 0`, `collection_deadline_reached: true`) and records interrupted in-flight work under `interrupted_tick`.

With that artefact removed, the run still exits 1 with lossless OTLP delivery (peak RSS 118,513,664 B, sampled peak Go heap 53,588,872 B, checkpoints 4,712,444 B). Representative post-cold-start ticks (every tick queries a 140-minute window: 2 h `DefaultOverlap` plus 15 m `DefaultSafetyLag` plus 5 m cadence):

| Stream (tick) | Pages walked | Rows fetched / new / deduped | Tick wall | Limiter wait | Network RTT | Backoff + retry wait (429s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Interactive sign-ins (tick 2, interrupted) | 97 of 98 | 97,000 served (interrupted) | 874.8 s | 782.9 s (89.5%) | 2.56 s (0.3%) | 81.9 s (9.4%, 15) |
| Non-interactive sign-ins (tick 2, interrupted) | 94 of ~786 | 94,000 served (interrupted) | 816.7 s | 748.0 s (91.6%) | 2.46 s (0.3%) | 58.7 s (7.2%, 13) |
| Service principal sign-ins (tick 2) | 74 | 73,056 / 70,452 / 2,604 | 688.0 s | 617.2 s (89.7%) | 1.95 s (0.3%) | 63.2 s (9.2%, 13) |
| Managed identity sign-ins (tick 3) | 25 | 24,308 / 868 / 23,440 | 209.6 s | 208.4 s (99.4%) | 0.67 s (0.3%) | 0.0 s (0.0%, 0) |
| Managed identity sign-ins (tick 4) | 25 | 24,308 / 868 / 23,440 | 207.6 s | 206.4 s (99.4%) | 0.65 s (0.3%) | 0.0 s (0.0%, 0) |
| Directory audits (tick 4) | 10 | 9,724 / 348 / 9,376 | 132.0 s | 118.6 s (89.8%) | 0.21 s (0.2%) | 13.1 s (9.9%, 3) |

Findings:

- **Dominant cause (app behaviour):** the 2-hour `logpipeline.DefaultOverlap` plus 15-minute `DefaultSafetyLag` (on top of the scheduler's 15-minute `Lag`) re-walks 140 minutes of history every 5 minutes (28x amplification; 96.4% of steady-state rows on `managed_identity` and `directory_audits` are deduped). At 10 million sign-ins/day plus 100,000 directory audits/day, one 5-minute cycle requires ~984 pages across the five reporting streams against the shared 5 req / 10 s reporting ceiling (150 req / 5 m, 6.56x over budget). Limiter wait accounts for 89.5 to 99.4% of multi-page tick wall time, and `non_interactive` alone (~786 pages/tick) cannot finish inside 20 minutes even running solo with zero 429s.
- **Secondary cost (client burst and sliding-window interaction):** 76 reporting HTTP 429s across 500 responses (15.2%) add 7.2 to 19.5% to affected tick durations through stacked `rateLimitTransport` backoff and Kiota retry sleeps. A direct throttle probe confirmed two causes against the fake server's strict 5-in-10 s sliding window: `WorkloadReporting`'s `burst: 5` admits 9 requests in 8 s after idle (4 immediate 429s), and exact 2.000 s pacing with zero margin still trips ~10 to 17% steady-state 429s on sub-millisecond arrival jitter. Even with zero 429s, 984 pages/5 m cannot fit inside 150 req/5 m.
- **Negligible:** network round trip is 0.2 to 0.3% of multi-page tick wall time (~25 ms/page including 10 ms simulated latency); OTLP delivery remained lossless.

In a controlled 3-tick experiment at the same 10 million sign-ins/day workload with `WorkloadReporting` and the fake server's throttle unchanged, shortening the five reporting streams' steady-state queried window from 140 minutes to 10 minutes (5 m overlap plus 5 m cadence with a single 15 m lag) cut total demand from ~984 to 72 pages per 5 minutes and passed `just scale-graph -window-runs 3 -duration 20m` with exit 0 (`kept_up: true` on all five streams; tick 3 durations: `non_interactive` 158.8 s over 56 pages, `interactive` 25.4 s over 7 pages, `service_principal` 14.6 s over 6 pages, `managed_identity` 0.15 s over 2 pages, `directory_audits` 0.03 s over 1 page; checkpoints 1,146,861 B). That experiment also showed that once overlap amplification is removed, 429 backoff plus Kiota retry wait becomes the next largest share on `non_interactive` (135.6 s of 158.8 s across 22 HTTP 429s). The overlap/lag change and the separate reporting-limiter question are filed in #907 before changing any contract or limiter.

The [pinned loss probe](https://github.com/rknightion/graph2otel/actions/runs/47626450137/job/146008931043) used the unchanged queue from `beeb356a0cc9c57a29d9c271c10b4f32675aa068`, app build `d93eff6c6b1f3e954cfad174d5e998c443e81465`. It fetched 13,889 interactive sign-ins in 14 successful pages and handed off all 13,889. The receiver accepted 2,579 distinct logs and reported no invalids. The exporter reported no errors, but 11,310 records did not arrive.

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

- **Per-poll memory scales with the queried window's record count, not the
  total backlog.** The scheduler caps the slice of backlog covered per tick at
  the collector's `MaxWindow`. An existing Graph log checkpoint also extends
  the query backwards by the overlap. The disjoint-windows test confirms one
  window's records are released before the next window.
- **Neither `MaxWindow` nor overlap is a deployment knob.** A shorter
  `backfill.initial_lookback` limits cold-start work but does not change the
  slice cap or the overlap on later polls.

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
| Memory on backfill | not analyzed | ordered raw records are page-bounded; client-sorted polls buffer the queried window including overlap, not the full backlog |

Not tested: a live run against a real ~50k-user / ~10M-events-day tenant (not
available/authorized). The component-level guarantees above are what such a run
would exercise; a confirmatory live pass at whatever scale is authorized can be
layered on later without changing these conclusions.
