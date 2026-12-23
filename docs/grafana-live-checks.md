---
kind: guide
reader: contributor
---

# Checking live Grafana assets

This page covers the checks that run the repository's Grafana assets against a live
stack without changing it: the semantic canary and the two dashboard performance
baselines. To import the assets, see [Deploying the observability assets](deploying-observability.md).

## Read-only semantic canary

`just grafana-check` proves that generated Grafana assets and their query
vocabulary agree with the repository. It does not prove that a selected live
datasource accepts those queries or returns the required labels. The opt-in
semantic canary covers that live boundary without changing Grafana:

```bash
just grafana-canary <gcx-context>
```

The versioned probe set is
[`spec/grafana-semantic-canary.json`](https://github.com/rknightion/graph2otel/blob/main/spec/grafana-semantic-canary.json).
The runner first verifies each datasource's type, then executes representative
PromQL and structured-metadata LogQL queries and reads back one stable alert
rule's evaluator health. It makes no create, update, or delete request.

The JSON receipt distinguishes:

- `nonempty` from an explicitly permitted `healthy_empty`;
- `unexpected_empty` from a backend query error;
- missing required labels from valid empty results;
- wrong datasource selection from invalid query syntax;
- evaluator errors and never-evaluated rules from healthy rule read-back.

Exit `0` means every semantic probe passed, exit `1` means the backend answered
but a semantic assertion failed, and exit `2` means the manifest, `gcx`,
authentication, transport, or response shape failed operationally.

Only collector availability is required to return data. Optional log and
histogram signals may be healthy-empty. The log-twin probe looks back **7
days** rather than one hour, because the blob-derived stream it queries was
measured at 3.3-7.0 days of event-time lag — a 1h lookback would pass green
while being structurally incapable of matching a row, which is precisely how
the retired recording rules went unnoticed for a month
(#297).

### Scheduled execution

[`.github/workflows/grafana-canary.yml`](https://github.com/rknightion/graph2otel/blob/main/.github/workflows/grafana-canary.yml)
runs this daily (05:12 UTC) and on manual dispatch, authenticating as the
least-privilege `graph2otel-semantic-canary` service account (Viewer role) via
`gcx login`. The JSON receipt is uploaded as a workflow artifact
(`grafana-semantic-canary-receipt`, 30-day retention) on every run, and the
job summary states which of the three exit codes fired. The run failing **is**
the notification surface — this repository ships no external notifier,
webhook, or contact point for this canary either (same #293/#296 decision as
[Operator-owned routing](deploying-observability.md#operator-owned-routing) above).

Offline manifest/runner tests are already part of `just grafana-check`; no
separate narrow recipe is needed.

## Dashboard performance baseline

The policy-free #309 baseline records the generated estate's current shape:
panel and row counts, expanded/collapsed rows, query panels and targets,
instant/range modes, expression bytes, and repeated expressions.

```bash
just grafana-performance-baseline > baseline.json
```

An optional live lane renders each stable dashboard UID serially through the
configured `gcx` context:

```bash
uv run --locked python grafana/performance_baseline.py \
  --live-context <gcx-context> \
  --since 6h \
  --width 1920 \
  --height 1080 \
  --repeat 1 \
  --var datasource=<prometheus-uid> \
  --var loki_datasource=<loki-uid> \
  --var tenant=<tenant-selection> \
  > baseline.json
```

Live snapshots use concurrency 1 and a temporary directory that is removed
after measurement. The receipt records runtime variable **names**, never their
values. Each elapsed value is end-to-end Grafana Image Renderer time: renderer
startup, datasource work, dashboard execution, image construction, and transfer
are all included. It is not a backend-query-latency measurement, and repeat 1
is not labelled cold or warm.

This tool records evidence; it does not choose a performance policy. Numeric
overview/explorer budgets, allowed variance, waiver review, CI/deployment
credentials, and failure routing remain #309 decisions after #302 freezes the
dashboard topology. Offline tests run under `just grafana-check`; no separate
narrow recipe is needed.

## Scheduled render baseline

[`.github/workflows/grafana-render-baseline.yml`](https://github.com/rknightion/graph2otel/blob/main/.github/workflows/grafana-render-baseline.yml)
runs the live half of the #309 baseline daily (07:07 UTC) and on manual
dispatch, authenticating with the **same** least-privilege
`graph2otel-semantic-canary` service account (Viewer role, id 36) `gcx login`
already uses for [the semantic canary](#read-only-semantic-canary) above — no
second credential is provisioned. It renders the single v2 `graph2otel`
dashboard through `gcx dashboards snapshot` and uploads the JSON receipt as a
workflow artifact (`grafana-render-baseline-receipt`, 90-day retention —
longer than the canary's 30, because this lane exists to build a **latency
distribution across many runs**, not to answer pass/fail on one). The run
failing **is** the notification surface; this repository ships no external
notifier, webhook, or contact point here either.

```bash
just grafana-performance-render <gcx-context>
```

Render parameters are fixed so runs are comparable over time: 6h range,
1920x1080, dark theme, UTC, serial (`--concurrency 1`), `datasource` and
`loki_datasource` set to the portable Grafana Cloud defaults
(`grafanacloud-prom` / `grafanacloud-logs`), and `tenant` set to Grafana's
own template-variable "All" token (`$__all`) to match the `tenant` variable's
`multi` + `includeAll` declaration in `grafana/builder.py`.

### Per-tab measurement is NOT possible today — what this lane measures instead

The Graph dashboard has nested tabs, reached
by the `dtab` / `<Domain-Slug>-dtab` URL query parameters described under
[Deep links](deploying-observability.md#deep-links) above. `gcx dashboards snapshot --help` was checked
directly (`gcx version v0.6.0`) for a way to pass them through: its only
parameterisation hooks are `--var` ("Dashboard template variable overrides",
e.g. `--var cluster=prod`) and `--panel <id>` (render one panel by numeric id
instead of the full dashboard). `dtab` is a plain URL navigation parameter,
**not** a dashboard template variable, so `--var` cannot set it, and there is
no flag that accepts an arbitrary query string. So this lane measures the one
thing the command can actually measure: a whole-dashboard render, which is
the default (first) top-level tab's cost end to end — not a per-leaf
breakdown of all 60 tabs. If `gcx` later grows a way to pass `dtab` through
(or an equivalent per-tab render mode), that is the point to revisit this
limitation; it is not expected to change on its own.

### A snapshot of a missing dashboard does NOT fail — read this before trusting an exit code

Live-measured 2026-07-27 against a live stack: `gcx dashboards get
<name>` correctly 404s for a dashboard that does not exist
(`{"error":{"summary":"404 NotFound", ...}}`, exit 1), but `gcx dashboards
snapshot <name>` of that same missing name **exits 0** and silently renders
Grafana's own "Dashboard not found" page as a PNG — indistinguishable from a
real render by exit code or file presence alone. For that reason
`grafana/performance_baseline.py` always checks existence with `gcx
dashboards get` **before** attempting a snapshot, and reports a distinct
`skipped_absent` status (with the dashboard's name and a human-readable
message) rather than either measuring the error page as if it were real
content or reporting a performance failure. `skipped_absent` is one of the
outcomes bucketed under exit `0` below.

### Exit codes and the breakage tripwire

`grafana/performance_baseline.py` exits `0` (pass), `1` (a configured latency
budget was breached), or `2` (operational error — gcx, authentication,
transport, or a render failed before any measurement completed). Exit `0`
covers **three** distinct outcomes, all equally "not a failure": a
successfully measured render, `skipped_absent` (the dashboard is not yet
published), and `not_configured` (no budget has been set — see below). These
are recorded in the receipt's `live.budget.status` field so a reader can tell
them apart without re-deriving which one fired.

**The configured 30s budget is a breakage tripwire, not a tuned performance
threshold**, and the difference matters. It is not a percentile, is not derived
from a distribution, and says nothing about what good looks like. Measured
renders sit near 6s (5.09–7.01s across the six v1 dashboards on 2026-07-26;
5.93s for the single v2 dashboard on 2026-07-27), so 30s is about 5x the
observed cost and will not fire on ordinary variance, a cold renderer, or a slow
morning.

What it catches is the failure this lane can actually have: a render that has
stopped working — runaway query fan-out, a hanging renderer, a datasource timing
out behind the dashboard. Those cost tens of seconds, not a few hundred extra
milliseconds.

If you want a real percentile-based budget, this workflow's artifact history is
where it comes from, and `GRAFANA_PERFORMANCE_BUDGET_SECONDS` in the workflow
(or `--budget-seconds` by hand) is the one thing to change. **Do not tighten it
toward the observed figure without that history** — a threshold set just above
the last measurement is how a lane starts crying wolf, and an alert that fires on
correct data is worse than no alert.

The **static** per-leaf ceiling remains the gate that catches the realistic
regression, and it needs no credentials: `LEAF_PANEL_CEILING = 24`, enforced on
every `just grafana-check`, with the largest leaf currently at 18.

Offline tests for this half also run under `just grafana-check`.
