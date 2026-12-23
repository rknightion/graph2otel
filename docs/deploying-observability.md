---
kind: guide
reader: operator
---

# Deploying the observability assets

graph2otel ships two kinds of Grafana asset, each in its own top-level
directory. The generated inventory is drift-gated at
**2 dashboards, 27 alert rules, and 11 paused detection examples**:

| Directory | Assets | Format | Target Grafana Cloud folder |
| --- | --- | --- | --- |
| `dashboards/` | 2 dashboards (Graph **generated**, Teams hand-maintained) | Grafana **v2 dynamic dashboard** resource (`dashboard.grafana.app/v2`) | folder of your choice |
| `alerts/rules/` | 27 alert rules (**generated**) | Grafana **App Platform** `AlertRule` (`rules.alerting.grafana.app/v0alpha1`) | `graph2otel` |
| `alerts/rules/` | 11 detection examples (**generated**, all **paused**) | same, separate rule group | `graph2otel detections` |

The `gcx` CLI is the manual import path. The repository-managed GitSync copy
and alert deployment are separate jobs in `.github/workflows/grafana-sync.yml`.

> `gcx` targets whichever Grafana Cloud stack its context points at. Select it
> first (`gcx config` / `gcx context`); the m7kni reference deploy uses the
> `m7kni` context. All the commands below are stack-scoped by that context.

## Dashboards

**Requires Grafana 13.0.0 or newer.** Both manifests are **v2 dynamic dashboards**
(`apiVersion: dashboard.grafana.app/v2`). `metadata.name` is the stable identity
of a dashboard; a v2 resource has no top-level `uid`.

| File | `metadata.name` | Use |
| --- | --- | --- |
| `dashboards/graph2otel.json` | `graph2otel` | Graph-wide posture and investigation |
| `dashboards/graph2otel-teams.json` | `graph2otel-teams` | Teams call quality, sites, PSTN and Direct Routing, voice apps, phone inventory, usage and service health without the other Graph domains |

The Graph dashboard nests feature tabs under domain tabs. The Teams dashboard
keeps its investigation tabs visible even when a collector has no data. Click a
site or call ID in a table to carry the row's tenant and the selected time range
into the investigation.

Import either with `gcx dashboards` (`metadata.name` is the update key):

```bash
# First time — create by file:
gcx dashboards create -f dashboards/graph2otel.json

# Subsequent updates — update by name:
gcx dashboards update graph2otel -f dashboards/graph2otel.json
```

Use the corresponding filename and name for the Teams dashboard. To import
in the Grafana UI, use **Dashboards → New → Import** and upload the JSON.

### Deep links

Both URL forms are stable and measured against Grafana 13:

- A single panel: `/d/graph2otel?viewPanel=<numeric panel id>`. The parameter
  keys on the panel's numeric `id`, **not** on its element name.
- A tab: `/d/graph2otel?dtab=<Tab-Slug>`, and a leaf tab as
  `?dtab=<Domain-Slug>&<Domain-Slug>-dtab=<Leaf-Slug>`. A slug is the tab title
  with spaces replaced by hyphens.

`from`/`to` and `var-*` are preserved alongside either form.

### Tabs hide only on positive evidence of absence

A domain tab is hidden when the availability census positively reports every one
of its collectors as `disabled` or `covered` — the two states that mean
intentional absence. A collector that is `starting`, `healthy_empty`, `limited`,
`blocked`, `degraded`, `failed` or `startup_failed` keeps its tab **visible**: a
failure you cannot see is worse than an empty panel.

If the census is missing **entirely** — wrong Prometheus datasource, no tenant
selected, exporter not running — every tab stays visible instead of hiding. An
absent census means *unknown*, never *disabled*, so the dashboard must not render
blank without explanation. The `Overview` tab is never conditional for the same
reason.

### The Graph dashboard is GENERATED — do not hand-edit it

`dashboards/graph2otel.json` is built by `grafana/build_dashboard.py` from
`grafana/boards/*.py` and `spec/signal-catalog.json`, and `just grafana-check`
(a required CI leg) fails on a hand-edited file. To change a panel, edit the
board module and run `just dashboard`.

`dashboards/graph2otel-teams.json` is hand-maintained: edit the JSON directly.
`just grafana-check` still gates its v2 structure, its Teams metric coverage and
its datasource portability. See
[`grafana/AUTHORING.md`](https://github.com/rknightion/graph2otel/blob/main/grafana/AUTHORING.md).

The same gate fails when a metric graph2otel emits reaches no panel at all, so
the dashboards cannot silently fall behind the collectors: `spec/signal-catalog.json`
is itself generated from what the collectors' tests actually emit, with no human
step between a new collector and the gate noticing it.

### Log panels need a Loki datasource

Every domain tab carries a **Logs** leaf tab (#162) built on
`{service_name="graph2otel"} | event_name=…`, which needs a **Loki** datasource
selected in the `Loki datasource` dropdown. Without one those panels say so
rather than looking broken; the metric panels are unaffected.

Log attributes are Loki **structured metadata**, not stream labels — only
`service_name` is a stream label. `{event_name="entra.signin"}` matches zero rows
silently. See [signals.md](signals.md#querying-the-logs-in-loki-attributes-are-structured-metadata-not-stream-labels).

### Datasource UID — nothing to substitute

Each dashboard carries a **`datasource` template variable** (type
`datasource`), so the Prometheus/Mimir datasource is chosen at view time from
the variable's dropdown — there is **no hardcoded datasource UID to edit in the
file** before import. The only concrete UIDs in the JSON are the dashboard's
own `uid` (above) and Grafana's built-in `-- Grafana --` datasource (used for
annotations); leave both as-is.

## Alert rules

`alerts/rules/*.yaml` are **Grafana App Platform** resources —
`rules.alerting.grafana.app/v0alpha1`, kind `AlertRule` — one manifest per rule,
identified by `metadata.name` (the stable rule UID). They are generated from the
`RULES` and `DETECTIONS` lists in `grafana/build_rules.py`; do not hand-edit them.
Change the builder, run `just rules`, then `just grafana-check`.

The classic `/api/v1/provisioning/*` representation was **removed**, not kept as a
fallback: those endpoints are deprecated upstream, a committed `apiVersion: 1` +
`groups:` bundle is rejected with HTTP 400 when posted as an individual object,
and a repeated classic POST created duplicate rules with fresh UIDs. Two generated
representations would also be two things to gate, and would drift.

### Deploy

```bash
just rules-push <gcx-context>

# also deploy the PAUSED portable detection pack (its own folder):
just rules-push <gcx-context> graph2otel 1

# read-only: does the stack still match the repository?
just rules-readback <gcx-context>
```

`GRAFANA_CONTEXT` is a `gcx` **context name**, not a server hostname — check
`gcx config view` if unsure. The context is pinned on every call rather than
inherited: an ambient current-context pointing at a different stack returns a
complete-looking inventory with none of your resources in it, which reads exactly
like everything having been deleted.

The target folder must already exist (`--folder-title`, default `graph2otel`); the
deploy does not create folders, and refuses to guess if two folders share the
title.

To keep one of the generated rules from evaluating on your stack, deploy it paused
rather than deleting it or pausing it in the UI. A later deploy undoes both: it
recreates a deleted rule and unpauses a paused one.

```bash
just rules-push <gcx-context> graph2otel 0 g2o-intune-compliance-ratio-low
just rules-readback <gcx-context> 0 g2o-intune-compliance-ratio-low
```

The last argument is a comma-separated list of rule names (`--pause` on
`grafana/rules_deploy.py`). The read-back then expects those rules paused, so it
still reports a pause that something else undid. A name the deploy does not manage
is refused. The `grafana-sync` workflow reads the list from the repository
variable `GRAFANA_PAUSED_RULES`.

### Why a deploy tool and not a bare `gcx resources push`

Four things about this API are not guessable, and each one was found by pushing
rather than by reading documentation. They are why `grafana/rules_deploy.py`
exists:

1. **`grafana.app/folder` is a stack-specific UID**, so the committed manifests
   carry the token `REPLACE_WITH_FOLDER_UID` and the tool resolves a real UID from
   a folder *title*. The token is deliberately loud: pushing an unresolvable
   folder UID fails with `403 Forbidden` and creates nothing, whereas *omitting*
   the annotation silently files every rule in the General folder.
2. **The push needs `--omit-manager-fields`.** Without it the update is refused
   with `409 Conflict: cannot update with provided provenance 'api', needs 'api'`
   — a message that contradicts itself.
3. **Each manifest must declare `grafana.com/provenance: api`.** Without it:
   `409 Conflict: cannot update with provided provenance '', needs 'api'`. It also
   makes the rule read-only in the Grafana UI, which is correct for a generated
   asset — a UI edit would silently diverge from this repository until the next
   push overwrote it.
4. **`Ok`, not `OK`.** The App Platform enum is
   `["NoData","Ok","Alerting","KeepLast"]`. The classic API accepted `OK`, so this
   is a real difference between the two representations; the generator maps it.

### Read-back proves content, not counts

A push reporting success is not a deployment that matches source. `rules-readback`
compares the **projected content** of every rule against the stack field by field
— title, `for`, `noDataState`, `execErrState`, `trigger`, labels, annotations and
the whole `expressions` map.

Counting is not enough, and this is not hypothetical. Before this existed, the
repository had been diverging from the stack for the whole of the #375 programme:
two rules were missing entirely (detectable by counting), the evaluator-error fix
from #298 was still `Ok` live, the interval-aware staleness threshold from #299 was
still a fixed `3600`, and the runbook annotations from #307 were absent on all 19
rules. Every one of those except the missing pair is a rule that is **present with
stale content**, which no count can ever reveal.

The comparison needs no duration or default normalization, on purpose: the
generator emits the server's exact spellings (Go durations like `5m0s`, a zero
`for` omitted entirely, `intervalMs`/`maxDataPoints` on every expression node).
A normalization step is somewhere a real difference can hide.

Exit `0` means the stack matches, `1` means it drifted, `2` means the tool could
not run.

### One known limitation, stated rather than hidden

**This API cannot place a rule it just created into a named group.** Creating with
a group is refused (`cannot set group when creating a new rule`) and so is adding
one afterwards (`cannot set group when updating un-grouped rule`). `RuleSequence`
is not a way around it — it requires at least one recording rule, and this
repository ships none (#297).

The consequence is cosmetic but you should know it: a newly created rule sits in
its folder outside the named group. It evaluates on exactly the right cadence,
because `spec.trigger.interval` is per-rule. The read-back reports those rules
under `ungrouped` with status `matched_content_ungrouped` — a clean pass, since
their content matches — rather than either hiding them or calling them drift. Move
them into the group by hand in the Grafana UI if the grouping matters to you.

**Datasource UID substitution:** every query uses the portable Grafana Cloud
default `grafanacloud-prom`. Replace it if your Prometheus/Mimir datasource UID
differs (`gcx datasources list`, or Connections → Data sources).

See [`alerts/README.md`](https://github.com/rknightion/graph2otel/blob/main/alerts/README.md) for the per-rule rationale,
thresholds, the OTLP→Prometheus metric-name normalization, and the multi-tenant
grouping model.

## Operator-owned routing

graph2otel provisions **alert rules only**. It ships no contact point,
notification policy, or route in any form — deciding who gets paged, how
alerts are grouped, and on what timing is an explicit operator decision that
a public repository cannot make on your behalf, because a Grafana stack has
exactly one notification-policy tree and provisioning one takes ownership of
it (#293). A repository-content gate
(`grafana/tests/test_build_rules.py::TestNoRoutingAssetsShipped`) rejects any
future YAML/JSON committed under `alerts/` that looks
like one — a top-level `contactPoints`, `policies`, `notification_policies`,
`receiver`, `routes`, or `route` key — so this cannot silently regress.

Instead, every generated rule carries a stable, documented label set to route
on (#296):

| Label | Mandatory? | Values | Meaning |
| --- | --- | --- | --- |
| `pipeline` | yes | `graph2otel` (constant) | Ownership. Every rule this repository generates carries it, so a route can be scoped to "graph2otel and nothing else" without matching on anything more fragile. |
| `severity` | yes | `critical`, `warning`, `info` | Notification urgency. `info` is for situational awareness, not paging. |
| `source` | yes | `entra`, `intune`, `m365`, `purview`, `defender`, `mdca`, `graph2otel` | The Microsoft workload the rule is about (or `graph2otel` for the exporter's own self-observability, throttle, and record-integrity signals) — route a whole domain to the team that owns it. |
| `category` | yes | `credential-expiry`, `compliance`, `self-observability`, `record-integrity`, `throttle`, `mdca-discovery`, `identity-threat`, `teams-quality`, `teams-voice`, `teams-collection`, `teams-service-incident` | The failure class within a domain. **`identity-threat` is carried by every one of the 11 paused detections** and by no health rule, so it is the single matcher that separates security content from exporter health — route it to a security responder, not to whoever owns graph2otel. This value was missing from this table while the detections already carried it. |
| `component` | **no** | `apple-token`, `certificate` | A finer distinction than `source` allows, present **only** on the two Intune credential-expiry rules that need it: `g2o-intune-apple-token-expiry-critical` and `g2o-intune-cert-expiry-critical`. Absent on every other rule — do not write a route that assumes it exists. |

A worked example — a child route under your existing policy tree that sends
every graph2otel rule to a dedicated receiver, without touching anything else
already in that tree:

```yaml
routes:
  - receiver: "your-graph2otel-receiver"
    matchers:
      - pipeline = graph2otel
    group_by: ["alertname", "tenant_id"]
    continue: false
```

Nest further routes under it matching `severity`, `source`, or `category` for
finer-grained receivers (for example `severity = critical` to a pager,
everything else to chat) — those three labels are mandatory on every rule, so
a route keyed on them never silently stops matching. `component` is present
on two rules only; do not key a route on it without a fallback receiver for
the other sixteen.

## Recording rules: none, deliberately

graph2otel ships **no recording rules**. The two it used to ship are retired
(#297) because a 1h event-time query window can never overlap a blob-derived
source whose records are days old — measured at 3.3-7.0 days of lag, they
recorded nothing for 30+ days while reporting `health: ok`. A LogQL `count by`
over the log twin answers the same question at query time, for free. See
[Derived metrics](derived-metrics.md#why-the-recording-rules-were-retired).

`grafana/build_rules.py` fails the build if a recording rule reappears in any
committed asset, so this is a gate rather than a convention.

## Live checks

The read-only semantic canary and the dashboard performance baselines are on
[Checking live Grafana assets](grafana-live-checks.md).

## GitSync and manual imports

Use the manual commands for a stack you manage independently. Do not use them
to overwrite a dashboard that Grafana manages through GitSync; update its
generated file and let the sync job carry the change instead.
