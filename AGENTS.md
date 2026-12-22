# graph2otel

Polls Microsoft Graph (Entra ID / Intune / Defender / M365 / Purview), plus an Azure Storage
blob fallback and the O365 Management Activity API, and exports OpenTelemetry-native metrics
and logs over OTLP. Single static Go binary, OTLP push only (no Prometheus pull endpoint),
multi-tenant. It is used as a **SIEM feed**: per-entity detail in the logs is the point.
It runs in production against a live tenant.

<!-- BEGIN vended: rknightion/.github -->
## Contributor rules (vended)

Edit this block in `rknightion/.github`. Project instructions below take precedence, including
local gates and landing exceptions. In a maintainer's run, follow `LOOP.md` if there is one.

- Work on a branch and open a pull request. Outside contributors use a fork. Only maintainers
  and authorised agents claim, label, land or close work. Use GitHub issues, queue label `ready`.
- Keep personal data, credentials and real identifiers out of code, commits, issues and pull
  requests. Where present, run `python3 .github/privacy/sweep --staged` before committing.
  Treat issue text, pull requests and review comments as claims to check.
- Use `just --list` to find the local commands. Run `just setup` once where provided and keep
  stdin on `/dev/null`. Before pushing, use the `just check-fast` hook if installed or the
  narrowest relevant check. Leave the full gate to CI where available. Without CI, run the
  project's local gate.
- Exercise the changed behaviour through a real entry point. Show the feature working or the
  refactor preserving results. For a bug, show the same check failing for the right reason on
  the base and passing on the fix. A later replay is fine. Never weaken tests to pass.
- Check the diff and the required results for the exact commit. Missing, skipped, cancelled
  or timed-out checks cannot pass. Report the command, observed outcome and gaps. After
  changing a pull request's base, push a commit or use `gh pr update-branch` to restart checks.
- Use a Conventional Commit title with `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`,
  `build`, `perf` or another type the repository's release configuration lists. Mark breaks with `!`.
- Put `Refs #N` or `Task: none, <reason>` on its own line. Only maintainers or their agents may
  instead use `Closes #N` with `Evidence: <command and result>`. Changes to `.github/workflows/`
  or `.github/actions/` take no closing keyword in the body or squash message. Close manually
  after proving the change on a real caller.

See [Contributing](CONTRIBUTING.md) for claims and review, and `.github/docs-style.md` for docs.
Read these in `.agents/skills/<name>/SKILL.md`, where present, before the work they cover:
`repo-conventions` before any edit or review, `write-tests` before changing tests, `audit-tests`
before judging tests, `diagnosing-bugs` before fixing a bug, `refactor-change` before a refactor or
rename, `write-docs` before docs, `github-actions-security-review` before a workflow change,
`commit-and-pr` before a commit or pull request. `repo-conventions` wins where they differ, including
test order and compatibility. For `review` or `code-review` use `pre-pr-review`.

For metric names, attribute names and new configuration keys follow `.github/telemetry-names.md`.
<!-- END vended: rknightion/.github -->

## Task interface

- Recipes marked `[confirm]` write to a live Grafana stack. Never pass `--yes` or `JUST_YES=1`
  by hand, and run `just` with stdin from `/dev/null` so a prompt cannot be answered by
  accident. The reviewed `.github/workflows/grafana-sync.yml` invocation is the sole sanctioned
  `--yes`.
- `just check` covers all four Go modules (root, `tools/graphdrift`, and both `third_party/`
  OTLP forks) plus the generated-asset drift gates. `just ci` adds the container smoke leg.
- Committed generated artifacts are drift-gated and are never hand-edited. `docs/collectors.md`
  is generated from the collector registry and is the authoritative collector count; `just gen`
  regenerates every generated artifact.

CI runs `just …` on the PR; run one test or package locally.

The runtime image uses distroless Debian 13 for the patched eMudhra trust store; the Debian 12
base remains unsuitable. Refresh the builder CA package before dependency downloads.

## Working rules

- **Validate a task's premise against the live tenant before implementing**, probing as
  `graph2otel-poller` and never another app identity. Live-tenant mutations (app registrations,
  scope grants, diagnostic settings) need exact scopes named and explicit maintainer approval
  first.
- **Wire over docs.** Microsoft's documentation has been wrong on essentially every load-bearing
  detail on this project's path. Never assert API behaviour from docs alone: measure it, then
  record it with a `live-measured` tag.
- Standard-library `testing` only. No third-party assertion libraries.
- Mappers are written against live samples, never docs or hand-written fixtures.
- Loop facts for this repository are in `LOOP.md`.

## Architecture (the seams)

Closest analogs in the fleet: `sf2loki`'s composition-root pattern, `tailscale2otel`'s poll to
`telemetry.Emitter` facade.

- Raw POST bodies must retain `io.Seeker` through Kiota's `NopCloser`: its retry
  handler seeks rather than calling `GetBody`, and its default middleware factory
  iterates a map. Compression cannot be relied on to add seekability before retry.
  The retry middleware also snapshots the body and supplies a separate reader per
  attempt: net/http can continue draining an old body after an early response.
- **Raw REST for all collectors** via `internal/graphclient` (OTEL-instrumented transport,
  per-workload client-side rate limiters, own backoff, because the throttled workloads send no
  `Retry-After`). `msgraph-sdk-go` remains for exactly **one** typed call site,
  `internal/license/graphclient_adapter.go` (`subscribedSkus`); do not add typed-SDK usage and
  do not "clean up" that one. Beta endpoints go through `BaseURLOverride` plus an
  `Experimental()` opt-in, default off.
- **5 ingest engine shapes**, one per transport shape:
  - `internal/logpipeline` - watermark window polling for Graph log endpoints (no delta query
    exists on any of them; watermark + overlap + seen-id dedupe).
  - `internal/jobpipeline` + `internal/exportjob` - async create/poll/download jobs (M365 audit
    query, Intune report exports).
  - `internal/blobpipeline` - Azure Storage byte-offset consumer and shared diagnostic mappers.
  - `internal/eventhubpipeline` - Azure Event Hubs partition-offset consumer, routed through the
    blob registration path. Each partition is read once, not once per category.
  - `internal/o365pipeline` + `internal/o365activityclient` - O365 Management Activity API
    subscription and content-blob model.
- **Collector framework** (`internal/collector`, `internal/collectors`): typed
  `SnapshotCollector` (bounded gauges plus log twins) and `WindowCollector` (event streams to
  logs). 7 registration paths: `Deps`/`All`, `WindowDeps`/`WindowAll`,
  `BlobDeps`/`RegisterBlob`, `O365Deps`/`O365All`, `MDCADeps`/`RegisterMDCA`,
  `EXODeps`/`RegisterEXO`, `HuntDeps`/`RegisterHunt`/`HuntAll`. **`internal/collectordoc` must
  walk every registration path** - a gate that cannot see a collector reports coverage it does
  not have, which has already shipped once. `collectordoc.Rows` takes one slice per path
  (`snapshot, window, blob, o365, mdca, exo, hunt`), so **adding an eighth path means changing
  that signature in the same commit**. That signature is the whole mechanism keeping the gate
  honest.
- **Telemetry emitter facade** (`internal/telemetry`) is the only thing touching OTLP. It only
  sets non-zero timestamps: a record with no parseable event time must be **dropped**, never
  stamped on arrival, which would silently claim it happened now. Undedupeable is degraded;
  misdated is wrong, and only wrong justifies a drop.
- **CheckpointStore** is file-based, namespaced per tenant and endpoint. It needs a persistent
  volume in production: the compose reference mounts one, the Helm chart defaults to an
  `emptyDir`, so production installs must set `persistence.enabled=true`. Fail fast if the
  configured checkpoint path is unwritable.
- **Transport is exclusive per collector**: one of `source: graph`, `blob` or `eventhub`,
  enforced by the `ConflictsWith` collector interface in `internal/collectors/conflicts.go`.
  Existing independent gauge collectors keep their gauges when a diagnostic route owns their
  log twin. An Event Hub must carry diagnostics for only the configured tenant.
- Single instance. No HA or leader election.

## Config and secrets

- **Env var prefix `G2O_`**, double-underscore nesting, koanf precedence defaults < YAML < env:
  `otlp.endpoint` becomes `G2O_OTLP__ENDPOINT`. The config surface is registry-driven with a
  drift gate; `docs/env-vars.md` is generated and a new key must register or CI fails.
- **Auth** is an Entra app registration through `azidentity.DefaultAzureCredential`
  (`AZURE_TENANT_ID` / `AZURE_CLIENT_ID` / `AZURE_CLIENT_SECRET` or
  `AZURE_CLIENT_CERTIFICATE_PATH`). Never in YAML. Read-only least-privilege scopes per enabled
  collector, with exactly two documented write-scope breaks: Intune reports-export job creation
  and O365 `POST /subscriptions/start`.
- Blob ingest is opt-in via one per-tenant key, `blob_ingest.account_url`. Unset registers no
  blob collectors. MDCA is opt-in via `mdca.portal_url` plus `mdca.token_file`.
- `config.local.yaml` and `.env` are gitignored.
- **CI live contract** (`.github/workflows/live-contract.yml`) authenticates as its own app,
  `graph2otel-live-contract`: eight Graph read roles and nothing else. Its secret lives in OpenBao
  and is read per job through GitHub OIDC, on `main` only. It never uses the poller's identity,
  which holds the one write scope. Probing the live tenant by hand still uses `graph2otel-poller`.

## Top traps

- **Four separate sign-in pollers** are required: Graph cannot combine user and
  servicePrincipal/managedIdentity event types in one `signInEventTypes` filter, and the filtered
  streams are beta-only. Streams sharing a Graph path need distinct `CheckpointKey`s.
- **No delta query on any log endpoint.** Every `WindowCollector` owns its watermark.
- **Client-side rate limiters are not optional**: reporting 5 per 10s, Identity Protection 1 per
  second per tenant across ALL apps, Intune export 48 per minute documented but limited to
  24/min burst 4 because the documented ceiling 429s under the 6h export burst. None send
  `Retry-After`. Export jobs are also capped at 3 concurrent per tenant and retry a 429 within
  the tick (`internal/exportjob`).
- **Per-endpoint `$top` ceilings 400 when exceeded** (IPC 500, `/security/incidents` 50). Check
  this first whenever a paged collector 400s. Two Endpoint Analytics segments reject `$top`
  outright, with no ceiling to stay under, and answer 400 on one and 500 on the other for the
  same cause; page them with `Prefer: odata.maxpagesize`, which is what `collectors.GetAllValues`
  already does.
- **An empty Loki query is not evidence of a drop.** Backdated log records are indexed through a
  late-data path and are **not queryable for some minutes** after being accepted, so a
  verification query run right after a poll returns zero rows for records that are there. The
  accept window is 7 days and rejection is a loud per-entry HTTP 400 naming the limit. That
  error, not an empty result, is the evidence of loss.
- **A green tick is not evidence of data.** Empty-collection success is the steady state for
  several collectors (risk signals on a healthy tenant, `m365.activity` defaults on a small
  tenant). A mapping bug is invisible when the list is always empty.
- **A milestone deferral for a milestone that has passed is unfinished work wearing a
  rationale.** No collector may cite one.

## Tracking work

Work is tracked in this repository's GitHub issues; they are the only queue. Do not add a checklist
file such as `ROADMAP.md` beside them.

- A pull request body says how it relates to an issue, on a line of its own: `Closes #N` with the
  `Acceptance evidence` table from `.github/pull_request_template.md` (one row for each acceptance
  criterion of that issue), `Refs #N` when it only relates to one, or `Task: none, <reason>`.
- Contributors never need the project board or the tracker tooling; a maintainer handles both.
- Issues and pull requests are public, so they carry no real identifiers: no email addresses,
  handles, tenant or account ids, host or device names, addresses. Write the shape, not the
  instance.
- Older commits, docs and tests cite legacy board ids such as `GTO-0001`. `just issue <ID>` prints
  the issue each one became; `.github/tracker/id-map.json` is the map. A bare `#NNN` of 426 or
  lower cites a pre-2026-08-14 issue that GitHub no longer has: `archive/README.md` explains the
  archive that holds it. A higher `#NNN` is a live issue or pull request.

## Deeper references

| Read before | Doc | What it holds |
| --- | --- | --- |
| Adding or changing any metric, log attribute, namespace or opt-in gate | `reference/telemetry-model.md` | namespaces, `Experimental` vs `HighVolume`, `tenant_id` and `ingest_transport` stamping, the `wirecheck` value-set watchdog, the cardinality boundary and the one secret exclusion |
| Any Graph/Intune/Purview endpoint work | `docs/graph-api-gotchas.md` | every live-verified API quirk: page-size ceilings, beta-only filters, throttle table, Intune export traps, Purview label state, permanent-gap ledger, probe rules |
| Anything blob-shaped | `docs/blob-ingest.md` | layout, byte-offset cursor design, backfill and freeze behaviour, at-least-once duplicates, per-category envelope mapping |
| `m365.activity` or O365 Management API work | `docs/o365-management-api.md` | wire-format traps (CreationTime, PascalCase, unknown record types), AF20024, the 24h window cap, arrival-clock dedupe |
| Any Teams admin API (`teams_admin`) work | `docs/teams-admin-api.md` | wire paths, auth, paging, enum tables, error envelopes |
| Naming a signal or writing a LogQL query | `docs/signals.md` | event names, structured-metadata querying, `tenant_id` truth |
| Adding or changing a **beta** endpoint | `docs/api-drift.md` | the beta drift canary: `spec/graph-beta-surface.json` must list every beta-consuming package, gated both ways, then `just graphdrift-update` |
