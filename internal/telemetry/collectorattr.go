// SPDX-License-Identifier: Apache-2.0

package telemetry

import telesemconv "github.com/rknightion/graph2otel/internal/telemetry/semconv"

// AttrCollector names the collector a metric point describes (e.g. "devices",
// "auditlogs"). It is the name every exporter shares, taken from the registry.
const AttrCollector = string(telesemconv.IoM7kniExporterCollectorNameKey)
