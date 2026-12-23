// Package summarygauge maps Defender hunting summary columns to gauge points.
package summarygauge

import "github.com/rknightion/graph2otel/internal/telemetry"

// Append adds a point with attrs for a float64 column, including zero. Missing,
// null and non-float values leave points unchanged.
func Append(points []telemetry.GaugePoint, row map[string]any, column string, attrs telemetry.Attrs) []telemetry.GaugePoint {
	value, ok := row[column].(float64)
	if !ok {
		return points
	}
	return append(points, telemetry.GaugePoint{Value: value, Attrs: attrs})
}
