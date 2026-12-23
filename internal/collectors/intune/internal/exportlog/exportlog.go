// Package exportlog owns the operator diagnostics for standard Intune report exports.
package exportlog

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/rknightion/graph2otel/internal/exportjob"
)

// Failure logs a report export error using the caller's existing message prefix.
// Collectors that need policy-specific fields or handling log those failures separately.
func Failure(logger *slog.Logger, prefix, collectorName, reportName string, err error) {
	level := slog.LevelWarn
	var message string
	switch {
	case errors.Is(err, exportjob.ErrJobFailed):
		message = "report job failed"
	case errors.Is(err, exportjob.ErrSASExpired):
		message = "export SAS url expired before download"
	case strings.Contains(err.Error(), "status 403"):
		level = slog.LevelInfo
		message = "report job creation forbidden (missing write scope?); skipping"
	default:
		message = "export failed"
	}
	logger.Log(context.Background(), level, prefix+": "+message,
		"collector", collectorName, "report_name", reportName, "error", err)
}
